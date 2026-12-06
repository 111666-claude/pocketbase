package apis_test

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"
	"github.com/pocketbase/pocketbase/tools/subscriptions"
	"github.com/pocketbase/pocketbase/tools/types"
)

// realtimeReplayTestEvent is the parsed form of a record realtime message data.
type realtimeReplayTestEvent struct {
	Action string `json:"action"`
	Cursor int64  `json:"cursor"`
	Record struct {
		Id string `json:"id"`
	} `json:"record"`
}

// realtimeReplayTestClient wraps a subscriptions client and collects
// the received messages in the background.
type realtimeReplayTestClient struct {
	client *subscriptions.DefaultClient

	mu       sync.Mutex
	messages []subscriptions.Message
}

func newRealtimeReplayTestClient(app *tests.TestApp) *realtimeReplayTestClient {
	c := &realtimeReplayTestClient{client: subscriptions.NewDefaultClient()}
	app.SubscriptionsBroker().Register(c.client)

	go func() {
		for msg := range c.client.Channel() {
			c.mu.Lock()
			c.messages = append(c.messages, msg)
			c.mu.Unlock()
		}
	}()

	return c
}

// waitMessages blocks until at least total messages are received or the timeout expires.
func (c *realtimeReplayTestClient) waitMessages(total int, timeout time.Duration) []subscriptions.Message {
	deadline := time.Now().Add(timeout)
	for {
		c.mu.Lock()
		if len(c.messages) >= total {
			result := make([]subscriptions.Message, len(c.messages))
			copy(result, c.messages)
			c.mu.Unlock()
			return result
		}
		c.mu.Unlock()

		if time.Now().After(deadline) {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.messages
		}

		time.Sleep(5 * time.Millisecond)
	}
}

// parsedEvents returns the received messages parsed as record events.
func (c *realtimeReplayTestClient) parsedEvents(t testing.TB, total int) []realtimeReplayTestEvent {
	messages := c.waitMessages(total, 3*time.Second)

	events := make([]realtimeReplayTestEvent, 0, len(messages))
	for _, msg := range messages {
		var ev realtimeReplayTestEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			t.Fatalf("Failed to parse message data %q: %v", msg.Data, err)
		}
		events = append(events, ev)
	}

	return events
}

// realtimeReplayPostSubscriptions sends a POST /api/realtime request
// to update the client subscriptions with an optional lastCursor.
func realtimeReplayPostSubscriptions(t testing.TB, mux http.Handler, clientId string, subs []string, lastCursor *int64, authToken string) *httptest.ResponseRecorder {
	t.Helper()

	subsJson, err := json.Marshal(subs)
	if err != nil {
		t.Fatal(err)
	}

	body := fmt.Sprintf(`{"clientId":%q,"subscriptions":%s`, clientId, subsJson)
	if lastCursor != nil {
		body += fmt.Sprintf(`,"lastCursor":%d`, *lastCursor)
	}
	body += `}`

	req := httptest.NewRequest(http.MethodPost, "/api/realtime", strings.NewReader(body))
	req.Header.Set("content-type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", authToken)
	}

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)

	return recorder
}

// initRealtimeReplayTestMux initializes the realtime handlers and returns the serve mux.
func initRealtimeReplayTestMux(t testing.TB, app *tests.TestApp) http.Handler {
	t.Helper()

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}

	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	return mux
}

// createRealtimeReplayTestCollection creates a test collection with a title
// and owner (users relation) fields and the specified list/view rules.
func createRealtimeReplayTestCollection(t testing.TB, app *tests.TestApp, name string, rule *string) *core.Collection {
	t.Helper()

	users, err := app.FindCachedCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}

	collection := core.NewBaseCollection(name)
	collection.ListRule = rule
	collection.ViewRule = rule
	collection.Fields.Add(
		&core.TextField{Name: "title"},
		&core.RelationField{Name: "owner", CollectionId: users.Id},
	)
	if err := app.Save(collection); err != nil {
		t.Fatal(err)
	}

	return collection
}

func saveRealtimeReplayTestRecord(t testing.TB, app *tests.TestApp, collection *core.Collection, title string, ownerId string) *core.Record {
	t.Helper()

	record := core.NewRecord(collection)
	record.Set("title", title)
	if ownerId != "" {
		record.Set("owner", ownerId)
	}
	if err := app.Save(record); err != nil {
		t.Fatal(err)
	}

	return record
}

func TestRealtimeReplaySequence(t *testing.T) {
	testApp, _ := tests.NewTestApp()
	defer testApp.Cleanup()

	mux := initRealtimeReplayTestMux(t, testApp)

	collection := createRealtimeReplayTestCollection(t, testApp, "rt_replay_seq", types.Pointer(""))

	// connect and subscribe the initial client (without cursor)
	client1 := newRealtimeReplayTestClient(testApp)
	res := realtimeReplayPostSubscriptions(t, mux, client1.client.Id(), []string{collection.Name + "/*"}, nil, "")
	if res.Code != 204 {
		t.Fatalf("Expected subscribe status 204, got %d (%s)", res.Code, res.Body.String())
	}

	// generate the first 2 live events
	recordA := saveRealtimeReplayTestRecord(t, testApp, collection, "a", "")
	recordB := saveRealtimeReplayTestRecord(t, testApp, collection, "b", "")

	liveEvents := client1.parsedEvents(t, 2)
	if len(liveEvents) != 2 {
		t.Fatalf("Expected 2 live events, got %d", len(liveEvents))
	}
	if liveEvents[0].Action != "create" || liveEvents[0].Record.Id != recordA.Id {
		t.Fatalf("Unexpected first live event: %+v", liveEvents[0])
	}
	if liveEvents[1].Action != "create" || liveEvents[1].Record.Id != recordB.Id {
		t.Fatalf("Unexpected second live event: %+v", liveEvents[1])
	}
	lastCursor := liveEvents[1].Cursor

	// simulate disconnect
	testApp.SubscriptionsBroker().Unregister(client1.client.Id())

	// generate events during the "disconnected" window
	recordA.Set("title", "a_updated")
	if err := testApp.Save(recordA); err != nil { // update
		t.Fatal(err)
	}
	if err := testApp.Delete(recordB); err != nil { // delete
		t.Fatal(err)
	}
	recordC := saveRealtimeReplayTestRecord(t, testApp, collection, "c", "") // create

	// reconnect with a new client and resume from the last received cursor
	client2 := newRealtimeReplayTestClient(testApp)
	res = realtimeReplayPostSubscriptions(t, mux, client2.client.Id(), []string{collection.Name + "/*"}, &lastCursor, "")
	if res.Code != 204 {
		t.Fatalf("Expected resubscribe status 204, got %d (%s)", res.Code, res.Body.String())
	}

	replayed := client2.parsedEvents(t, 3)
	if len(replayed) != 3 {
		t.Fatalf("Expected 3 replayed events, got %d (%v)", len(replayed), replayed)
	}

	expected := []struct {
		action   string
		recordId string
	}{
		{"update", recordA.Id},
		{"delete", recordB.Id},
		{"create", recordC.Id},
	}
	prevCursor := lastCursor
	for i, exp := range expected {
		ev := replayed[i]
		if ev.Action != exp.action || ev.Record.Id != exp.recordId {
			t.Errorf("Event %d: expected %s %s, got %s %s", i, exp.action, exp.recordId, ev.Action, ev.Record.Id)
		}
		if ev.Cursor <= prevCursor {
			t.Errorf("Event %d: expected cursor > %d, got %d", i, prevCursor, ev.Cursor)
		}
		prevCursor = ev.Cursor
	}

	// a new live event after the replay should be delivered exactly once
	// and after all replayed events
	recordD := saveRealtimeReplayTestRecord(t, testApp, collection, "d", "")

	all := client2.parsedEvents(t, 4)
	if len(all) != 4 {
		t.Fatalf("Expected 4 total events after the live one, got %d (%v)", len(all), all)
	}
	last := all[3]
	if last.Action != "create" || last.Record.Id != recordD.Id {
		t.Fatalf("Expected the last event to be the live create of %s, got %+v", recordD.Id, last)
	}
	if last.Cursor <= prevCursor {
		t.Fatalf("Expected the live event cursor to be after the replayed ones, got %d <= %d", last.Cursor, prevCursor)
	}
}

func TestRealtimeReplayNoCursorKeepsOldBehavior(t *testing.T) {
	testApp, _ := tests.NewTestApp()
	defer testApp.Cleanup()

	mux := initRealtimeReplayTestMux(t, testApp)

	collection := createRealtimeReplayTestCollection(t, testApp, "rt_replay_nocursor", types.Pointer(""))

	// generate events while no client is connected
	saveRealtimeReplayTestRecord(t, testApp, collection, "a", "")
	saveRealtimeReplayTestRecord(t, testApp, collection, "b", "")

	// subscribe without a cursor - no events should be replayed
	client := newRealtimeReplayTestClient(testApp)
	res := realtimeReplayPostSubscriptions(t, mux, client.client.Id(), []string{collection.Name + "/*"}, nil, "")
	if res.Code != 204 {
		t.Fatalf("Expected subscribe status 204, got %d (%s)", res.Code, res.Body.String())
	}

	if events := client.waitMessages(1, 300*time.Millisecond); len(events) != 0 {
		t.Fatalf("Expected no replayed events without a cursor, got %d", len(events))
	}

	// but new live events should still be delivered
	recordC := saveRealtimeReplayTestRecord(t, testApp, collection, "c", "")
	events := client.parsedEvents(t, 1)
	if len(events) != 1 || events[0].Action != "create" || events[0].Record.Id != recordC.Id {
		t.Fatalf("Expected only the live create event, got %v", events)
	}
}

func TestRealtimeReplayRecordPermissionChanges(t *testing.T) {
	testApp, _ := tests.NewTestApp()
	defer testApp.Cleanup()

	mux := initRealtimeReplayTestMux(t, testApp)

	collection := createRealtimeReplayTestCollection(t, testApp, "rt_replay_perms", types.Pointer("owner = @request.auth.id"))

	user1, err := testApp.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}
	user2, err := testApp.FindAuthRecordByEmail("users", "test2@example.com")
	if err != nil {
		t.Fatal(err)
	}

	user1Token, err := user1.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}
	user2Token, err := user2.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	// events sequence during the "disconnected" window:
	// 1. create r1 (owner=user1)
	// 2. create r2 (owner=user2)
	// 3. update r1
	// 4. update r1 and transfer the ownership to user2 (aka. user1 loses access)
	// 5. create r3 (owner=user1)
	record1 := saveRealtimeReplayTestRecord(t, testApp, collection, "r1", user1.Id)
	record2 := saveRealtimeReplayTestRecord(t, testApp, collection, "r2", user2.Id)
	record1.Set("title", "r1_updated")
	if err := testApp.Save(record1); err != nil {
		t.Fatal(err)
	}
	record1.Set("owner", user2.Id)
	if err := testApp.Save(record1); err != nil {
		t.Fatal(err)
	}
	record3 := saveRealtimeReplayTestRecord(t, testApp, collection, "r3", user1.Id)

	subscribe := func(token string) []realtimeReplayTestEvent {
		client := newRealtimeReplayTestClient(testApp)
		cursor := int64(0)
		res := realtimeReplayPostSubscriptions(t, mux, client.client.Id(), []string{collection.Name + "/*"}, &cursor, token)
		if res.Code != 204 {
			t.Fatalf("Expected resubscribe status 204, got %d (%s)", res.Code, res.Body.String())
		}
		return client.parsedEvents(t, 5)
	}

	// user1 should receive only the events of the records it can CURRENTLY access
	// (r1 ownership was transferred to user2 during the disconnect window)
	user1Events := subscribe(user1Token)
	if len(user1Events) != 1 {
		t.Fatalf("[user1] Expected exactly 1 replayed event, got %d (%v)", len(user1Events), user1Events)
	}
	if user1Events[0].Action != "create" || user1Events[0].Record.Id != record3.Id {
		t.Fatalf("[user1] Unexpected replayed event: %+v", user1Events[0])
	}

	// user2 should receive the events of r2 and the (currently owned) r1
	user2Events := subscribe(user2Token)
	if len(user2Events) != 4 {
		t.Fatalf("[user2] Expected exactly 4 replayed events, got %d (%v)", len(user2Events), user2Events)
	}
	for i, exp := range []struct {
		action   string
		recordId string
	}{
		{"create", record1.Id},
		{"create", record2.Id},
		{"update", record1.Id},
		{"update", record1.Id},
	} {
		if user2Events[i].Action != exp.action || user2Events[i].Record.Id != exp.recordId {
			t.Errorf("[user2] Event %d: expected %s %s, got %+v", i, exp.action, exp.recordId, user2Events[i])
		}
	}

	// a guest (eg. with invalidated token) should not receive any private events
	guestEvents := subscribe("")
	if len(guestEvents) != 0 {
		t.Fatalf("[guest] Expected no replayed events, got %v", guestEvents)
	}
}

func TestRealtimeReplayCollectionRuleChange(t *testing.T) {
	testApp, _ := tests.NewTestApp()
	defer testApp.Cleanup()

	mux := initRealtimeReplayTestMux(t, testApp)

	collection := createRealtimeReplayTestCollection(t, testApp, "rt_replay_rules", types.Pointer(""))

	// generate events while the collection was public
	recordA := saveRealtimeReplayTestRecord(t, testApp, collection, "a", "")
	recordB := saveRealtimeReplayTestRecord(t, testApp, collection, "b", "")

	// revoke the public access during the "disconnected" window
	collection.ListRule = nil
	collection.ViewRule = nil
	if err := testApp.Save(collection); err != nil {
		t.Fatal(err)
	}

	// a regular client should not receive the old public events anymore
	client := newRealtimeReplayTestClient(testApp)
	cursor := int64(0)
	res := realtimeReplayPostSubscriptions(t, mux, client.client.Id(), []string{collection.Name + "/*"}, &cursor, "")
	if res.Code != 204 {
		t.Fatalf("Expected resubscribe status 204, got %d (%s)", res.Code, res.Body.String())
	}
	if events := client.waitMessages(1, 300*time.Millisecond); len(events) != 0 {
		t.Fatalf("Expected no replayed events after the rules change, got %d", len(events))
	}

	// a superuser client should still receive them
	superuser, err := testApp.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	if err != nil {
		t.Fatal(err)
	}
	superuserToken, err := superuser.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	superuserClient := newRealtimeReplayTestClient(testApp)
	res = realtimeReplayPostSubscriptions(t, mux, superuserClient.client.Id(), []string{collection.Name + "/*"}, &cursor, superuserToken)
	if res.Code != 204 {
		t.Fatalf("Expected resubscribe status 204, got %d (%s)", res.Code, res.Body.String())
	}
	events := superuserClient.parsedEvents(t, 2)
	if len(events) != 2 ||
		events[0].Record.Id != recordA.Id || events[0].Action != "create" ||
		events[1].Record.Id != recordB.Id || events[1].Action != "create" {
		t.Fatalf("Unexpected superuser replayed events: %v", events)
	}
}

func TestRealtimeReplayDeleteEvents(t *testing.T) {
	testApp, _ := tests.NewTestApp()
	defer testApp.Cleanup()

	mux := initRealtimeReplayTestMux(t, testApp)

	collection := createRealtimeReplayTestCollection(t, testApp, "rt_replay_delete", types.Pointer("owner = @request.auth.id"))

	user1, err := testApp.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		t.Fatal(err)
	}
	user2, err := testApp.FindAuthRecordByEmail("users", "test2@example.com")
	if err != nil {
		t.Fatal(err)
	}

	user1Token, err := user1.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}
	user2Token, err := user2.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	// 1. create r1 (owner=user1)
	// 2. create r2 (owner=user2)
	// 3. delete r1
	// 4. delete r2
	record1 := saveRealtimeReplayTestRecord(t, testApp, collection, "r1", user1.Id)
	record2 := saveRealtimeReplayTestRecord(t, testApp, collection, "r2", user2.Id)
	if err := testApp.Delete(record1); err != nil {
		t.Fatal(err)
	}
	if err := testApp.Delete(record2); err != nil {
		t.Fatal(err)
	}

	subscribe := func(token string) []realtimeReplayTestEvent {
		client := newRealtimeReplayTestClient(testApp)
		cursor := int64(0)
		res := realtimeReplayPostSubscriptions(t, mux, client.client.Id(), []string{collection.Name + "/*"}, &cursor, token)
		if res.Code != 204 {
			t.Fatalf("Expected resubscribe status 204, got %d (%s)", res.Code, res.Body.String())
		}
		return client.parsedEvents(t, 1)
	}

	// user1 should receive only the delete event of its own record
	// (the create event is not replayed because the record no longer exists)
	user1Events := subscribe(user1Token)
	if len(user1Events) != 1 {
		t.Fatalf("[user1] Expected exactly 1 replayed event, got %d (%v)", len(user1Events), user1Events)
	}
	if user1Events[0].Action != "delete" || user1Events[0].Record.Id != record1.Id {
		t.Fatalf("[user1] Unexpected replayed event: %+v", user1Events[0])
	}

	// user2 should receive only the delete event of its own record
	user2Events := subscribe(user2Token)
	if len(user2Events) != 1 {
		t.Fatalf("[user2] Expected exactly 1 replayed event, got %d (%v)", len(user2Events), user2Events)
	}
	if user2Events[0].Action != "delete" || user2Events[0].Record.Id != record2.Id {
		t.Fatalf("[user2] Unexpected replayed event: %+v", user2Events[0])
	}

	// a guest (eg. with invalidated token) should not receive the deleted private records
	guestEvents := subscribe("")
	if len(guestEvents) != 0 {
		t.Fatalf("[guest] Expected no replayed events, got %v", guestEvents)
	}
}

func TestRealtimeReplayStaleCursor(t *testing.T) {
	oldLimit := apis.RealtimeEventLogLimit
	apis.RealtimeEventLogLimit = 3
	defer func() { apis.RealtimeEventLogLimit = oldLimit }()

	testApp, _ := tests.NewTestApp()
	defer testApp.Cleanup()

	mux := initRealtimeReplayTestMux(t, testApp)

	collection := createRealtimeReplayTestCollection(t, testApp, "rt_replay_stale", types.Pointer(""))

	// generate more events than the log limit (the first 2 should be evicted)
	var records []*core.Record
	for i := 0; i < 5; i++ {
		records = append(records, saveRealtimeReplayTestRecord(t, testApp, collection, fmt.Sprintf("r%d", i), ""))
	}

	subscription := collection.Name + "/*"

	// too old cursor (the missed events were evicted) -> explicit resync error
	client1 := newRealtimeReplayTestClient(testApp)
	oldCursor := int64(1)
	res := realtimeReplayPostSubscriptions(t, mux, client1.client.Id(), []string{subscription}, &oldCursor, "")
	if res.Code != 400 {
		t.Fatalf("[evicted] Expected status 400, got %d (%s)", res.Code, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), `"code":"`+apis.RealtimeStaleCursorErrorCode+`"`) {
		t.Fatalf("[evicted] Expected the stale cursor error code, got %s", res.Body.String())
	}
	// the subscriptions should still be applied so that the client receives new events
	if !client1.client.HasSubscription(subscription) {
		t.Fatalf("[evicted] Expected the client subscriptions to be updated")
	}
	if events := client1.waitMessages(1, 300*time.Millisecond); len(events) != 0 {
		t.Fatalf("[evicted] Expected no replayed events, got %d", len(events))
	}

	// cursor pointing to the future (eg. after a server restart) -> explicit resync error
	client2 := newRealtimeReplayTestClient(testApp)
	futureCursor := int64(999)
	res = realtimeReplayPostSubscriptions(t, mux, client2.client.Id(), []string{subscription}, &futureCursor, "")
	if res.Code != 400 {
		t.Fatalf("[future] Expected status 400, got %d (%s)", res.Code, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), `"code":"`+apis.RealtimeStaleCursorErrorCode+`"`) {
		t.Fatalf("[future] Expected the stale cursor error code, got %s", res.Body.String())
	}

	// cursor at the eviction boundary -> replay of the retained events
	client3 := newRealtimeReplayTestClient(testApp)
	boundaryCursor := int64(2)
	res = realtimeReplayPostSubscriptions(t, mux, client3.client.Id(), []string{subscription}, &boundaryCursor, "")
	if res.Code != 204 {
		t.Fatalf("[boundary] Expected status 204, got %d (%s)", res.Code, res.Body.String())
	}
	events := client3.parsedEvents(t, 3)
	if len(events) != 3 {
		t.Fatalf("[boundary] Expected 3 replayed events, got %d (%v)", len(events), events)
	}
	for i, record := range records[2:] {
		if events[i].Action != "create" || events[i].Record.Id != record.Id {
			t.Errorf("[boundary] Event %d: expected create %s, got %+v", i, record.Id, events[i])
		}
	}
}

func TestRealtimeReplayLiveBoundary(t *testing.T) {
	testApp, _ := tests.NewTestApp()
	defer testApp.Cleanup()

	mux := initRealtimeReplayTestMux(t, testApp)

	collection := createRealtimeReplayTestCollection(t, testApp, "rt_replay_boundary", types.Pointer(""))

	// generate events while "disconnected"
	recordA := saveRealtimeReplayTestRecord(t, testApp, collection, "a", "")
	recordB := saveRealtimeReplayTestRecord(t, testApp, collection, "b", "")

	// create a new record concurrently with the resubscribe to simulate
	// a live event arriving in the middle of the replay
	var recordCMu sync.Mutex
	var recordC *core.Record
	testApp.OnRealtimeSubscribeRequest().BindFunc(func(e *core.RealtimeSubscribeRequestEvent) error {
		go func() {
			record := saveRealtimeReplayTestRecord(t, testApp, collection, "c", "")
			recordCMu.Lock()
			recordC = record
			recordCMu.Unlock()
		}()
		return e.Next()
	})

	client := newRealtimeReplayTestClient(testApp)
	cursor := int64(0)
	res := realtimeReplayPostSubscriptions(t, mux, client.client.Id(), []string{collection.Name + "/*"}, &cursor, "")
	if res.Code != 204 {
		t.Fatalf("Expected resubscribe status 204, got %d (%s)", res.Code, res.Body.String())
	}

	// all 3 events should be delivered exactly once and in cursor order
	events := client.parsedEvents(t, 3)
	if len(events) != 3 {
		t.Fatalf("Expected 3 events, got %d (%v)", len(events), events)
	}

	seen := map[string]int{}
	var prevCursor int64
	for i, ev := range events {
		seen[ev.Record.Id]++
		if ev.Cursor <= prevCursor {
			t.Errorf("Event %d: expected increasing cursors, got %d after %d", i, ev.Cursor, prevCursor)
		}
		prevCursor = ev.Cursor
	}

	expectedIds := []string{recordA.Id, recordB.Id}
	recordCMu.Lock()
	if recordC != nil {
		expectedIds = append(expectedIds, recordC.Id)
	}
	recordCMu.Unlock()
	if len(seen) != len(expectedIds) {
		t.Fatalf("Expected events for record ids %v, got %v", expectedIds, seen)
	}
	for _, id := range expectedIds {
		if seen[id] != 1 {
			t.Errorf("Expected exactly 1 event for record %s, got %d", id, seen[id])
		}
	}
}
