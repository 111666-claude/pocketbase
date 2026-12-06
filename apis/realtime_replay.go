package apis

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/router"
	"github.com/pocketbase/pocketbase/tools/routine"
	"github.com/pocketbase/pocketbase/tools/search"
	"github.com/pocketbase/pocketbase/tools/subscriptions"
)

// RealtimeEventLogLimit specifies the max number of record realtime events
// that are kept in the app event log for reconnect replay.
//
// Once the limit is reached, the oldest events are evicted and clients
// submitting a cursor older than the evicted events will receive an explicit
// [RealtimeStaleCursorErrorCode] error response so that they can perform a
// full resync.
//
// It can be adjusted programmatically but make sure that it is done
// before the app serve start (aka. it is not safe to change it at runtime).
var RealtimeEventLogLimit = 500

// RealtimeStaleCursorErrorCode is the `data.code` of the error response
// returned when a submitted realtime cursor could no longer be used for
// events replay (eg. the events were evicted from the bounded event log)
// and the client has to perform a full data resync.
const RealtimeStaleCursorErrorCode = "stale_realtime_cursor"

const (
	// realtimeEventLogStoreKey is the app store key for the realtime events log.
	realtimeEventLogStoreKey = "pbRealtimeEventLog"

	// realtimeReplayBoundaryKey is the client store key for its replay boundary state.
	realtimeReplayBoundaryKey = "pbRealtimeReplayBoundary"
)

// realtimeEvent defines a single recorded realtime record event.
type realtimeEvent struct {
	id        int64
	key       string // the event dry cache key (eg. "delete/posts/RECORD_ID")
	action    string // create, update or delete
	record    *core.Record
	committed bool // uncommitted events (eg. an in-progress delete) are not replayed
}

// realtimeEventLog defines a bounded ordered log of the most recent record events.
type realtimeEventLog struct {
	mu          sync.Mutex
	events      []*realtimeEvent
	lastId      int64
	evictedUpTo int64 // all events with id <= evictedUpTo are no longer retained
}

// realtimeEventLogFor returns the realtime events log associated with the app.
func realtimeEventLogFor(app core.App) *realtimeEventLog {
	return app.Store().GetOrSet(realtimeEventLogStoreKey, func() any {
		return new(realtimeEventLog)
	}).(*realtimeEventLog)
}

// lastEventId returns the id of the most recently recorded event (or 0 if none).
func (l *realtimeEventLog) lastEventId() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.lastId
}

// append registers a new event with a copy of the provided record and returns it.
func (l *realtimeEventLog) append(key string, action string, record *core.Record, committed bool) *realtimeEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.lastId++

	event := &realtimeEvent{
		id:        l.lastId,
		key:       key,
		action:    action,
		record:    record.Fresh(),
		committed: committed,
	}

	l.events = append(l.events, event)

	// evict the oldest events to respect the log limit
	if limit := RealtimeEventLogLimit; limit >= 0 && len(l.events) > limit {
		evict := len(l.events) - limit
		for _, old := range l.events[:evict] {
			if old.id > l.evictedUpTo {
				l.evictedUpTo = old.id
			}
		}
		l.events = append(l.events[:0], l.events[evict:]...)
	}

	return event
}

// commitByKey marks the not yet committed event with the specified key as committed.
func (l *realtimeEventLog) commitByKey(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	for i := len(l.events) - 1; i >= 0; i-- {
		if !l.events[i].committed && l.events[i].key == key {
			l.events[i].committed = true
			return
		}
	}
}

// removeByKey removes the not yet committed event with the specified key
// (eg. in case the related operation was rolled back).
//
// Note that this leaves a gap in the events sequence which is fine because
// cursors only need to be monotonic.
func (l *realtimeEventLog) removeByKey(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	for i := len(l.events) - 1; i >= 0; i-- {
		if !l.events[i].committed && l.events[i].key == key {
			l.events = append(l.events[:i], l.events[i+1:]...)
			return
		}
	}
}

// realtimeSendMutexes holds a per-client send mutex used to serialize
// the live and replayed message sends for a single client.
var realtimeSendMutexes sync.Map // map[string]*sync.Mutex

// realtimeClientSendMutex returns the send mutex associated with the client.
func realtimeClientSendMutex(client subscriptions.Client) *sync.Mutex {
	v, _ := realtimeSendMutexes.LoadOrStore(client.Id(), new(sync.Mutex))
	return v.(*sync.Mutex)
}

// realtimeQueuedMessage is a subscriptions.Message together with its event cursor.
type realtimeQueuedMessage struct {
	Message subscriptions.Message
	Cursor  int64
}

// realtimeReplayBoundary defines the per-client replay handoff boundary.
//
// Live events with cursor <= maxId are skipped when sending to the client
// because they are (or will be) delivered as part of the reconnect replay,
// except the pending ones which weren't committed yet at the time of the
// replay snapshot (eg. an in-progress delete) and therefore will be
// delivered through the regular live broadcast once committed.
type realtimeReplayBoundary struct {
	maxId   int64
	pending map[int64]bool
}

// isCovered checks whether an event cursor is covered by the replay boundary.
func (b *realtimeReplayBoundary) isCovered(cursor int64) bool {
	return cursor <= b.maxId && !b.pending[cursor]
}

// realtimeSendToClient asynchronously sends the specified message to the client.
//
// The send is serialized with any other live or replay sends for the same
// client and it is skipped if the message event is covered by the client's
// replay boundary (aka. it was or will be delivered as part of a reconnect
// replay), ensuring that the live/replay handoff doesn't miss or duplicate
// events.
func realtimeSendToClient(client subscriptions.Client, msg subscriptions.Message, cursor int64) {
	routine.FireAndForget(func() {
		mu := realtimeClientSendMutex(client)
		mu.Lock()
		defer mu.Unlock()

		if cursor > 0 {
			if boundary, ok := client.Get(realtimeReplayBoundaryKey).(*realtimeReplayBoundary); ok && boundary.isCovered(cursor) {
				return
			}
		}

		client.Send(msg)
	})
}

// realtimeResubscribeWithReplay replaces the client's subscriptions and replays
// in their original order the retained record events that happened after the
// specified cursor and that the client is currently allowed to see.
//
// The client subscriptions are always updated, even when the cursor is stale,
// so that the client can continue receiving new live events.
//
// If the cursor is too old or invalid (eg. the missed events were evicted
// from the bounded log), an error response with RealtimeStaleCursorErrorCode
// is returned to indicate to the client that a full resync is required.
func realtimeResubscribeWithReplay(app core.App, client subscriptions.Client, subs []string, cursor int64) error {
	eventsLog := realtimeEventLogFor(app)

	eventsLog.mu.Lock()

	if cursor < eventsLog.evictedUpTo || cursor > eventsLog.lastId {
		eventsLog.mu.Unlock()

		// still apply the new subscriptions so that the client can
		// receive new live events while it performs a full resync
		client.Unsubscribe()
		client.Subscribe(subs...)

		apiErr := router.NewBadRequestError(
			"The realtime cursor is too old or invalid and the missed events could no longer be replayed - a full resync is required.",
			errors.New("stale realtime cursor"),
		)
		apiErr.Data["code"] = RealtimeStaleCursorErrorCode

		return apiErr
	}

	// snapshot the committed events after the cursor and register the
	// replay boundary BEFORE updating the subscriptions so that in-flight
	// live broadcasts covered by the replay are skipped
	boundary := &realtimeReplayBoundary{maxId: eventsLog.lastId}
	var events []*realtimeEvent
	for _, ev := range eventsLog.events {
		if ev.id <= cursor {
			continue
		}
		if ev.committed {
			events = append(events, ev)
		} else {
			// not yet committed (eg. an in-progress delete) - it will be
			// delivered through the regular live broadcast once committed
			if boundary.pending == nil {
				boundary.pending = map[int64]bool{}
			}
			boundary.pending[ev.id] = true
		}
	}
	client.Set(realtimeReplayBoundaryKey, boundary)

	client.Unsubscribe()
	client.Subscribe(subs...)

	// serialize the replay with the live sends for the client
	// (the log lock is released first since the replay access checks
	// could take a while and shouldn't block other events broadcasts)
	sendMu := realtimeClientSendMutex(client)
	sendMu.Lock()
	eventsLog.mu.Unlock()
	defer sendMu.Unlock()

	clientAuth, _ := client.Get(RealtimeClientAuthKey).(*core.Record)

	for _, ev := range events {
		err := realtimeReplayEvent(app, client, clientAuth, ev)
		if err != nil {
			app.Logger().Debug(
				"[realtimeReplay] failed to replay event",
				slog.Int64("cursor", ev.id),
				slog.String("action", ev.action),
				slog.Any("error", err),
			)
		}
	}

	return nil
}

// realtimeReplayEvent rechecks the event visibility against the CURRENT auth
// and collection rules state and sends it to the client if allowed.
//
// This ensures that no longer accessible (eg. due to a permissions or
// collection rules change during the disconnect window) or invalidated
// auth content is not replayed.
func realtimeReplayEvent(app core.App, client subscriptions.Client, clientAuth *core.Record, ev *realtimeEvent) error {
	// resolve the current collection state since it could have been
	// changed (eg. rules update) or deleted after the event was recorded
	collection, err := app.FindCachedCollectionByNameOrId(ev.record.Collection().Id)
	if err != nil || collection == nil {
		return nil // the collection no longer exists - skip the event
	}

	// rebuild the event record with the current collection to ensure
	// that the access checks and serialization use the latest fields info
	record := core.NewRecord(collection)
	for _, f := range collection.Fields {
		record.SetRaw(f.GetName(), ev.record.GetRaw(f.GetName()))
	}
	record.Id = ev.record.Id
	record.MarkAsNotNew()

	subscriptionRuleMap := map[string]*string{
		(collection.Name + "/" + record.Id + "?"): collection.ViewRule,
		(collection.Id + "/" + record.Id + "?"):   collection.ViewRule,
		(collection.Name + "/*?"):                 collection.ListRule,
		(collection.Id + "/*?"):                   collection.ListRule,

		// @deprecated: the same as the wildcard topic but kept for backward compatibility
		(collection.Name + "?"): collection.ListRule,
		(collection.Id + "?"):   collection.ListRule,
	}

	canAccess := func(record *core.Record, requestInfo *core.RequestInfo, rule *string) bool {
		if ev.action == "delete" {
			// the record no longer exists in the db so the regular db
			// access checks can't be used and the rule is evaluated
			// against the last known record data instead
			return realtimeCanAccessDeletedRecord(app, record, requestInfo, rule)
		}

		return realtimeCanAccessRecord(app, record, requestInfo, rule)
	}

	messages := realtimeClientRecordMessages(app, app, client, clientAuth, ev.action, record, ev.id, subscriptionRuleMap, canAccess)

	for _, msg := range messages {
		client.Send(msg)
	}

	return nil
}

// realtimeCanAccessDeletedRecord checks if the requestInfo has access to a
// record that no longer exists in the db (eg. for a delete event replay).
//
// The current access rule and the optional client-side subscription filter
// are evaluated against the last known record data using an inline
// single-row query.
func realtimeCanAccessDeletedRecord(
	app core.App,
	record *core.Record,
	requestInfo *core.RequestInfo,
	accessRule *string,
) bool {
	filter := requestInfo.Query[search.FilterQueryParam]

	// fast paths that don't require rule evaluation
	if requestInfo.HasSuperuserAuth() && filter == "" {
		return true
	}
	if accessRule == nil && !requestInfo.HasSuperuserAuth() {
		return false
	}

	collection := record.Collection()

	// build an inline single-row query with the last known record data
	// so that the current access rule and filter can be evaluated against it
	columns := make([]string, 0, len(collection.Fields))
	params := dbx.Params{}
	for _, f := range collection.Fields {
		name := f.GetName()
		paramName := "rp_" + name

		raw := record.GetRaw(name)
		if b, ok := raw.([]byte); ok {
			raw = string(b) // ensure text binding (eg. for json field values)
		}

		params[paramName] = raw
		columns = append(columns, fmt.Sprintf("{:%s} AS [[%s]]", paramName, name))
	}

	q := app.ConcurrentDB().Select("(1)").
		From("(SELECT " + strings.Join(columns, ", ") + ") " + collection.Name).
		AndBind(params)

	// apply the access rule (skipped for superusers, same as CanAccessRecord)
	if !requestInfo.HasSuperuserAuth() && *accessRule != "" {
		resolver := core.NewRecordFieldResolver(app, collection, requestInfo, true)
		expr, err := search.FilterData(*accessRule).BuildExpr(resolver)
		if err != nil {
			return false
		}
		if err := resolver.UpdateQuery(q); err != nil {
			return false
		}
		q.AndWhere(expr)
	}

	// apply the client-side subscription filter (if any)
	if filter != "" {
		if err := checkForSuperuserOnlyRuleFields(requestInfo); err != nil {
			return false
		}

		resolver := core.NewRecordFieldResolver(app, collection, requestInfo, false)
		expr, err := search.FilterData(filter).BuildExpr(resolver)
		if err != nil {
			return false
		}
		if err := resolver.UpdateQuery(q); err != nil {
			return false
		}
		q.AndWhere(expr)
	}

	var exists int

	err := q.Limit(1).Row(&exists)

	return err == nil && exists > 0
}
