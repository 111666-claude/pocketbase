package core

import (
	"errors"
	"fmt"
)

// Record versioning (optional optimistic concurrency control).
//
// Every base/auth collection record table has a reserved monotonic integer
// column [RecordVersionColumn] ("version") that is managed by the core and is
// NOT part of the user-defined collection schema.
//
//   - Reads (both the CRUD API and the realtime payloads) expose the current
//     value as the JSON field [RecordVersionField] ("version").
//   - A write MAY carry the version value the client previously observed.
//     When present, the update/delete is executed atomically with a
//     `WHERE id = ? AND version = ?` predicate. If the stored version has
//     advanced since the read (or the record was removed), the write affects
//     no rows and returns [ErrRecordVersionConflict] (wrapped in
//     [RecordVersionConflictError]). No record field is changed, no success
//     hooks/backing file replacements/realtime broadcasts are produced.
//   - A write WITHOUT a version precondition keeps the historical
//     "last-write-wins" behavior (old clients are fully compatible). The
//     version column still advances on every successful write so that clients
//     can opt into the precondition at any time.
//
// The version starts at [RecordInitialVersion] for newly created records and
// is incremented by one on every successful update.
const (
	RecordVersionColumn  = "version"
	RecordVersionField   = "version"
	RecordInitialVersion = int64(1)
)

// ErrRecordVersionConflict is the sentinel error returned when a conditional
// record write loses the atomic version compare.
var ErrRecordVersionConflict = errors.New("record version conflict")

// RecordVersionConflictError describes a failed optimistic concurrency
// precondition. It wraps [ErrRecordVersionConflict] so that callers can detect
// it with [errors.Is] / [errors.As].
type RecordVersionConflictError struct {
	// Collection is the name of the record collection.
	Collection string

	// RecordID is the id of the record the write targeted.
	RecordID string

	// ExpectedVersion is the version the client observed and submitted.
	ExpectedVersion int64
}

// Error implements the error interface.
func (e *RecordVersionConflictError) Error() string {
	return fmt.Sprintf(
		"%s: collection %q record %q expected version %d but the stored version no longer matches",
		ErrRecordVersionConflict,
		e.Collection,
		e.RecordID,
		e.ExpectedVersion,
	)
}

// Unwrap exposes [ErrRecordVersionConflict] for errors.Is.
func (e *RecordVersionConflictError) Unwrap() error {
	return ErrRecordVersionConflict
}

// Version returns the persisted monotonic version of the record row.
//
// It is 0 for in-memory records that haven't been saved yet and for records
// sourced from tables/views without the reserved version column.
func (m *Record) Version() int64 {
	return m.recordVersion
}

// SetVersion sets the persisted version of the record.
//
// It is intended for internal persistence/scan use.
func (m *Record) SetVersion(version int64) *Record {
	m.recordVersion = version
	return m
}

// SetExpectedVersion attaches an optional optimistic concurrency
// precondition to the record's next write.
//
// The persistence layer compares the provided value atomically against the
// stored [RecordVersionColumn]. Use [Record.ClearVersionPrecondition] to remove
// a previously attached precondition.
func (m *Record) SetExpectedVersion(version int64) *Record {
	v := version
	m.expectedVersion = &v
	return m
}

// ClearVersionPrecondition removes any attached version precondition so that
// the next write uses the unconditional (legacy) statement.
func (m *Record) ClearVersionPrecondition() *Record {
	m.expectedVersion = nil
	return m
}

// VersionPrecondition returns the expected version attached via
// [Record.SetExpectedVersion] and whether a precondition is present.
func (m *Record) VersionPrecondition() (int64, bool) {
	if m.expectedVersion == nil {
		return 0, false
	}
	return *m.expectedVersion, true
}

// SkipVersionAdvance marks the record so that its next persistence write does
// not advance the reserved version column. It is intended for internal
// dry-run/compensation flows (see forms.RecordUpsert.DrySubmit) where the
// write is not a real committed update and the version must stay stable.
func (m *Record) SkipVersionAdvance() *Record {
	m.skipVersionAdvance = true
	return m
}

// bumpPersistedVersion advances the in-memory version after a successful write.
//
// newVersion is the version that was written to the database.
func (m *Record) bumpPersistedVersion(newVersion int64) {
	m.recordVersion = newVersion
	m.expectedVersion = nil
}

// ensureRecordVersionColumn makes sure that the reserved version column
// exists on the provided base collection table.
//
// It is idempotent and is used by the table schema sync and the bootstrap
// reconciliation to cover tables that predate the versioning feature.
func ensureRecordVersionColumn(app App, tableName string) error {
	columns, err := app.TableColumns(tableName)
	if err != nil {
		return err
	}

	for _, name := range columns {
		if name == RecordVersionColumn {
			return nil
		}
	}

	_, err = app.DB().AddColumn(tableName, RecordVersionColumn, "INTEGER DEFAULT 1 NOT NULL").Execute()
	return err
}

// EnsureRecordVersionColumns idempotently provisions the reserved
// [RecordVersionColumn] on every writable (base/auth) collection table that
// is missing it.
//
// New collection tables created by [BaseApp.SyncRecordTableSchema] already
// include the column; this bootstrap reconciliation covers tables created by
// older versions or external tooling. It performs only DDL and no migration
// bookkeeping writes.
func (app *BaseApp) EnsureRecordVersionColumns() error {
	collections, err := app.FindAllCollections()
	if err != nil {
		return err
	}

	for _, collection := range collections {
		if collection.IsView() {
			continue // views don't have a writable record table
		}

		if err := ensureRecordVersionColumn(app, collection.Name); err != nil {
			return fmt.Errorf("failed to ensure %q column for collection %q: %w",
				RecordVersionColumn, collection.Name, err)
		}
	}

	return nil
}
