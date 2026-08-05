package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/openclaw/wacrawl/internal/sqlitedsn"
)

// legacyMessagesDDL is the messages table exactly as it was before stanza_id
// existed. A database created by an older build looks like this, and because
// schemaSQL uses `create table if not exists` it would never gain the new
// column without an explicit additive migration.
const legacyMessagesDDL = `
create table if not exists messages (
	rowid integer primary key autoincrement,
	source_pk integer not null unique,
	chat_jid text not null,
	chat_name text,
	msg_id text not null,
	sender_jid text,
	sender_name text,
	ts integer not null,
	from_me integer not null,
	text text,
	raw_type integer not null,
	message_type text,
	media_type text,
	media_title text,
	media_path text,
	media_url text,
	media_size integer,
	starred integer not null default 0
);`

// writeLegacyDatabase creates a pre-stanza_id database holding one message.
func writeLegacyDatabase(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", sqlitedsn.File(path))
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(legacyMessagesDDL); err != nil {
		t.Fatalf("create legacy messages: %v", err)
	}
	// The importer writes empty strings, never NULL, so the fixture does too —
	// otherwise this tests the scanner's NULL handling rather than the migration.
	_, err = db.Exec(`insert into messages(
			source_pk, chat_jid, chat_name, msg_id, sender_jid, sender_name, ts, from_me, text,
			raw_type, message_type, media_type, media_title, media_path, media_url, media_size, starred)
		values(1, '1000000000-1000000000@g.us', 'Group', '4242', '100000000000004@lid', 'Member Name', ?, 0, 'hello',
			0, 'text', '', '', '', '', 0, 0)`,
		time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Unix())
	if err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}
}

func TestMigrateAddsStanzaIDToLegacyDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	writeLegacyDatabase(t, path)

	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	has, err := st.hasColumn(ctx, "messages", "stanza_id")
	if err != nil {
		t.Fatalf("hasColumn: %v", err)
	}
	if !has {
		t.Fatal("stanza_id was not added to a legacy database")
	}

	// The pre-existing row must survive untouched and still be readable, with
	// stanza_id reading back as empty rather than failing the scan on NULL.
	msgs, err := st.Messages(ctx, MessageFilter{Limit: 10})
	if err != nil {
		t.Fatalf("messages: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1 — the migration must not lose rows", len(msgs))
	}
	if msgs[0].Text != "hello" || msgs[0].SenderJID != "100000000000004@lid" {
		t.Fatalf("legacy row was altered: %+v", msgs[0])
	}
	if msgs[0].StanzaID != "" {
		t.Fatalf("stanza_id = %q, want empty for a pre-migration row", msgs[0].StanzaID)
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	writeLegacyDatabase(t, path)

	for i := range 3 {
		func() {
			st, err := Open(ctx, path)
			if err != nil {
				t.Fatalf("open %d: %v", i, err)
			}
			defer func() { _ = st.Close() }()
			msgs, err := st.Messages(ctx, MessageFilter{Limit: 10})
			if err != nil {
				t.Fatalf("messages %d: %v", i, err)
			}
			if len(msgs) != 1 {
				t.Fatalf("open %d: got %d messages, want 1", i, len(msgs))
			}
		}()
	}
}

func TestStanzaIDRoundTrips(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ts := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	messages := []Message{
		{
			SourcePK: 1, ChatJID: "1000000000-1000000000@g.us", MessageID: "4242",
			StanzaID: "3EB0AA00000000000000", SenderJID: "100000000000004@lid",
			SenderName: "Member Name", Timestamp: ts, Text: "group hello",
		},
		{
			SourcePK: 2, ChatJID: "100000000000002@lid", MessageID: "4243",
			SenderJID: "10000000001@c.us", SenderName: "me", FromMe: true,
			Timestamp: ts.Add(time.Minute), Text: "no stanza here",
		},
	}
	chats := []Chat{{JID: "1000000000-1000000000@g.us", Kind: "group", LastMessageAt: ts}}
	if err := st.ReplaceAll(ctx, ImportStats{}, nil, chats, nil, nil, messages); err != nil {
		t.Fatalf("replace: %v", err)
	}

	got, err := st.Messages(ctx, MessageFilter{Limit: 10, Asc: true})
	if err != nil {
		t.Fatalf("messages: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d messages, want 2", len(got))
	}
	if got[0].StanzaID != "3EB0AA00000000000000" {
		t.Fatalf("stanza_id = %q, want the stored value", got[0].StanzaID)
	}
	if got[1].StanzaID != "" {
		t.Fatalf("stanza_id = %q, want empty when none was recovered", got[1].StanzaID)
	}

	// "Absent" must have exactly one spelling on disk. A message imported
	// without a recovered stanza id has to store NULL, not "", so that it is
	// indistinguishable from a row migrated from before the column existed and
	// `stanza_id is null` gives a consistent answer either way.
	var stored sql.NullString
	if err := st.DB().QueryRowContext(ctx,
		"select stanza_id from messages where source_pk = 2").Scan(&stored); err != nil {
		t.Fatalf("read raw stanza_id: %v", err)
	}
	if stored.Valid {
		t.Fatalf("stanza_id stored as %q, want SQL NULL when none was recovered", stored.String)
	}

	var nulls int
	if err := st.DB().QueryRowContext(ctx,
		"select count(*) from messages where stanza_id is null").Scan(&nulls); err != nil {
		t.Fatalf("count null stanza_id: %v", err)
	}
	if nulls != 1 {
		t.Fatalf("got %d rows with a null stanza_id, want exactly 1", nulls)
	}

	// The search path builds its column list separately; it must stay aligned.
	found, err := st.Search(ctx, MessageFilter{Query: "group", Limit: 10})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(found) != 1 || found[0].StanzaID != "3EB0AA00000000000000" {
		t.Fatalf("search returned %+v, want one row carrying the stanza id", found)
	}
}
