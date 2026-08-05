//go:build windows

package whatsappdb

// Recover per-message attribution on Windows: direction, sender, and stanza id.
//
// The Windows WhatsApp app is a WebView2 shell around web.whatsapp.com. Its
// native SQLite cache (genericStorage.db) drops the direction bit and the
// sender, but the WebView2 IndexedDB keeps the full web-client message model.
// Each message record's value is a plaintext V8 structured-clone object (only
// the message *body* inside msgRowOpaqueData is AES-encrypted; we don't need
// it) that carries the WhatsApp key id, the local "rowId", and a "from" JID.
// That rowId equals genericStorage.message.id, so we build a rowId -> winMsgAttr
// map here and join it onto the SQLite rows in winReadMessages.
//
// The key id is "<fromMe>_<chatJid>_<stanzaId>" and, on group messages, carries
// a fourth "_<participantJid>" segment naming the member who actually spoke.
// Without it every received group message is attributed to the group rather
// than to the speaker, and that attribution cannot be re-derived once the
// message is gone.
//
// The store is a Chromium LevelDB (custom "idb_cmp1" comparator), so we read
// the raw .ldb tables and .log journals via goleveldb's table/journal readers
// and iterate every record rather than opening it as an ordered database.

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/syndtr/goleveldb/leveldb/journal"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/storage"
	"github.com/syndtr/goleveldb/leveldb/table"
)

// winIndexedDBRel is the WebView2 IndexedDB leveldb directory, relative to the
// package root (the parent of LocalState).
var winIndexedDBRel = filepath.Join(
	"LocalCache", "EBWebView", "Default", "IndexedDB",
	"https_web.whatsapp.com_0.indexeddb.leveldb",
)

// winMsgAttr is the attribution recovered for one message from the IndexedDB.
type winMsgAttr struct {
	FromMe bool
	// SenderJID is the JID of whoever sent the message: the group member for
	// group messages, the account itself for sent messages, the counterparty
	// for received direct messages. Empty when none could be recovered, in
	// which case callers keep their previous behaviour.
	SenderJID string
	// StanzaID is the WhatsApp stanza id — the message identity that, unlike
	// rowId, is assigned by the sending client rather than by the local cache.
	StanzaID string
}

// loadWinAttrMap returns rowId -> attribution extracted from the WhatsApp Web
// IndexedDB. It is best-effort: if the store is absent or unreadable it returns
// an empty map and a nil error, so a missing IndexedDB never fails the import.
func loadWinAttrMap(ctx context.Context, localStatePath string) map[int64]winMsgAttr {
	attrs := map[int64]winMsgAttr{}
	if localStatePath == "" {
		return attrs
	}
	ldbDir := filepath.Join(filepath.Dir(localStatePath), winIndexedDBRel)
	entries, err := os.ReadDir(ldbDir)
	if err != nil {
		return attrs
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := ctx.Err(); err != nil {
			return attrs
		}
		name := e.Name()
		full := filepath.Join(ldbDir, name)
		switch {
		case strings.HasSuffix(name, ".ldb"):
			_ = readLDBAttrs(full, attrs)
		case strings.HasSuffix(name, ".log"):
			_ = readLogAttrs(full, attrs)
		}
	}
	return attrs
}

// readLDBAttrs reads one SSTable (.ldb) and folds message attribution into attrs.
func readLDBAttrs(path string, attrs map[int64]winMsgAttr) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	r, err := table.NewReader(f, fi.Size(), storage.FileDesc{}, nil, nil, &opt.Options{})
	if err != nil {
		return err
	}
	defer r.Release()

	iter := r.NewIterator(nil, nil)
	defer iter.Release()
	for iter.Next() {
		// goleveldb table keys are internal keys: userKey + 8-byte trailer.
		ikey := iter.Key()
		if len(ikey) < 8 {
			continue
		}
		foldAttr(ikey[:len(ikey)-8], iter.Value(), attrs)
	}
	return iter.Error()
}

// readLogAttrs reads one write-ahead journal (.log) and folds attribution in.
func readLogAttrs(path string, attrs map[int64]winMsgAttr) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	jr := journal.NewReader(bufio.NewReader(f), nil, true, true)
	for {
		rec, err := jr.Next()
		if err != nil {
			break // io.EOF or a corrupt tail: take what we have
		}
		data, err := io.ReadAll(rec)
		if err != nil {
			continue
		}
		forEachBatchEntry(data, func(key, val []byte) {
			foldAttr(key, val, attrs)
		})
	}
	return nil
}

// forEachBatchEntry decodes a leveldb write batch: [seq:8][count:4] then entries
// of {kType:1, key:lenPrefixed, [value:lenPrefixed if kType==1]}.
func forEachBatchEntry(batch []byte, fn func(key, val []byte)) {
	if len(batch) < 12 {
		return
	}
	p := 12
	for p < len(batch) {
		kType := batch[p]
		p++
		key, n := getLenPrefixed(batch[p:])
		if n < 0 {
			return
		}
		p += n
		if kType == 1 { // kTypeVal
			val, m := getLenPrefixed(batch[p:])
			if m < 0 {
				return
			}
			p += m
			fn(key, val)
		}
		// kType == 0 (kTypeDel) has no value; skip.
	}
}

// getLenPrefixed reads a uvarint length then that many bytes; returns the slice
// and the total bytes consumed, or (-1) on malformed input.
func getLenPrefixed(b []byte) ([]byte, int) {
	n, adv := binary.Uvarint(b)
	if adv <= 0 || int(n) > len(b)-adv {
		return nil, -1
	}
	return b[adv : adv+int(n)], adv + int(n)
}

// foldAttr parses an IndexedDB record: if it is an object-store data record
// (index_id == 1) whose value is a WhatsApp message (id "<true|false>_...")
// with a rowId, it records rowId -> attribution.
func foldAttr(key, val []byte, attrs map[int64]winMsgAttr) {
	idxID, ok := idbObjectStoreDataKey(key)
	if !ok || idxID != 1 {
		return
	}
	msg, ok := v8MessageFields(val)
	if !ok {
		return
	}
	id, ok := parseWAKeyID(msg.ID)
	if !ok {
		return
	}
	attrs[msg.RowID] = winMsgAttr{
		FromMe:    id.FromMe,
		SenderJID: id.speaker(msg.From),
		StanzaID:  id.StanzaID,
	}
}

// waKeyID is a parsed WhatsApp message key id:
// "<fromMe>_<chatJid>_<stanzaId>" with an optional 4th "_<participantJid>".
type waKeyID struct {
	FromMe      bool
	ChatJID     string
	StanzaID    string
	Participant string // "" unless a 4th segment is present and is a JID
}

// parseWAKeyID splits a WhatsApp key id. It reports false for anything that is
// not a message key id. The 4th segment is only accepted when it is a JID:
// some non-group records carry a literal marker such as "out" there instead,
// and writing that into sender_jid would be worse than recovering nothing.
func parseWAKeyID(id string) (waKeyID, bool) {
	parts := strings.Split(id, "_")
	if len(parts) < 3 || (parts[0] != "true" && parts[0] != "false") {
		return waKeyID{}, false
	}
	key := waKeyID{
		FromMe:   parts[0] == "true",
		ChatJID:  parts[1],
		StanzaID: parts[2],
	}
	if len(parts) >= 4 && isJID(parts[3]) {
		key.Participant = parts[3]
	}
	return key, true
}

// speaker resolves who sent the message, given the record's "from" JID.
//
// On a group message the speaker is only in the 4th key-id segment: "from" is
// the group itself on received group messages, which is exactly the
// misattribution this exists to fix. Everywhere else "from" is the sender —
// the account itself on sent messages, the counterparty on received ones — so
// it is used whenever it is a JID other than the chat's own. Returns "" when
// nothing could be recovered, leaving the caller's fallback in charge.
func (k waKeyID) speaker(from string) string {
	if strings.HasSuffix(k.ChatJID, "@g.us") && k.Participant != "" {
		return k.Participant
	}
	if isJID(from) && from != k.ChatJID {
		return from
	}
	return ""
}

// isJID reports whether s is shaped like a WhatsApp JID ("<user>@<server>",
// e.g. "<digits>@lid", "<digits>@c.us", "<digits>-<digits>@g.us"). The user
// part is numeric with optional "-" (group ids), ":" (device suffixes) and
// "."; the server part is lowercase letters and dots. Anything else — notably
// the literal "out" marker — is rejected so it never reaches sender_jid.
func isJID(s string) bool {
	user, server, found := strings.Cut(s, "@")
	if !found || user == "" || server == "" {
		return false
	}
	for _, r := range server {
		if (r < 'a' || r > 'z') && r != '.' {
			return false
		}
	}
	for _, r := range user {
		if (r < '0' || r > '9') && r != '-' && r != ':' && r != '.' {
			return false
		}
	}
	return true
}

// idbObjectStoreDataKey parses a Chromium IndexedDB KeyPrefix and reports the
// index_id (indexId==1 marks object-store data records). Ids are little-endian,
// with per-field byte lengths packed into the first byte.
func idbObjectStoreDataKey(key []byte) (indexID uint64, ok bool) {
	if len(key) < 1 {
		return 0, false
	}
	first := key[0]
	dbLen := int((first>>5)&0x07) + 1
	osLen := int((first>>2)&0x07) + 1
	idxLen := int(first&0x03) + 1
	pos := 1 + dbLen + osLen
	if pos+idxLen > len(key) {
		return 0, false
	}
	return leUint(key[pos : pos+idxLen]), true
}

func leUint(b []byte) uint64 {
	var v uint64
	for i := len(b) - 1; i >= 0; i-- {
		v = (v << 8) | uint64(b[i])
	}
	return v
}
