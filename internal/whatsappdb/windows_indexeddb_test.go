//go:build windows

package whatsappdb

import (
	"encoding/binary"
	"testing"
)

// uvarint appends x as a LEB128 varint.
func uvarint(b []byte, x uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], x)
	return append(b, tmp[:n]...)
}

// oneByteStr appends a V8 OneByteString ('"' + varint len + latin1 bytes).
func oneByteStr(b []byte, s string) []byte {
	b = append(b, 0x22)
	b = uvarint(b, uint64(len(s)))
	return append(b, s...)
}

// int32Val appends a V8 Int32 ('I' + zigzag varint).
func int32Val(b []byte, v int64) []byte {
	b = append(b, 0x49)
	zz := uint64((v << 1) ^ (v >> 63))
	return uvarint(b, zz)
}

// msgRecord describes a synthetic WhatsApp message record.
type msgRecord struct {
	id      string
	rowID   int64
	pad     bool   // emit V8 kPadding before the rowId key
	msgType string // "type" property, e.g. "chat" or "e2e_notification"; omitted when empty
	from    string // omitted when empty
}

// buildMessageValue builds a minimal Blink/V8 message record value in the same
// property order the real WhatsApp Web model uses: id, internalId, rowId, type,
// from, then "to", which is a nested object and therefore the point at which
// the scalar walker stops. Properties after "to" are unreachable by design; the
// trailing "author" here exists to prove the walker does not read past "to".
func buildMessageValue(r msgRecord) []byte {
	props := 4                    // id, internalId, rowId, to
	v := []byte{0xff, 0x0f, 0x6f} // version 15 + BeginJSObject
	v = oneByteStr(v, "id")
	v = oneByteStr(v, r.id)
	v = oneByteStr(v, "internalId")
	v = oneByteStr(v, "abc_1")
	if r.pad {
		v = append(v, 0x00, 0x00) // kPadding filler
	}
	v = oneByteStr(v, "rowId")
	v = int32Val(v, r.rowID)
	if r.msgType != "" {
		v = oneByteStr(v, "type")
		v = oneByteStr(v, r.msgType)
		props++
	}
	if r.from != "" {
		v = oneByteStr(v, "from")
		v = oneByteStr(v, r.from)
		props++
	}
	// "to": a nested Wid object, the first composite value in a real record.
	v = oneByteStr(v, "to")
	v = append(v, 0x6f) // BeginJSObject
	v = oneByteStr(v, "server")
	v = oneByteStr(v, "lid")
	v = append(v, 0x7b) // EndJSObject
	v = uvarint(v, 1)
	// "author": likewise an object, and never reachable by the scalar walker.
	v = oneByteStr(v, "author")
	v = append(v, 0x6f)
	v = oneByteStr(v, "server")
	v = oneByteStr(v, "lid")
	v = append(v, 0x7b)
	v = uvarint(v, 1)
	props++             // author
	v = append(v, 0x7b) // EndJSObject (record)
	v = uvarint(v, uint64(props))
	return v
}

func TestV8MessageFields(t *testing.T) {
	cases := []struct {
		name     string
		rec      msgRecord
		wantOK   bool
		wantFrom string
	}{
		{
			name:   "dm-sent",
			rec:    msgRecord{id: "true_100000000000001@lid_3EB0AA00000000000000", rowID: 999990778, msgType: "chat", from: "10000000001@c.us"},
			wantOK: true, wantFrom: "10000000001@c.us",
		},
		{
			name:   "dm-received",
			rec:    msgRecord{id: "false_100000000000002@lid_3B1AF900000000000000", rowID: 1000000123, msgType: "chat", from: "100000000000002@lid"},
			wantOK: true, wantFrom: "100000000000002@lid",
		},
		{
			name:   "padded",
			rec:    msgRecord{id: "true_100000000000003@lid_3EB0CC00000000000000", rowID: 999986990, pad: true, msgType: "chat", from: "10000000001@c.us"},
			wantOK: true, wantFrom: "10000000001@c.us",
		},
		{
			name:   "group-received",
			rec:    msgRecord{id: "false_1000000000-1000000000@g.us_3EB0DD00000000000000_100000000000004@lid", rowID: 1000000200, msgType: "chat", from: "1000000000-1000000000@g.us"},
			wantOK: true, wantFrom: "1000000000-1000000000@g.us",
		},
		{
			name:   "no-from-property",
			rec:    msgRecord{id: "true_100000000000005@lid_3EB0EE00000000000000", rowID: 1000000201, msgType: "chat"},
			wantOK: true,
		},
		{
			name: "not-a-message",
			rec:  msgRecord{id: "hello world", rowID: 42},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMessageValue(tc.rec)
			msg, ok := v8MessageFields(raw)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (msg=%+v)", ok, tc.wantOK, msg)
			}
			if !tc.wantOK {
				return
			}
			if msg.ID != tc.rec.id || msg.RowID != tc.rec.rowID {
				t.Fatalf("got id=%q row=%d, want id=%q row=%d", msg.ID, msg.RowID, tc.rec.id, tc.rec.rowID)
			}
			if msg.From != tc.wantFrom {
				t.Fatalf("from = %q, want %q", msg.From, tc.wantFrom)
			}
		})
	}
}

// TestFoldAttrRecordsAttribution drives the whole record path — IndexedDB key
// prefix, V8 value, key-id parse — the way readLDBAttrs does.
func TestFoldAttrRecordsAttribution(t *testing.T) {
	const (
		groupJID  = "1000000000-1000000000@g.us"
		memberJID = "100000000000004@lid"
		selfJID   = "10000000001@c.us"
	)
	dataKey := []byte{0x00, 0x03, 0x08, 0x01}  // db=3, store=8, index=1 (object-store data)
	indexKey := []byte{0x00, 0x03, 0x08, 0x02} // index entry, not data

	attrs := map[int64]winMsgAttr{}
	foldAttr(dataKey, buildMessageValue(msgRecord{
		id: "false_" + groupJID + "_3EB0DD00000000000000_" + memberJID, rowID: 500, msgType: "chat", from: groupJID}), attrs)
	foldAttr(dataKey, buildMessageValue(msgRecord{
		id: "true_" + groupJID + "_3EB0EE00000000000000_" + selfJID, rowID: 501, msgType: "chat", from: selfJID}), attrs)
	foldAttr(dataKey, buildMessageValue(msgRecord{
		id: "false_100000000000002@lid_3B1AF900000000000000", rowID: 502, msgType: "chat", from: "10000000002@c.us"}), attrs)
	// An index entry must be ignored even though its value parses.
	foldAttr(indexKey, buildMessageValue(msgRecord{
		id: "false_100000000000009@lid_3B1AFA00000000000000", rowID: 999, msgType: "chat", from: "10000000009@c.us"}), attrs)

	if _, found := attrs[999]; found {
		t.Fatalf("index entry (index_id != 1) must not be folded in")
	}
	want := map[int64]winMsgAttr{
		500: {FromMe: false, SenderJID: memberJID, StanzaID: "3EB0DD00000000000000"},
		501: {FromMe: true, SenderJID: selfJID, StanzaID: "3EB0EE00000000000000"},
		502: {FromMe: false, SenderJID: "10000000002@c.us", StanzaID: "3B1AF900000000000000"},
	}
	if len(attrs) != len(want) {
		t.Fatalf("got %d attrs, want %d", len(attrs), len(want))
	}
	for row, expect := range want {
		if attrs[row] != expect {
			t.Fatalf("rowId %d = %+v, want %+v", row, attrs[row], expect)
		}
	}
}

func TestIDBObjectStoreDataKey(t *testing.T) {
	// firstByte packs (dbLen-1)<<5 | (osLen-1)<<2 | (idxLen-1); all len 1 => 0x00.
	key := []byte{0x00, 0x03, 0x08, 0x01} // db=3, store=8, index=1
	idx, ok := idbObjectStoreDataKey(key)
	if !ok || idx != 1 {
		t.Fatalf("got idx=%d ok=%v, want 1,true", idx, ok)
	}
	key2 := []byte{0x00, 0x03, 0x08, 0x02} // index=2 (an index entry, not data)
	if idx2, ok := idbObjectStoreDataKey(key2); !ok || idx2 != 2 {
		t.Fatalf("got idx=%d ok=%v, want 2,true", idx2, ok)
	}
	if _, ok := idbObjectStoreDataKey(nil); ok {
		t.Fatalf("empty key should not parse")
	}
}

func TestForEachBatchEntry(t *testing.T) {
	batch := make([]byte, 12) // seq(8) + count(4) header
	// entry: kTypeVal(1), key "K", value "V"
	batch = append(batch, 0x01)
	batch = uvarint(batch, 1)
	batch = append(batch, 'K')
	batch = uvarint(batch, 1)
	batch = append(batch, 'V')
	// entry: kTypeDel(0), key "D" (no value)
	batch = append(batch, 0x00)
	batch = uvarint(batch, 1)
	batch = append(batch, 'D')

	var keys, vals []string
	forEachBatchEntry(batch, func(k, v []byte) {
		keys = append(keys, string(k))
		vals = append(vals, string(v))
	})
	if len(keys) != 1 || keys[0] != "K" || vals[0] != "V" {
		t.Fatalf("got keys=%v vals=%v, want [K] [V]", keys, vals)
	}
}
