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

// buildMessageValue builds a minimal Blink/V8 message record value.
func buildMessageValue(id string, rowID int64, padBeforeRowKey bool) []byte {
	v := []byte{0xff, 0x0f, 0x6f} // version 15 + BeginJSObject
	v = oneByteStr(v, "id")
	v = oneByteStr(v, id)
	v = oneByteStr(v, "internalId")
	v = oneByteStr(v, "abc_1")
	if padBeforeRowKey {
		v = append(v, 0x00, 0x00) // kPadding filler
	}
	v = oneByteStr(v, "rowId")
	v = int32Val(v, rowID)
	v = append(v, 0x7b) // EndJSObject
	v = uvarint(v, 3)   // property count
	return v
}

func TestV8MessageIDAndRow(t *testing.T) {
	cases := []struct {
		name       string
		id         string
		rowID      int64
		pad        bool
		wantOK     bool
		wantFromMe bool
	}{
		{"sent", "true_100000000000001@lid_3EB0AA", 999990778, false, true, true},
		{"received", "false_100000000000002@lid_3B1AF9", 1000000123, false, true, false},
		{"padded", "true_100000000000003@lid_3EB0CC", 999986990, true, true, true},
		{"not-a-message", "hello world", 42, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMessageValue(tc.id, tc.rowID, tc.pad)
			id, row, ok := v8MessageIDAndRow(raw)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (id=%q row=%d)", ok, tc.wantOK, id, row)
			}
			if !tc.wantOK {
				return
			}
			if id != tc.id || row != tc.rowID {
				t.Fatalf("got id=%q row=%d, want id=%q row=%d", id, row, tc.id, tc.rowID)
			}
			dir := map[int64]bool{}
			foldDirectionValueOnly(id, row, dir)
			if dir[tc.rowID] != tc.wantFromMe {
				t.Fatalf("fromMe = %v, want %v", dir[tc.rowID], tc.wantFromMe)
			}
		})
	}
}

// foldDirectionValueOnly mirrors foldDirection's fromMe decision for a parsed value.
func foldDirectionValueOnly(id string, rowID int64, dir map[int64]bool) {
	dir[rowID] = len(id) >= 5 && id[:5] == "true_"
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
