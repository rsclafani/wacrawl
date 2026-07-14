//go:build windows

package whatsappdb

// Minimal V8 ValueSerializer (structured-clone) reader. It extracts just the two
// fields we need from a WhatsApp message record — "id" and "rowId" — which are
// the first scalar properties of the object, so we walk scalars only and stop as
// soon as both are found. The encrypted body (msgRowOpaqueData, deeper in the
// object) is never touched.

import (
	"encoding/binary"
	"math"
	"strings"
)

type v8cur struct {
	b []byte
	i int
}

func (c *v8cur) u8() (byte, bool) {
	if c.i >= len(c.b) {
		return 0, false
	}
	v := c.b[c.i]
	c.i++
	return v, true
}

func (c *v8cur) uvarint() (uint64, bool) {
	v, n := binary.Uvarint(c.b[c.i:])
	if n <= 0 {
		return 0, false
	}
	c.i += n
	return v, true
}

// skipPad advances past V8 kPadding (0x00) and kVerifyObjectCount ('?' + varint).
func (c *v8cur) skipPad() {
	for c.i < len(c.b) {
		switch c.b[c.i] {
		case 0x00:
			c.i++
		case 0x3f:
			c.i++
			_, _ = c.uvarint()
		default:
			return
		}
	}
}

// value kinds
const (
	v8Str  = 1
	v8Int  = 2
	v8Bool = 3
	v8Null = 4
)

// readScalar reads one scalar value. Non-scalar tags (objects, arrays, buffers,
// views, dates) return ok=false, which stops parsing this record — acceptable
// because id/rowId precede any nested value in the message object.
func (c *v8cur) readScalar() (kind int, sval string, ival int64, ok bool) {
	c.skipPad()
	tag, ok := c.u8()
	if !ok {
		return 0, "", 0, false
	}
	switch tag {
	case 0x22: // OneByteString (latin1)
		n, ok := c.uvarint()
		if !ok || c.i+int(n) > len(c.b) {
			return 0, "", 0, false
		}
		s := string(c.b[c.i : c.i+int(n)])
		c.i += int(n)
		return v8Str, s, 0, true
	case 0x53: // Utf8String
		n, ok := c.uvarint()
		if !ok || c.i+int(n) > len(c.b) {
			return 0, "", 0, false
		}
		s := string(c.b[c.i : c.i+int(n)])
		c.i += int(n)
		return v8Str, s, 0, true
	case 0x63: // TwoByteString (content not needed; skip its bytes)
		n, ok := c.uvarint()
		if !ok || c.i+int(n) > len(c.b) {
			return 0, "", 0, false
		}
		c.i += int(n)
		return v8Str, "", 0, true
	case 0x49: // Int32 (zigzag)
		n, ok := c.uvarint()
		if !ok {
			return 0, "", 0, false
		}
		return v8Int, "", int64(n>>1) ^ -int64(n&1), true
	case 0x55: // Uint32
		n, ok := c.uvarint()
		if !ok {
			return 0, "", 0, false
		}
		return v8Int, "", int64(n), true
	case 0x4e: // Double
		if c.i+8 > len(c.b) {
			return 0, "", 0, false
		}
		bits := binary.LittleEndian.Uint64(c.b[c.i:])
		c.i += 8
		return v8Int, "", int64(math.Float64frombits(bits)), true
	case 0x54, 0x79: // true / TrueObject
		return v8Bool, "", 1, true
	case 0x46, 0x78: // false / FalseObject
		return v8Bool, "", 0, true
	case 0x30, 0x5f: // null / undefined
		return v8Null, "", 0, true
	default:
		return 0, "", 0, false
	}
}

// v8MessageIDAndRow extracts the WhatsApp message id ("<true|false>_<chat>_<stanza>")
// and rowId from a Blink-wrapped V8 value. ok is true only for a well-formed
// message record.
func v8MessageIDAndRow(val []byte) (id string, rowID int64, ok bool) {
	// Locate the V8 payload: 0xFF <version 0x0e..0x16> 0x6f ('o' object).
	start := -1
	for i := 0; i+2 < len(val); i++ {
		if val[i] == 0xff && val[i+1] >= 0x0e && val[i+1] <= 0x16 && val[i+2] == 0x6f {
			start = i
			break
		}
	}
	if start < 0 {
		return "", 0, false
	}
	c := &v8cur{b: val, i: start + 1} // skip 0xFF
	if _, ok := c.uvarint(); !ok {    // version
		return "", 0, false
	}
	if tag, ok := c.u8(); !ok || tag != 0x6f { // 'o' BeginJSObject
		return "", 0, false
	}

	var haveID, haveRow bool
	for {
		c.skipPad()
		if c.i >= len(c.b) || c.b[c.i] == 0x7b { // '{' EndJSObject
			break
		}
		kKind, key, _, ok1 := c.readScalar()
		if !ok1 || kKind != v8Str {
			break
		}
		vKind, sval, ival, ok2 := c.readScalar()
		if !ok2 {
			break
		}
		switch key {
		case "id":
			if vKind == v8Str {
				id = sval
				haveID = true
			}
		case "rowId":
			if vKind == v8Int {
				rowID = ival
				haveRow = true
			}
		}
		if haveID && haveRow {
			break
		}
	}
	ok = haveID && haveRow && (strings.HasPrefix(id, "true_") || strings.HasPrefix(id, "false_"))
	return id, rowID, ok
}
