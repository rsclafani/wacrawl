//go:build windows

package whatsappdb

import "testing"

// Synthetic JIDs only. The shapes mirror what the WhatsApp Web model actually
// emits: @lid and @c.us for people, @g.us for groups.
const (
	testGroupJID  = "1000000000-1000000000@g.us"
	testMemberLID = "100000000000004@lid"
	testMemberPh  = "10000000002@c.us"
	testSelfPhone = "10000000001@c.us"
	testDMChatJID = "100000000000002@lid"
	testStanza    = "3EB0AA00000000000000"
)

func TestParseWAKeyID(t *testing.T) {
	cases := []struct {
		name            string
		id              string
		wantOK          bool
		wantFromMe      bool
		wantChat        string
		wantStanza      string
		wantParticipant string
	}{
		{
			name: "three-part dm", id: "false_" + testDMChatJID + "_" + testStanza,
			wantOK: true, wantChat: testDMChatJID, wantStanza: testStanza,
		},
		{
			name: "four-part group received", id: "false_" + testGroupJID + "_" + testStanza + "_" + testMemberLID,
			wantOK: true, wantChat: testGroupJID, wantStanza: testStanza, wantParticipant: testMemberLID,
		},
		{
			name: "four-part group sent", id: "true_" + testGroupJID + "_" + testStanza + "_" + testSelfPhone,
			wantOK: true, wantFromMe: true, wantChat: testGroupJID, wantStanza: testStanza, wantParticipant: testSelfPhone,
		},
		{
			// Some non-group records carry a literal marker in the 4th slot.
			name: "four-part with non-jid marker", id: "false_" + testDMChatJID + "_" + testStanza + "_out",
			wantOK: true, wantChat: testDMChatJID, wantStanza: testStanza,
		},
		{name: "too few segments", id: "false_" + testDMChatJID, wantOK: false},
		{name: "not a key id", id: "hello world", wantOK: false},
		{name: "bad direction prefix", id: "maybe_" + testDMChatJID + "_" + testStanza, wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, ok := parseWAKeyID(tc.id)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			if key.FromMe != tc.wantFromMe {
				t.Fatalf("fromMe = %v, want %v", key.FromMe, tc.wantFromMe)
			}
			if key.ChatJID != tc.wantChat {
				t.Fatalf("chat = %q, want %q", key.ChatJID, tc.wantChat)
			}
			if key.StanzaID != tc.wantStanza {
				t.Fatalf("stanza = %q, want %q", key.StanzaID, tc.wantStanza)
			}
			if key.Participant != tc.wantParticipant {
				t.Fatalf("participant = %q, want %q", key.Participant, tc.wantParticipant)
			}
		})
	}
}

func TestWAKeyIDSpeaker(t *testing.T) {
	cases := []struct {
		name string
		id   string
		from string
		want string
	}{
		{
			name: "group received uses the 4th segment, not from",
			id:   "false_" + testGroupJID + "_" + testStanza + "_" + testMemberLID,
			// `from` is the group itself on a received group message; using it
			// is exactly the misattribution this fix exists to remove.
			from: testGroupJID,
			want: testMemberLID,
		},
		{
			name: "group sent uses the 4th segment",
			id:   "true_" + testGroupJID + "_" + testStanza + "_" + testSelfPhone,
			from: testSelfPhone,
			want: testSelfPhone,
		},
		{
			name: "group without a 4th segment recovers nothing rather than the chat",
			id:   "false_" + testGroupJID + "_" + testStanza,
			from: testGroupJID,
			want: "",
		},
		{
			name: "group sent without a 4th segment still recovers self from `from`",
			id:   "true_" + testGroupJID + "_" + testStanza,
			from: testSelfPhone,
			want: testSelfPhone,
		},
		{
			name: "group with a non-jid 4th segment recovers nothing",
			id:   "false_" + testGroupJID + "_" + testStanza + "_out",
			from: testGroupJID,
			want: "",
		},
		{
			name: "dm sent uses from",
			id:   "true_" + testDMChatJID + "_" + testStanza,
			from: testSelfPhone,
			want: testSelfPhone,
		},
		{
			name: "dm received uses from even in a different namespace than the chat",
			id:   "false_" + testDMChatJID + "_" + testStanza,
			from: testMemberPh,
			want: testMemberPh,
		},
		{
			name: "dm received where from equals the chat recovers nothing new",
			id:   "false_" + testDMChatJID + "_" + testStanza,
			from: testDMChatJID,
			want: "",
		},
		{
			name: "missing from recovers nothing",
			id:   "false_" + testDMChatJID + "_" + testStanza,
			from: "",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, ok := parseWAKeyID(tc.id)
			if !ok {
				t.Fatalf("parseWAKeyID(%q) failed", tc.id)
			}
			if got := key.speaker(tc.from); got != tc.want {
				t.Fatalf("speaker = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsJID(t *testing.T) {
	valid := []string{
		testMemberLID, testSelfPhone, testGroupJID, testDMChatJID,
		"1000@s.whatsapp.net", "10000000001:2@c.us",
	}
	for _, s := range valid {
		if !isJID(s) {
			t.Errorf("isJID(%q) = false, want true", s)
		}
	}
	invalid := []string{
		"", "out", "@lid", "1000@", "no-at-sign", "1000@LID",
		"abc@lid", "1000@c.us@lid", "1000 @lid",
	}
	for _, s := range invalid {
		if isJID(s) {
			t.Errorf("isJID(%q) = true, want false", s)
		}
	}
}

func TestWinSender(t *testing.T) {
	names := map[string]string{
		testMemberLID: "Member Name",
		testMemberPh:  "Other Name",
	}
	cases := []struct {
		name     string
		attr     winMsgAttr
		chatJID  string
		wantJID  string
		wantName string
	}{
		{
			name:     "group speaker resolves to a contact name",
			attr:     winMsgAttr{SenderJID: testMemberLID},
			chatJID:  testGroupJID,
			wantJID:  testMemberLID,
			wantName: "Member Name",
		},
		{
			name:     "unresolvable speaker falls back to the jid, never to the chat",
			attr:     winMsgAttr{SenderJID: "100000000000099@lid"},
			chatJID:  testGroupJID,
			wantJID:  "100000000000099@lid",
			wantName: "100000000000099@lid",
		},
		{
			name:     "sent message keeps the display name me but now carries a jid",
			attr:     winMsgAttr{FromMe: true, SenderJID: testSelfPhone},
			chatJID:  testGroupJID,
			wantJID:  testSelfPhone,
			wantName: "me",
		},
		{
			// The pre-existing behaviour, kept deliberately: a partial
			// IndexedDB read degrades to chat attribution rather than blanking.
			name:     "no recovered sender falls back to the previous behaviour",
			attr:     winMsgAttr{},
			chatJID:  testGroupJID,
			wantJID:  testGroupJID,
			wantName: testGroupJID,
		},
		{
			name:     "no recovered sender on a sent message stays as it was",
			attr:     winMsgAttr{FromMe: true},
			chatJID:  testGroupJID,
			wantJID:  "",
			wantName: "me",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jid, name := winSender(tc.attr, tc.chatJID, names)
			if jid != tc.wantJID {
				t.Fatalf("jid = %q, want %q", jid, tc.wantJID)
			}
			if name != tc.wantName {
				t.Fatalf("name = %q, want %q", name, tc.wantName)
			}
		})
	}
}

// TestE2ENotificationRecordRecoversNoSpeaker pins the real shape of the records
// that genuinely lack a 4th segment. Observed against a live IndexedDB store:
// every group record without a participant segment was type=e2e_notification, a
// protocol control record rather than something a member said. Such a record
// must yield no speaker — never a sentinel, never the group — and must still
// give up its direction and stanza id.
func TestE2ENotificationRecordRecoversNoSpeaker(t *testing.T) {
	const stanza = "3EB0FF00000000000000"
	dataKey := []byte{0x00, 0x03, 0x08, 0x01} // db=3, store=8, index=1

	attrs := map[int64]winMsgAttr{}
	foldAttr(dataKey, buildMessageValue(msgRecord{
		id:      "false_" + testGroupJID + "_" + stanza,
		rowID:   600,
		msgType: "e2e_notification",
		// `from` on a received group record is the group itself.
		from: testGroupJID,
	}), attrs)

	attr, found := attrs[600]
	if !found {
		t.Fatal("e2e_notification record was not folded in at all")
	}
	if attr.SenderJID != "" {
		t.Fatalf("sender = %q, want empty: this record names no speaker", attr.SenderJID)
	}
	if attr.StanzaID != stanza {
		t.Fatalf("stanza = %q, want %q", attr.StanzaID, stanza)
	}
	if attr.FromMe {
		t.Fatal("fromMe = true, want false")
	}

	// Downstream, this must degrade to the pre-existing behaviour rather than
	// blanking sender_jid or writing the missing segment through as a value.
	jid, name := winSender(attr, testGroupJID, map[string]string{testGroupJID: "Group Name"})
	if jid != testGroupJID || name != "Group Name" {
		t.Fatalf("winSender = (%q, %q), want the previous chat-level fallback", jid, name)
	}
}

// TestWinSenderNeverAttributesGroupMessageToTheGroup pins the actual bug: a
// received group message must not end up with sender_jid == chat_jid once a
// speaker has been recovered.
func TestWinSenderNeverAttributesGroupMessageToTheGroup(t *testing.T) {
	key, ok := parseWAKeyID("false_" + testGroupJID + "_" + testStanza + "_" + testMemberLID)
	if !ok {
		t.Fatal("parseWAKeyID failed")
	}
	attr := winMsgAttr{FromMe: key.FromMe, SenderJID: key.speaker(testGroupJID), StanzaID: key.StanzaID}
	jid, _ := winSender(attr, testGroupJID, map[string]string{})
	if jid == testGroupJID {
		t.Fatalf("received group message attributed to the group itself")
	}
	if jid != testMemberLID {
		t.Fatalf("sender_jid = %q, want the speaking member %q", jid, testMemberLID)
	}
}
