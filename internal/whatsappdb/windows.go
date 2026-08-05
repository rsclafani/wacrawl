//go:build windows

package whatsappdb

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/sys/windows"

	"github.com/openclaw/wacrawl/internal/sqlitedsn"
	"github.com/openclaw/wacrawl/internal/store"
)

const (
	winPageSize      = 4096
	winReserved      = 12
	winLocalStateRel = `Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState`
)

var (
	// 16-byte AES key embedded in the WA binary.
	winStaticKey = []byte{
		0x23, 0xa7, 0xf1, 0x9c, 0x11, 0xe5, 0xbd, 0x78,
		0x42, 0x35, 0xc9, 0x6f, 0x85, 0xd2, 0x49, 0x13,
	}
	// UTF-16LE encoding of "cv1g1gv" — the salt for GetOfflineDeviceUniqueID.
	winODUIDSalt = []byte{
		0x63, 0x00, 0x76, 0x00, 0x31, 0x00, 0x67, 0x00,
		0x31, 0x00, 0x67, 0x00, 0x76, 0x00,
	}

	winNCrypt   = windows.NewLazySystemDLL("ncrypt.dll")
	winClipC    = windows.NewLazySystemDLL("clipc.dll")
	winKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procNCryptCreateProtectionDescriptor = winNCrypt.NewProc("NCryptCreateProtectionDescriptor")
	procNCryptProtectSecret              = winNCrypt.NewProc("NCryptProtectSecret")
	procNCryptCloseProtectionDescriptor  = winNCrypt.NewProc("NCryptCloseProtectionDescriptor")
	procGetOfflineDeviceUniqueID         = winClipC.NewProc("GetOfflineDeviceUniqueID")
	procLocalFree                        = winKernel32.NewProc("LocalFree")
)

// winDefaultPath returns the LocalState directory for WhatsApp Desktop (WebView2 era).
func winDefaultPath() string {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return ""
	}
	return filepath.Join(localAppData, winLocalStateRel)
}

// winSessionDir finds the per-session subdirectory inside LocalState/sessions/ by
// locating the first entry that contains nativeSettings.db.
func winSessionDir(localStatePath string) (string, error) {
	sessionsDir := filepath.Join(localStatePath, "sessions")
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		return "", fmt.Errorf("read sessions dir %s: %w", sessionsDir, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		candidate := filepath.Join(sessionsDir, e.Name())
		if _, err := os.Stat(filepath.Join(candidate, "nativeSettings.db")); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("no session directory with nativeSettings.db in %s", sessionsDir)
}

func winDiscover(ctx context.Context, path string) (Source, bool, error) {
	if path == "" {
		path = winDefaultPath()
	}
	if path == "" {
		return Source{}, false, nil
	}
	// session.db directly in LocalState is the Windows WA marker.
	if _, err := os.Stat(filepath.Join(path, "session.db")); err != nil {
		return Source{}, false, nil
	}

	source := Source{Path: path, Available: true}
	sessDir, err := winSessionDir(path)
	if err != nil {
		source.Available = false
		source.SchemaNotes = append(source.SchemaNotes, "windows: "+err.Error())
		return source, true, nil
	}

	gsPath := filepath.Join(sessDir, "genericStorage.db")
	cPath := filepath.Join(sessDir, "contacts.db")
	for _, f := range []string{gsPath, cPath} {
		if _, err := os.Stat(f); err != nil {
			source.Available = false
			source.SchemaNotes = append(source.SchemaNotes, "windows: missing "+filepath.Base(f))
			return source, true, nil
		}
	}

	source.ChatDB = gsPath
	source.ContactsDB = cPath
	source.SchemaNotes = append(source.SchemaNotes,
		"windows WebView2 AES-OFB-128 per-page encrypted databases",
		"tables: message(id,chatId,timestamp,text), UserStatuses(Jid,PushName,ContactName,DbLid)",
		"chatId uses @lid for DMs, @g.us for groups; timestamps are Unix seconds as TEXT",
		"sent/received direction recovered from WebView2 IndexedDB (message rowId -> fromMe)",
	)
	return source, true, nil
}

func winImport(ctx context.Context, st *store.Store, path string) (store.ImportStats, bool, error) {
	if path == "" {
		path = winDefaultPath()
	}
	if path == "" {
		return store.ImportStats{}, false, nil
	}
	if _, err := os.Stat(filepath.Join(path, "session.db")); err != nil {
		return store.ImportStats{}, false, nil
	}

	stats := store.ImportStats{SourcePath: path, DBPath: st.Path(), StartedAt: time.Now().UTC()}
	data, err := winExtract(ctx, path)
	if err != nil {
		return stats, true, err
	}
	stats.Chats = len(data.Chats)
	stats.Contacts = len(data.Contacts)
	stats.Groups = len(data.Groups)
	stats.Participants = len(data.Participants)
	stats.Messages = len(data.Messages)
	stats.FinishedAt = time.Now().UTC()
	if err := st.ReplaceAll(ctx, stats, data.Contacts, data.Chats, data.Groups, data.Participants, data.Messages); err != nil {
		return stats, true, err
	}
	return stats, true, nil
}

func winExtract(ctx context.Context, localStatePath string) (Data, error) {
	oduid, err := winGetODUID()
	if err != nil {
		return Data{}, fmt.Errorf("ODUID: %w", err)
	}

	sessionDBSecret, err := winGetSessionDBSecret()
	if err != nil {
		return Data{}, fmt.Errorf("sessionDBSecret: %w", err)
	}

	sessDecBytes, err := winDecryptDB(
		filepath.Join(localStatePath, "session.db"),
		filepath.Join(localStatePath, "session.db-wal"),
		sessionDBSecret,
	)
	if err != nil {
		return Data{}, fmt.Errorf("decrypt session.db: %w", err)
	}

	sessDB, closeSess, err := winOpenDecryptedDB(sessDecBytes)
	if err != nil {
		return Data{}, fmt.Errorf("open session.db: %w", err)
	}
	clientKey, err := winQueryClientKey(ctx, sessDB)
	closeSess()
	if err != nil {
		return Data{}, fmt.Errorf("clientKey: %w", err)
	}

	dbKey, err := winDeriveDBKey(clientKey, oduid)
	if err != nil {
		return Data{}, fmt.Errorf("derive dbKey: %w", err)
	}

	sessDir, err := winSessionDir(localStatePath)
	if err != nil {
		return Data{}, fmt.Errorf("session dir: %w", err)
	}

	nsDecBytes, err := winDecryptDB(
		filepath.Join(sessDir, "nativeSettings.db"),
		filepath.Join(sessDir, "nativeSettings.db-wal"),
		dbKey,
	)
	if err != nil {
		return Data{}, fmt.Errorf("decrypt nativeSettings.db: %w", err)
	}

	nsDB, closeNS, err := winOpenDecryptedDB(nsDecBytes)
	if err != nil {
		return Data{}, fmt.Errorf("open nativeSettings.db: %w", err)
	}
	gsKey, contactsKey, err := winQueryPerDbKeys(ctx, nsDB)
	closeNS()
	if err != nil {
		return Data{}, fmt.Errorf("per-db keys: %w", err)
	}

	contactsDecBytes, err := winDecryptDB(
		filepath.Join(sessDir, "contacts.db"),
		filepath.Join(sessDir, "contacts.db-wal"),
		contactsKey,
	)
	if err != nil {
		return Data{}, fmt.Errorf("decrypt contacts.db: %w", err)
	}

	gsDecBytes, err := winDecryptDB(
		filepath.Join(sessDir, "genericStorage.db"),
		filepath.Join(sessDir, "genericStorage.db-wal"),
		gsKey,
	)
	if err != nil {
		return Data{}, fmt.Errorf("decrypt genericStorage.db: %w", err)
	}

	cDB, closeC, err := winOpenDecryptedDB(contactsDecBytes)
	if err != nil {
		return Data{}, fmt.Errorf("open contacts.db: %w", err)
	}
	contacts, lidToName, err := winReadContacts(ctx, cDB)
	closeC()
	if err != nil {
		return Data{}, fmt.Errorf("read contacts: %w", err)
	}

	gsDB, closeGS, err := winOpenDecryptedDB(gsDecBytes)
	if err != nil {
		return Data{}, fmt.Errorf("open genericStorage.db: %w", err)
	}
	// Recover direction, sender and stanza id from the WebView2 IndexedDB
	// (best-effort; an empty map just leaves every message as received with no
	// recovered sender, the prior behavior).
	attrs := loadWinAttrMap(ctx, localStatePath)
	messages, chats, err := winReadMessages(ctx, gsDB, lidToName, attrs)
	closeGS()
	if err != nil {
		return Data{}, fmt.Errorf("read messages: %w", err)
	}

	return Data{Contacts: contacts, Chats: chats, Messages: messages}, nil
}

// winGetODUID calls clipc.dll!GetOfflineDeviceUniqueID with the WhatsApp app salt.
func winGetODUID() ([]byte, error) {
	var oMethod uint32
	pcbSysID := uint32(32)
	sysIDBuf := make([]byte, 32)

	r, _, _ := procGetOfflineDeviceUniqueID.Call(
		uintptr(len(winODUIDSalt)),
		uintptr(unsafe.Pointer(&winODUIDSalt[0])),
		uintptr(unsafe.Pointer(&oMethod)),
		uintptr(unsafe.Pointer(&pcbSysID)),
		uintptr(unsafe.Pointer(&sysIDBuf[0])),
		0, 0,
	)
	if r != 0 {
		return nil, fmt.Errorf("GetOfflineDeviceUniqueID: HRESULT=0x%x", r)
	}
	return sysIDBuf[:pcbSysID], nil
}

// winGetSessionDBSecret wraps NCryptProtectSecret("LOCAL=user") and returns the
// first 32 bytes of the output, which are deterministic DER structural bytes.
func winGetSessionDBSecret() ([]byte, error) {
	desc, err := windows.UTF16PtrFromString("LOCAL=user")
	if err != nil {
		return nil, err
	}

	var hDesc uintptr
	r, _, _ := procNCryptCreateProtectionDescriptor.Call(
		uintptr(unsafe.Pointer(desc)),
		0,
		uintptr(unsafe.Pointer(&hDesc)),
	)
	if r != 0 {
		return nil, fmt.Errorf("NCryptCreateProtectionDescriptor: 0x%x", r)
	}
	defer func() { _, _, _ = procNCryptCloseProtectionDescriptor.Call(hDesc) }()

	// ppbOut is declared as *byte (not uintptr) so the OS writes a properly
	// typed Go pointer into it; converting a uintptr back to unsafe.Pointer
	// after round-tripping through a variable is unsafe and flagged by vet.
	var ppbOut *byte
	var pcbOut uint32
	r, _, _ = procNCryptProtectSecret.Call(
		hDesc,
		0,
		uintptr(unsafe.Pointer(&winStaticKey[0])),
		uintptr(len(winStaticKey)),
		0, 0,
		uintptr(unsafe.Pointer(&ppbOut)),
		uintptr(unsafe.Pointer(&pcbOut)),
	)
	if r != 0 {
		return nil, fmt.Errorf("NCryptProtectSecret: 0x%x", r)
	}
	defer func() { _, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(ppbOut))) }()

	if pcbOut < 32 {
		return nil, fmt.Errorf("NCryptProtectSecret: output too short (%d bytes)", pcbOut)
	}
	out := make([]byte, 32)
	copy(out, unsafe.Slice(ppbOut, int(pcbOut))[:32])
	return out, nil
}

// winDecryptDB reads a database file and its WAL, merges them, and decrypts every page.
func winDecryptDB(dbPath, walPath string, key []byte) ([]byte, error) {
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filepath.Base(dbPath), err)
	}
	walBytes, _ := os.ReadFile(walPath)
	return winMergeWAL(dbBytes, walBytes, key)
}

// winDecryptPage decrypts one 4096-byte page using AES-OFB with per-page IV.
// IV = pgnum_LE32 (4 B) || last-12-bytes-of-page (nonce).
// Page 1 bytes 0x10–0x17 are stored unencrypted; they are restored after OFB.
func winDecryptPage(page []byte, pgnum int, key []byte) []byte {
	nonce := page[winPageSize-winReserved : winPageSize]
	iv := make([]byte, 16)
	binary.LittleEndian.PutUint32(iv, uint32(pgnum))
	copy(iv[4:], nonce)

	block, err := aes.NewCipher(key)
	if err != nil {
		panic(fmt.Sprintf("winDecryptPage: %v", err))
	}
	dec := make([]byte, len(page))
	cipher.NewOFB(block, iv).XORKeyStream(dec, page)
	if pgnum == 1 {
		copy(dec[0x10:0x18], page[0x10:0x18])
	}
	return dec
}

// winDecryptPages decrypts all complete pages in dbBytes.
func winDecryptPages(dbBytes, key []byte) []byte {
	pageCount := len(dbBytes) / winPageSize
	result := make([]byte, pageCount*winPageSize)
	for pg := 1; pg <= pageCount; pg++ {
		src := dbBytes[(pg-1)*winPageSize : pg*winPageSize]
		copy(result[(pg-1)*winPageSize:], winDecryptPage(src, pg, key))
	}
	return result
}

// winMergeWAL applies WAL frames to the base DB, validates frame salts against
// the WAL header salts, and respects commit boundaries (npage > 0).
func winMergeWAL(dbBytes, walBytes, key []byte) ([]byte, error) {
	const walHdrSize = 32
	const frmHdrSize = 24

	result := winDecryptPages(dbBytes, key)

	if len(walBytes) < walHdrSize {
		return result, nil
	}

	walSalt1 := binary.BigEndian.Uint32(walBytes[16:20])
	walSalt2 := binary.BigEndian.Uint32(walBytes[20:24])

	type walFrame struct {
		walPos int
		pgnum  int
		npage  uint32
	}

	var frames []walFrame
	lastCommit := -1
	for pos := walHdrSize; pos+frmHdrSize+winPageSize <= len(walBytes); pos += frmHdrSize + winPageSize {
		pgnum := binary.BigEndian.Uint32(walBytes[pos : pos+4])
		npage := binary.BigEndian.Uint32(walBytes[pos+4 : pos+8])
		salt1 := binary.BigEndian.Uint32(walBytes[pos+8 : pos+12])
		salt2 := binary.BigEndian.Uint32(walBytes[pos+12 : pos+16])
		if salt1 == walSalt1 && salt2 == walSalt2 && pgnum > 0 {
			frames = append(frames, walFrame{walPos: pos, pgnum: int(pgnum), npage: npage})
			if npage > 0 {
				lastCommit = len(frames) - 1
			}
		}
	}

	if lastCommit < 0 {
		return result, nil
	}

	// Latest frame for each page, up to the last committed transaction.
	pageMap := map[int]int{}
	for i, f := range frames[:lastCommit+1] {
		pageMap[f.pgnum] = i
	}

	dbPageCount := len(dbBytes) / winPageSize
	maxPage := dbPageCount
	for pgnum := range pageMap {
		if pgnum > maxPage {
			maxPage = pgnum
		}
	}
	if maxPage > dbPageCount {
		extended := make([]byte, maxPage*winPageSize)
		copy(extended, result)
		result = extended
	}

	for pgnum, idx := range pageMap {
		f := frames[idx]
		enc := walBytes[f.walPos+frmHdrSize : f.walPos+frmHdrSize+winPageSize]
		copy(result[(pgnum-1)*winPageSize:], winDecryptPage(enc, pgnum, key))
	}
	return result, nil
}

// winOpenDecryptedDB writes decrypted SQLite bytes to a temp file and opens it read-only.
// The returned cleanup func closes the DB and removes the temp file.
func winOpenDecryptedDB(data []byte) (*sql.DB, func(), error) {
	tmp, err := os.CreateTemp("", "wacrawl-win-*.db")
	if err != nil {
		return nil, func() {}, fmt.Errorf("create temp db: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
		_ = os.Remove(tmpPath + "-wal")
		_ = os.Remove(tmpPath + "-shm")
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return nil, func() {}, fmt.Errorf("write temp db: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("close temp db: %w", err)
	}

	dsn := sqlitedsn.File(
		tmpPath,
		sqlitedsn.P("mode", "ro"),
		sqlitedsn.P("_pragma", "query_only(1)"),
		sqlitedsn.P("_pragma", "busy_timeout(5000)"),
		sqlitedsn.P("_pragma", "temp_store(MEMORY)"),
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		cleanup()
		return nil, func() {}, fmt.Errorf("sqlite ping on decrypted db: %w", err)
	}
	return db, func() { _ = db.Close(); cleanup() }, nil
}

func winQueryClientKey(ctx context.Context, db *sql.DB) ([]byte, error) {
	var hexKey string
	if err := db.QueryRowContext(ctx, "SELECT HEX(clientKey) FROM session_accounts LIMIT 1").Scan(&hexKey); err != nil {
		return nil, fmt.Errorf("query clientKey: %w", err)
	}
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("decode clientKey: %w", err)
	}
	if len(key) != 48 {
		return nil, fmt.Errorf("clientKey: expected 48 bytes, got %d", len(key))
	}
	return key, nil
}

// winDeriveDBKey derives the database key from the clientKey and ODUID:
//
//	auxKey     = PBKDF2-SHA256(clientKey, oduid, 10000, 32)
//	derivedIV  = PBKDF2-SHA256(auxKey,    oduid, 10000, 16)
//	dbKey      = AES-256-CBC-PKCS7-Encrypt(staticKey, key=auxKey, iv=derivedIV)[0:32]
func winDeriveDBKey(clientKey, oduid []byte) ([]byte, error) {
	auxKey := pbkdf2.Key(clientKey, oduid, 10000, 32, sha256.New)
	derivedIV := pbkdf2.Key(auxKey, oduid, 10000, 16, sha256.New)

	block, err := aes.NewCipher(auxKey)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	bs := block.BlockSize()
	padLen := bs - len(winStaticKey)%bs
	if padLen == 0 {
		padLen = bs
	}
	padded := make([]byte, len(winStaticKey)+padLen)
	copy(padded, winStaticKey)
	for i := len(winStaticKey); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, derivedIV).CryptBlocks(ct, padded)
	return ct[:32], nil
}

// winQueryPerDbKeys reads per-database AES keys from nativeSettings.db:
// key=1 → genericStorage, key=2 → contacts.
func winQueryPerDbKeys(ctx context.Context, db *sql.DB) (gsKey, contactsKey []byte, err error) {
	rows, err := db.QueryContext(ctx, "SELECT key, value FROM settings WHERE key IN (1, 2)")
	if err != nil {
		return nil, nil, fmt.Errorf("query settings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	keys := map[int64][]byte{}
	for rows.Next() {
		var k int64
		var v []byte
		if err := rows.Scan(&k, &v); err != nil {
			return nil, nil, err
		}
		keys[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(keys[1]) == 0 {
		return nil, nil, fmt.Errorf("genericStorage key (key=1) not found in nativeSettings.settings")
	}
	if len(keys[2]) == 0 {
		return nil, nil, fmt.Errorf("contacts key (key=2) not found in nativeSettings.settings")
	}
	return keys[1], keys[2], nil
}

// winReadContacts reads the UserStatuses table from the decrypted contacts.db.
// Returns contacts and a map of DbLid → display name for message enrichment.
func winReadContacts(ctx context.Context, db *sql.DB) ([]store.Contact, map[string]string, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT coalesce(Jid,''), coalesce(PushName,''), coalesce(ContactName,''), coalesce(DbLid,'')
		FROM UserStatuses`)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return nil, map[string]string{}, nil
		}
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()

	byJID := map[string]store.Contact{}
	lidToName := map[string]string{}

	for rows.Next() {
		var jid, pushName, contactName, dbLid string
		if err := rows.Scan(&jid, &pushName, &contactName, &dbLid); err != nil {
			return nil, nil, err
		}
		if jid == "" && dbLid == "" {
			continue
		}
		name := firstNonEmpty(contactName, pushName, jid)
		lid := strings.TrimSuffix(dbLid, "@lid")
		// Many contacts have no resolved phone number (Jid is empty) and are
		// only identifiable by their LID; fall back to DbLid as the contact
		// key so each row maps to a unique, stable primary key.
		key := firstNonEmpty(jid, dbLid)
		contact := store.Contact{
			JID:      key,
			Phone:    strings.TrimSuffix(jid, "@s.whatsapp.net"),
			FullName: contactName,
			LID:      lid,
		}
		if existing, ok := byJID[key]; !ok || (existing.FullName == "" && contactName != "") {
			byJID[key] = contact
		}
		if dbLid != "" {
			lidToName[dbLid] = name
			if lid != dbLid {
				lidToName[lid] = name
			}
		}
		// Senders recovered from the IndexedDB are not always in @lid form —
		// the web client's message model uses @c.us for phone-number JIDs — so
		// key the same name by every spelling of this contact, or an @c.us
		// sender resolves to a bare phone number instead of a name.
		if phone := strings.TrimSuffix(jid, "@s.whatsapp.net"); phone != "" && phone != jid {
			for _, key := range []string{jid, phone + "@c.us", phone} {
				if _, taken := lidToName[key]; !taken {
					lidToName[key] = name
				}
			}
		}
	}
	contacts := make([]store.Contact, 0, len(byJID))
	for _, c := range byJID {
		contacts = append(contacts, c)
	}
	sort.Slice(contacts, func(i, j int) bool { return contacts[i].JID < contacts[j].JID })
	return contacts, lidToName, rows.Err()
}

// winSender resolves sender_jid/sender_name from recovered attribution.
//
// When no sender could be recovered it defers to the shared sender() fallback,
// which attributes a received message to the chat — the pre-existing behavior,
// kept deliberately so a partial IndexedDB read degrades rather than blanks the
// field. Sent messages keep the display name "me" even though sender_jid is now
// the account's own JID rather than empty.
func winSender(attr winMsgAttr, chatJID string, names map[string]string) (string, string) {
	if attr.SenderJID == "" {
		return sender(attr.FromMe, chatJID, "", "", "", "", "", "", names)
	}
	if attr.FromMe {
		return attr.SenderJID, "me"
	}
	return attr.SenderJID, firstNonEmpty(resolvedName(attr.SenderJID, names), attr.SenderJID)
}

// winReadMessages reads messages from genericStorage.db and derives chat metadata.
// attrs maps a message rowId (== genericStorage.message.id) to the attribution
// recovered from the IndexedDB — direction, sender and stanza id — none of which
// the Windows SQLite cache stores.
func winReadMessages(ctx context.Context, db *sql.DB, lidToName map[string]string, attrs map[int64]winMsgAttr) ([]store.Message, []store.Chat, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT rowid, coalesce(id,''), coalesce(chatId,''), coalesce(timestamp,'0'), coalesce(text,'')
		FROM message
		ORDER BY timestamp ASC, rowid ASC`)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()

	chatMap := map[string]*store.Chat{}
	var messages []store.Message

	for rows.Next() {
		var rowid int64
		var msgID, chatID, tsStr, text string
		if err := rows.Scan(&rowid, &msgID, &chatID, &tsStr, &text); err != nil {
			return nil, nil, err
		}
		if chatID == "" {
			continue
		}

		var ts time.Time
		if secs, err := strconv.ParseInt(strings.TrimSpace(tsStr), 10, 64); err == nil && secs > 0 {
			ts = time.Unix(secs, 0).UTC()
		}

		chatName := lidToName[chatID]
		m := store.Message{
			SourcePK:    rowid,
			ChatJID:     chatID,
			ChatName:    chatName,
			MessageID:   msgID,
			Timestamp:   ts,
			Text:        text,
			MessageType: "text",
		}
		// The message id column equals the IndexedDB rowId; use it to recover
		// the direction, sender and stanza id that genericStorage.db does not store.
		if len(attrs) > 0 {
			if rid, perr := strconv.ParseInt(msgID, 10, 64); perr == nil {
				if attr, found := attrs[rid]; found {
					m.FromMe = attr.FromMe
					m.StanzaID = attr.StanzaID
					m.SenderJID, m.SenderName = winSender(attr, chatID, lidToName)
				}
			}
		}

		if ch, ok := chatMap[chatID]; !ok {
			chatMap[chatID] = &store.Chat{
				JID:           chatID,
				Kind:          chatKind(chatID, 0),
				Name:          chatName,
				LastMessageAt: ts,
				MessageCount:  1,
			}
		} else {
			ch.MessageCount++
			if ts.After(ch.LastMessageAt) {
				ch.LastMessageAt = ts
			}
			if ch.Name == "" && chatName != "" {
				ch.Name = chatName
			}
		}
		messages = append(messages, m)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	chats := make([]store.Chat, 0, len(chatMap))
	for _, ch := range chatMap {
		chats = append(chats, *ch)
	}
	sort.Slice(chats, func(i, j int) bool {
		return chats[i].LastMessageAt.After(chats[j].LastMessageAt)
	})
	return messages, chats, nil
}
