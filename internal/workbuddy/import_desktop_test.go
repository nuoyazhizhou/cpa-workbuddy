package workbuddy_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cpa-workbuddy/internal/workbuddy"
)

func sealDesktopField(t *testing.T, key []byte, plaintext string) json.RawMessage {
	t.Helper()
	keyID := fmt.Sprintf("%x", sha256.Sum256(key))[:16]
	lp := func(s string) []byte {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(len(s)))
		return append(b[:], []byte(s)...)
	}
	var suite [4]byte
	binary.BigEndian.PutUint32(suite[:], 1)
	aad := []byte("WB-AAD\x00\x01")
	aad = append(aad, lp("WBEV1")...)
	aad = append(aad, lp("sym-v1")...)
	aad = append(aad, suite[:]...)
	aad = append(aad, lp(keyID)...)
	aad = append(aad, 2, 0, 0)
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, nonce, []byte(plaintext), aad)
	cut := len(sealed) - 16
	env := map[string]any{
		"suite":      1,
		"keyId":      keyID,
		"nonce":      base64.StdEncoding.EncodeToString(nonce),
		"authTag":    base64.StdEncoding.EncodeToString(sealed[cut:]),
		"ciphertext": base64.StdEncoding.EncodeToString(sealed[:cut]),
	}
	envRaw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := json.Marshal(map[string]any{"$wbEncrypted": 1, "envelope": base64.StdEncoding.EncodeToString(envRaw)})
	if err != nil {
		t.Fatal(err)
	}
	return wrapper
}

func writeDesktopInfoFixture(t *testing.T, home, subdir, prefix, uid string, access, refresh json.RawMessage, lastRefresh time.Time) {
	t.Helper()
	dir := filepath.Join(home, subdir, "auth")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"account": map[string]any{"uid": uid, "type": "personal", "nickname": map[string]any{"$wbEncrypted": 1, "envelope": "fixture"}},
		"auth": map[string]any{
			"accessToken":      access,
			"refreshToken":     refresh,
			"domain":           "www.workbuddy.ai",
			"tokenType":        "Bearer",
			"expiresAt":        lastRefresh.Add(2 * time.Hour).UnixMilli(),
			"refreshExpiresAt": lastRefresh.Add(24 * time.Hour).UnixMilli(),
			"lastRefreshTime":  lastRefresh.UnixMilli(),
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, prefix), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	writeDesktopObservation(t, home, subdir, prefix, uid, true, lastRefresh.UnixMilli())
}

func TestImportDesktopLoginPlainTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopImportEnv, home)
	now := time.Now().UTC().Truncate(time.Second)
	access, _ := json.Marshal("access-desktop")
	refresh, _ := json.Marshal("refresh-desktop")
	writeDesktopInfoFixture(t, home, ".workbuddy-ai", "workbuddy-desktop-ai.info", "person", access, refresh, now)

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentity(t, "workbuddy-ai", "", time.Minute)
	h := newRotationHost(t, auth)
	call := func(method string, raw []byte) ([]byte, error) {
		reply, err := h.call(method, raw)
		return reply, err
	}
	res, err := s.ImportDesktopLogin(context.Background(), "cb", call, "workbuddy-ai")
	if err != nil {
		t.Fatal(err)
	}
	if res.UID != "person" || res.Site != "workbuddy-ai" || res.Provenance != "capture" {
		t.Fatalf("unexpected import result: %+v", res)
	}
	if h.saves != 1 {
		t.Fatalf("expected one host.auth.save, got %d", h.saves)
	}
	saved := h.raw(auth.ID)
	var doc map[string]any
	if err := json.Unmarshal(saved, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["access_token"] != "access-desktop" || doc["refresh_token"] != "refresh-desktop" || doc["provenance"] != "capture" {
		t.Fatalf("saved credential did not carry desktop tokens: %v", doc)
	}
}

func TestImportDesktopLoginEncryptedTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopImportEnv, home)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keyB64 := base64.StdEncoding.EncodeToString(key)
	derived := sha256.Sum256([]byte(keyB64))
	key = derived[:]
	derivedB64 := base64.StdEncoding.EncodeToString(derived[:])
	// Fake helper executable prints the derived key base64 exactly like the
	// official Electron runtime key script.
	helperDir := t.TempDir()
	helperSrc := filepath.Join(helperDir, "main.go")
	helperExe := filepath.Join(helperDir, "helper.exe")
	source := "package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"" + derivedB64 + "\") }\n"
	if err := os.WriteFile(helperSrc, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", helperExe, helperSrc)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build key helper: %v %s", err, out)
	}
	t.Setenv(workbuddy.NodeExecutableEnv, helperExe)

	now := time.Now().UTC().Truncate(time.Second)
	access := sealDesktopField(t, key, "access-decrypted")
	refresh := sealDesktopField(t, key, "refresh-decrypted")
	writeDesktopInfoFixture(t, home, ".workbuddy", "workbuddy-desktop.info", "person", access, refresh, now)

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentity(t, "workbuddy", "", time.Minute)
	h := newRotationHost(t, auth)
	res, err := s.ImportDesktopLogin(context.Background(), "cb", h.call, "workbuddy")
	if err != nil {
		t.Fatal(err)
	}
	if res.UID != "person" || res.Provenance != "capture" || h.saves != 1 {
		t.Fatalf("unexpected encrypted import: %+v saves=%d", res, h.saves)
	}
	var doc map[string]any
	if err := json.Unmarshal(h.raw(auth.ID), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["access_token"] != "access-decrypted" || doc["refresh_token"] != "refresh-decrypted" {
		t.Fatalf("decrypted tokens were not saved: %v", doc)
	}
}

func TestImportStatusAndLoginEndpoints(t *testing.T) {
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopImportEnv, home)
	now := time.Now().UTC().Truncate(time.Second)
	access, _ := json.Marshal("access-desktop")
	refresh, _ := json.Marshal("refresh-desktop")
	writeDesktopInfoFixture(t, home, ".workbuddy-ai", "workbuddy-desktop-ai.info", "desktop-person", access, refresh, now)

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentity(t, "workbuddy-ai", "", time.Minute)
	h := newRotationHost(t, auth)
	call := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			var req httpRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			if strings.Contains(req.URL, "/v2/plugin/auth/state") {
				return success(map[string]any{"state": "upstream-state", "authUrl": "https://www.workbuddy.ai/login?state=upstream-state"})
			}
			if strings.Contains(req.URL, "/v2/plugin/auth/token") {
				return success(map[string]any{"accessToken": "access-login", "refreshToken": "refresh-login", "expiresIn": 3600, "refreshExpiresIn": 7200, "domain": "www.workbuddy.ai", "tokenType": "Bearer"})
			}
			if strings.Contains(req.URL, "/v2/plugin/login/account") {
				return success(map[string]any{"uid": "person", "nickname": "Fixture", "type": "personal"})
			}
		}
		return h.call(method, raw)
	}

	// Import status before import.
	res, err := s.HandleManagement(context.Background(), "cb", call, http.MethodGet,
		"/v0/management/plugins/cpa-workbuddy/import/status", url.Values{"site": {"workbuddy-ai"}}, nil, "0.2.4")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("import status: status=%d err=%v", res.StatusCode, err)
	}
	var status struct {
		Sites []workbuddy.DesktopImportStatus `json:"sites"`
	}
	if err := json.Unmarshal(res.Body, &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Sites) != 1 || status.Sites[0].SyncState != "not_imported" || status.Sites[0].DesktopEncrypted {
		t.Fatalf("unexpected import status: %+v", status.Sites)
	}

	// Browser login start/poll/cancel.
	start, err := s.HandleManagement(context.Background(), "cb", call, http.MethodPost,
		"/v0/management/plugins/cpa-workbuddy/login/start", url.Values{}, []byte(`{"site":"workbuddy-ai"}`), "0.2.4")
	if err != nil || start.StatusCode != 200 {
		t.Fatalf("login/start: status=%d err=%v", start.StatusCode, err)
	}
	var started workbuddy.LoginStartView
	if err := json.Unmarshal(start.Body, &started); err != nil {
		t.Fatal(err)
	}
	if started.FlowID == "" || !strings.HasPrefix(started.AuthURL, "https://www.workbuddy.ai/") {
		t.Fatalf("unexpected login start: %+v", started)
	}
	pollBody, _ := json.Marshal(map[string]any{"flow_id": started.FlowID})
	poll, err := s.HandleManagement(context.Background(), "cb", call, http.MethodPost,
		"/v0/management/plugins/cpa-workbuddy/login/poll", url.Values{}, pollBody, "0.2.4")
	if err != nil || poll.StatusCode != 200 {
		t.Fatalf("login/poll: status=%d err=%v", poll.StatusCode, err)
	}
	var polled workbuddy.LoginPollView
	if err := json.Unmarshal(poll.Body, &polled); err != nil {
		t.Fatal(err)
	}
	if polled.Status != "completed" || polled.Account == nil || polled.Account.Provenance != "login" {
		t.Fatalf("unexpected login poll: %+v", polled)
	}
	if _, err := s.HandleManagement(context.Background(), "cb", call, http.MethodPost,
		"/v0/management/plugins/cpa-workbuddy/login/cancel", url.Values{}, pollBody, "0.2.4"); err == nil {
		t.Fatal("cancel after completed login must report flow not found")
	}
}
