package workbuddy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cpa-workbuddy/internal/workbuddy"
)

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
