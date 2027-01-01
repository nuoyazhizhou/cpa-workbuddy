package workbuddy_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cpa-workbuddy/internal/workbuddy"
)

func writeDesktopObservation(t *testing.T, home, subdir, prefix, uid string, active bool, updatedAt int64) {
	t.Helper()
	dir := filepath.Join(home, subdir, "auth")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"active":    active,
		"updatedAt": updatedAt,
		"identity":  map[string]any{"userId": uid, "accountType": "personal"},
	})
	if err != nil {
		t.Fatal(err)
	}
	name := prefix + ".1.observation.json"
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeDesktopInfo(t *testing.T, home, subdir, prefix, uid string, lastRefreshTime time.Time) {
	t.Helper()
	dir := filepath.Join(home, subdir, "auth")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"account": map[string]any{"uid": uid, "type": "personal"},
		"auth": map[string]any{
			"lastRefreshTime": lastRefreshTime.UnixMilli(),
			"expiresAt":       lastRefreshTime.Add(time.Hour).UnixMilli(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, prefix), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func refreshIdentityWithJWT(t *testing.T, site, uid string, iat time.Time, remaining time.Duration) workbuddy.AuthData {
	t.Helper()
	auth := refreshIdentity(t, site, "", remaining)
	fields := make(map[string]any, len(auth.Metadata)+2)
	for k, v := range auth.Metadata {
		fields[k] = v
	}
	fields["uid"] = uid
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{"sub": uid, "iat": iat.Unix(), "exp": iat.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	fields["access_token"] = header + "." + base64.RawURLEncoding.EncodeToString(claims) + ".signature"
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return parseRefreshAuth(t, encoded)
}

func TestRefreshConvergesWhenDesktopRefreshedNewer(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopHomeEnv, home)
	writeDesktopObservation(t, home, ".workbuddy-ai", "workbuddy-desktop-ai.info", "person", true, now.UnixMilli())
	writeDesktopInfo(t, home, ".workbuddy-ai", "workbuddy-desktop-ai.info", "person", now)
	infoPath := filepath.Join(home, ".workbuddy-ai", "auth", "workbuddy-desktop-ai.info")
	before, err := os.ReadFile(infoPath)
	if err != nil {
		t.Fatal(err)
	}

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentityWithJWT(t, "workbuddy-ai", "person", now.Add(-time.Hour), time.Minute)
	h := newRotationHost(t, auth)
	result, err := invoke(s, context.Background(), "auth.refresh", refreshWire(auth), h.call)
	if err != nil {
		t.Fatal(err)
	}
	got := result.(workbuddy.RefreshResponse)
	if got.Auth.Metadata["access_token"] != "access-next" || got.Auth.Metadata["refresh_token"] != "refresh-next" {
		t.Fatalf("desktop-newer convergence did not rotate our own token pair: %+v", got.Auth.Metadata)
	}
	if len(h.refreshes) != 1 || strings.Join(h.refreshes[0].Headers["X-Refresh-Token"], "") != "refresh-start" {
		t.Fatal("convergence must refresh using our own stored refresh token")
	}
	after, err := os.ReadFile(infoPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("desktop state must never be written by the plugin")
	}
}

func TestRefreshSkipsWhenOurTokenIsNewerThanDesktop(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopHomeEnv, home)
	writeDesktopObservation(t, home, ".workbuddy-ai", "workbuddy-desktop-ai.info", "person", true, now.UnixMilli())
	writeDesktopInfo(t, home, ".workbuddy-ai", "workbuddy-desktop-ai.info", "person", now.Add(-time.Hour))

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentityWithJWT(t, "workbuddy-ai", "person", now, time.Minute)
	h := newRotationHost(t, auth)
	h.onRefresh = func(httpRequest) ([]byte, error) {
		t.Fatal("plugin must not rotate when its token is at least as fresh as the desktop's")
		return nil, nil
	}
	if _, err := invoke(s, context.Background(), "auth.refresh", refreshWire(auth), h.call); err != nil {
		t.Fatal(err)
	}
	if len(h.refreshes) != 0 {
		t.Fatal("unexpected upstream refresh")
	}
}

func TestRefreshSkipsDesktopActiveAccount(t *testing.T) {
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopHomeEnv, home)
	writeDesktopObservation(t, home, ".workbuddy", "workbuddy-desktop.info", "person", true, 100)

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentity(t, "workbuddy", "", time.Minute)
	h := newRotationHost(t, auth)
	h.onRefresh = func(httpRequest) ([]byte, error) {
		t.Fatal("refresh must not call upstream for the desktop-active account")
		return nil, nil
	}
	result, err := invoke(s, context.Background(), "auth.refresh", refreshWire(auth), h.call)
	if err != nil {
		t.Fatal(err)
	}
	got := result.(workbuddy.RefreshResponse)
	if got.Auth.Metadata["access_token"] != "access-start" || got.Auth.Metadata["refresh_token"] != "refresh-start" {
		t.Fatal("desktop-active credential tokens were modified")
	}
	if got.NextRefreshAfter.IsZero() || time.Until(got.NextRefreshAfter) < 23*time.Hour || time.Until(got.NextRefreshAfter) > 25*time.Hour {
		t.Fatal("desktop-active refresh was not postponed")
	}
	if len(h.refreshes) != 0 || h.saves != 0 {
		t.Fatal("desktop-active refresh made an upstream call")
	}
}

func TestRefreshRotatesWhenDesktopIsLoggedOut(t *testing.T) {
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopHomeEnv, home)
	writeDesktopObservation(t, home, ".workbuddy-ai", "workbuddy-desktop-ai.info", "person", false, 200)
	logout := filepath.Join(home, ".workbuddy-ai", "auth", "workbuddy-desktop-ai.info.logged-out")
	if err := os.WriteFile(logout, []byte("logged-out"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentity(t, "workbuddy-ai", "", time.Minute)
	h := newRotationHost(t, auth)
	result, err := invoke(s, context.Background(), "auth.refresh", refreshWire(auth), h.call)
	if err != nil {
		t.Fatal(err)
	}
	if got := result.(workbuddy.RefreshResponse).Auth.Metadata["access_token"]; got != "access-next" {
		t.Fatalf("logged-out desktop should allow rotation, got access=%v", got)
	}
	if len(h.refreshes) != 1 {
		t.Fatalf("refresh attempts=%d, want 1", len(h.refreshes))
	}
}

func TestDesktopHomeFallbackReadsAccountUIDWithoutTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopHomeEnv, home)
	dir := filepath.Join(home, ".workbuddy-ai", "auth")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"account":{"uid":"active-uid","type":"personal"},"auth":{"accessToken":{"$wbEncrypted":1,"envelope":"secret"}}}`)
	if err := os.WriteFile(filepath.Join(dir, "workbuddy-desktop-ai.info"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentity(t, "workbuddy-ai", "", time.Minute)
	fields := make(map[string]any, len(auth.Metadata)+1)
	for k, v := range auth.Metadata {
		fields[k] = v
	}
	fields["uid"] = "active-uid"
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	matched := parseRefreshAuth(t, encoded)
	h := newRotationHost(t, matched)
	h.onRefresh = func(httpRequest) ([]byte, error) {
		t.Fatal("info fallback should still protect the active account from refresh")
		return nil, nil
	}
	if _, err := invoke(s, context.Background(), "auth.refresh", refreshWire(matched), h.call); err != nil {
		t.Fatal(err)
	}
	if len(h.refreshes) != 0 {
		t.Fatal("desktop-active account was refreshed via info fallback")
	}
}

func TestCheckinSkipsDesktopActiveAccount(t *testing.T) {
	home := t.TempDir()
	t.Setenv(workbuddy.DesktopHomeEnv, home)
	writeDesktopObservation(t, home, ".workbuddy", "workbuddy-desktop.info", "person", true, 300)

	s := workbuddy.New()
	defer s.Close()
	auth := refreshIdentity(t, "workbuddy", "", time.Minute)
	h := newRotationHost(t, auth)
	var probes, submissions int
	h.onRefresh = func(httpRequest) ([]byte, error) {
		t.Fatal("check-in must not refresh a desktop-active credential")
		return nil, nil
	}
	_ = probes
	_ = submissions
	res, err := s.RunAccountCheckin(context.Background(), "cb", func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			t.Fatal("check-in must not send an upstream request for a desktop-active credential")
		}
		return h.call(method, raw)
	}, auth.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != "skipped" || !strings.EqualFold(res.Message, "desktop_active") {
		t.Fatalf("check-in outcome=%q message=%q, want skipped/desktop_active", res.Outcome, res.Message)
	}
	if len(h.refreshes) != 0 || h.saves != 0 {
		t.Fatal("desktop-active check-in rotated or saved credentials")
	}
}
