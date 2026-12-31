package workbuddy_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"cpa-workbuddy/internal/workbuddy"
)

func testJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".signature"
}

func refreshIdentityWithTokens(t *testing.T, site, enterprise, access, refresh string, remaining time.Duration) workbuddy.AuthData {
	t.Helper()
	auth := refreshIdentity(t, site, enterprise, remaining)
	fields := auth.Metadata
	fields["access_token"] = access
	fields["refresh_token"] = refresh
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return parseRefreshAuth(t, raw)
}

func freetierWorkBuddyFixture(t *testing.T, site, uid, refresh string, disabled bool) json.RawMessage {
	t.Helper()
	vendor := "workbuddyglobal"
	realm := "global"
	if site == "workbuddy" {
		vendor = "workbuddycn"
		realm = "cn"
	}
	raw, err := json.Marshal(map[string]any{
		"type": "freetier", "vendor": vendor, "realm": realm, "disabled": disabled,
		"uid": vendor + "-" + uid, "account": map[string]any{"uid": uid, "nickname": "Person"},
		"auth":          map[string]any{"refreshToken": refresh, "accessToken": "freetier-access", "realm": realm},
		"refresh_token": refresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRefreshRecoversFromStaleTokenWithNewerFreetierSession(t *testing.T) {
	s := workbuddy.New()
	defer s.Close()
	oldRefresh := testJWT(t, map[string]any{"sub": "person", "sid": "old-session", "iat": 1000, "exp": 5000})
	newRefresh := testJWT(t, map[string]any{"sub": "person", "sid": "new-session", "iat": 2000, "exp": 6000})
	auth := refreshIdentityWithTokens(t, "workbuddy-ai", "", "access-start", oldRefresh, time.Minute)
	h := newRotationHost(t, auth)
	h.mu.Lock()
	h.files["workbuddyglobal-person"] = freetierWorkBuddyFixture(t, "workbuddy-ai", "person", newRefresh, false)
	h.mu.Unlock()
	h.onRefresh = func(req httpRequest) ([]byte, error) {
		token := strings.Join(req.Headers["X-Refresh-Token"], "")
		if token == oldRefresh {
			return response(401, map[string]any{"code": 12153, "msg": "12153:refresh token failed:invalid_grant: Stale token"})
		}
		if token != newRefresh {
			t.Fatalf("unexpected refresh token used")
		}
		return success(map[string]any{"accessToken": "access-adopted", "refreshToken": "refresh-adopted", "expiresIn": 3600, "refreshExpiresIn": 7200})
	}
	result, err := invoke(s, context.Background(), "auth.refresh", refreshWire(auth), h.call)
	if err != nil {
		t.Fatal(err)
	}
	got := result.(workbuddy.RefreshResponse)
	if got.Auth.Metadata["access_token"] != "access-adopted" || got.Auth.Metadata["refresh_token"] != "refresh-adopted" {
		t.Fatal("refresh did not adopt the recovered token pair")
	}
	if len(h.refreshes) != 2 || h.saves != 0 {
		t.Fatalf("refresh attempts=%d saves=%d, want 2 attempts and no plugin-owned installation", len(h.refreshes), h.saves)
	}
}

func TestRefreshRejectsOlderAndDifferentAccountFreetierSessions(t *testing.T) {
	s := workbuddy.New()
	defer s.Close()
	oldRefresh := testJWT(t, map[string]any{"sub": "person", "sid": "session", "iat": 2000, "exp": 6000})
	olderRefresh := testJWT(t, map[string]any{"sub": "person", "sid": "session", "iat": 1000, "exp": 5000})
	otherAccount := testJWT(t, map[string]any{"sub": "other", "sid": "other-session", "iat": 9000, "exp": 9001})
	auth := refreshIdentityWithTokens(t, "workbuddy", "", "access-start", oldRefresh, time.Minute)
	h := newRotationHost(t, auth)
	h.mu.Lock()
	h.files["workbuddycn-person"] = freetierWorkBuddyFixture(t, "workbuddy", "person", olderRefresh, false)
	h.files["workbuddycn-other"] = freetierWorkBuddyFixture(t, "workbuddy", "other", otherAccount, false)
	h.mu.Unlock()
	h.onRefresh = func(req httpRequest) ([]byte, error) {
		return response(401, map[string]any{"code": 12153, "msg": "12153:refresh token failed:invalid_grant: Stale token"})
	}
	_, err := invoke(s, context.Background(), "auth.refresh", refreshWire(auth), h.call)
	if detail, ok := err.(*workbuddy.Error); !ok || detail.Code != "invalid_grant" {
		t.Fatalf("stale refresh error=%v", err)
	}
	if len(h.refreshes) != 1 {
		t.Fatalf("older or different-account sessions caused %d refresh attempts, want 1", len(h.refreshes))
	}
}

func TestRefreshKeepsOwnTokenWhenItStillWorks(t *testing.T) {
	s := workbuddy.New()
	defer s.Close()
	ownRefresh := testJWT(t, map[string]any{"sub": "person", "sid": "session", "iat": 1000, "exp": 5000})
	newRefresh := testJWT(t, map[string]any{"sub": "person", "sid": "new-session", "iat": 2000, "exp": 6000})
	auth := refreshIdentityWithTokens(t, "workbuddy-ai", "", "access-start", ownRefresh, time.Minute)
	h := newRotationHost(t, auth)
	h.mu.Lock()
	h.files["workbuddyglobal-person"] = freetierWorkBuddyFixture(t, "workbuddy-ai", "person", newRefresh, false)
	h.mu.Unlock()
	h.onRefresh = func(req httpRequest) ([]byte, error) {
		if got := strings.Join(req.Headers["X-Refresh-Token"], ""); got != ownRefresh {
			t.Fatalf("refresh used a different token before the stored one failed")
		}
		return success(map[string]any{"accessToken": "access-own", "refreshToken": "refresh-own", "expiresIn": 3600})
	}
	if _, err := invoke(s, context.Background(), "auth.refresh", refreshWire(auth), h.call); err != nil {
		t.Fatal(err)
	}
	if len(h.refreshes) != 1 {
		t.Fatalf("refresh attempts=%d, want 1", len(h.refreshes))
	}
}

func TestRefreshSkipsDisabledFreetierSession(t *testing.T) {
	s := workbuddy.New()
	defer s.Close()
	oldRefresh := testJWT(t, map[string]any{"sub": "person", "sid": "old-session", "iat": 1000, "exp": 5000})
	newRefresh := testJWT(t, map[string]any{"sub": "person", "sid": "new-session", "iat": 2000, "exp": 6000})
	auth := refreshIdentityWithTokens(t, "workbuddy-ai", "", "access-start", oldRefresh, time.Minute)
	h := newRotationHost(t, auth)
	h.mu.Lock()
	h.files["workbuddyglobal-person"] = freetierWorkBuddyFixture(t, "workbuddy-ai", "person", newRefresh, true)
	h.mu.Unlock()
	h.onRefresh = func(req httpRequest) ([]byte, error) {
		return response(401, map[string]any{"code": 12153, "msg": "12153:refresh token failed:invalid_grant: Stale token"})
	}
	_, err := invoke(s, context.Background(), "auth.refresh", refreshWire(auth), h.call)
	if detail, ok := err.(*workbuddy.Error); !ok || detail.Code != "invalid_grant" {
		t.Fatalf("stale refresh error=%v", err)
	}
	if len(h.refreshes) != 1 {
		t.Fatalf("disabled session caused %d refresh attempts, want 1", len(h.refreshes))
	}
}
