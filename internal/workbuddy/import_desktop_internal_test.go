package workbuddy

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
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sealDesktopFieldInternal(t *testing.T, key []byte, plaintext string) json.RawMessage {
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

func TestImportDesktopLoginEncryptedTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv(DesktopImportEnv, home)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	previous := desktopKeyLoader
	desktopKeyLoader = func(siteID string) ([]byte, error) {
		if siteID != "workbuddy" {
			t.Fatalf("unexpected key site %s", siteID)
		}
		return key, nil
	}
	t.Cleanup(func() { desktopKeyLoader = previous })

	now := time.Now().UTC().Truncate(time.Second)
	access := sealDesktopFieldInternal(t, key, "access-decrypted")
	refresh := sealDesktopFieldInternal(t, key, "refresh-decrypted")
	dir := filepath.Join(home, ".workbuddy", "auth")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"account": map[string]any{"uid": "person", "type": "personal", "nickname": map[string]any{"$wbEncrypted": 1, "envelope": "fixture"}},
		"auth": map[string]any{
			"accessToken":      access,
			"refreshToken":     refresh,
			"domain":           "www.workbuddy.cn",
			"tokenType":        "Bearer",
			"expiresAt":        now.Add(2 * time.Hour).UnixMilli(),
			"refreshExpiresAt": now.Add(24 * time.Hour).UnixMilli(),
			"lastRefreshTime":  now.UnixMilli(),
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "workbuddy-desktop.info"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	obs, _ := json.Marshal(map[string]any{"active": true, "updatedAt": now.UnixMilli(), "identity": map[string]any{"userId": "person"}})
	if err := os.WriteFile(filepath.Join(dir, "workbuddy-desktop.info.1.observation.json"), obs, 0o644); err != nil {
		t.Fatal(err)
	}

	saved := map[string][]byte{}
	call := func(method string, reqRaw []byte) ([]byte, error) {
		switch method {
		case "host.auth.list":
			return []byte(`{"ok":true,"result":{"files":[]}}`), nil
		case "host.auth.save":
			var req struct {
				Name string          `json:"name"`
				JSON json.RawMessage `json:"json"`
			}
			if err := json.Unmarshal(reqRaw, &req); err != nil {
				return nil, err
			}
			saved[req.Name] = append([]byte(nil), req.JSON...)
			return []byte(`{"ok":true,"result":{}}`), nil
		default:
			return []byte(`{"ok":true,"result":{}}`), nil
		}
	}
	s := New()
	defer s.Close()
	res, err := s.ImportDesktopLogin(context.Background(), "cb", call, "workbuddy")
	if err != nil {
		t.Fatal(err)
	}
	if res.UID != "person" || res.Provenance != "capture" || len(saved) != 1 {
		t.Fatalf("unexpected encrypted import: %+v saved=%d", res, len(saved))
	}
	for _, raw := range saved {
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed["access_token"] != "access-decrypted" || parsed["refresh_token"] != "refresh-decrypted" {
			t.Fatalf("decrypted tokens were not saved: %v", parsed)
		}
	}
}
