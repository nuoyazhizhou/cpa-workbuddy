package workbuddy

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DesktopImportEnv overrides the home directory used to read desktop login
// state (portable installs and tests).
const DesktopImportEnv = "CPA_WORKBUDDY_DESKTOP_HOME"

// NodeExecutableEnv overrides the official Electron executable used to obtain
// the build-time at-rest key (portable installs and tests).
const NodeExecutableEnv = "CPA_WORKBUDDY_NODE_EXE"

const desktopKeyTimeout = 30 * time.Second

// desktopKeyLoader obtains the official build-time key for a site. Tests may
// replace it to avoid spawning the desktop Electron binary.
var desktopKeyLoader = officialDesktopKey

// desktopKeyScript asks the official Electron runtime (Node mode) for the
// build key payload without any GUI, keychain or persistent key copy.
const desktopKeyScript = `
let storage;
try {
  if (typeof process._linkedBinding !== 'function') process.exit(3);
  storage = process._linkedBinding('electron_browser_workbuddy_storage');
} catch (_) { process.exit(3); }
try {
  const c = require('crypto');
  const p = JSON.parse(storage.loggerGet());
  if (p.version !== 1 || typeof p.atRestSecretKey !== 'string') process.exit(2);
  const b = Buffer.from(p.atRestSecretKey, 'base64');
  if (b.length !== 32 || b.toString('base64') !== p.atRestSecretKey || b.every(x => x === 0)) process.exit(2);
  const key = c.createHash('sha256').update(p.atRestSecretKey, 'utf8').digest();
  process.stdout.write(key.toString('base64') + '\n', () => process.exit(0));
  key.fill(0); b.fill(0);
} catch (_) { process.exit(2); }
`

type desktopEncryptedField struct {
	Mark     int    `json:"$wbEncrypted"`
	Envelope string `json:"envelope"`
}

type desktopEnvelope struct {
	Suite      int    `json:"suite"`
	KeyID      string `json:"keyId"`
	Nonce      string `json:"nonce"`
	AuthTag    string `json:"authTag"`
	Ciphertext string `json:"ciphertext"`
}

type desktopSessionInfo struct {
	Account struct {
		UID          string          `json:"uid"`
		Type         string          `json:"type"`
		Nickname     json.RawMessage `json:"nickname"`
		EnterpriseID string          `json:"enterpriseId"`
	} `json:"account"`
	Auth struct {
		AccessToken      json.RawMessage `json:"accessToken"`
		RefreshToken     json.RawMessage `json:"refreshToken"`
		TokenType        string          `json:"tokenType"`
		Domain           string          `json:"domain"`
		ExpiresAt        int64           `json:"expiresAt"`
		RefreshExpiresAt int64           `json:"refreshExpiresAt"`
		LastRefreshTime  int64           `json:"lastRefreshTime"`
	} `json:"auth"`
}

// DesktopImportStatus is the non-secret comparison between the desktop's
// active login and the plugin's own credential copy for one site.
type DesktopImportStatus struct {
	Site             string `json:"site"`
	DesktopUID       string `json:"desktop_uid,omitempty"`
	DesktopActive    bool   `json:"desktop_active"`
	DesktopEncrypted bool   `json:"desktop_encrypted"`
	LastRefreshTime  int64  `json:"last_refresh_time,omitempty"`
	Imported         bool   `json:"imported"`
	PluginUID        string `json:"plugin_uid,omitempty"`
	PluginTokenIat   int64  `json:"plugin_token_iat,omitempty"`
	SyncState        string `json:"sync_state,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

// DesktopImportResult reports a completed desktop login import without
// exposing any token material.
type DesktopImportResult struct {
	Site        string `json:"site"`
	UID         string `json:"uid"`
	DisplayName string `json:"display_name,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Updated     bool   `json:"updated"`
	FileName    string `json:"file_name,omitempty"`
	Provenance  string `json:"provenance"`
}

func desktopHomeForImport() (string, error) {
	if override := strings.TrimSpace(os.Getenv(DesktopImportEnv)); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", failure("desktop_home_unavailable", "cannot resolve user home directory", 500)
	}
	return home, nil
}

func desktopAuthDir(siteID string) (string, string, error) {
	home, err := desktopHomeForImport()
	if err != nil {
		return "", "", err
	}
	switch siteID {
	case "workbuddy":
		return filepath.Join(home, ".workbuddy", "auth"), "workbuddy-desktop.info", nil
	case "workbuddy-ai":
		return filepath.Join(home, ".workbuddy-ai", "auth"), "workbuddy-desktop-ai.info", nil
	default:
		return "", "", failure("invalid_site", "provider must be workbuddy or workbuddy-ai", 400)
	}
}

func readDesktopSession(siteID string) (desktopSessionInfo, string, error) {
	dir, prefix, err := desktopAuthDir(siteID)
	if err != nil {
		return desktopSessionInfo{}, "", err
	}
	active := desktopActiveStateFor(siteID)
	if active.UID == "" {
		return desktopSessionInfo{}, dir, failure("capture_not_logged_in", "desktop client is not logged in", 404)
	}
	raw, err := os.ReadFile(filepath.Join(dir, prefix))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return desktopSessionInfo{}, dir, failure("state_dir_missing", "desktop session file is missing", 404)
		}
		return desktopSessionInfo{}, dir, failure("capture_failed", "cannot read desktop session file", 502)
	}
	var info desktopSessionInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return desktopSessionInfo{}, dir, failure("capture_invalid", "desktop session file is not valid JSON", 400)
	}
	if strings.TrimSpace(info.Account.UID) == "" {
		info.Account.UID = active.UID
	}
	if info.Account.UID != active.UID {
		return desktopSessionInfo{}, dir, failure("capture_not_logged_in", "desktop session belongs to a different account", 404)
	}
	return info, dir, nil
}

func officialNodeExecutable(siteID string) (string, error) {
	if override := strings.TrimSpace(os.Getenv(NodeExecutableEnv)); override != "" {
		return override, nil
	}
	programFiles := os.Getenv("LOCALAPPDATA")
	if programFiles == "" {
		return "", failure("key_executable_missing", "LOCALAPPDATA is unavailable", 404)
	}
	var installDir, launcher, appName string
	if siteID == "workbuddy-ai" {
		installDir = filepath.Join(programFiles, "Programs", "WorkBuddyAI")
		launcher = "WorkBuddyAI.exe"
		appName = "WorkBuddyAI-app.exe"
	} else {
		installDir = filepath.Join(programFiles, "Programs", "WorkBuddy")
		launcher = "WorkBuddy.exe"
		appName = "WorkBuddy-app.exe"
	}
	versionsDir := filepath.Join(installDir, "versions")
	entries, err := os.ReadDir(versionsDir)
	if err == nil {
		bestVersion := ""
		bestPath := ""
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			parts := strings.Split(entry.Name(), ".")
			valid := len(parts) > 0
			for _, part := range parts {
				if _, err := strconv.Atoi(part); err != nil {
					valid = false
					break
				}
			}
			if !valid {
				continue
			}
			candidate := filepath.Join(versionsDir, entry.Name(), appName)
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() && entry.Name() > bestVersion {
				bestVersion, bestPath = entry.Name(), candidate
			}
		}
		if bestPath != "" {
			return bestPath, nil
		}
	}
	fallback := filepath.Join(installDir, launcher)
	if st, err := os.Stat(fallback); err == nil && !st.IsDir() {
		return fallback, nil
	}
	return "", failure("key_executable_missing", "official WorkBuddy executable was not found", 404)
}

func officialDesktopKey(siteID string) ([]byte, error) {
	exe, err := officialNodeExecutable(siteID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), desktopKeyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-e", desktopKeyScript)
	cmd.Env = append(os.Environ(), "ELECTRON_RUN_AS_NODE=1")
	cmd.Env = filterEnv(cmd.Env, "NODE_OPTIONS")
	cmd.Stdin = nil
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, failure("key_unavailable", "official WorkBuddy encryption key is unavailable: "+err.Error()+": "+strings.TrimSpace(stderr.String()), 422)
	}
	line := strings.TrimSpace(stdout.String())
	if len(line) > 65 {
		return nil, failure("key_unavailable", fmt.Sprintf("official WorkBuddy key response length %d is invalid", len(line)), 422)
	}
	key, err := base64.StdEncoding.DecodeString(line)
	if err != nil || len(key) != 32 {
		return nil, failure("key_unavailable", "official WorkBuddy key response could not be decoded", 422)
	}
	return key, nil
}

func filterEnv(values []string, drop string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if strings.HasPrefix(value, drop+"=") {
			continue
		}
		out = append(out, value)
	}
	return out
}

func desktopEnvelopeAAD(keyID string) []byte {
	lengthPrefixed := func(value string) []byte {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(value)))
		return append(size[:], []byte(value)...)
	}
	var suite [4]byte
	binary.BigEndian.PutUint32(suite[:], 1)
	aad := []byte("WB-AAD\x00\x01")
	aad = append(aad, lengthPrefixed("WBEV1")...)
	aad = append(aad, lengthPrefixed("sym-v1")...)
	aad = append(aad, suite[:]...)
	aad = append(aad, lengthPrefixed(keyID)...)
	aad = append(aad, 2, 0, 0)
	return aad
}

func decodeDesktopEncryptedField(raw json.RawMessage, key []byte) (string, error) {
	var wrapper desktopEncryptedField
	if err := json.Unmarshal(raw, &wrapper); err != nil || wrapper.Mark != 1 || wrapper.Envelope == "" {
		return "", failure("capture_encrypted", "unsupported WorkBuddy encrypted field", 422)
	}
	envBytes, err := base64.StdEncoding.DecodeString(wrapper.Envelope)
	if err != nil {
		return "", failure("capture_encrypted", "invalid WorkBuddy envelope encoding", 422)
	}
	var env desktopEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil || env.Suite != 1 {
		return "", failure("capture_encrypted", "unsupported WorkBuddy envelope format", 422)
	}
	keyID := fmt.Sprintf("%x", sha256.Sum256(key))[:16]
	if env.KeyID != keyID {
		return "", failure("key_mismatch", "WorkBuddy encryption key does not match the envelope", 422)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		return "", failure("capture_encrypted", "invalid WorkBuddy envelope nonce", 422)
	}
	tag, err := base64.StdEncoding.DecodeString(env.AuthTag)
	if err != nil || len(tag) != 16 {
		return "", failure("capture_encrypted", "invalid WorkBuddy envelope tag", 422)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return "", failure("capture_encrypted", "invalid WorkBuddy envelope ciphertext", 422)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", failure("capture_encrypted", "cannot initialize WorkBuddy cipher", 422)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", failure("capture_encrypted", "cannot initialize WorkBuddy cipher", 422)
	}
	plaintext, err := gcm.Open(nil, nonce, append(ciphertext, tag...), desktopEnvelopeAAD(env.KeyID))
	if err != nil {
		return "", failure("capture_encrypted", "WorkBuddy encrypted field failed authentication", 422)
	}
	return string(plaintext), nil
}

func extractDesktopToken(raw json.RawMessage) (value string, encrypted bool, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false, failure("capture_invalid", "desktop token field is missing", 400)
	}
	var plain string
	if err := json.Unmarshal(trimmed, &plain); err == nil {
		return strings.TrimSpace(plain), false, nil
	}
	encrypted = true
	return "", true, nil
}

// DesktopImportStatusView compares the desktop's active login metadata with
// the plugin's credential copy for the requested site (or both sites).
func (s *Service) DesktopImportStatusView(call func(string, []byte) ([]byte, error), site string) []DesktopImportStatus {
	sites := []string{"workbuddy", "workbuddy-ai"}
	if _, ok := selectSite(site); ok {
		sites = []string{site}
	}
	entries, listErr := hostAuthList(call)
	out := make([]DesktopImportStatus, 0, len(sites))
	for _, siteID := range sites {
		view := DesktopImportStatus{Site: siteID}
		active := desktopActiveStateFor(siteID)
		view.DesktopUID = active.UID
		view.DesktopActive = active.UID != ""
		if active.RefreshedAt.UnixMilli() > 0 {
			view.LastRefreshTime = active.RefreshedAt.UnixMilli()
		}
		if info, _, err := readDesktopSession(siteID); err == nil {
			trimmed := bytes.TrimSpace(info.Auth.AccessToken)
			view.DesktopEncrypted = bytes.Contains(trimmed, []byte(`"$wbEncrypted"`))
		}
		if listErr == nil {
			for _, entry := range entries {
				rec, err := hostAuthGet(call, entry.AuthIndex)
				if err != nil || rec.Stored.Site != siteID || rec.Stored.UID != active.UID || active.UID == "" {
					continue
				}
				view.Imported = true
				view.PluginUID = rec.Stored.UID
				iat := tokenIssuedAt(rec.Stored.AccessToken)
				if !iat.IsZero() {
					view.PluginTokenIat = iat.Unix()
				}
				switch {
				case view.LastRefreshTime == 0 || view.PluginTokenIat == 0:
					view.SyncState = "unknown"
				case view.LastRefreshTime > view.PluginTokenIat*1000+1000:
					view.SyncState = "desktop_newer"
				case view.LastRefreshTime+1000 < view.PluginTokenIat*1000:
					view.SyncState = "plugin_newer"
				default:
					view.SyncState = "in_sync"
				}
				break
			}
		}
		if view.DesktopActive && !view.Imported {
			view.SyncState = "not_imported"
		}
		if !view.DesktopActive {
			view.Reason = "desktop_not_logged_in"
		}
		out = append(out, view)
	}
	return out
}

// ImportDesktopLogin decrypts the desktop client's active login tokens with
// the official Electron build key and saves an equivalent plugin credential.
// Desktop files are never modified.
func (s *Service) ImportDesktopLogin(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), siteID string) (DesktopImportResult, error) {
	chosen, ok := selectSite(siteID)
	if !ok {
		return DesktopImportResult{}, failure("invalid_site", "provider must be workbuddy or workbuddy-ai", 400)
	}
	info, _, err := readDesktopSession(siteID)
	if err != nil {
		return DesktopImportResult{}, err
	}
	access, accessEncrypted, err := extractDesktopToken(info.Auth.AccessToken)
	if err != nil {
		return DesktopImportResult{}, err
	}
	refresh, refreshEncrypted, err := extractDesktopToken(info.Auth.RefreshToken)
	if err != nil {
		return DesktopImportResult{}, err
	}
	if accessEncrypted || refreshEncrypted {
		key, err := desktopKeyLoader(siteID)
		if err != nil {
			return DesktopImportResult{}, err
		}
		if accessEncrypted {
			access, err = decodeDesktopEncryptedField(info.Auth.AccessToken, key)
			if err != nil {
				return DesktopImportResult{}, err
			}
		}
		if refreshEncrypted {
			refresh, err = decodeDesktopEncryptedField(info.Auth.RefreshToken, key)
			if err != nil {
				return DesktopImportResult{}, err
			}
		}
	}
	if !safeValue(access) || !safeValue(refresh) || strings.TrimSpace(access) == "" || strings.TrimSpace(refresh) == "" {
		return DesktopImportResult{}, failure("capture_encrypted", "desktop login tokens could not be decoded", 422)
	}
	domain := strings.TrimSpace(info.Auth.Domain)
	if domain == "" {
		domain = strings.TrimPrefix(chosen.endpoint, "https://")
	}
	expiresAt := time.UnixMilli(info.Auth.ExpiresAt).UTC()
	if info.Auth.ExpiresAt <= 0 {
		expiresAt = time.Now().Add(2 * time.Hour).UTC()
	}
	stored := credential{
		Provider:       provider,
		Type:           provider,
		CredentialType: "browser",
		Version:        credentialVersion,
		Site:           chosen.id,
		UID:            strings.TrimSpace(info.Account.UID),
		EnterpriseID:   strings.TrimSpace(info.Account.EnterpriseID),
		DisplayName:    plainDesktopString(info.Account.Nickname),
		AccessToken:    access,
		RefreshToken:   refresh,
		Domain:         domain,
		TokenType:      strings.TrimSpace(info.Auth.TokenType),
		ExpiresAt:      expiresAt,
		Generation:     rand.Text(),
		Provenance:     "capture",
	}
	if stored.TokenType == "" {
		stored.TokenType = "Bearer"
	}
	if info.Auth.RefreshExpiresAt > 0 {
		refreshExpiry := time.UnixMilli(info.Auth.RefreshExpiresAt).UTC()
		stored.RefreshExpiresAt = &refreshExpiry
	}
	auth, err := authFromCredential(stored, nil)
	if err != nil {
		return DesktopImportResult{}, err
	}
	fileName, updated, err := s.saveImportedAuth(ctx, callbackID, call, auth)
	if err != nil {
		return DesktopImportResult{}, err
	}
	return DesktopImportResult{
		Site:        chosen.id,
		UID:         stored.UID,
		DisplayName: stored.DisplayName,
		ExpiresAt:   stored.ExpiresAt.Format(time.RFC3339Nano),
		Updated:     updated,
		FileName:    fileName,
		Provenance:  stored.Provenance,
	}, nil
}

// saveImportedAuth persists an imported credential through the CPA host,
// reusing the existing readable filename for the same site+uid+scope.
func (s *Service) saveImportedAuth(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), auth AuthData) (string, bool, error) {
	_ = ctx
	entries, err := hostAuthList(call)
	if err != nil {
		return "", false, err
	}
	fileName := ""
	updated := false
	for _, entry := range entries {
		existing, err := hostAuthGet(call, entry.AuthIndex)
		if err != nil || existing.Stored.Site != auth.Attributes["site"] || existing.Stored.UID != auth.Attributes["uid"] || existing.Stored.EnterpriseID != "" {
			continue
		}
		if strings.TrimSpace(entry.Name) != "" {
			fileName = filepath.Base(entry.Name)
		} else {
			fileName = filepath.Base(existing.FileName)
		}
		updated = true
		break
	}
	if fileName == "" {
		fileName = filepath.Base(auth.FileName)
	}
	saveReq, err := json.Marshal(struct {
		Name string          `json:"name"`
		JSON json.RawMessage `json:"json"`
	}{Name: fileName, JSON: auth.StorageJSON})
	if err != nil {
		return "", false, err
	}
	reply, err := call("host.auth.save", saveReq)
	if err != nil {
		return "", false, failure("host_save_failed", "host failed to save imported credential", 502)
	}
	var envelope struct {
		OK    bool `json:"ok"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(reply, &envelope); err != nil || !envelope.OK {
		msg := "host failed to save imported credential"
		if envelope.Error != nil && strings.TrimSpace(envelope.Error.Message) != "" {
			msg = envelope.Error.Message
		}
		return "", false, failure("host_save_failed", msg, 502)
	}
	return fileName, updated, nil
}

func plainDesktopString(raw json.RawMessage) string {
	var value string
	if err := json.Unmarshal(bytes.TrimSpace(raw), &value); err != nil {
		return ""
	}
	return strings.TrimSpace(value)
}
