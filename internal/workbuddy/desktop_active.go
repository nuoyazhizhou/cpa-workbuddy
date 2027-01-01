package workbuddy

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DesktopHomeEnv overrides the home directory used to locate the local
// WorkBuddy desktop login-state metadata (portable installs and tests).
const DesktopHomeEnv = "CPA_WORKBUDDY_DESKTOP_HOME"

type desktopObservation struct {
	Active   bool `json:"active"`
	Identity struct {
		UserID      string `json:"userId"`
		AccountType string `json:"accountType"`
	} `json:"identity"`
	UpdatedAt int64 `json:"updatedAt"`
}

type desktopInfo struct {
	Account struct {
		UID  string `json:"uid"`
		Type string `json:"type"`
	} `json:"account"`
	Auth struct {
		LastRefreshTime int64 `json:"lastRefreshTime"`
		ExpiresAt       int64 `json:"expiresAt"`
	} `json:"auth"`
}

// desktopActiveState holds the non-secret login-state metadata needed to keep
// the plugin's copy of a desktop-owned session in sync: the active uid and the
// timestamp of the desktop's last access-token refresh.
type desktopActiveState struct {
	UID         string
	RefreshedAt time.Time
}

type desktopTokenClaims struct {
	Iat int64 `json:"iat"`
}

// desktopActiveStateFor reads only non-secret login-state metadata from the
// local WorkBuddy desktop client. Desktop OAuth tokens are encrypted by the
// client and intentionally never read or decrypted here.
func desktopActiveStateFor(siteID string) desktopActiveState {
	home := strings.TrimSpace(os.Getenv(DesktopHomeEnv))
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return desktopActiveState{}
		}
	}
	switch siteID {
	case "workbuddy":
		return desktopActiveStateFromDir(filepath.Join(home, ".workbuddy", "auth"), "workbuddy-desktop.info")
	case "workbuddy-ai":
		return desktopActiveStateFromDir(filepath.Join(home, ".workbuddy-ai", "auth"), "workbuddy-desktop-ai.info")
	default:
		return desktopActiveState{}
	}
}

func desktopActiveStateFromDir(dir, prefix string) desktopActiveState {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return desktopActiveState{}
	}
	var newest desktopObservation
	newestFound := false
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, prefix+".") || !strings.HasSuffix(name, ".observation.json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var obs desktopObservation
		if err := json.Unmarshal(raw, &obs); err != nil {
			continue
		}
		if !newestFound || obs.UpdatedAt > newest.UpdatedAt {
			newest, newestFound = obs, true
		}
	}
	uid := ""
	hasObservation := newestFound
	if newestFound {
		if newest.Active {
			uid = strings.TrimSpace(newest.Identity.UserID)
		}
	} else {
		if _, err := os.Stat(filepath.Join(dir, prefix+".logged-out")); err == nil {
			return desktopActiveState{}
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, prefix))
	if err != nil {
		return desktopActiveState{UID: uid}
	}
	var info desktopInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return desktopActiveState{UID: uid}
	}
	if info.Account.UID != "" {
		if hasObservation && uid != "" && info.Account.UID != uid {
			return desktopActiveState{}
		}
		if uid == "" {
			uid = strings.TrimSpace(info.Account.UID)
		}
	}
	state := desktopActiveState{UID: strings.TrimSpace(uid)}
	if info.Auth.LastRefreshTime > 0 {
		state.RefreshedAt = time.UnixMilli(info.Auth.LastRefreshTime)
	}
	return state
}

// tokenIssuedAt returns the iat claim of our imported access token (the time
// that token was issued upstream), without verifying the JWT signature.
func tokenIssuedAt(accessToken string) time.Time {
	parts := strings.Split(strings.TrimSpace(accessToken), ".")
	if len(parts) != 3 || parts[1] == "" {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims desktopTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Iat <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Iat, 0)
}

// desktopOwnsCredential reports whether the desktop client currently holds
// the active login for this credential's site and account uid.
func (s *Service) desktopOwnsCredential(stored credential, chosen site) bool {
	if strings.TrimSpace(stored.UID) == "" {
		return false
	}
	active := desktopActiveStateFor(chosen.id)
	return active.UID != "" && active.UID == stored.UID
}

// desktopHasNewerToken reports whether the desktop refreshed its access token
// strictly after our imported token was issued. In that case the plugin may
// rotate its own refresh token within the same session so both holders stay
// logged in; the desktop files are never modified.
func desktopHasNewerToken(stored credential, chosen site) bool {
	if strings.TrimSpace(stored.UID) == "" {
		return false
	}
	active := desktopActiveStateFor(chosen.id)
	if active.UID == "" || active.UID != stored.UID || active.RefreshedAt.IsZero() {
		return false
	}
	ours := tokenIssuedAt(stored.AccessToken)
	if ours.IsZero() {
		return false
	}
	return active.RefreshedAt.After(ours.Add(time.Second))
}

// desktopRefreshAfter returns a delay that keeps the host from re-requesting
// a refresh for a desktop-owned credential that is already in sync.
func desktopRefreshAfter() time.Time {
	return time.Now().Add(24 * time.Hour)
}
