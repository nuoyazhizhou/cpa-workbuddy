package workbuddy

import (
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
}

// desktopActiveUID reports which account uid is currently logged into the
// WorkBuddy desktop client for the given site. Only non-secret login-state
// metadata is read (active flag, identity.userId, account.uid); desktop OAuth
// tokens are encrypted by the client and intentionally never touched.
//
// The desktop client owns the refresh rotation for its active login. The
// plugin must not rotate or check in that same uid, otherwise the two holders
// compete for the same upstream session.
func desktopActiveUID(siteID string) string {
	home := strings.TrimSpace(os.Getenv(DesktopHomeEnv))
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return ""
		}
	}
	switch siteID {
	case "workbuddy":
		return desktopActiveUIDFromDir(filepath.Join(home, ".workbuddy", "auth"), "workbuddy-desktop.info")
	case "workbuddy-ai":
		return desktopActiveUIDFromDir(filepath.Join(home, ".workbuddy-ai", "auth"), "workbuddy-desktop-ai.info")
	default:
		return ""
	}
}

func desktopActiveUIDFromDir(dir, prefix string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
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
	if newestFound {
		if newest.Active && strings.TrimSpace(newest.Identity.UserID) != "" {
			return strings.TrimSpace(newest.Identity.UserID)
		}
		return ""
	}
	// Fallback for desktop builds that write only the info file without an
	// observation record, and have no logout marker.
	if _, err := os.Stat(filepath.Join(dir, prefix+".logged-out")); err == nil {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(dir, prefix))
	if err != nil {
		return ""
	}
	var info desktopInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return ""
	}
	return strings.TrimSpace(info.Account.UID)
}

// desktopOwnsCredential reports whether the desktop client currently holds
// the active login for this credential's site and account uid.
func (s *Service) desktopOwnsCredential(stored credential, chosen site) bool {
	if strings.TrimSpace(stored.UID) == "" {
		return false
	}
	active := desktopActiveUID(chosen.id)
	return active != "" && active == stored.UID
}

// desktopRefreshAfter returns a delay that keeps the host from re-requesting
// a refresh for a desktop-owned credential in the short term.
func desktopRefreshAfter() time.Time {
	return time.Now().Add(24 * time.Hour)
}
