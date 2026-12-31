package workbuddy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// sharedTokenClaims is the subset of WorkBuddy JWT claims needed to compare
// token freshness across local holders. Signatures are not verified here: the
// tokens come from the CPA host credential store, and this metadata only
// decides whether a newer session exists.
type sharedTokenClaims struct {
	Sub string `json:"sub"`
	SID string `json:"sid"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

func decodeSharedTokenClaims(raw string) (sharedTokenClaims, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	if len(parts) != 3 || parts[1] == "" {
		return sharedTokenClaims{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return sharedTokenClaims{}, false
	}
	var claims sharedTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Sub == "" || claims.Iat <= 0 {
		return sharedTokenClaims{}, false
	}
	return claims, true
}

func sharedClaimsNewer(candidate, current sharedTokenClaims) bool {
	if candidate.Iat != current.Iat {
		return candidate.Iat > current.Iat
	}
	return candidate.Exp > current.Exp
}

type freetierWorkBuddyCredential struct {
	Type         string `json:"type"`
	Vendor       string `json:"vendor"`
	Realm        string `json:"realm"`
	Disabled     bool   `json:"disabled"`
	RefreshToken string `json:"refresh_token"`
	UID          string `json:"uid"`
	Account      struct {
		UID string `json:"uid"`
	} `json:"account"`
	Auth struct {
		RefreshToken string `json:"refreshToken"`
		Realm        string `json:"realm"`
	} `json:"auth"`
}

func (d freetierWorkBuddyCredential) siteID() string {
	switch strings.ToLower(strings.TrimSpace(d.Vendor)) {
	case "workbuddycn":
		return "workbuddy"
	case "workbuddyglobal":
		return "workbuddy-ai"
	}
	realm := strings.ToLower(strings.TrimSpace(d.Realm))
	if realm == "" {
		realm = strings.ToLower(strings.TrimSpace(d.Auth.Realm))
	}
	switch realm {
	case "cn":
		return "workbuddy"
	case "global":
		return "workbuddy-ai"
	default:
		return ""
	}
}

// newerSharedRefreshToken returns the newest refresh token from another local
// holder of the same WorkBuddy account when it was issued strictly later than
// current. Only plaintext freetier WorkBuddy records exposed by the CPA host
// are read; other holders' credentials are never modified.
//
// WorkBuddy keeps old refresh tokens usable inside one login session, so
// adopting a newer token is only needed after the stored token is rejected
// (for example when a new login created a newer session and made the old one
// stale). Enterprise credentials are skipped because cross-holder records do
// not carry the same enterprise scope boundary.
func newerSharedRefreshToken(call func(string, []byte) ([]byte, error), stored credential, chosen site, current string) (string, bool) {
	if call == nil || strings.TrimSpace(stored.EnterpriseID) != "" || strings.TrimSpace(stored.UID) == "" {
		return "", false
	}
	currentClaims, ok := decodeSharedTokenClaims(current)
	if !ok {
		return "", false
	}
	entries, err := hostAuthListAll(call)
	if err != nil {
		return "", false
	}
	bestToken := ""
	bestClaims := sharedTokenClaims{}
	for _, entry := range entries {
		if entry.Disabled || strings.TrimSpace(entry.AuthIndex) == "" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(entry.Name))
		if entry.Provider != "freetier" && entry.Type != "freetier" &&
			!strings.HasPrefix(name, "workbuddycn-") && !strings.HasPrefix(name, "workbuddyglobal-") {
			continue
		}
		raw, err := hostAuthGetRawJSON(call, entry.AuthIndex)
		if err != nil {
			continue
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		var doc freetierWorkBuddyCredential
		if err := json.Unmarshal(raw, &doc); err != nil || doc.Disabled {
			continue
		}
		if doc.Type != "" && doc.Type != "freetier" {
			continue
		}
		if doc.siteID() != chosen.id {
			continue
		}
		if doc.Account.UID != "" && doc.Account.UID != stored.UID {
			continue
		}
		if doc.UID != "" && doc.UID != stored.UID && !strings.HasSuffix(doc.UID, stored.UID) {
			continue
		}
		refresh := strings.TrimSpace(doc.Auth.RefreshToken)
		if refresh == "" {
			refresh = strings.TrimSpace(doc.RefreshToken)
		}
		if refresh == "" || refresh == current {
			continue
		}
		claims, ok := decodeSharedTokenClaims(refresh)
		if !ok || claims.Sub != stored.UID || !sharedClaimsNewer(claims, currentClaims) {
			continue
		}
		if bestToken != "" && !sharedClaimsNewer(claims, bestClaims) {
			continue
		}
		bestToken, bestClaims = refresh, claims
	}
	return bestToken, bestToken != ""
}
