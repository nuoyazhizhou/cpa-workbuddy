package workbuddy

import (
	"context"
	"strings"
)

// paidVariantFor returns the paid twin model ID for a free WorkBuddy model.
// Models that already carry the -paid suffix (or empty IDs) never fall back
// further. Site prefixes on client-facing IDs are preserved (wb/x -> wb/x-paid).
func paidVariantFor(model string) string {
	trimmed := strings.TrimSpace(model)
	if trimmed == "" || strings.HasSuffix(strings.ToLower(trimmed), "-paid") {
		return ""
	}
	return trimmed + "-paid"
}

func (s *Service) cooldownModelMatches(model string, cooldowns []ModelCooldown) bool {
	pattern := strings.ToLower(strings.TrimSpace(model))
	if pattern == "" {
		return false
	}
	for _, cd := range cooldowns {
		p := strings.ToLower(strings.TrimSpace(cd.Model))
		if p == "" {
			continue
		}
		if p == pattern || canonicalModelID(p) == canonicalModelID(pattern) || strings.HasSuffix(p, "/"+canonicalModelID(pattern)) {
			return true
		}
	}
	return false
}

// cooldownsWithoutPaidBacking drops 6004 cooldown entries whose free model can
// be served through paid fallback when free_to_paid_fallback is enabled, so the
// model stays in the supplied list instead of being withdrawn (which would let
// CPA return 503 before the plugin can serve the paid twin).
func (s *Service) cooldownsWithoutPaidBacking(siteID, prefix string, models []CatalogModel, cooldowns []ModelCooldown) []ModelCooldown {
	if len(cooldowns) == 0 || len(models) == 0 {
		return cooldowns
	}
	patterns := parseExcludeModelPatterns(s.Config().ExcludeModels)
	out := make([]ModelCooldown, 0, len(cooldowns))
	for _, cd := range cooldowns {
		hasPaidTwin := false
		pattern := strings.ToLower(strings.TrimSpace(cd.Model))
		for _, m := range models {
			if !isModelExcluded(siteID, m.ID, prefix, []string{pattern}) {
				continue
			}
			twin := paidVariantFor(m.ID)
			for _, candidate := range models {
				if twin != "" && strings.EqualFold(strings.TrimSpace(candidate.ID), twin) && !isModelExcluded(siteID, candidate.ID, prefix, patterns) {
					hasPaidTwin = true
					break
				}
			}
			break
		}
		if !hasPaidTwin {
			out = append(out, cd)
		}
	}
	return out
}

// peerHasUncooledFree reports whether another enabled account on the same site
// is not currently known to be inside a 6004 cooldown for the given free model.
// It is consulted only after an actual 6004 refusal, so it never touches the hot
// path of healthy requests.
func (s *Service) peerHasUncooledFree(ctx context.Context, call func(string, []byte) ([]byte, error), callbackID, selfAuthID, siteID, model string) bool {
	entries, err := hostAuthList(call)
	if err != nil {
		// Conservative: without a peer list, fall back to paid on this account so
		// the request still succeeds rather than risking a blackout.
		return false
	}
	for _, e := range entries {
		if e.Disabled || strings.TrimSpace(e.AuthIndex) == "" {
			continue
		}
		rec, rErr := s.resolveAuthRecord(ctx, callbackID, call, e.AuthIndex, nil)
		if rErr != nil || rec.Site.id != siteID || rec.Auth.ID == selfAuthID {
			continue
		}
		cds := s.modelCooldownsFor(rec.AuthIndex, rec.Auth.ID)
		if !s.cooldownModelMatches(model, cds) {
			return true
		}
	}
	return false
}

// shouldFallBackToPaid decides whether a 6004 refusal on free model reqModel
// should switch this execution over to its -paid twin immediately (true) or be
// returned to CPA so it fails over to another account's free capacity first
// (false). When fallback is on, the internal cooldown is recorded first.
func (s *Service) shouldFallBackToPaid(ctx context.Context, call func(string, []byte) ([]byte, error), req executorRequest, detail *Error) (string, bool) {
	if !s.Config().FreeToPaidFallback || detail == nil || detail.UpstreamCode != "6004" || detail.HTTPStatus != 429 {
		return "", false
	}
	paid := paidVariantFor(req.Model)
	if paid == "" {
		return "", false
	}
	sitePrefix := ""
	patterns := parseExcludeModelPatterns(s.Config().ExcludeModels)
	siteID := ""
	if stored, _, _, sErr := credentialFromJSON(req.StorageJSON); sErr == nil {
		if chosen, cErr := credentialSite(stored); cErr == nil {
			siteID = chosen.id
			sitePrefix = chosen.modelPrefix
		}
	}
	// Honor exclude_models for the paid twin too: if the operator explicitly
	// excluded *-paid they do not want paid requests sent.
	if isModelExcluded(siteID, paid, sitePrefix, patterns) {
		return "", false
	}
	s.recordModelCooldown(req.AuthID, req.Model, detail)
	if s.peerHasUncooledFree(ctx, call, req.HostCallbackID, req.AuthID, siteID, req.Model) {
		// Other accounts still have uncooled free capacity: propagate the 429 so
		// CPA fails over to free models elsewhere instead of spending credits.
		return "", false
	}
	return paid, true
}
