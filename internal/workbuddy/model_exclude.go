package workbuddy

import (
	"path"
	"strings"
)

// parseExcludeModelPatterns splits the comma-separated exclude_models setting
// into normalized lowercase patterns. Empty entries are ignored.
func parseExcludeModelPatterns(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		pattern := strings.ToLower(strings.TrimSpace(field))
		if pattern != "" {
			out = append(out, pattern)
		}
	}
	return out
}

// matchesExcludeModelPattern reports whether a lowercase model identifier
// matches one of the lowercase patterns (exact or * wildcard).
func matchesExcludeModelPattern(lower string, patterns []string) bool {
	for _, pattern := range patterns {
		if pattern == lower {
			return true
		}
		if strings.ContainsAny(pattern, "*?[") {
			if ok, err := path.Match(pattern, lower); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// isModelExcluded checks all exposed forms of a model ID so that a filter
// works whether the user writes the raw catalog ID, the canonical ID, or the
// prefixed ID that appears in /v1/models.
func isModelExcluded(siteID, rawID, prefix string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	lowerRaw := strings.ToLower(strings.TrimSpace(rawID))
	candidates := []string{lowerRaw, canonicalModelID(lowerRaw), strings.ToLower(prefix) + lowerRaw}
	if chosen, ok := selectSite(siteID); ok && chosen.modelPrefix != "" {
		candidates = append(candidates, strings.ToLower(chosen.modelPrefix)+lowerRaw)
	}
	for _, candidate := range candidates {
		if candidate != "" && matchesExcludeModelPattern(candidate, patterns) {
			return true
		}
	}
	return false
}

// filterExcludedCatalogModels removes configured models from a catalog list.
func filterExcludedCatalogModels(siteID, prefix string, models []CatalogModel, patterns []string) []CatalogModel {
	if len(patterns) == 0 || len(models) == 0 {
		return models
	}
	out := make([]CatalogModel, 0, len(models))
	for _, model := range models {
		if !isModelExcluded(siteID, model.ID, prefix, patterns) {
			out = append(out, model)
		}
	}
	return out
}

// filterCooldownSuppliedModels removes models the account currently refuses
// with a 6004 usage-frequency cooldown so the host unregisters them from this
// credential's supply list until the usage window reopens. Cooldown entries
// carry the model exactly as requested at chat time, so raw, canonical, and
// prefixed spellings are all matched.
func filterCooldownSuppliedModels(siteID, prefix string, models []CatalogModel, cooldowns []ModelCooldown) []CatalogModel {
	if len(models) == 0 || len(cooldowns) == 0 {
		return models
	}
	out := make([]CatalogModel, 0, len(models))
	for _, model := range models {
		cooled := false
		for _, cooldown := range cooldowns {
			pattern := strings.ToLower(strings.TrimSpace(cooldown.Model))
			if pattern != "" && isModelExcluded(siteID, model.ID, prefix, []string{pattern}) {
				cooled = true
				break
			}
		}
		if !cooled {
			out = append(out, model)
		}
	}
	return out
}

// filterExcludedCatalog applies the active exclude_models setting to a
// catalog list using the site's configured prefix.
func (s *Service) filterExcludedCatalog(siteID string, models []CatalogModel) []CatalogModel {
	patterns := parseExcludeModelPatterns(s.Config().ExcludeModels)
	prefix := ""
	if s.modelPrefixEnabled(siteID) {
		if chosen, ok := selectSite(siteID); ok {
			prefix = chosen.modelPrefix
		}
	}
	return filterExcludedCatalogModels(siteID, prefix, models, patterns)
}

// filterExcludedModelInfos removes configured models from an exposed ModelInfo
// list (already prefixed/aggregated).
func (s *Service) filterExcludedModelInfos(siteID string, models []ModelInfo) []ModelInfo {
	cfg := s.Config()
	patterns := parseExcludeModelPatterns(cfg.ExcludeModels)
	if len(patterns) == 0 {
		return models
	}
	out := make([]ModelInfo, 0, len(models))
	for _, model := range models {
		prefix := ""
		if s.modelPrefixEnabled(siteID) {
			if chosen, ok := selectSite(siteID); ok {
				prefix = chosen.modelPrefix
			}
		}
		if !isModelExcluded(siteID, model.Name, prefix, patterns) {
			out = append(out, model)
		}
	}
	return out
}
