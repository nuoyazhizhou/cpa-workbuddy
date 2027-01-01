package workbuddy

import (
	"net/http"
	"testing"
	"time"
)

func TestFilterCooldownSuppliedModels(t *testing.T) {
	models := []CatalogModel{
		{ID: "deepseek-v4.1-flash"},
		{ID: "glm-5.3-flash"},
		{ID: "kimi-k3.2-flash"},
		{ID: "hy4.1-flash"},
	}
	cooldowns := []ModelCooldown{
		{Model: "deepseek-v4.1-flash", Reason: "6004", ResetAt: time.Now().Add(time.Hour)},
		{Model: "wb/kimi-k3.2-flash", Reason: "6004", ResetAt: time.Now().Add(time.Hour)},
	}

	kept := filterCooldownSuppliedModels("workbuddy", "", models, cooldowns)
	ids := map[string]bool{}
	for _, m := range kept {
		ids[m.ID] = true
	}
	if ids["deepseek-v4.1-flash"] || ids["kimi-k3.2-flash"] {
		t.Fatalf("cooled models were not removed from the supply list: %v", ids)
	}
	if !ids["glm-5.3-flash"] || !ids["hy4.1-flash"] {
		t.Fatalf("healthy models disappeared: %v", ids)
	}

	// With prefixes enabled the cooldown carries the prefixed request ID too.
	prefixed := filterCooldownSuppliedModels("workbuddy", "wb/", models, cooldowns)
	for _, m := range prefixed {
		if m.ID == "deepseek-v4.1-flash" {
			t.Fatalf("prefixed cooldown did not match raw model ID: %+v", prefixed)
		}
	}
}

func TestRecordModelCooldownIgnoresCredentialScopedErrors(t *testing.T) {
	s := New()
	defer s.Close()
	if cooldowns := s.modelCooldownsFor("auth-a"); len(cooldowns) != 0 {
		t.Fatalf("unexpected initial cooldowns: %+v", cooldowns)
	}
	// A credential-wide 429 must not be recorded as a model cooldown.
	s.recordModelCooldown("auth-a", "deepseek-v4.1-flash", &Error{
		Code: "transient_rate_limit", HTTPStatus: http.StatusTooManyRequests,
		CredentialScoped: true, modelResetAt: time.Now().Add(time.Hour),
	})
	if cooldowns := s.modelCooldownsFor("auth-a"); len(cooldowns) != 0 {
		t.Fatalf("credential-scoped error was recorded as model cooldown: %+v", cooldowns)
	}
	// A genuine 6004 hint is recorded for exactly that model.
	s.recordModelCooldown("auth-a", "deepseek-v4.1-flash", &Error{
		Code: "transient_rate_limit", HTTPStatus: http.StatusTooManyRequests,
		UpstreamCode: "6004", modelResetAt: time.Now().Add(time.Hour),
	})
	cooldowns := s.modelCooldownsFor("auth-a")
	if len(cooldowns) != 1 || cooldowns[0].Model != "deepseek-v4.1-flash" || cooldowns[0].Reason != "6004" {
		t.Fatalf("expected one model cooldown, got %+v", cooldowns)
	}
}
