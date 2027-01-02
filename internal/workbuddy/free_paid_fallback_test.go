package workbuddy

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestPaidVariantFor(t *testing.T) {
	cases := map[string]string{
		"deepseek-v4.1-flash":      "deepseek-v4.1-flash-paid",
		"wb/glm-5.3-flash":         "wb/glm-5.3-flash-paid",
		"deepseek-v4.1-flash-paid": "",
		"":                         "",
	}
	for in, want := range cases {
		if got := paidVariantFor(in); got != want {
			t.Fatalf("paidVariantFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCooldownsWithoutPaidBackingKeepsOnlyUnsupportedFallbacks(t *testing.T) {
	s := New()
	defer s.Close()
	s.cfg.FreeToPaidFallback = true
	s.cfg.ExcludeModels = ""
	models := []CatalogModel{
		{ID: "deepseek-v4.1-flash"},
		{ID: "deepseek-v4.1-flash-paid"},
		{ID: "kimi-k3.2-flash"},
	}
	cds := []ModelCooldown{
		{Model: "deepseek-v4.1-flash", Reason: "6004", ResetAt: time.Now().Add(time.Hour)},
		{Model: "kimi-k3.2-flash", Reason: "6004", ResetAt: time.Now().Add(time.Hour)},
	}
	kept := s.cooldownsWithoutPaidBacking("workbuddy", "", models, cds)
	if len(kept) != 1 || kept[0].Model != "kimi-k3.2-flash" {
		t.Fatalf("expected only unbacked cooldown to remain, got %+v", kept)
	}

	// When operator excludes *-paid the fallback twin is not allowed, so the
	// free model cooldown stays in effect.
	s.cfg.ExcludeModels = "*-paid"
	kept = s.cooldownsWithoutPaidBacking("workbuddy", "", models, cds)
	if len(kept) != 2 {
		t.Fatalf("with *-paid excluded both cooldowns must apply, got %+v", kept)
	}
}

func TestShouldFallBackToPaidWaitsUntilPoolFreeExhausted(t *testing.T) {
	s := New()
	defer s.Close()
	s.cfg.FreeToPaidFallback = true
	s.cfg.ExcludeModels = ""

	mkCred := func(uid, token string) []byte {
		raw, err := json.Marshal(credential{
			Provider:       provider,
			Type:           provider,
			CredentialType: "browser",
			Version:        1,
			Site:           "workbuddy",
			UID:            uid,
			AccessToken:    token,
			RefreshToken:   "rt-" + token,
			ExpiresAt:      time.Now().Add(2 * time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	selfRaw := mkCred("u-self", "tok-self")
	peerRaw := mkCred("u-peer", "tok-peer")

	call := func(method string, body []byte) ([]byte, error) {
		switch method {
		case "host.auth.list":
			return []byte(`{"ok":true,"result":{"files":[{"auth_index":"idx-self","name":"self.json","provider":"workbuddy","type":"workbuddy"},{"auth_index":"idx-peer","name":"peer.json","provider":"workbuddy","type":"workbuddy"}]}}`), nil
		case "host.auth.get":
			var q struct {
				AuthIndex string `json:"auth_index"`
			}
			_ = json.Unmarshal(body, &q)
			raw := selfRaw
			if q.AuthIndex == "idx-peer" {
				raw = peerRaw
			}
			return json.Marshal(map[string]any{
				"ok": true,
				"result": map[string]any{
					"auth_index": q.AuthIndex,
					"name":       "cred.json",
					"json":       json.RawMessage(raw),
				},
			})
		default:
			return nil, nil
		}
	}

	selfRec, sErr := hostAuthGet(call, "idx-self")
	if sErr != nil {
		t.Fatalf("load self: %v", sErr)
	}
	req := executorRequest{AuthID: selfRec.Auth.ID, Model: "deepseek-v4.1-flash", StorageJSON: selfRaw}
	refusal := &Error{Code: "transient_rate_limit", UpstreamCode: "6004", HTTPStatus: 429, modelResetAt: time.Now().Add(time.Hour)}

	// 1. Peer still has uncooled free model -> do not pay yet; propagate 429.
	if paid, ok := s.shouldFallBackToPaid(context.Background(), call, req, refusal); ok {
		t.Fatalf("must not fall back to paid while peer free is uncooled, got %q", paid)
	}

	// 2. Peer is now also cooled on free model -> pool free exhausted, fall back.
	// Also record under peer authIndex / auth.ID candidates used by modelCooldownsFor.
	recPeer, err := hostAuthGet(call, "idx-peer")
	if err != nil {
		t.Fatalf("load peer: %v", err)
	}
	s.recordModelCooldown(recPeer.Auth.ID, "deepseek-v4.1-flash", &Error{Code: "transient_rate_limit", UpstreamCode: "6004", HTTPStatus: 429, modelResetAt: time.Now().Add(time.Hour)})

	paid, ok := s.shouldFallBackToPaid(context.Background(), call, req, refusal)
	if !ok || paid != "deepseek-v4.1-flash-paid" {
		t.Fatalf("expected paid fallback when all pool free cooled, got paid=%q ok=%v", paid, ok)
	}

	// 3. Respect exclude_models=*-paid: refuse to pay when operator excluded it.
	s.cfg.ExcludeModels = "*-paid"
	if paid, ok := s.shouldFallBackToPaid(context.Background(), call, req, refusal); ok {
		t.Fatalf("must honor exclude_models *-paid, got %q", paid)
	}
}
