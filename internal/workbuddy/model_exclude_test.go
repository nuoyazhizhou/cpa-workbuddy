package workbuddy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"cpa-workbuddy/internal/workbuddy"
)

func TestExcludeModelsFiltersSuppliedList(t *testing.T) {
	t.Setenv(workbuddy.ConfigPathEnv, filepath.Join(t.TempDir(), "config.json"))
	s := workbuddy.New()
	defer s.Close()

	cnAuth := parsedIdentity(t, "workbuddy", "")
	h := newFakeHostHarness(t, []workbuddy.AuthData{cnAuth})
	const catalog = `{"agents":[{"name":"cli","models":["glm-5.4","gpt-5","deepseek-v4.1-flash","auto"]}],"models":[{"id":"glm-5.4","name":"GLM"},{"id":"gpt-5","name":"GPT"},{"id":"deepseek-v4.1-flash","name":"DS"}]}`
	h.handler = func(method, reqURL string, body []byte) (int, []byte) {
		if strings.HasSuffix(reqURL, "/v3/config") {
			return 200, []byte(`{"code":0,"data":` + catalog + `}`)
		}
		return 404, []byte(`{"error":"not found"}`)
	}

	discover := func() []string {
		t.Helper()
		reqRaw, _ := json.Marshal(map[string]any{
			"AuthID": cnAuth.ID, "AuthProvider": cnAuth.Provider, "StorageJSON": cnAuth.StorageJSON,
			"Metadata": cnAuth.Metadata, "host_callback_id": "model-cb",
		})
		out, err := s.Handle(context.Background(), "model.for_auth", reqRaw, h.call)
		if err != nil {
			t.Fatalf("model.for_auth: %v", err)
		}
		var ids []string
		for _, m := range out.(workbuddy.ModelResponse).Models {
			ids = append(ids, m.ID)
		}
		return ids
	}
	panel := func() []string {
		t.Helper()
		res, err := s.HandleManagement(context.Background(), "cb-models", h.call, http.MethodGet,
			"/v0/management/plugins/cpa-workbuddy/models", url.Values{"auth_index": {"workbuddy-a"}}, nil, "0.2.4")
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("panel models: status=%d err=%v", res.StatusCode, err)
		}
		var parsed workbuddy.AccountModelsResponse
		if err := json.Unmarshal(res.Body, &parsed); err != nil {
			t.Fatal(err)
		}
		ids := make([]string, 0, len(parsed.Models))
		for _, m := range parsed.Models {
			ids = append(ids, m.ID)
		}
		return ids
	}

	if ids := discover(); !slices.Contains(ids, "wb/glm-5.4") || !slices.Contains(ids, "wb/gpt-5") || !slices.Contains(ids, "wb/deepseek-v4.1-flash") {
		t.Fatalf("default discovery missing models: %v", ids)
	}

	// Exclude by prefixed ID and wildcard, applied immediately to discovery and panel.
	res, err := s.HandleManagement(context.Background(), "cb-set", h.call, http.MethodPut,
		"/v0/management/plugins/cpa-workbuddy/settings", url.Values{},
		[]byte(`{"exclude_models":"wb/glm-5.4,*-flash"}`), "0.2.4")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("PUT settings: status=%d err=%v", res.StatusCode, err)
	}
	for _, ids := range [][]string{discover(), panel()} {
		if slices.Contains(ids, "wb/glm-5.4") || slices.Contains(ids, "glm-5.4") ||
			slices.Contains(ids, "wb/deepseek-v4.1-flash") || slices.Contains(ids, "deepseek-v4.1-flash") {
			t.Fatalf("excluded models still supplied: %v", ids)
		}
		if !slices.Contains(ids, "wb/gpt-5") && !slices.Contains(ids, "gpt-5") {
			t.Fatalf("non-excluded model disappeared: %v", ids)
		}
	}

	// Exclude by raw catalog ID also matches a prefixed exposed ID.
	res, err = s.HandleManagement(context.Background(), "cb-set2", h.call, http.MethodPut,
		"/v0/management/plugins/cpa-workbuddy/settings", url.Values{},
		[]byte(`{"exclude_models":"gpt-5"}`), "0.2.4")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("PUT settings: status=%d err=%v", res.StatusCode, err)
	}
	if ids := discover(); slices.Contains(ids, "wb/gpt-5") {
		t.Fatalf("raw ID exclusion failed: %v", ids)
	}

	// Clearing the filter restores all models.
	res, err = s.HandleManagement(context.Background(), "cb-set3", h.call, http.MethodPut,
		"/v0/management/plugins/cpa-workbuddy/settings", url.Values{},
		[]byte(`{"exclude_models":""}`), "0.2.4")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("PUT settings: status=%d err=%v", res.StatusCode, err)
	}
	if ids := discover(); !slices.Contains(ids, "wb/gpt-5") || !slices.Contains(ids, "wb/glm-5.4") {
		t.Fatalf("clearing exclusion did not restore models: %v", ids)
	}
}
