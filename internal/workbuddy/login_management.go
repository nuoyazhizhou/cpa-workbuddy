package workbuddy

import (
	"context"
	"strings"
	"time"
)

// LoginStartView is the non-secret response of POST /login/start.
type LoginStartView struct {
	FlowID    string `json:"flow_id"`
	Site      string `json:"site"`
	AuthURL   string `json:"auth_url"`
	ExpiresAt string `json:"expires_at"`
	Status    string `json:"status"`
}

// LoginAccountView describes the account saved by a completed login poll.
type LoginAccountView struct {
	ID          string `json:"id"`
	Site        string `json:"site"`
	UID         string `json:"uid"`
	DisplayName string `json:"display_name,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	FileName    string `json:"file_name,omitempty"`
	Updated     bool   `json:"updated"`
	Provenance  string `json:"provenance"`
}

// LoginPollView is the non-secret response of POST /login/poll.
type LoginPollView struct {
	Status  string            `json:"status"`
	Message string            `json:"message,omitempty"`
	FlowID  string            `json:"flow_id"`
	Account *LoginAccountView `json:"account,omitempty"`
}

// StartManagedLogin starts the existing browser login flow for one site and
// returns a flow id plus the authorization URL for the user to open.
func (s *Service) StartManagedLogin(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), siteID string) (LoginStartView, error) {
	chosen, ok := selectSite(siteID)
	if !ok {
		return LoginStartView{}, failure("invalid_site", "provider must be workbuddy or workbuddy-ai", 400)
	}
	req := loginRequest{
		Provider:       chosen.id,
		Metadata:       map[string]any{"site": chosen.id},
		HostCallbackID: callbackID,
	}
	out, err := s.start(ctx, req, call)
	if err != nil {
		return LoginStartView{}, publicUpstreamError(err)
	}
	started := out.(StartResponse)
	s.mu.Lock()
	if s.loginSites == nil {
		s.loginSites = make(map[string]string)
	}
	s.loginSites[started.State] = chosen.id
	s.mu.Unlock()
	return LoginStartView{
		FlowID:    started.State,
		Site:      chosen.id,
		AuthURL:   started.URL,
		ExpiresAt: started.ExpiresAt.UTC().Format(time.RFC3339Nano),
		Status:    "pending",
	}, nil
}

// PollManagedLogin advances one browser login flow and persists the credential
// when the upstream grants tokens.
func (s *Service) PollManagedLogin(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), flowID string) (LoginPollView, error) {
	flowID = strings.TrimSpace(flowID)
	if flowID == "" {
		return LoginPollView{}, failure("invalid_request", "flow_id is required", 400)
	}
	s.mu.Lock()
	siteID := s.loginSites[flowID]
	s.mu.Unlock()
	if siteID == "" {
		return LoginPollView{}, failure("login_flow_not_found", "login flow is unknown or already completed", 404)
	}
	req := loginRequest{
		Provider:       siteID,
		State:          flowID,
		Metadata:       map[string]any{"site": siteID},
		HostCallbackID: callbackID,
	}
	out, err := s.poll(ctx, req, call)
	if err != nil {
		return LoginPollView{}, publicUpstreamError(err)
	}
	result := out.(PollResponse)
	view := LoginPollView{Status: result.Status, Message: result.Message, FlowID: flowID}
	switch result.Status {
	case "success":
		view.Status = "completed"
		if result.Auth.ID != "" {
			fileName, updated, saveErr := s.saveImportedAuth(ctx, callbackID, call, result.Auth)
			if saveErr != nil {
				return LoginPollView{}, saveErr
			}
			account := &LoginAccountView{
				ID:          result.Auth.ID,
				Site:        siteID,
				DisplayName: result.Auth.Label,
				FileName:    fileName,
				Updated:     updated,
				Provenance:  "login",
			}
			stored, _, _, err := credentialFromJSON(result.Auth.StorageJSON)
			if err == nil {
				account.UID = stored.UID
				account.ExpiresAt = stored.ExpiresAt.UTC().Format(time.RFC3339Nano)
				account.Provenance = stored.Provenance
			}
			view.Account = account
		}
		s.mu.Lock()
		delete(s.loginSites, flowID)
		s.mu.Unlock()
	case "error":
		s.mu.Lock()
		delete(s.loginSites, flowID)
		s.mu.Unlock()
		view.Status = "expired"
	}
	return view, nil
}

// CancelManagedLogin cancels an in-flight browser login flow.
func (s *Service) CancelManagedLogin(flowID string) (LoginPollView, error) {
	flowID = strings.TrimSpace(flowID)
	if flowID == "" {
		return LoginPollView{}, failure("invalid_request", "flow_id is required", 400)
	}
	s.mu.Lock()
	sess := s.sessions[flowID]
	delete(s.loginSites, flowID)
	s.mu.Unlock()
	if sess == nil {
		return LoginPollView{}, failure("login_flow_not_found", "login flow is unknown or already completed", 404)
	}
	s.discard(flowID, sess)
	return LoginPollView{Status: "cancelled", FlowID: flowID}, nil
}
