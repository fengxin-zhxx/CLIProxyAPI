package openai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type quotaWebsocketTestExecutor struct {
	websocketPinnedFailoverExecutor
}

func (*quotaWebsocketTestExecutor) Identifier() string { return "codex" }

type websocketQuotaTestPolicy struct {
	mu      sync.Mutex
	sentA   bool
	blocked bool
}

func (p *websocketQuotaTestPolicy) PickAuth(_ context.Context, r pluginapi.SchedulerPickRequest) (pluginapi.SchedulerPickResponse, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range r.Candidates {
		if a.ID == "auth-a" && p.blocked {
			continue
		}
		return pluginapi.SchedulerPickResponse{Handled: true, AuthID: a.ID}, true, nil
	}
	return pluginapi.SchedulerPickResponse{Handled: true, Reject: true, RejectCode: "quota_policy_replay", RejectReason: "pinned_account_requires_replay"}, true, nil
}

func (p *websocketQuotaTestPolicy) AuthorizeCodex(_ context.Context, r pluginapi.SchedulerPickRequest) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Candidates[0].ID == "auth-a" {
		if p.sentA {
			p.blocked = true
			return &coreauth.Error{Code: "quota_policy_replay", Message: "pinned_account_requires_replay", HTTPStatus: 503}
		}
		p.sentA = true
	}
	return nil
}

func (p *websocketQuotaTestPolicy) ObserveCodexQuota(context.Context, pluginapi.UsageRecord) error {
	return nil
}

func TestQuotaGuardWebsocketReplayBeforeSendingExhaustedCredential(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name            string
		status          int
		backupWebsocket bool
	}{
		{name: "unauthorized to websocket", status: http.StatusUnauthorized, backupWebsocket: true},
		{name: "unauthorized to http", status: http.StatusUnauthorized, backupWebsocket: false},
		{name: "rate limit to websocket", status: http.StatusTooManyRequests, backupWebsocket: true},
		{name: "rate limit to http", status: http.StatusTooManyRequests, backupWebsocket: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			modelName := fmt.Sprintf("credential-failure-%d-%t-model", tc.status, tc.backupWebsocket)
			selector := &orderedWebsocketSelector{order: []string{"auth-a", "auth-b"}}
			executor := &quotaWebsocketTestExecutor{websocketPinnedFailoverExecutor: websocketPinnedFailoverExecutor{failStatus: tc.status}}
			manager := coreauth.NewManager(nil, selector, nil)
			manager.RegisterExecutor(executor)
			manager.SetConfig(&internalconfig.Config{RequireCodexQuotaPolicy: true})
			manager.SetPluginScheduler(&websocketQuotaTestPolicy{})

			authA := &coreauth.Auth{
				ID:         "auth-a",
				Provider:   executor.Identifier(),
				Status:     coreauth.StatusActive,
				Attributes: map[string]string{"websockets": "true"},
			}
			if _, err := manager.Register(context.Background(), authA); err != nil {
				t.Fatalf("Register auth A: %v", err)
			}
			authB := &coreauth.Auth{
				ID:         "auth-b",
				Provider:   executor.Identifier(),
				Status:     coreauth.StatusActive,
				Attributes: map[string]string{"websockets": strconv.FormatBool(tc.backupWebsocket)},
			}
			if _, err := manager.Register(context.Background(), authB); err != nil {
				t.Fatalf("Register auth B: %v", err)
			}

			registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, []*registry.ModelInfo{{ID: modelName}})
			registry.GetGlobalRegistry().RegisterClient(authB.ID, authB.Provider, []*registry.ModelInfo{{ID: modelName}})
			t.Cleanup(func() {
				registry.GetGlobalRegistry().UnregisterClient(authA.ID)
				registry.GetGlobalRegistry().UnregisterClient(authB.ID)
			})

			base := handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager)
			h := NewOpenAIResponsesAPIHandler(base)
			router := gin.New()
			router.GET("/v1/responses/ws", h.ResponsesWebsocket)

			server := httptest.NewServer(router)
			defer server.Close()

			wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses/ws"
			conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
			if err != nil {
				t.Fatalf("dial websocket: %v", err)
			}
			defer func() { _ = conn.Close() }()

			firstRequest := fmt.Sprintf(`{"type":"response.create","model":%q,"input":[{"type":"message","id":"msg-1"}]}`, modelName)
			if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(firstRequest)); errWrite != nil {
				t.Fatalf("write first websocket message: %v", errWrite)
			}
			if _, payload, errRead := conn.ReadMessage(); errRead != nil || ojson.GetBytesNoCopy(payload, "type").String() != wsEventTypeCompleted {
				t.Fatalf("first websocket response = %s, err=%v", payload, errRead)
			}

			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			secondRequest := `{"type":"response.create","previous_response_id":"resp-auth-a-1","input":[{"type":"message","id":"msg-2"}]}`
			if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(secondRequest)); errWrite != nil {
				t.Fatalf("write second websocket message: %v", errWrite)
			}
			_, _, errReadClose := conn.ReadMessage()
			var replayClose *websocket.CloseError
			if !errors.As(errReadClose, &replayClose) || replayClose.Code != websocket.CloseServiceRestart || replayClose.Text != wsHTTPReplayRequiredCloseReason {
				t.Fatalf("credential failure response = %v, want replay close %d %q", errReadClose, websocket.CloseServiceRestart, wsHTTPReplayRequiredCloseReason)
			}
			if got := executor.AuthIDs(); len(got) != 1 || got[0] != "auth-a" {
				t.Fatalf("selected auth IDs before replay = %v, want [auth-a]", got)
			}

			replayConn, _, errDialReplay := websocket.DefaultDialer.Dial(wsURL, nil)
			if errDialReplay != nil {
				t.Fatalf("dial replay websocket: %v", errDialReplay)
			}
			defer func() { _ = replayConn.Close() }()
			_ = replayConn.SetReadDeadline(time.Now().Add(10 * time.Second))
			fullReplay := fmt.Sprintf(`{"type":"response.create","model":%q,"input":[{"type":"message","id":"msg-1"},{"type":"message","id":"out-auth-a-1"},{"type":"message","id":"msg-2"}]}`, modelName)
			if errWrite := replayConn.WriteMessage(websocket.TextMessage, []byte(fullReplay)); errWrite != nil {
				t.Fatalf("write full replay: %v", errWrite)
			}
			if _, replayPayload, errReadReplay := replayConn.ReadMessage(); errReadReplay != nil || ojson.GetBytesNoCopy(replayPayload, "type").String() != wsEventTypeCompleted {
				t.Fatalf("full replay response = %s, err=%v", replayPayload, errReadReplay)
			}
			if got := executor.AuthIDs(); len(got) != 2 || got[1] != "auth-b" {
				t.Fatalf("selected auth IDs after replay = %v, want [auth-a auth-b]", got)
			}
			authBPayloads := executor.Payloads("auth-b")
			if len(authBPayloads) != 1 {
				t.Fatalf("auth-b payloads = %d, want 1", len(authBPayloads))
			}
			authBPayload := authBPayloads[0]
			if ojson.GetBytesNoCopy(authBPayload, "previous_response_id").Exists() || len(ojson.GetBytesNoCopy(authBPayload, "input").Array()) != 3 {
				t.Fatalf("auth-b did not receive full replay: %s", authBPayload)
			}
		})
	}
}
