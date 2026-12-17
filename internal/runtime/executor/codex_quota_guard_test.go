package executor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	auth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	core "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	translator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestCodexDuplexQuotaGuardBlocksNextCreateOnWire(t *testing.T) {
	var frames atomic.Int32
	done := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(8 * time.Second))
		if _, _, err = conn.ReadMessage(); err != nil {
			t.Error(err)
			return
		}
		frames.Add(1)
		conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.created","response":{"id":"first","output":[]}}`))
		conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"first","output":[]}}`))
		if _, _, err = conn.ReadMessage(); err == nil {
			frames.Add(1)
		}
	}))
	defer upstream.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	input := make(chan core.WebsocketInput, 1)
	ctx = core.WithWebsocketInput(core.WithDownstreamWebsocket(ctx), input)
	blocked := errors.New("quota policy blocked next turn")
	ctx = core.WithQuotaDispatchGuard(ctx, func(context.Context) error { return blocked })
	cfg := &config.Config{}
	cfg.Codex.ResponseSteering = true
	cfg.CodexResponseSteering = true
	e := NewCodexWebsocketsExecutor(cfg)
	e.store = &codexWebsocketSessionStore{sessions: make(map[string]*codexWebsocketSession)}
	defer e.CloseExecutionSession(t.Name())
	a := &auth.Auth{ID: "quota-test", Provider: "codex", Status: auth.StatusActive, Attributes: map[string]string{"api_key": "test", "base_url": upstream.URL, "websockets": "true"}}
	req := core.Request{Model: "test-model", Payload: []byte(`{"model":"test-model","input":[]}`)}
	opts := core.Options{SourceFormat: translator.FromString("codex"), Metadata: map[string]any{core.ExecutionSessionMetadataKey: t.Name()}}
	result, err := e.ExecuteStream(ctx, a, req, opts)
	if err != nil {
		t.Fatal(err)
	}
	sent, seen := false, false
	for chunk := range result.Chunks {
		if chunk.Err != nil {
			if errors.Is(chunk.Err, blocked) {
				seen = true
			}
			continue
		}
		if !sent && strings.Contains(string(chunk.Payload), "response.completed") {
			sent = true
			input <- core.WebsocketInput{Payload: []byte(`{"type":"response.create","model":"test-model","previous_response_id":"first","input":[]}`)}
		}
	}
	if !seen || !sent || frames.Load() != 1 {
		t.Fatalf("blocked=%v sent=%v upstream frames=%d", seen, sent, frames.Load())
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("upstream socket not closed")
	}
}
