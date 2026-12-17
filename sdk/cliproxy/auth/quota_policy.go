package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	executor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// QuotaDispatchPolicy is separate from optional scheduler selection: an absent,
// fused or unhandled scheduler must never bypass a required spending policy.
type QuotaDispatchPolicy interface {
	AuthorizeCodex(context.Context, pluginapi.SchedulerPickRequest) error
	ObserveCodexQuota(context.Context, pluginapi.UsageRecord) error
}

func (m *Manager) quotaPolicy(a *Auth) (QuotaDispatchPolicy, bool) {
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if a == nil || !strings.EqualFold(a.Provider, "codex") || cfg == nil || !cfg.RequireCodexQuotaPolicy {
		return nil, false
	}
	m.mu.RLock()
	p, _ := m.pluginScheduler.(QuotaDispatchPolicy)
	m.mu.RUnlock()
	return p, true
}

func (m *Manager) checkQuotaDispatch(ctx context.Context, a *Auth, req executor.Request, opts executor.Options) error {
	policy, required := m.quotaPolicy(a)
	if !required {
		return nil
	}
	if policy == nil {
		return wrapRequestStopError(&Error{Code: "quota_policy_unavailable", Message: "required quota policy is unavailable", HTTPStatus: 503})
	}
	metadata := cloneSchedulerAnyMap(opts.Metadata)
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadata["quota_dispatch_guard"] = true
	// Checking one selected credential must not permit a fallback to another one.
	metadata["pinned_auth_id"] = a.ID
	model := req.Model
	if requested, ok := metadata["requested_model"].(string); ok && requested != "" {
		model = requested
	}
	err := policy.AuthorizeCodex(ctx, pluginapi.SchedulerPickRequest{
		Provider:   "codex",
		Providers:  []string{"codex"},
		Model:      model,
		Stream:     opts.Stream,
		Options:    pluginapi.SchedulerOptions{Metadata: metadata},
		Candidates: schedulerAuthCandidates([]*Auth{a}),
	})
	if err != nil {
		return wrapRequestStopError(err)
	}
	return nil
}

func (m *Manager) observeQuotaHeaders(ctx context.Context, a *Auth, req executor.Request, headers http.Header) {
	policy, required := m.quotaPolicy(a)
	if !required || policy == nil || len(headers) == 0 {
		return
	}
	// Deliver headers synchronously, before another dispatch observes stale quota.
	// The host fences subsequent dispatches if delivery fails.
	_ = policy.ObserveCodexQuota(ctx, pluginapi.UsageRecord{
		Provider:        "codex",
		AuthID:          a.ID,
		Model:           req.Model,
		Source:          "quota_dispatch_snapshot",
		RequestedAt:     time.Now(),
		ResponseHeaders: headers.Clone(),
	})
}

func (m *Manager) quotaExecute(ctx context.Context, e ProviderExecutor, a *Auth, req executor.Request, opts executor.Options) (executor.Response, error) {
	if err := m.checkQuotaDispatch(ctx, a, req, opts); err != nil {
		return executor.Response{}, err
	}
	out, err := e.Execute(ctx, a, req, opts)
	headers := internallogging.GetResponseHeaders(ctx)
	if len(headers) == 0 {
		headers = out.Headers
	}
	m.observeQuotaHeaders(ctx, a, req, headers)
	return out, err
}

func (m *Manager) quotaCountTokens(ctx context.Context, e ProviderExecutor, a *Auth, req executor.Request, opts executor.Options) (executor.Response, error) {
	if err := m.checkQuotaDispatch(ctx, a, req, opts); err != nil {
		return executor.Response{}, err
	}
	out, err := e.CountTokens(ctx, a, req, opts)
	headers := internallogging.GetResponseHeaders(ctx)
	if len(headers) == 0 {
		headers = out.Headers
	}
	m.observeQuotaHeaders(ctx, a, req, headers)
	return out, err
}

func (m *Manager) quotaExecuteStream(ctx context.Context, e ProviderExecutor, a *Auth, req executor.Request, opts executor.Options) (*executor.StreamResult, error) {
	if err := m.checkQuotaDispatch(ctx, a, req, opts); err != nil {
		return nil, err
	}
	guardOpts := opts
	guardOpts.Metadata = cloneSchedulerAnyMap(opts.Metadata)
	ctx = executor.WithQuotaDispatchGuard(ctx, func(turn context.Context) error { return m.checkQuotaDispatch(turn, a, req, guardOpts) })
	out, err := e.ExecuteStream(ctx, a, req, opts)
	headers := internallogging.GetResponseHeaders(ctx)
	if len(headers) == 0 && out != nil {
		headers = out.Headers
	}
	m.observeQuotaHeaders(ctx, a, req, headers)
	return out, err
}
