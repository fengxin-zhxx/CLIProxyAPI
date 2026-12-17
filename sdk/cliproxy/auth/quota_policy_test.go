package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"

	config "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	executor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type dispatchPolicyTest struct {
	blocked      bool
	checks       int
	observations int
}

func (p *dispatchPolicyTest) PickAuth(context.Context, pluginapi.SchedulerPickRequest) (pluginapi.SchedulerPickResponse, bool, error) {
	return pluginapi.SchedulerPickResponse{}, false, nil
}
func (p *dispatchPolicyTest) AuthorizeCodex(_ context.Context, r pluginapi.SchedulerPickRequest) error {
	p.checks++
	if p.blocked {
		return errors.New("exhausted")
	}
	if r.Options.Metadata["pinned_auth_id"] != "a" {
		return errors.New("wrong credential")
	}
	return nil
}
func (p *dispatchPolicyTest) ObserveCodexQuota(context.Context, pluginapi.UsageRecord) error {
	p.observations++
	p.blocked = true
	return nil
}

type guardedTestExecutor struct {
	quotaAttemptIsolationExecutor
	calls int
}

func (e *guardedTestExecutor) Execute(context.Context, *Auth, executor.Request, executor.Options) (executor.Response, error) {
	e.calls++
	return executor.Response{Headers: http.Header{"X-Codex-Primary-Used-Percent": {"100"}}}, nil
}
func (e *guardedTestExecutor) ExecuteStream(context.Context, *Auth, executor.Request, executor.Options) (*executor.StreamResult, error) {
	e.calls++
	return &executor.StreamResult{Headers: http.Header{"X-Codex-Primary-Used-Percent": {"100"}}}, nil
}
func (e *guardedTestExecutor) CountTokens(context.Context, *Auth, executor.Request, executor.Options) (executor.Response, error) {
	e.calls++
	return executor.Response{Headers: http.Header{"X-Codex-Primary-Used-Percent": {"100"}}}, nil
}

func TestQuotaGuardBlocksDispatchAndRetryAfterSynchronousObservation(t *testing.T) {
	for _, kind := range []string{"http", "stream", "count"} {
		t.Run(kind, func(t *testing.T) {
			m := NewManager(nil, nil, nil)
			m.SetConfig(&config.Config{RequireCodexQuotaPolicy: true})
			a := &Auth{ID: "a", Provider: "codex"}
			e := &guardedTestExecutor{}
			run := func() error {
				r := executor.Request{Model: "model"}
				o := executor.Options{}
				switch kind {
				case "stream":
					_, err := m.quotaExecuteStream(context.Background(), e, a, r, o)
					return err
				case "count":
					_, err := m.quotaCountTokens(context.Background(), e, a, r, o)
					return err
				default:
					_, err := m.quotaExecute(context.Background(), e, a, r, o)
					return err
				}
			}
			if run() == nil || e.calls != 0 {
				t.Fatal("missing policy reached executor")
			}
			p := &dispatchPolicyTest{}
			m.SetPluginScheduler(p)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			if run() == nil || e.calls != 1 || p.observations != 1 || p.checks != 2 {
				t.Fatalf("calls=%d observations=%d checks=%d", e.calls, p.observations, p.checks)
			}
		})
	}
}
