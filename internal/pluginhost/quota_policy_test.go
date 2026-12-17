package pluginhost

import (
	"context"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestRequiredQuotaPolicyNeverFallsBack(t *testing.T) {
	cases := []struct {
		name     string
		response pluginapi.SchedulerPickResponse
		panic    bool
		allow    bool
	}{
		{name: "unhandled"},
		{name: "delegate", response: pluginapi.SchedulerPickResponse{Handled: true, DelegateBuiltin: "fill-first"}},
		{name: "wrong account", response: pluginapi.SchedulerPickResponse{Handled: true, AuthID: "other"}},
		{name: "reject", response: pluginapi.SchedulerPickResponse{Handled: true, Reject: true}},
		{name: "panic", panic: true},
		{name: "allow exact account", response: pluginapi.SchedulerPickResponse{Handled: true, AuthID: "a"}, allow: true},
	}
	if err := newHostWithRecords().AuthorizeCodex(context.Background(), schedulerRequest("a")); err == nil {
		t.Fatal("missing policy permitted dispatch")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHostWithRecords(capabilityRecord{
				id: quotaPolicyID,
				plugin: pluginapi.Plugin{
					Capabilities: pluginapi.Capabilities{
						Scheduler: schedulerFunc(func(context.Context, pluginapi.SchedulerPickRequest) (pluginapi.SchedulerPickResponse, error) {
							if tc.panic {
								panic("failed")
							}
							return tc.response, nil
						}),
					},
				},
			})
			err := h.AuthorizeCodex(context.Background(), schedulerRequest("a"))
			if (err == nil) != tc.allow {
				t.Fatalf("allow=%v error=%v", tc.allow, err)
			}
			if tc.panic && h.AuthorizeCodex(context.Background(), schedulerRequest("a")) == nil {
				t.Fatal("fused policy permitted dispatch")
			}
		})
	}
}
