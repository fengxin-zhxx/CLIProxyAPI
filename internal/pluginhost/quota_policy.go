package pluginhost

import (
	"context"
	"fmt"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const quotaPolicyID = "codex-quota-router"

func (h *Host) quotaPolicyStatus() map[string]any {
	h.mu.Lock()
	required := h.runtimeConfig != nil && h.runtimeConfig.RequireCodexQuotaPolicy
	h.mu.Unlock()
	exclusive := true
	// The old reset plugin must be unloaded before transferring redemption ownership.
	for _, r := range h.activeRecords() {
		if r.id == "codex-auto-reset" {
			exclusive = false
		}
	}
	return map[string]any{"version": 1, "required": required, "exclusive_reset": exclusive}
}

func (h *Host) AuthorizeCodex(ctx context.Context, req pluginapi.SchedulerPickRequest) error {
	unavailable := func() error {
		return &coreauth.Error{Code: "quota_policy_unavailable", Message: "required quota policy is unavailable", HTTPStatus: 503}
	}
	for _, r := range h.activeRecords() {
		if r.id != quotaPolicyID {
			continue
		}
		resp, handled, err := h.callScheduler(ctx, r, req)
		if err != nil || !handled || !resp.Handled {
			return unavailable()
		}
		if resp.Reject {
			code := "quota_policy_wait"
			if resp.RejectReason == "pinned_account_requires_replay" {
				code = "quota_policy_replay"
			}
			return &coreauth.Error{Code: code, Message: resp.RejectReason, HTTPStatus: 503}
		}
		if len(req.Candidates) != 1 || resp.AuthID != req.Candidates[0].ID || resp.DelegateBuiltin != "" {
			return unavailable()
		}
		return nil
	}
	return unavailable()
}

func (h *Host) ObserveCodexQuota(ctx context.Context, record pluginapi.UsageRecord) (err error) {
	defer func() {
		if v := recover(); v != nil {
			h.fusePlugin(quotaPolicyID, "QuotaSnapshot", v)
			err = fmt.Errorf("quota snapshot failed")
		}
	}()
	plugin := h.currentUsagePlugin(quotaPolicyID)
	if plugin == nil {
		return fmt.Errorf("quota policy unavailable")
	}
	// RPC HandleUsage normally queues delivery; the guard requires a synchronous call.
	if rpc, ok := plugin.(*rpcPluginAdapter); ok {
		err = rpc.deliverUsage(ctx, record)
	} else {
		plugin.HandleUsage(ctx, record)
	}
	if err != nil {
		h.fusePlugin(quotaPolicyID, "QuotaSnapshot", err)
	}
	return err
}
