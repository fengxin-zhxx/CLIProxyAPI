package openai

import (
	"errors"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func isQuotaPolicyReplay(msg *interfaces.ErrorMessage) bool {
	if msg == nil {
		return false
	}
	var e *coreauth.Error
	return errors.As(msg.Error, &e) && e.Code == "quota_policy_replay"
}
