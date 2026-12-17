package executor

import "context"

type quotaGuardContextKey struct{}

func WithQuotaDispatchGuard(ctx context.Context, guard func(context.Context) error) context.Context {
	return context.WithValue(ctx, quotaGuardContextKey{}, guard)
}

// CheckQuotaDispatch guards new generation input on an already-open duplex socket.
func CheckQuotaDispatch(ctx context.Context) error {
	if guard, ok := ctx.Value(quotaGuardContextKey{}).(func(context.Context) error); ok {
		return guard(ctx)
	}
	return nil
}
