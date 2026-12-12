package plugins

import "context"

type requestIDContextKey struct{}

// WithRequestID returns a copy of ctx carrying requestID for plugin and host-function logging.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDContextKey{}, requestID)
}

// RequestIDFromContext extracts the request ID stored by WithRequestID, or returns "".
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}

	if rid, ok := ctx.Value(requestIDContextKey{}).(string); ok {
		return rid
	}

	return ""
}
