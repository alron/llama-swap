package swaputil

import (
	"context"
	"fmt"
	"net/http"
)

type noModelStartKey struct{}

// WithoutModelStart marks ctx as a request that may not start a model. The
// router serves it only from a model that is running, or one another request
// is already starting, and refuses it with NotLoadedError rather than start
// one or swap others out for it.
func WithoutModelStart(ctx context.Context) context.Context {
	return context.WithValue(ctx, noModelStartKey{}, true)
}

// MayStartModel reports whether a request with ctx may start a model.
func MayStartModel(ctx context.Context) bool {
	return ctx.Value(noModelStartKey{}) == nil
}

// NotLoadedError is the HTTPError, a 409, for a request that may not start
// the model it asks for, which is not running.
type NotLoadedError struct {
	Model string
}

func (e NotLoadedError) Error() string {
	return fmt.Sprintf("model %s is not loaded, and this request may not start it", e.Model)
}

func (e NotLoadedError) StatusCode() int { return http.StatusConflict }

func (e NotLoadedError) Header() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return h
}

func (e NotLoadedError) Body() []byte {
	return NewErrorEnvelope(e.StatusCode(), e.Error(), "model_not_loaded").JSON()
}
