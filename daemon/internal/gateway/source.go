// Package gateway is the issuer's loopback HTTP listener: the part a task
// sends its requests to. It checks each request, attaches the grant's
// credential, and forwards it. doc/protocol.md section 3 is the
// specification.
package gateway

import (
	"context"
	"net/http"

	"github.com/kirahowe/grants/daemon/internal/policy"
)

// Source is what the gateway asks the issuer. The gateway knows how to
// check and forward a request. It doesn't know where a task comes from or
// how a credential is obtained.
type Source interface {
	// Task returns the running task that holds this token, or nil. The
	// token is the one from the request's URL, unchecked.
	Task(token string) *Task

	// Problem says why a grant of a task can't be used right now, or
	// returns nil when it's ready. It doesn't touch the network.
	Problem(t *Task, g *policy.Grant) *Problem

	// Credential returns the headers to attach to a request for a ready
	// grant. It may exchange an identity for a credential first, and
	// requests that arrive together share one exchange.
	Credential(ctx context.Context, t *Task, g *policy.Grant) (http.Header, *Problem)

	// Rejected reports that the provider answered 401 to a request that
	// carried the credential, so a kept one can be dropped.
	Rejected(t *Task, g *policy.Grant)

	// Value returns the secret of a ready :value grant, which is the one
	// kind of grant whose task holds what was sealed.
	Value(t *Task, g *policy.Grant) (string, *Problem)
}

// Task is a running task, as the gateway sees it.
type Task struct {
	App  string
	Name string
	File *policy.File // the file as it was when the task was declared

	// Done is closed when the task ends. The gateway then cancels the
	// task's requests in flight.
	Done <-chan struct{}
}

// Problem is a reason the gateway can't serve a request that passed its own
// checks. Code is one of the codes in doc/protocol.md section 3.9, and
// Message says what to do next.
type Problem struct {
	Code    string
	Message string
}

// Placeholder is the value a client sends where a credential would go. An
// SDK that insists on a key gets this one, and the gateway removes it and
// attaches the real credential.
const Placeholder = "grants-placeholder"

// Codes a Source may report.
const (
	NotSealed             = "not_sealed"
	BindingMismatch       = "binding_mismatch"
	NotRegistered         = "not_registered"
	Unsupported           = "unsupported"
	ExchangeRefused       = "exchange_refused"
	CredentialUnavailable = "credential_unavailable"
)
