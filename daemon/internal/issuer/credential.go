package issuer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/kirahowe/grants/daemon/internal/gateway"
	"github.com/kirahowe/grants/daemon/internal/policy"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
)

const (
	// renewBefore is how long before it expires a kept credential stops
	// being used.
	renewBefore = 2 * time.Minute

	// exchangeTimeout bounds one exchange. A request that waits on it sees
	// credential_unavailable when it runs out.
	exchangeTimeout = 30 * time.Second
)

// credential is what the issuer holds in memory for one grant of one task.
type credential struct {
	token   string
	until   time.Time // the token is used before this moment
	pending *exchange // not nil while an exchange is running
}

// exchange is one exchange that every request waiting for it shares.
type exchange struct {
	done    chan struct{}
	token   string
	problem *gateway.Problem
}

// Credential returns the headers to attach to a request for a grant. For a
// sealed grant they come from its sealed values. For a federated grant it
// is a credential from an exchange, and requests that arrive with none in
// hand share one exchange.
func (i *Issuer) Credential(ctx context.Context, gt *gateway.Task, g *policy.Grant) (http.Header, *gateway.Problem) {
	if g.Provider == policy.HTTP && g.Bound != policy.Live {
		o, p := i.opened(gt, g)
		if p != nil {
			return nil, p
		}
		return o.header, nil
	}
	if p := i.problem(gt.App, g); p != nil {
		return nil, p
	}
	i.mu.Lock()
	t := i.byTask[gt]
	i.mu.Unlock()
	if t == nil {
		return nil, &gateway.Problem{Code: gateway.CredentialUnavailable, Message: "the task ended"}
	}

	t.mu.Lock()
	c := t.credentials[g.Name]
	if c == nil {
		c = &credential{}
		t.credentials[g.Name] = c
	}
	if c.token != "" && i.cfg.Now().Before(c.until) {
		token := c.token
		t.mu.Unlock()
		return bearer(token), nil
	}
	x := c.pending
	if x == nil {
		x = &exchange{done: make(chan struct{})}
		c.pending = x
		go i.exchange(t, g.Name, c, x)
	}
	t.mu.Unlock()

	select {
	case <-x.done:
		if x.problem != nil {
			return nil, x.problem
		}
		return bearer(x.token), nil
	case <-ctx.Done():
		return nil, &gateway.Problem{Code: gateway.CredentialUnavailable, Message: "the request ended while it waited for a credential"}
	}
}

func bearer(token string) http.Header {
	return http.Header{"Authorization": {"Bearer " + token}}
}

// exchange runs one exchange and hands its result to everyone waiting. It
// isn't tied to any one request, so a request that gives up doesn't fail
// the others. It ends early if the task does.
func (i *Issuer) exchange(t *task, grant string, c *credential, x *exchange) {
	ctx, cancel := context.WithTimeout(context.Background(), exchangeTimeout)
	defer cancel()
	go func() {
		select {
		case <-t.done:
			cancel()
		case <-ctx.Done():
		}
	}()

	token, problem := i.exchangeOnce(ctx, t.App, t.Name, grant)

	t.mu.Lock()
	c.pending = nil
	if problem == nil {
		c.token = token.Value
		c.until = i.cfg.Now().Add(token.Lifetime - renewBefore)
	}
	t.mu.Unlock()

	x.token, x.problem = token.Value, problem
	close(x.done)
}

// exchangeOnce signs an identity for app:task and exchanges it.
func (i *Issuer) exchangeOnce(ctx context.Context, app, taskName, grant string) (anthropic.Token, *gateway.Problem) {
	r, _ := i.cfg.Store.Registration(app, grant)
	issuer := i.cfg.Store.Issuer()
	if issuer == "" || !r.Anthropic.Complete() {
		return anthropic.Token{}, &gateway.Problem{Code: gateway.NotRegistered, Message: fmt.Sprintf("Anthropic hasn't been set up for :%s on this machine. Run: grants init", grant)}
	}
	subject := app + ":" + taskName
	assertion, err := signIdentity(i.cfg.Key, issuer, subject, anthropic.Audience, i.cfg.Now())
	if err != nil {
		i.cfg.Log.Error("exchange failed", "app", app, "task", taskName, "grant", grant, "error", err.Error())
		return anthropic.Token{}, &gateway.Problem{Code: gateway.CredentialUnavailable, Message: fmt.Sprintf("couldn't sign an identity for :%s: %v", grant, err)}
	}
	token, err := i.cfg.Exchange(ctx, assertion, r.Anthropic)
	var refused *anthropic.Refused
	switch {
	case errors.As(err, &refused):
		i.cfg.Log.Warn("exchange refused", "app", app, "task", taskName, "grant", grant, "status", refused.Status)
		return anthropic.Token{}, &gateway.Problem{Code: gateway.ExchangeRefused, Message: fmt.Sprintf(
			"Anthropic refused to exchange an identity for :%s as %s (status %d). It gives the reason only in the Console, on the workload identity page, under history",
			grant, subject, refused.Status)}
	case err != nil:
		i.cfg.Log.Warn("exchange failed", "app", app, "task", taskName, "grant", grant, "error", err.Error())
		return anthropic.Token{}, &gateway.Problem{Code: gateway.CredentialUnavailable, Message: fmt.Sprintf("couldn't exchange an identity for :%s: %v", grant, err)}
	}
	i.cfg.Log.Info("exchange", "app", app, "task", taskName, "grant", grant, "lifetime", token.Lifetime.String())
	return token, nil
}

// Rejected drops a kept credential after the provider answered 401 to a
// request that carried it, so the next request starts with a new exchange.
func (i *Issuer) Rejected(gt *gateway.Task, g *policy.Grant) {
	i.mu.Lock()
	t := i.byTask[gt]
	i.mu.Unlock()
	if t == nil {
		return
	}
	t.mu.Lock()
	if c := t.credentials[g.Name]; c != nil {
		c.token = ""
	}
	t.mu.Unlock()
}

// Test tries a grant of a directory's file and says what failed, or returns
// nil. For a sealed grant it opens each value and throws it away. For a
// federated grant it does a real exchange, as the first task that lists the
// grant, and throws the credential away.
func (i *Issuer) Test(ctx context.Context, dir, grant string) (*gateway.Problem, *Error) {
	file, ferr := ReadFile(dir)
	if ferr != nil {
		return nil, ferr
	}
	g := file.Grant(grant)
	if g == nil {
		return nil, refuse(BadRequest, "%s has no grant :%s", dir, grant)
	}
	if p := i.problem(file.App, g); p != nil {
		return p, nil
	}
	if sealable(g) {
		records, p := i.sealedRecords(file.App, g)
		if p == nil {
			_, p = i.open(g, records)
		}
		return p, nil
	}
	as := ""
	if def := file.Task(file.DefaultTask); def != nil && def.Lists(grant) {
		as = def.Name
	}
	for _, t := range file.Tasks {
		if as == "" && t.Lists(grant) {
			as = t.Name
		}
	}
	if as == "" {
		return nil, refuse(BadRequest, "no task in %s lists :%s, so there's nothing to try it as", dir, grant)
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	_, problem := i.exchangeOnce(ctx, file.App, as, grant)
	return problem, nil
}
