// Package daemon puts the issuer's parts together: the store, the signing
// key, the issuer, the gateway, and the control socket. The grants command
// calls Run with the real listeners. Tests call it with their own.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/kirahowe/grants/daemon/internal/control"
	"github.com/kirahowe/grants/daemon/internal/gateway"
	"github.com/kirahowe/grants/daemon/internal/issuer"
	"github.com/kirahowe/grants/daemon/internal/keystore"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
	"github.com/kirahowe/grants/daemon/internal/store"
)

// Options is what a daemon runs with.
type Options struct {
	Dir     string         // the issuer's directory
	Keys    keystore.Store // where the signing key lives
	Build   string         // issuer.Unsigned or issuer.Development
	Version string

	// Control is the control socket. Gateway holds the gateway's
	// listeners, which all share one port: 127.0.0.1 and ::1.
	Control net.Listener
	Gateway []net.Listener

	// SameUser checks a control connection's peer. Nil accepts every
	// connection, which is only for tests.
	SameUser func(net.Conn) bool

	// Transport carries requests to providers, and TokenURL is where an
	// identity is exchanged. Tests set both. The zero values are the real
	// ones: a transport that only speaks verified TLS to public addresses,
	// and Anthropic's token endpoint.
	Transport http.RoundTripper
	TokenURL  string
}

// The names the keys' stored forms are kept under.
const (
	signingKey = "signing"
	sealingKey = "sealing"
)

// Run serves until the context ends, then stops accepting, ends every
// task, and returns.
func Run(ctx context.Context, o Options) error {
	if len(o.Gateway) == 0 {
		return errors.New("the daemon has no gateway listener")
	}
	st, err := store.Open(o.Dir)
	if err != nil {
		return err
	}
	log, err := st.OpenLog()
	if err != nil {
		return err
	}
	defer log.Close()
	logger := slog.New(slog.NewJSONHandler(log, nil))

	stored, err := loadKey(st, signingKey, o.Keys.Create, logger)
	if err != nil {
		return err
	}
	key, err := o.Keys.Open(stored)
	if err != nil {
		return fmt.Errorf("restoring the signing key: %w", err)
	}
	if stored, err = loadKey(st, sealingKey, o.Keys.CreateSealing, logger); err != nil {
		return err
	}
	sealing, err := o.Keys.OpenSealing(stored)
	if err != nil {
		return fmt.Errorf("restoring the sealing key: %w", err)
	}

	port := o.Gateway[0].Addr().(*net.TCPAddr).Port
	for _, l := range o.Gateway {
		if l.Addr().(*net.TCPAddr).Port != port {
			return errors.New("the gateway's listeners are on different ports")
		}
	}

	transport := o.Transport
	if transport == nil {
		transport = gateway.NewTransport(nil)
	}
	tokenURL := o.TokenURL
	if tokenURL == "" {
		tokenURL = anthropic.TokenURL
	}
	iss := issuer.New(issuer.Config{
		Store:   st,
		Key:     key,
		Sealing: sealing,
		Build:   o.Build,
		// A task's URL always names 127.0.0.1. On a Mac, localhost
		// resolves to ::1 first.
		BaseURL: fmt.Sprintf("http://127.0.0.1:%d", port),
		Log:     logger,
		Exchange: func(ctx context.Context, assertion string, ids anthropic.IDs) (anthropic.Token, error) {
			return anthropic.Exchange(ctx, transport, tokenURL, assertion, ids)
		},
	})

	gw := &gateway.Gateway{Source: iss, Transport: transport, Log: logger}
	ctl := &control.Server{Issuer: iss, Store: st, Log: log, Version: o.Version, SameUser: o.SameUser, Logger: logger}

	logger.Info("daemon started", "version", o.Version, "build", iss.Build(), "port", port)

	var wg sync.WaitGroup
	failed := make(chan error, 1+len(o.Gateway))
	servers := make([]*http.Server, len(o.Gateway))
	for n, l := range o.Gateway {
		servers[n] = gateway.NewServer(gw)
		wg.Go(func() {
			if err := servers[n].Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		})
	}
	wg.Go(func() {
		if err := ctl.Serve(o.Control); err != nil {
			failed <- err
		}
	})

	select {
	case <-ctx.Done():
	case err = <-failed:
		logger.Error("daemon failed", "error", err.Error())
	}

	// Stop new tasks, then end the running ones by closing their
	// connections. Each holder notices, and declares again when a daemon
	// is back.
	o.Control.Close()
	ctl.Close()
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		if serr := srv.Shutdown(stop); serr != nil {
			srv.Close()
		}
	}
	wg.Wait()
	logger.Info("daemon stopped")
	return err
}

// loadKey returns a key's stored form, making the key on the machine's
// first run.
func loadKey(st *store.Store, name string, create func() ([]byte, error), logger *slog.Logger) ([]byte, error) {
	stored, err := st.Key(name)
	if errors.Is(err, fs.ErrNotExist) {
		if stored, err = create(); err != nil {
			return nil, fmt.Errorf("making the %s key: %w", name, err)
		}
		if err = st.PutKey(name, stored); err != nil {
			return nil, err
		}
		logger.Info(name + " key made")
	}
	return stored, err
}
