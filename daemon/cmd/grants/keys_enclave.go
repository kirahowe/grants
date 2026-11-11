//go:build darwin && enclave

package main

import (
	"github.com/kirahowe/grants/daemon/internal/darwin"
	"github.com/kirahowe/grants/daemon/internal/issuer"
	"github.com/kirahowe/grants/daemon/internal/keystore"
)

// This is the build packaging/build.sh makes: the keys are in the Secure
// Enclave.
const build = issuer.Unsigned

func keys() keystore.Store { return darwin.Enclave{} }
