//go:build !(darwin && enclave)

package main

import (
	"github.com/kirahowe/grants/daemon/internal/issuer"
	"github.com/kirahowe/grants/daemon/internal/keystore"
	"github.com/kirahowe/grants/daemon/internal/keystore/softkey"
)

// A bare go build makes this build. Its keys are files that can be copied
// off the machine, so it is for working on grants itself. The daemon says
// which build it is in hello and status, and doctor repeats it.
const build = issuer.Development

func keys() keystore.Store { return softkey.Store{} }
