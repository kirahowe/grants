//go:build !darwin && !linux

package main

import (
	"bufio"
	"errors"
)

// readHidden is only written for macOS and Linux. Elsewhere a value has to
// be piped in.
func readHidden(in *bufio.Reader, prompt string) (string, error) {
	return "", errors.New("typing a value without showing it isn't supported on this platform. Pipe the value in instead")
}
