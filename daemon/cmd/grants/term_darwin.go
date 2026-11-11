package main

import "syscall"

// The requests that get and set a terminal's settings.
const (
	getTermios = syscall.TIOCGETA
	setTermios = syscall.TIOCSETA
)
