//go:build darwin || linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// readHidden prints the prompt and reads one line from the terminal with
// echo turned off, so a key typed or pasted at the prompt never shows on
// the screen or in the scrollback. ICANON stays on, so line editing still
// works. The line comes back without its line break.
//
// The terminal is put back as it was however this ends, including when the
// owner presses Ctrl-C at the prompt: a shell left with echo off looks
// broken, and the owner's next typing would vanish.
func readHidden(in *bufio.Reader, prompt string) (string, error) {
	fd := os.Stdin.Fd()
	var saved syscall.Termios
	if err := ioctl(fd, getTermios, &saved); err != nil {
		return "", errors.New("couldn't read the terminal's settings, so the value can't be typed without showing it. Pipe it in instead")
	}
	quiet := saved
	quiet.Lflag &^= syscall.ECHO
	if err := ioctl(fd, setTermios, &quiet); err != nil {
		return "", errors.New("couldn't turn off the terminal's echo, so the value can't be typed without showing it. Pipe it in instead")
	}
	var once sync.Once
	restore := func() { once.Do(func() { ioctl(fd, setTermios, &saved) }) }

	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case sig := <-caught:
			restore()
			fmt.Println()
			if sig == syscall.SIGINT {
				os.Exit(130)
			}
			os.Exit(143)
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(caught)
		close(done)
		restore()
	}()

	fmt.Print(prompt)
	line, err := in.ReadString('\n')
	// The Enter key wasn't echoed either, so the cursor is still on the
	// prompt's line.
	fmt.Println()
	if err != nil && line == "" {
		return "", errors.New("the input ended")
	}
	line = strings.TrimSuffix(line, "\n")
	return strings.TrimSuffix(line, "\r"), nil
}

func ioctl(fd uintptr, req uintptr, t *syscall.Termios) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(t))); errno != 0 {
		return errno
	}
	return nil
}
