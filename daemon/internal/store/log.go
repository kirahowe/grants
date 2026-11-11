package store

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"sync"
)

// maxLog is the size at which the log is rotated. One old file is kept.
const maxLog = 10 << 20

// Log is log.jsonl: one JSON object per line. It is an io.Writer that
// expects one whole line per Write, which is what a slog JSON handler
// gives it.
//
// The log is there to make the issuer debuggable. Code running as the
// developer can alter it, so a provider's own record is the one to trust.
type Log struct {
	mu   sync.Mutex
	path string
	file *os.File
	size int64
	max  int64
}

// OpenLog opens the store's log for appending.
func (s *Store) OpenLog() (*Log, error) {
	l := &Log{path: s.path("log.jsonl"), max: maxLog}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.file, l.size = f, info.Size()
	return nil
}

func (l *Log) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size+int64(len(line)) > l.max && l.size > 0 {
		l.file.Close()
		if err := os.Rename(l.path, l.path+".1"); err != nil {
			return 0, err
		}
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.file.Write(line)
	l.size += int64(n)
	return n, err
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}

// Recent returns up to n of the newest lines, oldest first, without their
// line feeds. It reads the old file too when the current one is short.
func (l *Log) Recent(n int) ([][]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var lines [][]byte
	for _, path := range []string{l.path + ".1", l.path} {
		raw, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, line := range bytes.Split(raw, []byte("\n")) {
			if len(line) > 0 {
				lines = append(lines, line)
			}
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}
