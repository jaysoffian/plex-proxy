package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"syscall"
)

// rotatingLog keeps complete log entries and rotates before the next write
// would exceed maxSize. A single oversized entry is kept intact.
type rotatingLog struct {
	mu      sync.Mutex
	file    *os.File
	path    string
	size    int64
	maxSize int64
	backups int
}

func openLogFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
}

func openRotatingLog(path string, maxSize int64, backups int) (*rotatingLog, error) {
	file, err := openLogFile(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return &rotatingLog{file: file, path: path, size: info.Size(), maxSize: maxSize, backups: backups}, nil
}

func (w *rotatingLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size > 0 && w.size+int64(len(p)) > w.maxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLog) rotate() error {
	for i := w.backups - 1; i >= 1; i-- {
		err := os.Rename(fmt.Sprintf("%s.%d", w.path, i), fmt.Sprintf("%s.%d", w.path, i+1))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(w.path, w.path+".1"); err != nil {
		return err
	}
	file, err := openLogFile(w.path)
	if err != nil {
		// Put the name back so the still-open descriptor stays the live log.
		return errors.Join(err, os.Rename(w.path+".1", w.path))
	}
	// The old file is complete and renamed; a close error loses nothing.
	_ = w.file.Close()
	w.file, w.size = file, 0
	return nil
}

// ReadFrom copies a worker pipe one line at a time so rotation and concurrent
// supervisor diagnostics preserve record boundaries. Bound memory for a worker
// that emits a long line without a newline.
func (w *rotatingLog) ReadFrom(r io.Reader) (int64, error) {
	reader := bufio.NewReaderSize(r, 128<<10)
	var total int64
	for {
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 {
			n, writeErr := w.Write(line)
			total += int64(n)
			if writeErr != nil {
				return total, writeErr
			}
		}
		switch err {
		case nil, bufio.ErrBufferFull:
		case io.EOF:
			return total, nil
		default:
			return total, err
		}
	}
}

func (w *rotatingLog) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.file.Close()
}
