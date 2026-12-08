package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const connectionLogLimit = 2 * 1024 * 1024

type connectionEvent struct {
	Time       time.Time `json:"time"`
	PID        int       `json:"pid"`
	Event      string    `json:"event"`
	Connection uint64    `json:"connection,omitempty"`
	Target     string    `json:"target,omitempty"`
	Route      string    `json:"route,omitempty"`
	Result     string    `json:"result,omitempty"`
	Status     int       `json:"http_status,omitempty"`
	ElapsedMS  int64     `json:"elapsed_ms,omitempty"`
	ToPeer     int64     `json:"bytes_to_peer,omitempty"`
	FromPeer   int64     `json:"bytes_from_peer,omitempty"`
}

type connectionLog struct {
	mu    sync.Mutex
	path  string
	limit int64
	file  *os.File
	size  int64
	ok    bool
	done  bool
}

func openConnectionLog(path string, limit int64) (*connectionLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	log := &connectionLog{path: path, limit: limit}
	if err := log.open(); err != nil {
		return nil, err
	}
	log.ok = true
	return log, nil
}

func (log *connectionLog) open() error {
	file, err := os.OpenFile(log.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	log.file, log.size = file, info.Size()
	return nil
}

func (log *connectionLog) ready() bool {
	if log == nil {
		return false
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	return log.ok
}

func (log *connectionLog) write(event connectionEvent) {
	if log == nil {
		return
	}
	event.Time = time.Now().UTC()
	event.PID = os.Getpid()
	line, err := json.Marshal(event)
	if err != nil {
		return
	}
	line = append(line, '\n')
	log.mu.Lock()
	defer log.mu.Unlock()
	if log.done {
		return
	}
	log.ok = log.append(line) == nil
}

func (log *connectionLog) append(line []byte) error {
	if log.file == nil {
		if err := log.open(); err != nil {
			return err
		}
	}
	if log.size > 0 && log.size+int64(len(line)) > log.limit {
		_ = log.file.Close()
		log.file = nil
		if err := os.Remove(log.path + ".2"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(log.path+".1", log.path+".2"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(log.path, log.path+".1"); err != nil {
			return err
		}
		if err := log.open(); err != nil {
			return err
		}
	}
	n, err := log.file.Write(line)
	log.size += int64(n)
	return err
}

func (log *connectionLog) close() {
	if log == nil {
		return
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	log.done = true
	log.ok = false
	if log.file != nil {
		_ = log.file.Close()
		log.file = nil
	}
}
