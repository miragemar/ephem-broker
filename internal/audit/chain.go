package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

type Entry struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"ts"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	TTLSec    int64     `json:"ttl_sec"`
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `json:"hash"`
}

type Logger struct {
	mu       sync.Mutex
	path     string
	lastHash string
	nextSeq  uint64
}

func NewLogger(path string) (*Logger, error) {
	l := &Logger{path: path, nextSeq: 1}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var last Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		if err := json.Unmarshal(sc.Bytes(), &last); err != nil {
			return nil, fmt.Errorf("corrupt audit line: %w", err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if last.Seq > 0 {
		l.lastHash = last.Hash
		l.nextSeq = last.Seq + 1
	}
	return l, nil
}

func computeHash(e Entry) string {
	payload := fmt.Sprintf("%d|%s|%s|%s|%s|%d|%s",
		e.Seq, e.Timestamp.UTC().Format(time.RFC3339Nano),
		e.Actor, e.Action, e.Target, e.TTLSec, e.PrevHash)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func (l *Logger) Append(actor, action, target string, ttl time.Duration) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	e := Entry{
		Seq:       l.nextSeq,
		Timestamp: time.Now().UTC(),
		Actor:     actor,
		Action:    action,
		Target:    target,
		TTLSec:    int64(ttl.Seconds()),
		PrevHash:  l.lastHash,
	}
	e.Hash = computeHash(e)

	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	if _, err := f.Write(append(raw, '\n')); err != nil {
		return err
	}

	l.lastHash = e.Hash
	l.nextSeq++
	return nil
}

func VerifyFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	var prevHash string
	var expectedSeq uint64 = 1
	count := 0

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return count, fmt.Errorf("line %d json error: %w", count+1, err)
		}
		if e.Seq != expectedSeq {
			return count, fmt.Errorf("seq mismatch at %d: got %d", expectedSeq, e.Seq)
		}
		if e.PrevHash != prevHash {
			return count, fmt.Errorf("prev_hash mismatch at seq %d", e.Seq)
		}
		if got := computeHash(e); got != e.Hash {
			return count, fmt.Errorf("hash tamper detected at seq %d", e.Seq)
		}
		prevHash = e.Hash
		expectedSeq++
		count++
	}
	return count, sc.Err()
}
