package capture

import (
	"path/filepath"
	"sync"
	"time"
)

// State is what the viewer shows for a live capture.
type State string

const (
	StateStarting           State = "starting"
	StateRunning            State = "running"
	StateIdle               State = "idle" // running, but no packets lately
	StateStopped            State = "stopped"
	StateFailed             State = "failed"
	StatePermissionRequired State = "permission_required"
	StatePartial            State = "partial"      // a recorded file that ended early
	StateReconnecting       State = "reconnecting" // live capture ended or the system slept; trying again
)

// idleAfter is how long a running capture may stay silent before it is
// reported as idle.
const idleAfter = 10 * time.Second

// Status is the JSON served at /status.json.
type Status struct {
	State       State  `json:"state"`
	Source      string `json:"source"`              // "live" or "file"
	Interface   string `json:"interface,omitempty"` // live mode
	File        string `json:"file,omitempty"`      // file mode, base name only
	Packets     uint64 `json:"packets"`             // frames handed to the analysis
	Skipped     uint64 `json:"skipped"`             // frames seen but not usable (management, encrypted, ...)
	Dropped     uint64 `json:"dropped"`             // frames lost because the analysis fell behind
	Undecodable uint64 `json:"undecodable"`         // frames the decoder could not read
	Restarts    uint64 `json:"restarts,omitempty"`  // times the live capture was started again
	Error       string `json:"error,omitempty"`
	Since       string `json:"since,omitempty"`
	LastSeen    string `json:"last_packet,omitempty"`
}

// StatusTracker is safe for concurrent use by the capture callback and the
// HTTP handler.
type StatusTracker struct {
	mu    sync.Mutex
	now   func() time.Time
	s     Status
	since time.Time
	last  time.Time
}

func NewStatusTracker(iface string) *StatusTracker {
	t := &StatusTracker{now: time.Now}
	t.s = Status{State: StateStarting, Source: "live", Interface: iface}
	t.since = t.now()
	return t
}

// NewFileStatus is the status of a recorded capture file. It starts stopped:
// a file is never live data.
func NewFileStatus(path string) *StatusTracker {
	t := &StatusTracker{now: time.Now}
	t.s = Status{State: StateStopped, Source: "file", File: filepath.Base(path)}
	t.since = t.now()
	return t
}

// Partial marks a file that ended early or could not be read to the end.
func (t *StatusTracker) Partial(err error) {
	t.SetState(StatePartial)
	t.mu.Lock()
	t.s.Error = err.Error()
	t.mu.Unlock()
}

func (t *StatusTracker) Undecodable() {
	t.mu.Lock()
	t.s.Undecodable++
	t.mu.Unlock()
}

func (t *StatusTracker) SetState(s State) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.s.State != s {
		t.s.State = s
		t.since = t.now()
	}
	if s != StateFailed && s != StatePermissionRequired && s != StatePartial && s != StateReconnecting {
		t.s.Error = ""
	}
}

// Fail records the error and moves to StatePermissionRequired or StateFailed.
func (t *StatusTracker) Fail(err error, permission bool) {
	state := StateFailed
	if permission {
		state = StatePermissionRequired
	}
	t.SetState(state)
	t.mu.Lock()
	t.s.Error = err.Error()
	t.mu.Unlock()
}

// Reconnecting records why the live capture ended and that it will be started
// again.
func (t *StatusTracker) Reconnecting(err error) {
	t.SetState(StateReconnecting)
	t.mu.Lock()
	t.s.Error = err.Error()
	t.s.Restarts++
	t.mu.Unlock()
}

func (t *StatusTracker) Packet() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.s.Packets++
	t.last = t.now()
}

func (t *StatusTracker) Skip() {
	t.mu.Lock()
	t.s.Skipped++
	t.mu.Unlock()
}

func (t *StatusTracker) Drop() { t.DropN(1) }

func (t *StatusTracker) DropN(n uint64) {
	t.mu.Lock()
	t.s.Dropped += n
	t.mu.Unlock()
}

func (t *StatusTracker) Snapshot() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.s
	s.Since = t.since.UTC().Format(time.RFC3339)
	if !t.last.IsZero() {
		s.LastSeen = t.last.UTC().Format(time.RFC3339)
	}
	if s.State == StateRunning {
		ref := t.last
		if ref.IsZero() {
			ref = t.since
		}
		if t.now().Sub(ref) > idleAfter {
			s.State = StateIdle
		}
	}
	return s
}
