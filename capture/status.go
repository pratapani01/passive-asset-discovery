package capture

import (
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
)

// idleAfter is how long a running capture may stay silent before it is
// reported as idle.
const idleAfter = 10 * time.Second

// Status is the JSON served at /status.json.
type Status struct {
	State     State  `json:"state"`
	Interface string `json:"interface,omitempty"`
	Packets   uint64 `json:"packets"` // frames handed to the analysis
	Skipped   uint64 `json:"skipped"` // frames seen but not usable (management, encrypted, ...)
	Dropped   uint64 `json:"dropped"` // frames lost because the analysis fell behind
	Error     string `json:"error,omitempty"`
	Since     string `json:"since,omitempty"`
	LastSeen  string `json:"last_packet,omitempty"`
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
	t.s = Status{State: StateStarting, Interface: iface}
	t.since = t.now()
	return t
}

func (t *StatusTracker) SetState(s State) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.s.State != s {
		t.s.State = s
		t.since = t.now()
	}
	if s != StateFailed && s != StatePermissionRequired {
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
