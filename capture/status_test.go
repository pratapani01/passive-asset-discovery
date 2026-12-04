package capture

import (
	"errors"
	"testing"
	"time"
)

func TestStatusLifecycle(t *testing.T) {
	now := time.Unix(1700000000, 0)
	st := NewStatusTracker("Wi-Fi")
	st.now = func() time.Time { return now }

	if got := st.Snapshot().State; got != StateStarting {
		t.Fatalf("state = %s, want starting", got)
	}
	st.SetState(StateRunning)
	st.Packet()
	st.Skip()
	st.Drop()
	s := st.Snapshot()
	if s.State != StateRunning || s.Packets != 1 || s.Skipped != 1 || s.Dropped != 1 {
		t.Fatalf("unexpected status %+v", s)
	}

	now = now.Add(idleAfter + time.Second)
	if got := st.Snapshot().State; got != StateIdle {
		t.Fatalf("state = %s, want idle after silence", got)
	}
	st.Packet()
	if got := st.Snapshot().State; got != StateRunning {
		t.Fatalf("state = %s, want running after a packet", got)
	}
}

func TestStatusFailure(t *testing.T) {
	st := NewStatusTracker("Wi-Fi")
	st.Fail(errors.New("access denied"), true)
	s := st.Snapshot()
	if s.State != StatePermissionRequired || s.Error != "access denied" {
		t.Fatalf("unexpected status %+v", s)
	}
	st.SetState(StateStopped)
	if s := st.Snapshot(); s.Error != "" {
		t.Fatalf("error not cleared: %+v", s)
	}
}
