package capture

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
)

// fakeSource blocks in Next until it is closed or told to fail.
type fakeSource struct {
	done chan struct{}
	err  chan error
	once sync.Once
}

func newFake() *fakeSource { return &fakeSource{done: make(chan struct{}), err: make(chan error, 1)} }

func (f *fakeSource) Next() (gopacket.Packet, error) {
	select {
	case e := <-f.err:
		return nil, e
	case <-f.done:
		return nil, io.EOF
	}
}
func (f *fakeSource) Close() error { f.once.Do(func() { close(f.done) }); return nil }

func consume(src PacketSource) error {
	for {
		if _, err := src.Next(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func fast(int) time.Duration { return time.Millisecond }

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestSupervisorRestartsAfterFailure(t *testing.T) {
	st := NewStatusTracker("Wi-Fi")
	var opens atomic.Int32
	srcs := make(chan *fakeSource, 5)
	sup := &Supervisor{
		Status: st, Backoff: fast, Consume: consume,
		Open: func() (PacketSource, error) {
			opens.Add(1)
			f := newFake()
			srcs <- f
			return f, nil
		},
	}
	go sup.Run()
	first := <-srcs
	first.err <- errors.New("packet monitor stopped with a fatal error")
	second := <-srcs
	_ = second
	waitFor(t, func() bool { return st.Snapshot().Restarts == 1 })
	if opens.Load() != 2 {
		t.Fatalf("opens = %d", opens.Load())
	}
	sup.Stop()
}

func TestSupervisorKeepsTryingWhenOpenFails(t *testing.T) {
	st := NewStatusTracker("Wi-Fi")
	var opens atomic.Int32
	sup := &Supervisor{
		Status: st, Backoff: fast, Consume: consume,
		Open: func() (PacketSource, error) {
			if opens.Add(1) < 3 {
				return nil, errors.New("adapter not ready")
			}
			return newFake(), nil
		},
	}
	go sup.Run()
	waitFor(t, func() bool { return opens.Load() >= 3 })
	sup.Stop()
}

func TestSupervisorDoesNotRetryPermissionDenied(t *testing.T) {
	st := NewStatusTracker("Wi-Fi")
	var opens atomic.Int32
	sup := &Supervisor{
		Status: st, Backoff: fast, Consume: consume,
		Open: func() (PacketSource, error) {
			opens.Add(1)
			return nil, &PermissionError{Err: errors.New("access denied")}
		},
	}
	sup.Run() // returns by itself
	if opens.Load() != 1 || st.Snapshot().State != StatePermissionRequired {
		t.Fatalf("opens=%d state=%s", opens.Load(), st.Snapshot().State)
	}
}

func TestSupervisorStopEndsRun(t *testing.T) {
	st := NewStatusTracker("Wi-Fi")
	ready := make(chan struct{})
	sup := &Supervisor{
		Status: st, Backoff: fast, Consume: consume,
		Open: func() (PacketSource, error) {
			select {
			case ready <- struct{}{}:
			default:
			}
			return newFake(), nil
		},
	}
	finished := make(chan struct{})
	go func() { sup.Run(); close(finished) }()
	<-ready
	sup.Stop()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after Stop")
	}
	if st.Snapshot().Restarts != 0 {
		t.Fatal("a stop must not count as a restart")
	}
}

func TestSupervisorRestartsAfterSleep(t *testing.T) {
	st := NewStatusTracker("Wi-Fi")
	var mu sync.Mutex
	clock := time.Unix(1000, 0)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	srcs := make(chan *fakeSource, 5)
	sup := &Supervisor{
		Status: st, Backoff: fast, Consume: consume, Now: now, Tick: 5 * time.Millisecond,
		Open: func() (PacketSource, error) { f := newFake(); srcs <- f; return f, nil },
	}
	go sup.Run()
	<-srcs
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	clock = clock.Add(time.Hour) // the computer slept for an hour
	mu.Unlock()
	<-srcs // a second capture was opened
	waitFor(t, func() bool { return st.Snapshot().Restarts >= 1 })
	if e := st.Snapshot().Error; e == "" {
		t.Fatal("expected the reason to be recorded")
	}
	sup.Stop()
}
