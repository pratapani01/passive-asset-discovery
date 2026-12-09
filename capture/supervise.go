package capture

import (
	"errors"
	"sync"
	"time"
)

// Supervisor keeps a live capture going. When the capture ends without being
// asked to (the network adapter reset, Windows stopped the session, the
// computer slept) it opens a new one and the inventory carries on. A missing
// permission is not retried, because trying again cannot help.
type Supervisor struct {
	Open    func() (PacketSource, error)
	Consume func(PacketSource) error
	Status  *StatusTracker

	// Backoff is the wait before the nth new attempt. Tick is how often the
	// clock is checked to notice a sleep. Now is the clock. All three have
	// defaults and are only set by tests.
	Backoff func(n int) time.Duration
	Tick    time.Duration
	Now     func() time.Time

	mu      sync.Mutex
	src     PacketSource
	stopped bool
	stopCh  chan struct{}
}

// healthyRun is how long a capture must last before earlier failures are
// forgotten and the wait starts from the beginning again.
const healthyRun = 60 * time.Second

func defaultBackoff(n int) time.Duration {
	d := 2 * time.Second << uint(min(n, 4)) // 2s, 4s, 8s, 16s, 32s
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

func (s *Supervisor) init() {
	if s.Backoff == nil {
		s.Backoff = defaultBackoff
	}
	if s.Tick == 0 {
		s.Tick = 5 * time.Second
	}
	if s.Now == nil {
		s.Now = time.Now
	}
	s.mu.Lock()
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	s.mu.Unlock()
}

// Stop ends the supervised capture for good. Safe to call more than once.
func (s *Supervisor) Stop() {
	s.init()
	s.mu.Lock()
	if !s.stopped {
		s.stopped = true
		close(s.stopCh)
	}
	src := s.src
	s.mu.Unlock()
	if src != nil {
		src.Close()
	}
}

func (s *Supervisor) isStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

// wait sleeps for d and reports false if Stop was called meanwhile.
func (s *Supervisor) wait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-s.stopCh:
		return false
	}
}

// watchClock closes the source when the wall clock jumps forward by much more
// than one tick, which is what a sleep looks like from inside the program.
func (s *Supervisor) watchClock(src PacketSource, done <-chan struct{}, slept *bool, mu *sync.Mutex) {
	tick := time.NewTicker(s.Tick)
	defer tick.Stop()
	prev := s.Now().Round(0)
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			cur := s.Now().Round(0)
			if cur.Sub(prev) > 4*s.Tick {
				mu.Lock()
				*slept = true
				mu.Unlock()
				src.Close()
				return
			}
			prev = cur
		}
	}
}

// Run blocks until Stop is called or a permission error makes retrying
// pointless.
func (s *Supervisor) Run() {
	s.init()
	failures := 0
	for !s.isStopped() {
		src, err := s.Open()
		if err != nil {
			if IsPermission(err) {
				s.Status.Fail(err, true)
				return
			}
			s.Status.Reconnecting(err)
			if !s.wait(s.Backoff(failures)) {
				return
			}
			failures++
			continue
		}

		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			src.Close()
			return
		}
		s.src = src
		s.mu.Unlock()

		started := s.Now()
		done := make(chan struct{})
		var slept bool
		var smu sync.Mutex
		go s.watchClock(src, done, &slept, &smu)
		err = s.Consume(src)
		close(done)
		src.Close()

		s.mu.Lock()
		s.src = nil
		s.mu.Unlock()
		if s.isStopped() {
			return
		}

		smu.Lock()
		wasSleep := slept
		smu.Unlock()
		switch {
		case wasSleep:
			err = errors.New("the computer was asleep, capture restarted")
		case err == nil:
			err = errors.New("capture ended, restarted")
		}
		if s.Now().Sub(started) > healthyRun {
			failures = 0
		}
		s.Status.Reconnecting(err)
		if !s.wait(s.Backoff(failures)) {
			return
		}
		failures++
	}
}
