package analysis

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func randomMAC(i int) string {
	return fmt.Sprintf("02:00:%02x:%02x:%02x:%02x", byte(i>>24), byte(i>>16), byte(i>>8), byte(i))
}

// An endless stream of new MAC addresses must not grow memory without bound,
// and the loss must be visible.
func TestDeviceLimitEvictsOldestAndReports(t *testing.T) {
	const router = "04:70:56:f8:63:87"
	tracker := NewTracker()
	tracker.maxDevices = 100

	// The router becomes the gateway: a packet with a public source address.
	tracker.Add(tcpPacket(t, timeZero, router, "02:00:00:00:00:99", "8.8.8.8", "192.168.1.50", 443, 40000, "x"))
	for i := 0; i < 1000; i++ {
		ts := timeZero.Add(time.Duration(i+1) * time.Second)
		tracker.Add(tcpPacket(t, ts, randomMAC(i), router, "192.168.1.50", "192.168.1.1", 1, 2, "x"))
	}

	if n := len(tracker.devices); n > 100 {
		t.Fatalf("%d devices kept, limit is 100", n)
	}
	if _, ok := tracker.devices[router]; !ok {
		t.Error("the gateway was evicted")
	}
	if _, ok := tracker.devices[randomMAC(999)]; !ok {
		t.Error("the most recent device was evicted")
	}
	if _, ok := tracker.devices[randomMAC(0)]; ok {
		t.Error("the oldest device was kept")
	}
	if got := tracker.Network().Evicted; got == 0 || int(got)+len(tracker.devices) < 1000 {
		t.Errorf("evicted = %d with %d kept, want the loss to be reported", got, len(tracker.devices))
	}
}

func TestPerDeviceLimits(t *testing.T) {
	d := &device{ports: map[int]bool{}}
	for i := 0; i < 1000; i++ {
		d.addEvidence(fmt.Sprintf("evidence %d", i))
	}
	if len(d.evidence) != maxEvidence {
		t.Errorf("%d evidence entries, limit is %d", len(d.evidence), maxEvidence)
	}
}

// The viewer polls while capture adds packets: run under -race.
func TestConcurrentAddSnapshotNetwork(t *testing.T) {
	tracker := NewTracker()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					tracker.Snapshot()
					tracker.Network()
				}
			}
		}()
	}
	for i := 0; i < 2000; i++ {
		tracker.Add(tcpPacket(t, timeZero.Add(time.Duration(i)*time.Millisecond), randomMAC(i%50), "04:70:56:f8:63:87", "192.168.1.50", "192.168.1.1", 1, 2, "x"))
	}
	close(stop)
	wg.Wait()
}
