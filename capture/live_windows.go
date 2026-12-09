//go:build windows

package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/google/gopacket"
)

// Native live capture through the Windows Packet Monitor API (Pktmonapi.dll).
// No Npcap or Wireshark is needed. The DLL is loaded at run time, so the
// program still builds and starts on machines that do not have it.

const (
	pktmonAPIVersion = 0x00010000
	kindNetworkIface = 1
	hrAccessDenied   = 0x80070005
	maxSourceName    = 256
	specWindow       = 2048 // bytes of a data source spec searched for the MAC
	truncationSize   = 2048
	frameQueueSize   = 4096
)

type streamConfig struct {
	UserContext          uintptr
	EventCallback        uintptr
	DataCallback         uintptr
	BufferSizeMultiplier uint16
	TruncationSize       uint16
}

type dataDescriptor struct {
	Data                   uintptr
	DataSize               uint32
	MetadataOffset         uint32
	PacketOffset           uint32
	PacketLength           uint32
	MissedPacketWriteCount uint32
	MissedPacketReadCount  uint32
}

type pktmonError struct {
	step string
	hr   uint32
}

func (e *pktmonError) Error() string {
	return fmt.Sprintf("%s failed: 0x%08X", e.step, e.hr)
}

func check(step string, r1 uintptr) error {
	hr := uint32(r1)
	if hr == 0 {
		return nil
	}
	err := &pktmonError{step, hr}
	if hr == hrAccessDenied {
		return &PermissionError{Err: fmt.Errorf("%w: access denied, run the terminal as Administrator", err)}
	}
	return err
}

type rawFrame struct {
	data []byte
	ts   time.Time
}

type winLive struct {
	st     *StatusTracker
	frames chan rawFrame
	done   chan struct{}

	doneOnce  sync.Once
	closeOnce sync.Once
	mu        sync.Mutex
	err       error

	activeP, closeSessionP, closeStreamP, uninitP *syscall.Proc
	handle, stream, session                       uintptr
	specs                                         []uint64 // keeps the enumeration buffer alive
}

// Callbacks created with syscall.NewCallback are never freed and the runtime
// allows only a limited number of them, so they are created once.
var (
	callbackOnce  sync.Once
	dataCallback  uintptr
	eventCallback uintptr
	current       atomic.Pointer[winLive]
)

func ptrFrom(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func bytesAt(p uintptr, n int) []byte {
	return unsafe.Slice((*byte)(ptrFrom(p)), n)
}

func onData(context, data uintptr) uintptr {
	l := current.Load()
	if l == nil {
		return 0
	}
	d := (*dataDescriptor)(ptrFrom(data))
	if d.MissedPacketWriteCount != 0 || d.MissedPacketReadCount != 0 {
		l.st.DropN(uint64(d.MissedPacketWriteCount) + uint64(d.MissedPacketReadCount))
	}
	if uint64(d.PacketOffset)+uint64(d.PacketLength) > uint64(d.DataSize) || uint64(d.MetadataOffset)+20 > uint64(d.DataSize) {
		l.st.Skip()
		return 0
	}

	packetType := binary.LittleEndian.Uint16(bytesAt(d.Data+uintptr(d.MetadataOffset)+14, 2))
	// The callback memory is only valid until it returns: convert (which copies).
	frame, ok := toEthernet(packetType, bytesAt(d.Data+uintptr(d.PacketOffset), int(d.PacketLength)))
	if !ok {
		l.st.Skip()
		return 0
	}

	select {
	case l.frames <- rawFrame{frame, time.Now()}:
	default:
		l.st.Drop() // never block the driver callback
	}
	return 0
}

func onEvent(context, info, kind uintptr) uintptr {
	l := current.Load()
	if l == nil {
		return 0
	}
	switch kind {
	case 1: // stream stopped
		l.finish(nil)
	case 2: // fatal error
		reason := *(*uint32)(ptrFrom(info + 4))
		l.finish(fmt.Errorf("packet monitor stopped with a fatal error (reason %d)", reason))
	}
	return 0
}

func (l *winLive) finish(err error) {
	l.doneOnce.Do(func() {
		l.mu.Lock()
		l.err = err
		l.mu.Unlock()
		if err != nil {
			l.st.Fail(err, IsPermission(err))
		} else {
			l.st.SetState(StateStopped)
		}
		close(l.done)
	})
}

func readUTF16(p uintptr, limit int) string {
	chars := make([]uint16, 0, 32)
	for i := 0; i < limit; i++ {
		c := *(*uint16)(ptrFrom(p + uintptr(i*2)))
		if c == 0 {
			break
		}
		chars = append(chars, c)
	}
	return syscall.UTF16ToString(chars)
}

type dataSource struct {
	name string
	ptr  uintptr
	spec []byte // window of the raw spec, empty if it could not be bounded
}

func enumSources(enum *syscall.Proc, handle uintptr) ([]dataSource, []uint64, error) {
	var need uintptr
	r1, _, _ := enum.Call(handle, kindNetworkIface, 0, 0, uintptr(unsafe.Pointer(&need)), 0)
	if need == 0 {
		return nil, nil, &pktmonError{"PacketMonitorEnumDataSources (size query)", uint32(r1)}
	}
	buf := make([]uint64, (need+7)/8)
	r1, _, _ = enum.Call(handle, kindNetworkIface, 0, need, uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&buf[0])))
	if err := check("PacketMonitorEnumDataSources", r1); err != nil {
		return nil, nil, err
	}

	base := uintptr(unsafe.Pointer(&buf[0]))
	end := base + uintptr(len(buf))*8
	count := int(*(*uint32)(ptrFrom(base)))
	if count > 4096 {
		return nil, nil, fmt.Errorf("data source count %d looks wrong", count)
	}

	ptrs := make([]uintptr, count)
	for i := range ptrs {
		ptrs[i] = *(*uintptr)(ptrFrom(base + 8 + uintptr(i)*8))
	}

	out := make([]dataSource, 0, count)
	for i, ptr := range ptrs {
		ds := dataSource{name: readUTF16(ptr+4, maxSourceName), ptr: ptr}
		// Only read raw bytes inside the buffer we own, and stop where the
		// next spec starts so one spec never contains another's bytes.
		if ptr >= base && ptr < end {
			limit := end
			for j, other := range ptrs {
				if j != i && other > ptr && other < limit {
					limit = other
				}
			}
			n := limit - ptr
			if n > specWindow {
				n = specWindow
			}
			ds.spec = append([]byte(nil), bytesAt(ptr, int(n))...)
		}
		out = append(out, ds)
	}
	return out, buf, nil
}

func chooseSource(sources []dataSource, iface string) (dataSource, error) {
	names := make([]string, len(sources))
	specs := make([][]byte, len(sources))
	for i, s := range sources {
		names[i] = s.name
		specs[i] = s.spec
	}
	list := strings.Join(names, ", ")

	// 1. Match by the MAC address of the Windows interface ("Wi-Fi").
	if nic, err := net.InterfaceByName(iface); err == nil {
		hits := matchByMAC(specs, nic.HardwareAddr)
		switch len(hits) {
		case 1:
			return sources[hits[0]], nil
		case 0:
		default:
			return dataSource{}, fmt.Errorf("%q matches several packet monitor data sources (%s), pass the driver name instead", iface, list)
		}
	}

	// 2. Match by the data source name itself (driver name, e.g. Netwtw10.sys).
	want := strings.ToLower(iface)
	var partial []dataSource
	for _, s := range sources {
		n := strings.ToLower(s.name)
		if n == want {
			return s, nil
		}
		if strings.Contains(n, want) {
			partial = append(partial, s)
		}
	}
	if len(partial) == 1 {
		return partial[0], nil
	}
	return dataSource{}, fmt.Errorf("cannot map interface %q to a packet monitor data source; available: %s (run `pktmon list` to see which is your adapter and pass its name)", iface, list)
}

// OpenLive starts a native capture on a Windows interface. The tshark path is
// ignored here.
func OpenLive(iface, _ string, st *StatusTracker) (PacketSource, error) {
	if iface == "" {
		return nil, errors.New("no interface given")
	}
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "Pktmonapi.dll")
	dll, err := syscall.LoadDLL(path)
	if err != nil {
		return nil, fmt.Errorf("Windows Packet Monitor is not available on this system: %w", err)
	}

	var missing error
	proc := func(n string) *syscall.Proc {
		p, e := dll.FindProc(n)
		if e != nil && missing == nil {
			missing = e
		}
		return p
	}
	initP := proc("PacketMonitorInitialize")
	uninitP := proc("PacketMonitorUninitialize")
	createSessionP := proc("PacketMonitorCreateLiveSession")
	activeP := proc("PacketMonitorSetSessionActive")
	closeSessionP := proc("PacketMonitorCloseSessionHandle")
	attachP := proc("PacketMonitorAttachOutputToSession")
	enumP := proc("PacketMonitorEnumDataSources")
	addSourceP := proc("PacketMonitorAddSingleDataSourceToSession")
	createStreamP := proc("PacketMonitorCreateRealtimeStream")
	closeStreamP := proc("PacketMonitorCloseRealtimeStream")
	if missing != nil {
		return nil, fmt.Errorf("this Windows version lacks a Packet Monitor function: %w", missing)
	}

	l := &winLive{
		st:            st,
		frames:        make(chan rawFrame, frameQueueSize),
		done:          make(chan struct{}),
		activeP:       activeP,
		closeSessionP: closeSessionP,
		closeStreamP:  closeStreamP,
		uninitP:       uninitP,
	}

	r1, _, _ := initP.Call(pktmonAPIVersion, 0, uintptr(unsafe.Pointer(&l.handle)))
	if err := check("PacketMonitorInitialize", r1); err != nil {
		return nil, err
	}
	// From here on, a failure must release what was created.
	fail := func(err error) (PacketSource, error) {
		l.release()
		return nil, err
	}

	sources, keep, err := enumSources(enumP, l.handle)
	if err != nil {
		return fail(err)
	}
	l.specs = keep
	chosen, err := chooseSource(sources, iface)
	if err != nil {
		return fail(err)
	}

	callbackOnce.Do(func() {
		dataCallback = syscall.NewCallback(onData)
		eventCallback = syscall.NewCallback(onEvent)
	})
	current.Store(l)

	cfg := streamConfig{
		EventCallback:        eventCallback,
		DataCallback:         dataCallback,
		BufferSizeMultiplier: 4,
		TruncationSize:       truncationSize,
	}
	r1, _, _ = createStreamP.Call(l.handle, uintptr(unsafe.Pointer(&cfg)), uintptr(unsafe.Pointer(&l.stream)))
	if err := check("PacketMonitorCreateRealtimeStream", r1); err != nil {
		return fail(err)
	}

	sessionName, _ := syscall.UTF16PtrFromString("passive-asset-discovery")
	r1, _, _ = createSessionP.Call(l.handle, uintptr(unsafe.Pointer(sessionName)), uintptr(unsafe.Pointer(&l.session)))
	if err := check("PacketMonitorCreateLiveSession", r1); err != nil {
		return fail(err)
	}
	r1, _, _ = attachP.Call(l.session, l.stream)
	if err := check("PacketMonitorAttachOutputToSession", r1); err != nil {
		return fail(err)
	}
	r1, _, _ = addSourceP.Call(l.session, chosen.ptr)
	if err := check("PacketMonitorAddSingleDataSourceToSession", r1); err != nil {
		return fail(err)
	}
	r1, _, _ = activeP.Call(l.session, 1)
	if err := check("PacketMonitorSetSessionActive(true)", r1); err != nil {
		return fail(err)
	}

	st.SetState(StateRunning)
	return l, nil
}

func (l *winLive) packet(f rawFrame) gopacket.Packet {
	l.st.Packet()
	p := newEthernetPacket(f.data, f.ts)
	if p.ErrorLayer() != nil {
		l.st.Undecodable()
	}
	return p
}

// Next blocks until a frame arrives or the capture ends. It returns io.EOF
// after a clean stop and the failure otherwise.
func (l *winLive) Next() (gopacket.Packet, error) {
	select {
	case f := <-l.frames:
		return l.packet(f), nil
	case <-l.done:
		select {
		case f := <-l.frames:
			return l.packet(f), nil
		default:
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.err != nil {
			return nil, l.err
		}
		return nil, io.EOF
	}
}

func (l *winLive) release() {
	if l.session != 0 {
		l.activeP.Call(l.session, 0)
	}
	if l.stream != 0 {
		l.closeStreamP.Call(l.stream)
	}
	if l.session != 0 {
		l.closeSessionP.Call(l.session)
	}
	current.CompareAndSwap(l, nil)
	if l.handle != 0 {
		l.uninitP.Call(l.handle)
	}
}

func (l *winLive) Close() error {
	l.closeOnce.Do(func() {
		l.release()
		l.finish(nil)
	})
	return nil
}
