//go:build windows

package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	apiVersion1      = 0x00010000
	kindNetworkIface = 1
	hrAccessDenied   = 0x80070005
	maxSourceName    = 256
)

var packetTypeNames = []string{"unknown", "ethernet", "wifi", "ip", "http", "tcp", "udp", "arp", "icmp", "esp", "ah", "l4payload"}
var directionNames = []string{"unspecified", "in", "out", "rx", "tx", "ingress", "egress"}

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

type dataSource struct {
	index int
	kind  uint32
	name  string
	ptr   uintptr
}

var stats struct {
	packets, missedWrite, missedRead, repeated atomic.Int64
	ipv4, ipv6, arp, otherEther, tooShort      atomic.Int64
	types                                      [16]atomic.Int64
	dirs                                       [8]atomic.Int64

	dot11                                  [4][16]atomic.Int64
	dot11Protected, dot11Clear, snapFound  atomic.Int64
	snapIPv4, snapIPv6, snapARP, snapOther atomic.Int64

	mu         sync.Mutex
	components map[uint16]int64
	events     []string
}

func ptrFrom(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func bytesAt(p uintptr, n int) []byte {
	return unsafe.Slice((*byte)(ptrFrom(p)), n)
}

func onData(context, data uintptr) uintptr {
	d := (*dataDescriptor)(ptrFrom(data))
	stats.packets.Add(1)
	stats.missedWrite.Add(int64(d.MissedPacketWriteCount))
	stats.missedRead.Add(int64(d.MissedPacketReadCount))

	if uint64(d.MetadataOffset)+20 <= uint64(d.DataSize) {
		meta := bytesAt(d.Data+uintptr(d.MetadataOffset), 20)
		if binary.LittleEndian.Uint16(meta[10:]) > 1 {
			stats.repeated.Add(1)
		}
		if dir := binary.LittleEndian.Uint16(meta[12:]); int(dir) < len(stats.dirs) {
			stats.dirs[dir].Add(1)
		}
		if typ := binary.LittleEndian.Uint16(meta[14:]); int(typ) < len(stats.types) {
			stats.types[typ].Add(1)
		}
		component := binary.LittleEndian.Uint16(meta[16:])
		stats.mu.Lock()
		stats.components[component]++
		stats.mu.Unlock()
	}

	if uint64(d.PacketOffset)+uint64(d.PacketLength) <= uint64(d.DataSize) && d.PacketLength >= 14 {
		n := int(d.PacketLength)
		if n > 48 {
			n = 48
		}
		frame := bytesAt(d.Data+uintptr(d.PacketOffset), n)
		switch binary.BigEndian.Uint16(frame[12:]) {
		case 0x0800:
			stats.ipv4.Add(1)
		case 0x86dd:
			stats.ipv6.Add(1)
		case 0x0806:
			stats.arp.Add(1)
		default:
			stats.otherEther.Add(1)
		}
		classifyDot11(frame)
	} else {
		stats.tooShort.Add(1)
	}
	return 0
}

func classifyDot11(f []byte) {
	if len(f) < 24 {
		return
	}
	typ := int(f[0]>>2) & 3
	sub := int(f[0] >> 4)
	stats.dot11[typ][sub].Add(1)
	if typ != 2 {
		return
	}

	flags := f[1]
	if flags&0x40 != 0 {
		stats.dot11Protected.Add(1)
		return
	}
	stats.dot11Clear.Add(1)

	hdr := 24
	if flags&0x03 == 0x03 {
		hdr += 6
	}
	if sub&8 != 0 {
		hdr += 2
		if flags&0x80 != 0 {
			hdr += 4
		}
	}
	if len(f) < hdr+8 || f[hdr] != 0xaa || f[hdr+1] != 0xaa || f[hdr+2] != 0x03 {
		return
	}
	stats.snapFound.Add(1)
	switch binary.BigEndian.Uint16(f[hdr+6:]) {
	case 0x0800:
		stats.snapIPv4.Add(1)
	case 0x86dd:
		stats.snapIPv6.Add(1)
	case 0x0806:
		stats.snapARP.Add(1)
	default:
		stats.snapOther.Add(1)
	}
}

func onEvent(context, info, kind uintptr) uintptr {
	var msg string
	switch kind {
	case 0:
		msg = fmt.Sprintf("started: buffer %d bytes, truncation %d", *(*uint32)(ptrFrom(info)), *(*uint16)(ptrFrom(info + 4)))
	case 1, 2:
		name := "stopped"
		if kind == 2 {
			name = "fatal error"
		}
		msg = fmt.Sprintf("%s: fatal=%d reason=%d", name, *(*uint8)(ptrFrom(info)), *(*uint32)(ptrFrom(info + 4)))
	case 3:
		msg = fmt.Sprintf("process info: warning=%d reason=%d", *(*uint8)(ptrFrom(info)), *(*uint32)(ptrFrom(info + 4)))
	default:
		msg = fmt.Sprintf("event kind %d", kind)
	}
	stats.mu.Lock()
	if len(stats.events) < 20 {
		stats.events = append(stats.events, msg)
	}
	stats.mu.Unlock()
	return 0
}

type hrError struct {
	step string
	hr   uint32
}

func (e hrError) Error() string {
	if e.hr == hrAccessDenied {
		return fmt.Sprintf("%s failed: access denied (0x%08X), run the terminal as Administrator", e.step, e.hr)
	}
	return fmt.Sprintf("%s failed: 0x%08X", e.step, e.hr)
}

func check(step string, r1 uintptr) error {
	if hr := uint32(r1); hr != 0 {
		return hrError{step, hr}
	}
	return nil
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

func enumSources(enum *syscall.Proc, handle uintptr) ([]dataSource, []uint64, error) {
	var need uintptr
	r1, _, _ := enum.Call(handle, kindNetworkIface, 0, 0, uintptr(unsafe.Pointer(&need)), 0)
	if need == 0 {
		return nil, nil, hrError{"PacketMonitorEnumDataSources (size query)", uint32(r1)}
	}

	buf := make([]uint64, (need+7)/8)
	r1, _, _ = enum.Call(handle, kindNetworkIface, 0, need, uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&buf[0])))
	if err := check("PacketMonitorEnumDataSources", r1); err != nil {
		return nil, nil, err
	}

	base := uintptr(unsafe.Pointer(&buf[0]))
	count := int(*(*uint32)(ptrFrom(base)))
	if count > 4096 {
		return nil, nil, fmt.Errorf("data source count %d looks wrong", count)
	}

	sources := make([]dataSource, 0, count)
	for i := 0; i < count; i++ {
		ptr := *(*uintptr)(ptrFrom(base + 8 + uintptr(i)*8))
		sources = append(sources, dataSource{
			index: i,
			kind:  *(*uint32)(ptrFrom(ptr)),
			name:  readUTF16(ptr+4, maxSourceName),
			ptr:   ptr,
		})
	}
	return sources, buf, nil
}

func pickSource(sources []dataSource, wanted string) (dataSource, error) {
	wanted = strings.ToLower(wanted)
	var partial []dataSource
	for _, s := range sources {
		name := strings.ToLower(s.name)
		if name == wanted {
			return s, nil
		}
		if strings.Contains(name, wanted) {
			partial = append(partial, s)
		}
	}
	switch len(partial) {
	case 0:
		return dataSource{}, fmt.Errorf("no data source matches %q, use -list to see the names", wanted)
	case 1:
		return partial[0], nil
	}
	names := make([]string, len(partial))
	for i, s := range partial {
		names[i] = fmt.Sprintf("%q", s.name)
	}
	return dataSource{}, fmt.Errorf("%q matches several data sources (%s), use the full name", wanted, strings.Join(names, ", "))
}

func name(table []string, i int) string {
	if i < len(table) {
		return table[i]
	}
	return fmt.Sprintf("type%d", i)
}

func printSummary(seconds int) {
	fmt.Println()
	fmt.Printf("Captured for %d seconds. Only counts are shown, no packet content is kept.\n", seconds)
	fmt.Printf("packets delivered:        %d\n", stats.packets.Load())
	fmt.Printf("missed before write:      %d\n", stats.missedWrite.Load())
	fmt.Printf("missed during read:       %d\n", stats.missedRead.Load())
	fmt.Printf("seen more than once:      %d (AppearanceCount > 1)\n", stats.repeated.Load())

	fmt.Println("packet types:")
	for i := range stats.types {
		if n := stats.types[i].Load(); n > 0 {
			fmt.Printf("  %-10s %d\n", name(packetTypeNames, i), n)
		}
	}
	fmt.Println("direction tags:")
	for i := range stats.dirs {
		if n := stats.dirs[i].Load(); n > 0 {
			fmt.Printf("  %-12s %d\n", name(directionNames, i), n)
		}
	}
	fmt.Printf("frame starts like Ethernet: IPv4 %d, IPv6 %d, ARP %d, other %d, too short %d\n",
		stats.ipv4.Load(), stats.ipv6.Load(), stats.arp.Load(), stats.otherEther.Load(), stats.tooShort.Load())

	fmt.Println("if frames are 802.11 (type 0 management, 1 control, 2 data):")
	for t := range stats.dot11 {
		for sub := range stats.dot11[t] {
			if n := stats.dot11[t][sub].Load(); n > 0 {
				fmt.Printf("  type %d subtype %d: %d\n", t, sub, n)
			}
		}
	}
	fmt.Printf("802.11 data frames: protected (encrypted) %d, readable %d\n", stats.dot11Protected.Load(), stats.dot11Clear.Load())
	fmt.Printf("readable data frames with LLC/SNAP: %d (IPv4 %d, IPv6 %d, ARP %d, other %d)\n",
		stats.snapFound.Load(), stats.snapIPv4.Load(), stats.snapIPv6.Load(), stats.snapARP.Load(), stats.snapOther.Load())

	stats.mu.Lock()
	defer stats.mu.Unlock()
	ids := make([]int, 0, len(stats.components))
	for id := range stats.components {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	fmt.Printf("components that reported packets: %d\n", len(ids))
	for _, id := range ids {
		fmt.Printf("  component %d: %d\n", id, stats.components[uint16(id)])
	}
	fmt.Println("stream events:")
	for _, e := range stats.events {
		fmt.Println(" ", e)
	}
}

func run(list bool, source string, seconds int, trunc uint) error {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "Pktmonapi.dll")
	dll, err := syscall.LoadDLL(path)
	if err != nil {
		return err
	}
	defer dll.Release()

	proc := func(n string) *syscall.Proc {
		p, e := dll.FindProc(n)
		if e != nil && err == nil {
			err = e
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
	if err != nil {
		return err
	}

	var handle uintptr
	r1, _, _ := initP.Call(apiVersion1, 0, uintptr(unsafe.Pointer(&handle)))
	if err := check("PacketMonitorInitialize", r1); err != nil {
		return err
	}
	defer uninitP.Call(handle)

	sources, keep, err := enumSources(enumP, handle)
	if err != nil {
		return err
	}
	defer func() { _ = keep }()

	if list {
		fmt.Printf("%d network interface data sources:\n", len(sources))
		for _, s := range sources {
			fmt.Printf("  [%d] %s\n", s.index, s.name)
		}
		return nil
	}
	if source == "" {
		return fmt.Errorf("pass -source <name> (use -list to see the names)")
	}
	chosen, err := pickSource(sources, source)
	if err != nil {
		return err
	}
	if trunc == 0 || trunc > 9000 {
		return fmt.Errorf("-trunc must be between 1 and 9000")
	}
	fmt.Printf("Listening on %q for %d seconds (passive, nothing is sent)\n", chosen.name, seconds)

	stats.components = make(map[uint16]int64)
	cfg := streamConfig{
		EventCallback:        syscall.NewCallback(onEvent),
		DataCallback:         syscall.NewCallback(onData),
		BufferSizeMultiplier: 4,
		TruncationSize:       uint16(trunc),
	}

	var stream uintptr
	r1, _, _ = createStreamP.Call(handle, uintptr(unsafe.Pointer(&cfg)), uintptr(unsafe.Pointer(&stream)))
	if err := check("PacketMonitorCreateRealtimeStream", r1); err != nil {
		return err
	}
	defer closeStreamP.Call(stream)

	sessionName, _ := syscall.UTF16PtrFromString("passive-asset-discovery-probe")
	var session uintptr
	r1, _, _ = createSessionP.Call(handle, uintptr(unsafe.Pointer(sessionName)), uintptr(unsafe.Pointer(&session)))
	if err := check("PacketMonitorCreateLiveSession", r1); err != nil {
		return err
	}
	defer closeSessionP.Call(session)

	r1, _, _ = attachP.Call(session, stream)
	if err := check("PacketMonitorAttachOutputToSession", r1); err != nil {
		return err
	}
	r1, _, _ = addSourceP.Call(session, chosen.ptr)
	if err := check("PacketMonitorAddSingleDataSourceToSession", r1); err != nil {
		return err
	}

	r1, _, _ = activeP.Call(session, 1)
	if err := check("PacketMonitorSetSessionActive(true)", r1); err != nil {
		return err
	}
	defer activeP.Call(session, 0)

	time.Sleep(time.Duration(seconds) * time.Second)

	r1, _, _ = activeP.Call(session, 0)
	if err := check("PacketMonitorSetSessionActive(false)", r1); err != nil {
		return err
	}
	printSummary(seconds)
	return nil
}

func main() {
	list := flag.Bool("list", false, "list the network interface data sources and exit")
	source := flag.String("source", "", "name of the data source to listen on, for example Wi-Fi")
	seconds := flag.Int("seconds", 10, "how long to listen")
	trunc := flag.Uint("trunc", 2048, "bytes kept per packet (1 to 9000)")
	flag.Parse()

	if err := run(*list, *source, *seconds, *trunc); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
