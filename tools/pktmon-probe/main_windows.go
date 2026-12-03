//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const apiVersion1 = 0x00010000

var functions = []string{
	"PacketMonitorInitialize",
	"PacketMonitorUninitialize",
	"PacketMonitorCreateLiveSession",
	"PacketMonitorSetSessionActive",
	"PacketMonitorCloseSessionHandle",
	"PacketMonitorAttachOutputToSession",
	"PacketMonitorEnumDataSources",
	"PacketMonitorAddSingleDataSourceToSession",
	"PacketMonitorAddCaptureConstraint",
	"PacketMonitorCreateRealtimeStream",
	"PacketMonitorCloseRealtimeStream",
}

func main() {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "Pktmonapi.dll")
	fmt.Println("DLL:", path)

	dll, err := syscall.LoadDLL(path)
	if err != nil {
		fmt.Println("RESULT: cannot load the DLL:", err)
		os.Exit(1)
	}
	defer dll.Release()

	missing := 0
	for _, name := range functions {
		if _, err := dll.FindProc(name); err != nil {
			fmt.Printf("  missing  %s\n", name)
			missing++
		} else {
			fmt.Printf("  found    %s\n", name)
		}
	}

	initProc, err := dll.FindProc("PacketMonitorInitialize")
	if err != nil {
		fmt.Println("RESULT: PacketMonitorInitialize is not exported")
		os.Exit(1)
	}

	var handle uintptr
	r1, _, _ := initProc.Call(apiVersion1, 0, uintptr(unsafe.Pointer(&handle)))
	hr := uint32(r1)
	fmt.Printf("PacketMonitorInitialize returned 0x%08X\n", hr)

	if hr == 0 {
		if uninit, err := dll.FindProc("PacketMonitorUninitialize"); err == nil {
			uninit.Call(handle)
		}
	}

	switch {
	case missing > 0:
		fmt.Printf("RESULT: %d of %d functions are missing\n", missing, len(functions))
	case hr == 0:
		fmt.Println("RESULT: all functions found and the handle was opened")
	case hr == 0x80070005:
		fmt.Println("RESULT: access denied, run the terminal as Administrator and try again")
	default:
		fmt.Println("RESULT: functions found but initialize failed, send this output")
	}
}
