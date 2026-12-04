//go:build !windows

package capture

// OpenLive captures through tshark on systems without a native backend yet
// (native Linux and macOS capture is a later step).
func OpenLive(iface, tsharkPath string, st *StatusTracker) (PacketSource, error) {
	bin, err := FindTshark(tsharkPath)
	if err != nil {
		return nil, err
	}
	src, err := NewLiveSource(bin, iface)
	if err != nil {
		return nil, err
	}
	st.SetState(StateRunning)
	return countingSource{PacketSource: src, st: st}, nil
}
