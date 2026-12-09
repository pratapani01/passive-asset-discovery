package analysis

// find returns the record of a MAC address in any scope (tests with one scope).
func (t *Tracker) find(mac string) (*device, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, d := range t.devices {
		if k.MAC == mac {
			return d, true
		}
	}
	return nil, false
}
