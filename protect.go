package tun2dns

// DefaultProtect returns nil, meaning upstream connections use the default dial path.
// Config.ProtectSocket is reserved for future integration with dnsproxy dial hooks.
func DefaultProtect() func(uintptr) error {
	return nil
}
