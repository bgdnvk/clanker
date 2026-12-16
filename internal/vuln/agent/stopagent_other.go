//go:build !windows

package agent

// stopRunningAgent is a no-op off Windows: Unix unlinks a running binary
// without complaint, so there is nothing to stop.
func stopRunningAgent() {}
