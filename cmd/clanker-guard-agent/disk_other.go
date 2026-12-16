//go:build !windows

package main

import "syscall"

// freeDiskMB reports the available space in megabytes, or -1 when unknown.
func freeDiskMB(dir string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize) / (1 << 20)
}
