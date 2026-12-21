package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

// The supported legacy listener is confined to a locally isolated test lab.
func literalLoopbackEndpoint(addr string, allowZero bool) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	p, err := strconv.Atoi(port)
	return ip != nil && ip.IsLoopback() && err == nil && p >= 0 && p <= 65535 && (allowZero || p != 0)
}

func validateLabScope(listen, relay string, directMX bool) error {
	if !literalLoopbackEndpoint(listen, true) {
		return fmt.Errorf("lab listener must bind a literal loopback address")
	}
	if directMX || !literalLoopbackEndpoint(relay, false) {
		return fmt.Errorf("lab listener requires a literal loopback test relay; direct MX is disabled")
	}
	return nil
}

func ensurePrivateSpoolDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("spool directory must be private and not a symlink: %s", dir)
	}
	return nil
}

// Publish a complete, synced file without replacing existing evidence.
// The metadata file is published after the message file by the caller.
func writeLabSpool(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".gosend-spool-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(tmp, path)
}
