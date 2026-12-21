package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLabScope(t *testing.T) {
	for _, tc := range []struct {
		listen, relay string
		mx, ok        bool
	}{
		{"127.0.0.1:0", "127.0.0.1:2525", false, true},
		{"[::1]:2525", "[::1]:1025", false, true},
		{"0.0.0.0:25", "127.0.0.1:1025", false, false},
		{"127.0.0.1:2525", "", false, false},
		{"127.0.0.1:2525", "192.0.2.1:25", false, false},
		{"127.0.0.1:2525", "localhost:25", false, false},
		{"127.0.0.1:2525", "127.0.0.1:1025", true, false},
	} {
		if got := validateLabScope(tc.listen, tc.relay, tc.mx) == nil; got != tc.ok {
			t.Fatalf("scope %+v: %v", tc, got)
		}
	}
}
func TestSpoolNoOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := ensurePrivateSpoolDir(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "capture.eml")
	if err := writeLabSpool(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeLabSpool(path, []byte("replacement")); err == nil {
		t.Fatal("replaced existing file")
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "first" {
		t.Fatal("evidence changed")
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("unsafe permissions")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary file leaked")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateSpoolDir(dir); err == nil {
		t.Fatal("accepted public spool")
	}
}
