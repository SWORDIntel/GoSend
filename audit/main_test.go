package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const snap = `{"Domain":"example.test","CapturedAt":"2026-12-20T00:00:00Z","Records":[{"Name":"_dmarc.example.test","Type":"TXT","Status":"found","Values":["v=DMARC1; p=reject"]},{"Name":"example.test","Type":"MX","Status":"error","Detail":"timeout"},{"Name":"_mta-sts.example.test","Type":"TXT","Status":"absent"}]}`
const sample = "From: fixture@example.test\r\nAuthentication-Results: mx.example.test; dmarc=pass\r\nAuthentication-Results: other.example.test; dmarc=fail\r\nDKIM-Signature: d=example.test; s=fixture\r\nSubject: sample\r\n\r\nAuthentication-Results: body.example.test; dmarc=pass\r\n"

func TestSnapshot(t *testing.T) {
	s, err := parseSnapshot([]byte(snap))
	if err != nil || len(s.Records) != 3 || s.Records[1].Status != "error" || s.Records[2].Status != "absent" {
		t.Fatalf("snapshot: %#v %v", s, err)
	}
	for _, bad := range []string{strings.Replace(snap, "_dmarc.example.test", "example.test.invalid", 1), strings.Replace(snap, `"Status":"found"`, `"Status":"absent"`, 1), strings.Replace(snap, `"Status":"error"`, `"Status":"unknown"`, 1), snap + "{}"} {
		if _, err := parseSnapshot([]byte(bad)); err == nil {
			t.Fatalf("accepted invalid snapshot: %s", bad)
		}
	}
}
func TestMessage(t *testing.T) {
	m, err := parseMessage([]byte(sample))
	if err != nil || m.FromFields != 1 || m.DKIMSignatures != 1 || len(m.AuthenticationClaims) != 2 {
		t.Fatalf("message: %#v %v", m, err)
	}
	if !strings.Contains(m.Trust, "Unverified") || strings.Contains(strings.Join(m.AuthenticationClaims, " "), "body.example.test") {
		t.Fatal("incorrect trust or header boundary")
	}
}
func TestEvidenceBundle(t *testing.T) {
	dir := t.TempDir()
	eml := filepath.Join(dir, "in.eml")
	dns := filepath.Join(dir, "input.json")
	out := filepath.Join(dir, "bundle")
	for p, b := range map[string]string{eml: sample, dns: snap} {
		if err := os.WriteFile(p, []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-eml", eml, "-snapshot", dns, "-out", out}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	if err := run(args); err == nil {
		t.Fatal("overwrote evidence")
	}
	j, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	if err := json.Unmarshal(j, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Evidence) != 2 {
		t.Fatal("missing evidence")
	}
	for _, e := range r.Evidence {
		b, err := os.ReadFile(filepath.Join(out, e.File))
		if err != nil || describe(e.File, b) != e {
			t.Fatal("hash mismatch")
		}
	}
	for _, name := range []string{"original.eml", "snapshot.json", "report.json", "report.html", "observations.csv"} {
		st, err := os.Stat(filepath.Join(out, name))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("unsafe file: %s", name)
		}
	}
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0700 {
		t.Fatal("unsafe directory")
	}
	b, err := os.ReadFile(filepath.Join(out, "original.eml"))
	if err != nil || !bytes.Equal(b, []byte(sample)) {
		t.Fatal("original evidence changed")
	}
	h, err := renderHTML([]byte("<script>alert(1)</script>"))
	if err != nil || bytes.Contains(h, []byte("<script>")) {
		t.Fatal("unsafe HTML")
	}
}
