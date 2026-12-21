package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxInput = 16 << 20

var dnsName = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]*$`)
var rrType = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,15}$`)

type Observation struct {
	Name   string
	Type   string
	Status string
	Values []string
	Detail string
}
type Snapshot struct {
	Domain     string
	CapturedAt time.Time
	Records    []Observation
}
type Message struct {
	FromFields           int
	DKIMSignatures       int
	ARCSeals             int
	AuthenticationClaims []string
	ReturnPaths          []string
	Trust                string
}
type Evidence struct {
	File, SHA256 string
	Bytes        int
}
type Report struct {
	Schema      int
	CreatedAt   time.Time
	Evidence    []Evidence
	Snapshot    *Snapshot
	Message     *Message
	Limitations []string
}

func normalized(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }
func parseSnapshot(raw []byte) (*Snapshot, error) {
	var s Snapshot
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return nil, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	s.Domain = normalized(s.Domain)
	if !dnsName.MatchString(s.Domain) || strings.Contains(s.Domain, "_") || strings.Contains(s.Domain, "..") || !strings.Contains(s.Domain, ".") || s.CapturedAt.IsZero() {
		return nil, errors.New("domain and capture timestamp required")
	}
	seen := map[string]bool{}
	for i := range s.Records {
		r := &s.Records[i]
		r.Name = normalized(r.Name)
		r.Type = strings.ToUpper(r.Type)
		if !dnsName.MatchString(r.Name) || strings.Contains(r.Name, "..") || !rrType.MatchString(r.Type) || (r.Name != s.Domain && !strings.HasSuffix(r.Name, "."+s.Domain)) {
			return nil, fmt.Errorf("record %d invalid or outside declared domain", i)
		}
		key := r.Name + " " + r.Type
		if seen[key] {
			return nil, fmt.Errorf("duplicate observation: %s", key)
		}
		seen[key] = true
		switch r.Status {
		case "found":
			if len(r.Values) == 0 {
				return nil, fmt.Errorf("%s: found requires values", key)
			}
		case "absent", "error":
			if len(r.Values) != 0 {
				return nil, fmt.Errorf("%s: unexpected values", key)
			}
		default:
			return nil, fmt.Errorf("%s: invalid observation status", key)
		}
	}
	return &s, nil
}
func parseMessage(raw []byte) (*Message, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	h := m.Header
	return &Message{FromFields: len(h["From"]), DKIMSignatures: len(h["Dkim-Signature"]), ARCSeals: len(h["Arc-Seal"]), AuthenticationClaims: h["Authentication-Results"], ReturnPaths: h["Return-Path"], Trust: "Unverified header claims; no cryptographic or receiver trust verification."}, nil
}
func readInput(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxInput {
		return nil, errors.New("expected regular file <=16 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInput {
		return nil, errors.New("input exceeds 16 MiB")
	}
	return b, nil
}
func writePrivate(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
func describe(name string, b []byte) Evidence {
	return Evidence{name, fmt.Sprintf("%x", sha256.Sum256(b)), len(b)}
}
func renderCSV(r Report) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.Write([]string{"name", "type", "status", "value_count"}); err != nil {
		return nil, err
	}
	if r.Snapshot != nil {
		for _, o := range r.Snapshot.Records {
			if err := w.Write([]string{o.Name, o.Type, o.Status, strconv.Itoa(len(o.Values))}); err != nil {
				return nil, err
			}
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}
func renderHTML(raw []byte) ([]byte, error) {
	var b bytes.Buffer
	t := template.Must(template.New("report").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>GoSend offline audit</title><h1>Offline evidence report</h1><p>Observations and unverified claims, not delivery predictions.</p><pre>{{.}}</pre></html>`))
	if err := t.Execute(&b, string(raw)); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
func run(args []string) error {
	fs := flag.NewFlagSet("offline-audit", flag.ContinueOnError)
	dns := fs.String("snapshot", "", "local DNS observation JSON")
	eml := fs.String("eml", "", "original local EML")
	out := fs.String("out", "", "new private evidence directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || (*dns == "" && *eml == "") || fs.NArg() != 0 {
		return errors.New("specify -out and -snapshot or -eml")
	}
	r := Report{Schema: 1, CreatedAt: time.Now().UTC(), Limitations: []string{"No network access or message transmission.", "DNS status is supplied by the snapshot collector; absent and error are distinct.", "Header claims are not independent authentication verification; no inbox delivery prediction."}}
	files := map[string][]byte{}
	if *dns != "" {
		b, err := readInput(*dns)
		if err != nil {
			return err
		}
		r.Snapshot, err = parseSnapshot(b)
		if err != nil {
			return err
		}
		files["snapshot.json"] = b
		r.Evidence = append(r.Evidence, describe("snapshot.json", b))
	}
	if *eml != "" {
		b, err := readInput(*eml)
		if err != nil {
			return err
		}
		r.Message, err = parseMessage(b)
		if err != nil {
			return err
		}
		files["original.eml"] = b
		r.Evidence = append(r.Evidence, describe("original.eml", b))
	}
	j, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	j = append(j, '\n')
	csvBytes, err := renderCSV(r)
	if err != nil {
		return err
	}
	htmlBytes, err := renderHTML(j)
	if err != nil {
		return err
	}
	if err := os.Mkdir(*out, 0700); err != nil {
		return err
	}
	files["observations.csv"] = csvBytes
	files["report.html"] = htmlBytes
	for name, b := range files {
		if err := writePrivate(filepath.Join(*out, name), b); err != nil {
			return fmt.Errorf("incomplete evidence directory: %w", err)
		}
	}
	if err := writePrivate(filepath.Join(*out, "report.json"), j); err != nil {
		return fmt.Errorf("incomplete evidence directory: %w", err)
	}
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
