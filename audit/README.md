# Offline mail evidence audit

This independent, standard-library-only Go module analyses files already acquired from an authorised environment. It makes no DNS requests, SMTP connections, or IMAP connections. It neither predicts delivery nor independently verifies SPF, DKIM, DMARC or ARC.

## Build and validation

From this directory with Go 1.23 or later:

    GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./...
    GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet ./...
    GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build -trimpath -o offline-audit .

## Analyse local evidence

    ./offline-audit -snapshot snapshot-input.json -eml original-input.eml -out evidence-001

Supply either or both inputs. The output path must be new. Use a private parent directory owned by the operator. On Unix the tool creates the directory with mode 0700 and files with mode 0600. Inputs are capped at 16 MiB each. A failed write may leave a partial directory; never treat a bundle without a complete report.json as a completed report.

Example synthetic snapshot:

    {
      "Domain": "example.test",
      "CapturedAt": "2026-12-20T00:00:00Z",
      "Records": [
        {"Name":"_dmarc.example.test","Type":"TXT","Status":"found","Values":["v=DMARC1; p=reject"]},
        {"Name":"example.test","Type":"MX","Status":"error","Detail":"resolver timeout"},
        {"Name":"_mta-sts.example.test","Type":"TXT","Status":"absent"}
      ]
    }

Status must be found, absent or error. A missing observation means not collected, not absent. The supplied capture timestamp and status are collector claims. Names must be within the declared domain; this is a consistency check, not proof of authorisation. Record types such as TXT, MX, TLSA, DNSKEY, DS and CNAME can be represented without special network access.

Outputs: unchanged original.eml and/or snapshot.json, SHA-256 and byte counts in report.json, observations.csv, and an escaped static report.html. Authentication-Results headers are unverified claims; all occurrences are retained. Reports may contain sensitive headers or DNS evidence. Do not publish them or commit them to version control.

The hashes detect accidental alteration when compared with a trusted manifest, but the manifest is not signed or a trusted timestamp. The report is not a forensic chain-of-custody system. Retain an independent copy or signed manifest if evidentiary requirements demand it.
