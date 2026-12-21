# GoSend
This is imcomplete code, because I coudn't find any SMTP sevrers.


## Defensive hardening review

The independently tested [offline audit module](audit/README.md) is the supported entry point for defensive evidence analysis. It accepts locally acquired messages and DNS observations and produces private evidence bundles without contacting mail infrastructure.

Legacy SMTP code is experimental and unvalidated. The review branch confines the submission listener to a literal loopback address and a literal loopback lab relay; use an isolated network namespace with a non-forwarding mail sink and no external egress. The public deployment and destructive setup scripts are retired. The legacy domain-delivery ranking command is retired rather than presented as a validated security assessment. Other legacy commands and Python helpers are not supported or validated by this review. Do not run them against external systems.

The tracked prebuilt executable is removed from the review branch; it remains in upstream history. No replacement legacy executable is published. See [SECURITY.md](SECURITY.md) for limitations and validation gates.
