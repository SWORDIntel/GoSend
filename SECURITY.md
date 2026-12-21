# Security and validation gates

## Supported scope

The offline audit module is independent of the legacy SMTP application, uses only the Go standard library and makes no network connections. Only inspect evidence acquired with authorisation. Protect input EMLs and output reports; they may contain personal or confidential information.

The legacy listener must remain in an isolated local laboratory with a non-forwarding sink and blocked external egress. Loopback alone is not proof that the local relay cannot forward externally. Other legacy delivery, scanning and provider-discovery paths have not been hardened and are not supported by this review. No live-mail or external relay tests were performed.

## Changes and limitations

- Public SMTP deployment and the legacy system installer are retired; existing installations are not modified by this branch.
- The listener rejects non-literal-loopback binds and relays, direct MX mode, incomplete auth configuration and invalid TLS configuration before listening.
- New spool directories must be private; individual new spool files are written to a private temporary file, synced and linked into place without overwriting. Metadata is published after the message; recovery rejects paths outside the expected spool file. This is not a complete transactional or crash-durable spool: directory entries are not fsynced, and failed-job movement, recovery of orphan messages, queue limits and retry semantics still need review.
- Received authentication headers are claims, not verified signatures; a reported DMARC pass does not identify its alignment mechanism.
- The legacy DNS ranking command is retired; the historical verdict engine and tests remain in the source and are not authoritative. The offline module distinguishes provided DNS absence from provided lookup error but does not perform DNS collection, public-suffix resolution, policy evaluation or independent authentication verification.

## Validation

The independent audit module was tested, vetted and built locally with Go 1.23.2 and networking disabled for dependency resolution. Its three source/module blob IDs were checked against the tested files. The isolated lab-scope and spool helper regression tests and vet also passed with Go 1.23.2. The complete legacy module declares Go 1.27.2 and was not compiled or integration-tested in this environment. Do not merge the legacy hardening without running the full test suite in an isolated lab using the declared toolchain.

No GitHub Actions or external deployment were introduced. Signed releases, SBOM, cryptographic verification of signatures, trusted timestamps, additional policy interpretation, continuous monitoring and a live dashboard are not implemented. Resolve the upstream licensing status before redistribution or releases.
