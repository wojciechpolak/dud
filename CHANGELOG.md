# Changelog

All notable changes to DUD will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) for public releases.

## [Unreleased]

## [3.0.1] - 2026-12-19

### Security

- Pin Go 1.27.5 for builds and security scans, and update `golang.org/x/net` to
  v0.64.0 and `golang.org/x/crypto` to v0.60.0.
- Update Wrangler, Miniflare, and transitive npm dependencies to address
  findings in `cross-spawn`, `glob`, `minimatch`, `semver`, and `ws`.

## [3.0.0] - 2026-11-11

### Added

- Add optical as a third transfer mode for messages, files, and collections,
  with native age encryption, an offline camera receiver, and native recovery.
  Send with `dud optical send` or the TUI and decrypt saved capsules with
  `dud optical decrypt`. Display QR symbols in a window or terminal, including
  Kitty graphics with automatic sizing in interactive Docker sessions. The
  browser handles ciphertext only; receiver hosting is opt-in through
  `DUD_OPTICAL_PWA_ENABLED`.
- Add reproducible native client packages with capability, dependency, and
  license provenance.

### Fixed

- Select Go 1.27.4 for builds and security scans to address GO-2026-6859.
- Require native release binaries and security scans to use the same Go
  toolchain.

## [2.7.0] - 2026-10-29

### Added

- Add `dud --tui`, a full-screen client with the same main actions as the
  interactive menu: send, receive, git, peers, status, setup, and tools. Support
  peer and dead drop transfers, Git checkpoints, delivery status, encryption
  keys, configuration inspection, and scoped local-state management. Existing
  CLI commands and the interactive menu retain their behavior.
- Initialize devices and pair peers through invitation creation and acceptance
  inside the TUI. Display the pairing code, server, and expiry while waiting;
  resume interrupted pairing with the same alias. Codes and enrollment secrets
  stay out of command arguments and command output.
- Include transfer progress, cancellation with command cleanup, verified
  collection previews, and explicit consent for destructive operations. Adapt
  text contrast to the terminal background and support Esc or Left arrow for
  menu navigation while preserving cursor movement in text fields.

## [2.6.2] - 2026-10-28

### Fixed

- Select Go 1.27.3 for builds to include the certificate verification fix for
  GO-2026-6809, and update `golang.org/x/net` to v0.62.0 for GO-2026-6860 and
  GO-2026-6866.
- Retain peer acknowledgements for an independent bounded TTL after completion,
  so payload expiry and capability renewal do not remove unread control events.
- Keep older control slots in the client's scan until an empty response confirms
  the queue is drained, including when event or byte limits split it into pages.

## [2.6.1] - 2026-10-16

### Added

- Add command-specific CLI help through `dud help COMMAND`, group help such as
  `dud peer help`, and `--help` or `-h` on commands and subcommands. Help lists
  relevant syntax, options, and examples, works offline without an initialized
  device, and preserves literal help text used as transfer data.

### Changed

- Shorten CLI recovery hints and put commands on separate lines. Pairing shows
  resume and cancel commands after interruptions; remote commands use `PEER`
  without a fabricated profile prefix. Reset hints follow the phase and device,
  and preserve consent and cancellation conditions.
- Report peer transfer status in one to three lines after `send`, `receive`,
  `git push`, and `git fetch`, including transfers from the interactive menu.
  Summaries distinguish queued work from unacknowledged deliveries and include
  active warnings and a next command. `-v` and `--verbose` expose full status
  details; diagnostic commands and JSON retain their complete reports.

## [2.6.0] - 2026-10-15

### Added

- Add `dud sync [PEER] --refresh-capabilities` to renew server authorization and
  resume queued work while preserving relationship keys and delivery sequences.
- Include next-step commands and their target device in CLI errors and waiting
  states for pairing, peer transfers, Git checkpoints, and relationship resets.
  Local commands preserve `DUD_PROFILE`; commands for the other device mark its
  unknown profile and alias as placeholders. JSON reports expose structured next
  steps.

### Changed

- Make repeated `dud peer reset PEER --yes` report a completed or cancelled
  reset without starting another generation. Starting another reset requires
  `--new`. Reset output explains confirmation, activation, and cancellation on
  each device.
- Guide queued sends and Git pushes toward `sync` to avoid duplicate deliveries.
  Show retry times in UTC, safe output paths for receive conflicts, and explicit
  confirmation or scoped previews for destructive recovery.

### Fixed

- Register capability lookups for the 30 days preceding renewal so retained
  control-slot proofs remain usable after a capability reissue. Expiry and
  revocation checks remain enforced.
- Check live server support before a confirmed peer relationship reset instead
  of refusing it based on a cached capability document.
- Restore the proposed state when replacing a cancelled reset in SQLite and D1,
  allowing the replacement to receive consent and activate. Accept only pending
  peer reset proposals, excluding cancellation receipts.
- Clear terminal pairing rendezvous records so cancelled or expired pairing
  attempts can restart with a fresh invitation.
- Include the required output destination in dead drop download instructions.
  Preserve HTTP exit codes while reporting recovery guidance and the original
  server's diagnostic command.

## [2.5.0] - 2026-10-10

### Added

- Report the server application version in `dud doctor`, `dud capabilities`, and
  their JSON output. Peer servers publish it on capability discovery without
  changing the deterministic capability document.
- Add Go static analysis: `gocyclo`, `errcheck`, `deadcode`, `goimports`,
  `govulncheck`, and `staticcheck`, plus a multichecker bundling the
  `golang.org/x/tools` analyzers that `go vet` leaves off. They are declared in
  `tools/`, a module separate from the two that ship, so nothing they depend on
  reaches the client binary, and `tools/go.sum` fixes the version of each one.
  `npm run analyze:go` runs them; the analyzers that report nothing block
  through `npm run check`, and the rest report on pull requests.
- Add `npm run check:tidy`, which fails if `go mod tidy` would change any
  module, so the pinned analyzer set always matches what the build uses.

### Removed

- Remove `headV2ChunkUploadPart`, a chunk upload probe nothing called. Its
  removal makes `deadcode` report nothing, so that analyzer now blocks.
- Stop reading the deprecated `tar.Header.Xattrs` and matching the deprecated
  `tar.TypeRegA` when inspecting a collection archive. An extended attribute
  arrives as a `SCHILY.xattr.*` record that the record check already rejects,
  and the reader reports a pre-POSIX regular file as `tar.TypeReg`, so both
  reads were redundant.

### Changed

- Build `govulncheck` from the pinned tools module instead of installing it at
  job time, so the scanner that runs is the version `tools/go.sum` hashes.
- Verify the Go language version of every module against
  `.github/supported-versions.json`, not the client module alone.
- Declare the terminal echo restore function inside the branch that uses it, so
  a visible prompt no longer assigns a value nothing reads.
- Promote `staticcheck` to a blocking analyzer. `ST1005` is off. Every error
  string it reported opens with the proper noun "Git", which the check reads as
  a sentence opening.
- Promote `errcheck` to a blocking analyzer. Every deferred `Close`, `Remove`,
  and terminal restore whose failure cannot change the result now discards its
  error explicitly. `-blank` and `-asserts` are off: a `_ =` here marks a
  discard the author chose, and a bare type assertion reads a field whose type a
  validator has already checked or whose type the standard library documents.

### Fixed

- Add the exact `dud peer resume PEER` and follow-up `dud receive PEER` commands
  to sequence-gap errors, and warn that the sender must resend skipped
  deliveries.
- Report a failed write of a command's own output. `dud flush`, `dud test`, and
  `dud upload --json` pass a response body through to standard output, and a
  short write there exited 0 as though the whole body had been written.

## [2.4.0] - 2026-09-12

### Added

- Add native Windows client support for AMD64 and ARM64, including Windows
  console prompts, Ctrl+C cleanup, per-user DACLs, non-blocking file locks,
  disk-space checks, atomic file replacement, and rooted collection extraction.
  Publish reproducible `.exe` release assets and run Windows-specific tests on
  `windows-latest`.

### Changed

- Reject collection paths, automatic output names, peer aliases, and profile
  names that Windows cannot store safely, including reserved device names,
  alternate data stream syntax, trailing dots or spaces, and invalid characters.
  Apply the same checks on every platform so paired devices agree on valid local
  names.

## [2.3.0] - 2026-09-11

### Added

- Add `dud peer reset PEER` for an authenticated peer relationship reset. Both
  devices sign the same transcript before the server atomically activates a
  fresh relationship ID and cryptographic generation. Reset preserves the peer
  alias, device trust, canonical origin, repository identity, and managed Git
  refs. The next Git push sends a complete checkpoint.
- Advertise peer relationship reset support during pairing and reject reset
  proposals before changing local state when either endpoint lacks it. Peer
  status, doctor, and JSON output report the proposal ID, both consents, server
  activation, exact abandoned-delivery counts, and the recovery command for an
  interrupted reset.
- Add durable peer relationship reset records to the memory, SQLite, and D1
  backends. D1 deployments must apply migration `0003_relationship_resets.sql`
  before serving reset requests.

### Fixed

- Fix rollback detection across the independent peer data and control chains.
  Signed outgoing high-water marks advertise queued work and do not halt a peer
  that has not read it. Contradictions against retained signed acknowledgements
  still halt the relationship and record both values, the field name, control
  descriptor, and relationship ID.
- Allow `dud peer revoke PEER --yes` to revoke a halted relationship without
  advancing either delivery chain. The client preserves the halt evidence and
  records the local profile as revoked after the server confirms revocation.

## [2.2.0] - 2026-09-08

### Added

- Add `DUD_DROP_BASE_URL` and `DUD_PEER_BASE_URL` so each transfer mode can
  select its bootstrap origin independently. `DUD_BASE_URL` remains the shared
  fallback, and a paired peer still uses the origin pinned in its profile.
- Add resumable chunked peer transfers, negotiated through server capabilities
  and signed peer acknowledgements. Regular files larger than 16 MiB stream into
  a private encrypted spool, and `dud sync PEER` resumes queued uploads after a
  connection failure or process restart.
- Resume downloads from verified encrypted chunks when repeating
  `dud receive PEER`. The receiver verifies the complete plaintext and installs
  the output atomically before advancing its receive watermark.
- Show live progress on stderr for peer `send`, `receive`, `sync`, and Git
  push/fetch. This covers single payloads, work within resumable chunks,
  verified reusable chunks, and queued retries. Terminals enable progress by
  default; `--progress` forces newline-delimited output and `--no-progress`
  disables it. Updates report the phase, encoded bytes, fixed-width percentage,
  rate, ETA, and elapsed time without changing JSON or stdout results. Dead drop
  commands keep their existing output.
- Report resumable transfers with descriptor digests and bytes remaining in
  `dud peer show`, `dud doctor`, and JSON output. Add
  `dud peer abandon PEER --id DIGEST --yes` to discard a saved transfer.
- Add durable upload leases, chunk storage, retry-safe commits, and cleanup
  across the memory, SQLite/filesystem, and D1/R2 backends. Uploads reserve
  their full ciphertext size and stay out of the inbox until commit.

### Changed

- Support up to 1 GiB of plaintext per chunked peer delivery, bounded by the
  server's staged-byte quota, which defaults to 200 MiB per capability.
- Add numbered D1 migration `0002_chunk_uploads.sql` for resumable upload
  storage. Apply pending migrations before deploying the Worker; existing
  relationships are preserved. The self-hosted server applies its SQLite schema
  migration on startup.

## [2.1.0] - 2026-08-28

### Added

- Add incremental peer Git synchronization with explicit selection, automatic
  complete-checkpoint recovery, bounded pack validation, and a complete
  checkpoint after every 16 persisted incrementals.
- Install the client with Homebrew on macOS and Linux:
  `brew install wojciechpolak/dud/dud`. The formula builds from the release tag
  with the flags release binaries use, and installs `age`, `git`, and `qrencode`
  alongside it. The name must be qualified: Homebrew's own index carries an
  unrelated formula named `dud`, so a bare `brew install dud` resolves to that
  one, and the two cannot be installed at the same time.
- Publish the tap formula from each stable release.
  `scripts/render-homebrew-formula.mjs` renders it from the release tag and the
  checksum of that tag's archive, and `.github/workflows/homebrew.yml` commits
  the result to `wojciechpolak/homebrew-dud`. Pre-release tags never reach the
  tap, and the workflow can be dispatched by hand to backfill a stable tag.

## [2.0.2] - 2026-08-15

## Fixed

- Collect assets before publishing

## [2.0.1] - 2026-08-15

### Added

- Add peer transfers: pair devices, address them by local alias, and securely
  send, receive, and sync files while keeping dead drops available.
- Add peer Git synchronization with complete checkpoints, safe validation,
  status reporting, and recovery controls.
- Add deployment and recovery guidance, compatibility checks, diagnostics, and
  reproducible release artifacts.

### Changed

- **Breaking:** rename `DUD_SECRET_TOKEN` to `DUD_DROP_SECRET`, and name every
  environment variable after the mode it configures — `DUD_DROP_*` for dead
  drops, `DUD_PEER_*` for peers. Rename it wherever it is configured: a
  deployment left on the old name answers `503` on upload and flush.
- **Breaking:** drop the `curl` subprocess. The client carries its own transport
  in Go — DoH, exactly TLS 1.3, and ECH — so the image ships no `curl`,
  `DUD_CURL_BIN` and `DUD_CONNECT_TO` are inert, and `DUD_ECH_MODE` takes `hard`
  or `off` in place of `hard` or `grease`.
- Unify peer and dead drop transfers on the built-in hardened transport, with
  consistent protections and output, including JSON results across commands.
- Restructure the documentation: the README now covers deployment and a first
  transfer, while the dead drop commands and `/v1` API, the client reference,
  and the development workflows moved into `docs/`, indexed by
  [`docs/README.md`](docs/README.md).

### Security

- Protect peer transfers with mutually confirmed pairing, authenticated
  delivery, revocation, and replay defenses; quarantine incoming Git data before
  updating repository references.

## [1.4.0] - 2026-06-10

### Added

- Add git bundle sync commands
- Add shell-init completion support
- Allow runtime DUD_IMAGE overrides in shell-init

### Changed

- Rewrite client entrypoint in Go

## [1.3.1] - 2026-06-09

### Fixed

- Upload QR payload regression

## [1.3.0] - 2026-05-26

### Added

- Add self-hosted dud server
- Add bundled send and extract receive flows
- Add --version to dud client
- Add public-key encryption mode and key aliases

### Fixed

- Include age in docker pin updater

### Chore

- Bump curl to 8.20.0
- Update dependencies

## [1.2.0] - 2026-05-12

### Added

- Add streaming client I/O and shell init wrapper

## [1.1.0] - 2026-05-03

### Added

- Dashed file IDs in upload responses for better readability, while keeping
  downloads compatible with either dashed IDs or the original raw 32-character
  lowercase hex form.
- Human-friendly upload success output in the client, with `--json` available
  for raw machine-readable responses.
- Terminal QR code output for uploaded file IDs in the Docker client.

### Changed

- The Docker client image now includes `qrencode` to render upload IDs as
  terminal QR codes.

## [1.0.0] - 2026-04-19

Initial public release.

### Added

- Cloudflare Worker backend with four endpoints: health check, upload, download,
  and admin flush.
- Client-side encryption via `age --passphrase` (ChaCha20-Poly1305); only
  ciphertext is sent to the Worker.
- Configurable TTL per upload (`15m` to `7d`, default `24h`).
- `--delete-after-read` flag for one-time retrieval.
- Opportunistic expiration sweep on every request; `/v1/admin/flush` for
  on-demand cleanup.
- Docker client image with `curl` compiled from source with ECH support and
  `age` for decryption.
- Transport hardening: DoH, TLS 1.3, and Encrypted Client Hello (`hard` mode by
  default).
- Constant-time secret token comparison to prevent timing attacks.
- Defensive response headers (`X-Content-Type-Options`, `X-Frame-Options`).
- Streaming upload and download with no server-side buffering (supports files up
  to 100 MB).
- `install` and `shell-alias` subcommands for convenient host-side wrappers.
