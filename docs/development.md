# Development

Local validation and development workflows. These are not deployment paths; for
those see the [README](../README.md#quick-start).

## 1. Repository layout

- `server/src/` — Worker code and Cloudflare adapters
- `server/src/node-server.ts` — the self-hosted Node server adapter
- `server/src/filesystem.ts` — the local-disk `BlobStore` implementation
- `server/` — backend, optical receiver PWA and Docker packaging
- `client/` — the Docker client image and the Go CLI under `client/cmd/dud/`
- `client/optical-sender/` — optical codec, capsule, renderer and development
  commands
- `server/optical-receiver/` — camera PWA, workers, builds and tests
- `tests/` — server and browser integration tests; Go tests live beside sources
- `migrations/d1` — the single idempotent D1 schema file
- `migrations/reset-d1.sql` — drops that schema so it can be applied again
- `tools/` — the static analyzers, in a module of their own
- `scripts/` — build, release, and offline verification gates

## 2. Commands

| Command                          | What it does                                       |
| -------------------------------- | -------------------------------------------------- |
| `npm run build`                  | TypeScript → `dist/`, Go client → `client/bin/dud` |
| `npm run build:optical:receiver` | build the static receiver and embedded assets      |
| `npm run build:client:optical`   | build the native-host window CLI and helper        |
| `npm run test:optical`           | corpus, client optical packages and receiver tests |
| `npm run check:optical:vectors`  | regenerate Go/TypeScript optical vectors           |
| `npm run build:client`           | only the Go binary                                 |
| `npm test`                       | build, then `node --test tests/*.test.mjs`         |
| `npm run test:client`            | `go test ./...` for the CLI                        |
| `npm run check`                  | the full gate CI runs                              |
| `npm run format`                 | `oxfmt` plus `gofmt` and `goimports`               |
| `npm run lint`                   | `oxlint` plus `go vet`                             |
| `npm run analyze:ts`             | server coverage, then Fallow analysis              |
| `npm run analyze:go`             | every Go static analyzer, without failing          |
| `npm run analyze:go:pending`     | the analyzers whose findings are open              |
| `npm run tools:go`               | build the analyzers into `bin/`                    |
| `npm run check:pins`             | offline supply-chain pin verification              |
| `npm run check:tidy`             | every Go module is tidy                            |
| `npm run check:docs`             | required documents, links, and terminology         |
| `npm run check:vectors`          | protocol test vectors on both sides                |
| `npm run test:e2e:v2`            | Dockerized end-to-end integration                  |
| `npm version minor`              | prepare, commit, and tag the next minor release    |
| `npx wrangler dev`               | run the Worker locally                             |

Run a single test file:

```sh
node --test tests/worker.test.mjs
```

`npm run check` runs formatting, lint, pins, module tidiness, documentation,
peer/optical vectors, Go analyzers, optical corpus and receiver tests, Go tests
and race tests, tool tests and the server/browser integration suite. Run it
before handing off a broad change; run `npm run test:e2e:v2` as well when
deployment or end-to-end peer behavior changes.

Run `npm run analyze:ts` separately for unused code, duplication and complexity
analysis. It regenerates `coverage/fallow/coverage-final.json` before invoking
Fallow, so source paths and function coverage match the checkout.

Use `npm version major`, `npm version minor`, or `npm version patch` to cut a
release commit and its `vMAJOR.MINOR.PATCH` tag. The command updates the package
manifest and lockfile, copies the version to the server defaults and examples,
and adds a dated heading below `Unreleased` in the changelog. Tests read the
release version from `package.json` or use independent fixture versions. It
stops before editing those files if any checked-in version has drifted from
`package.json`.

## 3. Go static analysis

The analyzers are declared in `tools/go.mod`, separate from the client and peer
vector generator modules. Nothing they depend on can appear in the dependency
graph of the client binary or of the protocol vector generator, and
`tools/go.sum` fixes the exact version of each one. `npm run tools:go` compiles
them into `bin/`, which is ignored by git; `npm run analyze:go` builds anything
missing and then runs them.

| Analyzer      | What it reports                                             | Blocks |
| ------------- | ----------------------------------------------------------- | ------ |
| `analyze`     | the x/tools passes `go vet` leaves off, as one multichecker | yes    |
| `deadcode`    | functions unreachable from `main`                           | yes    |
| `govulncheck` | known vulnerabilities in the modules the client calls       | yes    |
| `errcheck`    | unchecked error returns                                     | yes    |
| `staticcheck` | correctness, simplification, and style checks               | yes    |
| `gocyclo`     | functions above the cyclomatic complexity ceiling           | yes    |

How the scripts invoke them decides whether their output means anything:

- Each type-checking analyzer runs once per `GOOS`. An analyzer never examines a
  file that a build constraint excludes, and the client has separate terminal,
  process, and filesystem sources for each platform.
- `deadcode` runs with `-test`. The client is one `package main` whose tests sit
  beside the sources, so without it every helper that only a test calls reports
  as unreachable.
- `errcheck` runs without `-blank` and without `-asserts`. A `_ =` in this
  repository marks a discard the author chose, and a bare type assertion reads a
  field whose type a validator has already checked or whose type the standard
  library documents, so both flags would report code that states its intent.
- `gocyclo` reports every function above complexity 30, which is the ceiling
  this repository holds to. A function that exceeds it carries several
  independent stages in one body; split it into one function per stage rather
  than raising the ceiling. Set `GOCYCLO_OVER` to survey a different one.

An analyzer that reports nothing on this tree blocks. `npm run check` calls
`analyze:go:gate`, which fails on any new finding. Every analyzer listed above
is in that set, so `npm run analyze:go:pending` has nothing to report. An
analyzer added with findings left to fix goes in `PENDING_TOOLS` in
`scripts/go-analyze.sh`, where it reports without failing, and moves to
`GATING_TOOLS` once it reports nothing. The two lists say which set each one is
in.

`npm run analyze:go` runs every analyzer without failing, which is what to use
while fixing findings. `npm run analyze:go:strict` fails on any finding from any
of them. Name a single analyzer to run it alone, either as
`npm run analyze:staticcheck` or as `./scripts/go-analyze.sh staticcheck`.

`staticcheck.conf` at the repository root configures every module, because
staticcheck walks up from the directory it runs in.
`scripts/errcheck-excludes.txt` lists the calls errcheck ignores: writes to
stderr and to usage writers, where a failed write has nowhere to be reported.

The Security and Release workflows apply `.trivyignore.yaml` before checking
scan reports with `scripts/check-security-waivers.mjs`. The client Dockerfile is
exempt from Trivy's health check rule because its container runs one command and
reports the result through the process exit status. Reported findings require an
unexpired waiver in `.github/security-waivers.json`; failed scans also fail the
gate. `check:tidy` uses `go mod tidy -diff` to report module changes without
writing `go.mod` or `go.sum`.

## 4. Coverage

```sh
npm run test:coverage
```

It prints only the overall totals and writes detailed, ignored reports under
`coverage/server/` and `coverage/client/`. Each directory contains
`coverage-summary.json`; the server also provides Istanbul
`coverage-final.json`, LCOV, and a readable `details.txt`, while the client
provides the native Go `coverage.out`, per-function text, and uncovered block
ranges in its JSON summary. Run one side with `npm run test:coverage:server` or
`npm run test:coverage:client`.

## 5. Host Caddy on localhost

For local browser or manual HTTPS testing, run Caddy on the host:

```sh
npm run dev:caddy
npm run dev:caddy:trust   # if the system does not trust Caddy's local CA yet
```

The repository [Caddyfile](../Caddyfile) proxies `https://dud.localhost` to the
Dockerized `dud-server` at `127.0.0.1:8787`.

This gives local HTTPS but not real ECH, so `DUD_ECH_MODE=hard` will not work
against it. `dud.localhost` also resolves to a loopback address, which the
client refuses for every command in either mode; treat it as a browser or manual
HTTPS target, not a client test target.

## 6. Docker-only integration testing

```sh
npm run test:e2e:v2
```

This is the supported end-to-end path. It builds a private Docker network on a
globally routable range, runs `dud-server` behind Caddy, serves DNS from a DoH
server inside that network, and drives the real `dud-client` image through it.
Dead drop and peer transfers use the same in-process transport there, with no
host-side DNS or connection overrides.

It rebuilds both images first, so a run cannot pass against source it never
executed, the failure that looks like a pass. An unchanged working tree makes
that a BuildKit cache hit of about a second, and the cache compares the build
inputs rather than the image timestamp, which is what keeps it honest while a
change is still uncommitted. `DUD_E2E_SKIP_BUILD=1` skips it and says loudly
what the resulting pass is worth; `DUD_E2E_CLIENT_IMAGE` and
`DUD_E2E_SERVER_IMAGE` name images the script did not build and therefore does
not check.

`DUD_CONNECT_TO` is inert: the in-process transport rejects it outright rather
than letting a request skip DoH resolution and the destination checks, so no
environment variable redirects a hostname to a local address. The "injected test
transport" named in that error is an internal Go test interface; release clients
have no flag or variable that enables it.

For a fully local automated check of peer behavior, use the suites directly; the
Go tests inject the restricted test transport, and the Node tests exercise the
peer service, storage, authorization, pairing, delivery, and protocol code:

```sh
npm run test:client
node --test tests/v2-*.test.mjs
```

`tests/v2-workerd.test.mjs` is the one suite that substitutes nothing: it
bundles the Worker the way Wrangler does, runs it on workerd, and gives it a
real D1 migrated from `migrations/d1` and a real R2 bucket. Reach for it
whenever a change depends on how the runtime behaves rather than on what the
code says: the type D1 returns for a column, what R2 requires of a stream, or
whether the checked-in schema still matches the queries.

## 7. Real ECH

Beyond local testing:

- use a public hostname that already has an A/AAAA record pointing at the server
- use DoH or DoT on the client side
- use a Caddy build with the right `caddy-dns` provider module
- configure the global `dns` and `ech` options in the [Caddyfile](../Caddyfile)

Caddy's documentation notes that functioning ECH requires publishing HTTPS DNS
records, and therefore a Caddy build with a DNS provider module.

## 8. Documentation rules

`npm run check:docs` is a gate, not a linter suggestion. It verifies that every
required document exists, that every relative link between Markdown files
resolves, and that the naming stays consistent:

- the three transfer modes are named, not numbered: **dead drop**, **peer** and
  **optical**. Optical transfers use a local screen-to-camera carrier. A dead
  drop is not "one-shot": a drop stays fetchable until its TTL expires unless
  `--delete-after-read` was set.
- a document may use the shorthand only after writing `dead drop` in full
- the two ECH modes are `hard` and `off`; no other name for them is accepted
- `v1` and `v2` stay where the number names something literal: routes, HKDF
  strings, on-disk names, deployment shapes, and file names
- environment variables are named by mode: `DUD_DROP_*`, `DUD_PEER_*` and
  `DUD_OPTICAL_*`

Markdown is formatted by `oxfmt` at 80 columns with `proseWrap: always`, so run
`npm run format` after editing prose.

## Optical transfer development

The [receiver source guide](../server/optical-receiver/README.md) and
[client package guide](../client/optical-sender/README.md) describe maintained
entry points. [Dependencies and notices](optical-dependencies.md) cover browser
and native graphs; [distribution](optical-distribution.md) covers reproducible
artifacts, installed capabilities and receiver hosting trust. The
[verification procedure](optical-verification.md) separates automated byte and
lifecycle checks from physical phone memory, camera goodput and terminal
readability. Performance reports must name their source revision and method.
