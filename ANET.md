# ANet fork of go-iroh

This repository is ANet's fork of [github.com/tmc/go-iroh](https://github.com/tmc/go-iroh)
(MIT), forked at upstream tag v0.6.1 (`a49b25e`). It carries the patches that ANet's peer link
(`ANet/internal/peerlink`) and ANetHub require. The policy below implements section 4.1.1 of
the ANet connectivity v2 specification.

## Module path and consumption

The fork keeps the upstream module path `github.com/tmc/go-iroh`, so upstream merges stay plain.
Consumers select the fork with a `replace` directive:

```
replace github.com/tmc/go-iroh => github.com/ANetResearch/go-iroh v0.6.1-anet.N
```

The directive appears in the `go.mod` of ANet, of ANetHub and of `tools/netbench`.

## Branches and tags

- `main` mirrors upstream and receives no ANet commits.
- `anet` carries ANet's patches on top of the most recently adopted upstream tag.
- Releases are tagged `vX.Y.Z-anet.N` on `anet`. `X.Y.Z` is the upstream base, and `N`
  increases with every release on that base.
- Work packages develop on `wp/<name>` branches. The coordinator merges them into `anet`.

## Patch rules

- Every patch is one commit whose subject starts with `anet:`.
- Every patch comes with tests that fail without it.
- The commit message states its specification reference.
- It also states whether the patch is ANet-specific or generic.
- For a generic patch, it gives the link of the upstream pull request once one is opened.
- A pull request is opened upstream for every patch that is not ANet-specific.
- When upstream merges a patch, the fork drops its copy at the next upgrade.
- A patch never reformats upstream lines it does not change.
- Deviations from the specification are recorded in the commit message under "Deviations".

## Upgrades and security fixes

- A new upstream tag is adopted within two weeks of its release, once the interoperability
  suite below passes on the rebased `anet` branch.
- The forked QUIC stack (`internal/qng`, from quic-go) and the forked TLS stack
  (`internal/itls`, from crypto/tls) are checked monthly against the quic-go and Go security
  advisories.
- Applicable fixes are applied within seven days of disclosure.

## Continuous integration

`.github/workflows/anet.yml` gates the `anet` and `wp/*` branches. It runs:

- `go vet`, `go test -race`, a build with `CGO_ENABLED=0`, `go mod verify`, `staticcheck` and
  `govulncheck`;
- a formatting check that tolerates only the upstream files listed below;
- on the self-hosted lab runner, the Go-to-Go netbench suite (`scripts/anet-lab.sh`). It covers
  the cone-cone, cone-sym, sym-sym, pub-sym, relay-only and loss topologies at 1, 5 and 20
  percent loss, including repeated dials to a known peer, as well as network change and a 1 GiB
  transfer across a QUIC key update.

The upstream workflow `.github/workflows/ci.yml` is kept unchanged. Its formatting step reports
the upstream drift below.

Upstream v0.6.1 files that are not gofmt-clean and stay untouched by formatting:

- `internal/qng/connection.go`
- `internal/qng/internal/ackhandler/sent_packet_handler.go`
- `internal/qng/packet_unpacker.go`
- `internal/qng/qnt_packer_test.go`
- `iroh/endpoint.go`

## Patches

| Patch | Subject | Kind |
|---|---|---|
| 0-RTT loss | `anet: qng: record the lone STREAM frame of a 0-RTT packet` | generic, upstream fix |
| Idle route | `anet: qng: keep an idle connection on its migrated direct route` | generic, upstream fix |
| F6 | `anet: iroh: WithoutSessionResumption turns off tickets and 0-RTT (F6)` | generic option |
| F7 | `anet: iroh, itls: SNI knock bound to the client's key share (F7)` | ANet-specific |
| F2 | `anet: iroh: WithCandidateFilter for the endpoint's own addresses (F2)` | generic |
| F3, part 1 | `anet: iroh, qng: hold NAT traversal until the AfterHandshake hooks accept` | generic |
| F3, part 2 | `anet: iroh, socket: WithRelayAdmission drops strangers' relay datagrams (F3)` | generic |
| F9 | `anet: iroh, relayclient, netreport: relay dial hook (F9)` | generic |
| QAD reports | `anet: qng: report each observed address once, not per packet` (from WP-G2) | generic, upstream fix |
| F10 | `anet: qng, iroh: relay path retirement and route failover (F10)` | generic |

Patches F1, F4, F5 and F8 (relay side) are developed in work package G2.

## Configuration used by ANet

ANet's peer link binds every endpoint with:

- `WithoutSessionResumption()`;
- `WithSNIKnock()`;
- `WithCandidateFilter` (the address rules of section 4.1.5);
- `WithRelayAdmission` (`AdmittedConn`);
- `WithRelayDialContext` (resolve once and apply the address test);
- `WithRetireRelayPathAfter(30 * time.Second)`;
- an `AfterHandshake` hook that applies `AdmittedConn` to the authenticated endpoint ID.
