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
  transfer across a QUIC key update. The NAT topologies need the netbench go-iroh peer to serve
  QAD beside its relay with the fork's package `qad` (F1); with a relay that serves no QAD, no
  cone-cone pair reaches a direct path.

The upstream workflow `.github/workflows/ci.yml` is kept unchanged. Its formatting step reports
the upstream drift below.

Upstream v0.6.1 files that are not gofmt-clean and stay untouched by formatting:

- `internal/qng/connection.go`
- `internal/qng/internal/ackhandler/sent_packet_handler.go`
- `internal/qng/packet_unpacker.go`
- `internal/qng/qnt_packer_test.go`
- `iroh/endpoint.go`

Upstream v0.6.1 files with staticcheck findings, left as they are (upstream CI reports them
as well); `anet.yml` fails on every other finding:

- `internal/fuzztape/stats/stats_test.go`
- `internal/gossipproto/fuzztape_mesh_test.go`

## Patches

The `anet` branch carries the merges of work packages G2 (`wp/relay`, merge `4af8777`) and
G1 (`wp/endpoint`, merge `dcddb97`) on top of v0.6.1. Patch letters follow the patch table
of section 4.1 of the specification.

| Patch | Commits | Subject | Kind |
|---|---|---|---|
| F1 | `556f738`, `d7b3b65`, `d01e8b8`, `70a10b1` | package `qad`: QUIC address discovery server (ALPN `/iroh-qad/0`), with connection, per-host, per-network and handshake bounds | generic |
| F2 | `894ccff` | `iroh.WithCandidateFilter` for the endpoint's own addresses | generic |
| F3 | `8c18c88` | NAT traversal held until the `AfterHandshake` hooks accept | generic |
| F3 | `c6669aa` | `iroh.WithRelayAdmission` drops relay datagrams from endpoints not admitted, before QUIC | generic |
| F4 | none | UPnP-IGD and PCP in the port mapper | work package P2a |
| F5 | none | per-connection NAT-traversal candidates (predicted ports) | work package P2c |
| F6 | `ffe6ba3` | `iroh.WithoutSessionResumption`: no session tickets and no 0-RTT | generic |
| F7 | `95ace7e`, `7704063`, `3965652` | `iroh.WithSNIKnock`: SNI knock bound to the client's key share, Appendix A vector, replay refusal | ANet-specific |
| F8 | `57f35ee`, `67ee218`, `a983c29` | `relayserver`: `Disconnect`, unsolicited-traffic limit per endpoint, per-destination inbound cap, bounded state; `WithAccessExpiry` (access enforced at each frame; branch `wp/h3-qad`) | generic; on by default in the fork |
| F9 | `a6aeebf` | `iroh.WithRelayDialContext`: one dial hook for the relay client and the net report | generic |
| F10 | `537ac8b`, `b8ff720` | `iroh.WithRetireRelayPathAfter`; route failover after 3 PTOs or 3 s without an acknowledgement | generic |

Fixes and supporting commits:

| Commits | Subject | Kind |
|---|---|---|
| `37bb456` | `qng`: record the lone STREAM frame of a 0-RTT packet (a lost 0-RTT packet stalled the stream) | generic, upstream fix |
| `65735e6` | `qng`: keep an idle connection on its migrated direct route | generic, upstream fix |
| `4823383`, `a72fefb` | `qng`: send an OBSERVED_ADDRESS report when a path's source address changes, not once per packet (`fd31538` on `wp/endpoint` is the cherry-pick of `4823383`) | generic, upstream fix |
| `0985e2a` | `qng`: remove an unused field left by F3 | follows F3 |
| `de03f9e` | `qng`: a QNT client probes the source of a peer's probe that is no candidate (peer-reflexive, for a peer behind a symmetric NAT) | generic, upstream fix |
| `0ea1be2` | `iroh`: tests for key update, network change and multi-homed churn (R8, R10, R3) | tests only |
| `aa54d5c`, `915cea1`, `022bb47` | `relayserver/internal/relayload`: relay and QAD load tool and its 10,000-client results | test tool |
| `02abe03` | `qad`, `relayserver`: endpoint-level QAD test, `Disconnect` example | tests only |
| `feb49e0`, `c34566a` | this file, `.github/workflows/anet.yml`, `scripts/anet-lab.sh` | fork policy and CI |

### Merge of `wp/relay` and `wp/endpoint`

Both branches changed `Conn.maybeQueueObservedAddr` in `internal/qng/connection.go`.
`wp/endpoint` held the cherry-pick `fd31538` of G2's `4823383`. G2's later `a72fefb` replaced
that rule: a report is now sent whenever a path's source address differs from the last one
reported for that path, so an address that returns after a NAT rebinding is reported again.
The merge keeps `a72fefb` in full: the per-path map, the call `maybeQueueObservedAddr(pid,
remote)` and `observed_addr_once_test.go`. It adds G1's F10 receive hook
(`noteRouteReceive`) directly after that call. No other file conflicted.

### Upstream candidates

No upstream pull request has been opened yet. The following commits apply to upstream as they
stand and are candidates, in this order:

1. `37bb456` (0-RTT loss) and `65735e6` (idle route): defects in upstream `internal/qng`.
2. `4823383` with `a72fefb`: OBSERVED_ADDRESS reports per address change, not per packet.
3. `556f738`, `d7b3b65`, `d01e8b8`, `70a10b1` (F1): a QAD server, which upstream lacks.
4. `ffe6ba3` (F6), `894ccff` (F2), `a6aeebf` (F9): opt-in endpoint options.
5. `8c18c88` and `c6669aa` (F3): opt-in admission of relay traffic and the NAT-traversal hold.
6. `537ac8b` with `b8ff720` (F10): opt-in relay path retirement and route failover.
7. `57f35ee`, `67ee218`, `a983c29` (F8): `Disconnect` as it stands; the unsolicited-traffic limit
   and the inbound cap would be offered with their defaults off, since the fork turns them on.

F7 (`95ace7e`, `7704063`, `3965652`) is ANet-specific and stays in the fork.

## Configuration used by ANet

ANet's peer link binds every endpoint with:

- `WithoutSessionResumption()`;
- `WithSNIKnock()`;
- `WithCandidateFilter` (the address rules of section 4.1.5);
- `WithRelayAdmission` (`AdmittedConn`);
- `WithRelayDialContext` (resolve once and apply the address test);
- `WithRetireRelayPathAfter(30 * time.Second)`;
- an `AfterHandshake` hook that applies `AdmittedConn` to the authenticated endpoint ID.

ANetHub runs the relay server with the F8 controls (32 unsolicited datagrams per 10 s toward a
destination; an inbound cap of 16 MiB/s per destination, chosen by work package H3), decides access
with `WithAccessExpiry` (the end of each endpoint's admission, enforced at each frame), calls
`Server.Disconnect` on ban, withdrawal and expiry, and serves QAD with `qad.Listen` on UDP 7842 using the relay's
certificate.
