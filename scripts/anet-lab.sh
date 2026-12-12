#!/bin/sh
# Go-to-Go lab suite of the ANet go-iroh fork (ANET.md, "Continuous
# integration"). It builds ANet-Network-Bench and its go-iroh peer against
# this checkout and runs the netbench namespace lab.
#
#   NETBENCH_DIR  tools/netbench of an ANet checkout (required); its
#                 peers/goiroh/go.mod receives a replace directive pointing
#                 at this checkout, so use a throwaway checkout or worktree
#   LAB_LOCK      lock file serialising lab use on the host (required; the
#                 same file for every user of the lab)
#   OUT_DIR       directory for result files (default $NETBENCH_DIR/results)
#   PARTS         subset of "loss flat nat" (default all)
#
# The lab needs password-less sudo for ip, iptables and tc in the nb-*
# namespaces. The lock is held for the whole run; the lab is always taken
# down before the script exits.
set -eu

fork=$(cd "$(dirname "$0")/.." && pwd)
: "${NETBENCH_DIR:?set NETBENCH_DIR to tools/netbench of an ANet checkout}"
: "${LAB_LOCK:?set LAB_LOCK to the lab lock file of this host}"
lock=$LAB_LOCK
out=${OUT_DIR:-$NETBENCH_DIR/results}
parts=${PARTS:-loss flat nat}
mkdir -p "$out"

cd "$NETBENCH_DIR"
(cd peers/goiroh && go mod edit -replace "github.com/tmc/go-iroh=$fork" && go mod tidy)
go build -o bin/netbench ./cmd/netbench
./bin/netbench build goiroh

exec 9>"$lock"
flock -w 1800 9

cleanup() {
	./bin/netbench lab down || true
}
trap cleanup EXIT INT TERM

stamp=$(date -u +%Y%m%dT%H%M%SZ)
run() { # topology name args...
	topo=$1
	name=$2
	shift 2
	./bin/netbench lab up "$topo"
	./bin/netbench run -lab "$topo" -stacks goiroh -out "$out/$stamp-$topo-$name.json" "$@"
	./bin/netbench lab down
}

for part in $parts; do
	case $part in
	loss)
		# R11: dials under loss, 0-RTT path (default) and handshake first.
		for topo in loss1 loss5 loss20; do
			run "$topo" connect -scenarios connect -warm 30 -cold 10
			run "$topo" connect-hsfirst -scenarios connect -warm 30 -cold 10 \
				-opts '{"handshake_first":true}'
		done
		;;
	flat)
		# R8: 1 GiB across QUIC key updates (one every 100,000 packets).
		run flat throughput -scenarios throughput -sizes 1GiB
		;;
	nat)
		# R2 and R9: relay first, then direct where the NATs allow it.
		for topo in cone-cone cone-sym sym-sym pub-sym; do
			run "$topo" relay -scenarios relay -relayed 10MiB
		done
		;;
	esac
done
