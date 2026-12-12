//go:build !race

package iroh

// raceEnabled reports whether the race detector is on; timing bounds that
// measure throughput are only logged then.
const raceEnabled = false
