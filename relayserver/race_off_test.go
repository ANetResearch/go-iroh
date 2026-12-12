//go:build !race

package relayserver

// raceEnabled reports whether the race detector is on; timing assertions
// are skipped under it.
const raceEnabled = false
