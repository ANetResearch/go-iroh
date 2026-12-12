package relayserver_test

import (
	"context"
	"errors"
	"sync"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/relayserver"
)

// admissions is a host's table of admitted endpoints.
type admissions struct {
	mu       sync.Mutex
	admitted map[key.EndpointID]bool
}

func (a *admissions) check(_ context.Context, id key.EndpointID) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.admitted[id] {
		return errors.New("not admitted")
	}
	return nil
}

// A host that withdraws an endpoint's access first changes what its access
// control answers and then ends the endpoint's live session.
func ExampleServer_Disconnect() {
	table := &admissions{admitted: map[key.EndpointID]bool{}}
	srv := relayserver.NewWithOptions(
		relayserver.WithAccessControl(table.check),
		relayserver.WithMaxClients(20000),
		// The defaults, stated explicitly.
		relayserver.WithUnsolicitedLimit(relayserver.DefaultUnsolicitedLimit, relayserver.DefaultUnsolicitedWindow),
		relayserver.WithInboundRate(relayserver.DefaultInboundRate),
	)

	ban := func(id key.EndpointID) {
		table.mu.Lock()
		delete(table.admitted, id)
		table.mu.Unlock()
		srv.Disconnect(id)
	}
	sk, _ := key.GenerateSecretKey()
	ban(sk.Public().EndpointID())
	// Output:
}
