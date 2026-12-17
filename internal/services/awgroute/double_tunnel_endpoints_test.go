package awgroute

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"nfqws2strategy/internal/services/awg"
)

// Use the supervisor and its real planner. Only the device and clock deadlines
// are simulated. The direct socket was already tried before the outage.
func doubleEndpointFixture(t *testing.T, mode awg.DoubleTunnelMode) (*Service, *doubleTunnelTestDriver, []*managedServer) {
	t.Helper()
	svc, base, servers := failoverTestService(t)
	main, reserve, outer := servers[0].Manager, servers[1].Manager, servers[2].Manager
	outer.SetEnabled(true)
	outer.SetClientEnabled(true)
	setTestFailover(t, reserve, true)
	main.SetClientFailoverPolicy([]string{servers[1].ID}, false, servers[2].ID, mode)
	if err := main.SetEndpointBackups([]string{"192.0.2.2", "192.0.2.3:443"}); err != nil {
		t.Fatal(err)
	}
	d := &doubleTunnelTestDriver{failoverTestDriver: base, svc: svc}
	svc.clients.driver = d
	d.states[outer] = ClientStatus{Running: true, Connected: true, LastHandshake: time.Now().Unix(), engineID: "outer"}
	d.onRecover = func(am *awg.Manager) error {
		st := ClientStatus{Running: true, Endpoint: am.RuntimeConfig().Endpoint}
		if am == main && svc.doubleTunnelOuter(am) == outer {
			st.transportMarked = true
			st.transportOuterIface = outer.RuntimeLocalClientIdentity().ClientIface
			st.engineID = "nested/" + st.Endpoint
		}
		d.states[am] = st
		return nil
	}
	if mode != awg.DoubleTunnelPermanent {
		svc.prepareClientEndpointAttempt(main, false)
		svc.clients.states = map[*awg.Manager]clientRecovery{main: {Recovering: true, Attempts: 2}}
	}
	return svc, d, servers
}

func expireDoubleAttempt(svc *Service, am *awg.Manager) {
	r := svc.clients.states[am]
	r.VerifyUntil, r.RetryAt = time.Time{}, time.Time{}
	svc.clients.states[am] = r
}

func TestDoubleTunnelWalksNestedPoolBeforeReturningToDirect(t *testing.T) {
	for _, mode := range []awg.DoubleTunnelMode{awg.DoubleTunnelPreferred, awg.DoubleTunnelAutomatic, awg.DoubleTunnelPermanent} {
		t.Run(string(mode), func(t *testing.T) {
			svc, d, servers := doubleEndpointFixture(t, mode)
			main := servers[0].Manager
			pool := main.ClientEndpointCandidates()
			var got []string
			for i := 0; i < 4; i++ {
				svc.checkClients()
				st := d.states[main]
				if st.transportMarked {
					got = append(got, "nested "+st.Endpoint)
				} else {
					got = append(got, "direct "+st.Endpoint)
				}
				if svc.endpointPoolAllowsFallback(main) {
					t.Fatal("nested failures exhausted the WAN pool")
				}
				svc.checkClients()
				if d.attempts[main] != i+1 {
					t.Fatal("replaced a socket during its handshake window")
				}
				expireDoubleAttempt(svc, main)
			}
			want := []string{"nested " + pool[0], "nested " + pool[1], "nested " + pool[2], "direct " + pool[1]}
			if mode == awg.DoubleTunnelPermanent {
				want[3] = "nested " + pool[0]
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			if main.Config().Endpoint != pool[0] {
				t.Fatal("overwrote primary")
			}
		})
	}
}

func TestDoubleTunnelUnverifiedHandshakeDoesNotStarveBackups(t *testing.T) {
	svc, d, servers := doubleEndpointFixture(t, awg.DoubleTunnelPreferred)
	main := servers[0].Manager
	svc.checkClients()
	d.verifyErr = errors.New("HTTPS timed out")
	st := d.states[main]
	st.LastHandshake = time.Now().Unix()
	st.RxBytes = 200
	d.states[main] = st
	svc.checkClients()
	if !svc.clients.states[main].Recovering || svc.TunnelUpForServer(servers[0].ID) {
		t.Fatal("unverified path reported healthy")
	}
	expireDoubleAttempt(svc, main)
	st.RxBytes++
	d.states[main] = st
	svc.checkClients()
	if d.states[main].Endpoint != main.ClientEndpointCandidates()[1] {
		t.Fatal("unverified handshake blocked the next IP")
	}
	d.verifyErr = nil
	st = d.states[main]
	st.LastHandshake = time.Now().Unix()
	st.Connected = true
	d.states[main] = st
	expireDoubleAttempt(svc, main)
	for range 4 {
		svc.checkClients()
	}
	if !svc.TunnelUpForServer(servers[0].ID) || d.attempts[main] != 2 || svc.clients.states[main].Recovering || d.checks != 2 {
		t.Fatal("verified backup not retained at deadline")
	}
}

func TestDoubleTunnelResumesWANCursorAndPreservesExhaustion(t *testing.T) {
	svc, d, servers := doubleEndpointFixture(t, awg.DoubleTunnelLastResort)
	main := servers[0].Manager
	servers[1].Manager.SetEnabled(false)
	for range 3 {
		svc.prepareClientEndpointAttempt(main, true)
	}
	for range 3 {
		svc.checkClients()
		expireDoubleAttempt(svc, main)
	}
	svc.checkClients()
	st := d.states[main]
	if st.transportMarked || st.Endpoint != main.ClientEndpointCandidates()[1] || !svc.endpointPoolAllowsFallback(main) {
		t.Fatal("lost direct cycle after nested failure")
	}
	svc.checkClients()
	if d.attempts[main] != 4 {
		t.Fatal("last resort preempted the direct handshake window")
	}
}

func TestDoubleTunnelRestoresCursorOnCancellation(t *testing.T) {
	svc, d, servers := doubleEndpointFixture(t, awg.DoubleTunnelPermanent)
	main := servers[0].Manager
	svc.checkClients()
	expireDoubleAttempt(svc, main)
	d.onRecover = func(*awg.Manager) error { svc.cancelClientOp(); return errors.New("cancelled") }
	_, unlock := svc.lockClientOps(false)
	svc.checkClient(servers[0])
	unlock()
	if main.RuntimeConfig().Endpoint != main.Config().Endpoint || svc.doubleTunnelOuter(main) == nil || svc.clients.states[main].Attempts != 1 {
		t.Fatal("cancellation consumed a backup")
	}
}

func TestDoubleTunnelAutomaticBackupWorksWithoutManualReserve(t *testing.T) {
	for _, warm := range []bool{false, true} {
		name := "only configured outer"
		if warm {
			name = "existing warm reserve keeps forwarding"
		}
		t.Run(name, func(t *testing.T) {
			svc, d, servers := doubleEndpointFixture(t, awg.DoubleTunnelAutomatic)
			main, reserve := servers[0].Manager, servers[1].Manager
			if warm {
				d.states[reserve] = ClientStatus{Running: true, Connected: true, LastHandshake: time.Now().Unix()}
			} else {
				main.SetClientFailoverPolicy(nil, false, servers[2].ID, awg.DoubleTunnelAutomatic)
				reserve.SetEnabled(false)
			}
			for i, ep := range main.ClientEndpointCandidates() {
				svc.checkClients()
				st := d.states[main]
				if !st.transportMarked || st.Endpoint != ep {
					t.Fatalf("nested attempt %d: %s", i, st.Endpoint)
				}
				if warm {
					selected := svc.effectiveConnectedServer(servers[0].ID)
					if selected == nil || selected.Manager != reserve || d.downCalls[reserve] != 0 {
						t.Fatal("warm reserve interrupted")
					}
				}
				if i == 2 {
					st.LastHandshake = time.Now().Unix()
					st.Connected = true
					d.states[main] = st
				} else {
					expireDoubleAttempt(svc, main)
				}
			}
			svc.checkClients()
			if d.checks != 1 {
				t.Fatal("alternate nested path not verified")
			}
			if !warm && (!svc.TunnelUpForServer(servers[0].ID) || svc.doubleTunnelOuter(main) != servers[2].Manager) {
				t.Fatal("automatic path did not connect without an ordinary reserve")
			}
			if warm {
				svc.checkClients()
				if svc.doubleTunnelOuter(main) != nil || d.downCalls[reserve] != 0 {
					t.Fatal("automatic mode did not yield to the warm reserve")
				}
			}
		})
	}
}
