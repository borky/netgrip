package modules

import (
	"os"
	"strings"
	"testing"
)

// TestCastLiveDiscovery runs the real discovery on a router (never in CI):
//
//	NETGRIP_CAST_LIVE=<network> ./modules.test -test.run TestCastLiveDiscovery -test.v
//
// It only listens for a few seconds and changes nothing.
func TestCastLiveDiscovery(t *testing.T) {
	nets := os.Getenv("NETGRIP_CAST_LIVE")
	if nets == "" {
		t.Skip("set NETGRIP_CAST_LIVE to a network to run on a router")
	}
	found, err := CastDiscover(strings.Split(nets, ","))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		if len(f.Kinds) > 0 {
			t.Logf("cast device: %s %s kinds=%v ports=%v model=%q answered=%v", f.Name, f.IP, f.Kinds, f.DialPorts, f.Model, f.Answered)
		}
	}
	t.Logf("%d devices listed on %s", len(found), nets)
}
