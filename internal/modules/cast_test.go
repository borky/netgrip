package modules

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gnacho/netgrip/internal/executor"
	"github.com/gnacho/netgrip/internal/ubus"
	"golang.org/x/net/dns/dnsmessage"
)

// castFW is a router: a trusted LAN that may reach the TVs' network, a
// second phones' network that may not, and an IoT network for the TVs.
func castFW() *fakeFW {
	f := &fakeFW{}
	f.add("", "zone", "name", "lan", "network", "lan", "input", "ACCEPT")
	f.add("", "zone", "name", "guests", "network", "guests", "input", "REJECT")
	f.add("", "zone", "name", "tvs", "network", "tvs", "input", "REJECT")
	f.add("", "zone", "name", "wan", "network", "wan", "input", "REJECT")
	f.add("", "forwarding", "src", "lan", "dest", "tvs")
	f.add("", "forwarding", "src", "lan", "dest", "wan")
	f.add("", "rule", "name", "Someone else's", "src", "tvs", "dest_port", "53", "target", "ACCEPT")
	return f
}

func castNets() []CastNetwork {
	return []CastNetwork{
		{Interface: "guests", Device: "br-lan.31", Zone: "guests", Subnet: "198.51.100.0/24"},
		{Interface: "lan", Device: "br-lan.30", Zone: "lan", Subnet: "192.0.2.0/24"},
		{Interface: "tvs", Device: "br-lan.32", Zone: "tvs", Subnet: "203.0.113.0/24"},
	}
}

const castTV = "02:00:00:00:00:01"

func TestCastSubnet(t *testing.T) {
	for in, want := range map[[2]any]string{
		{"192.0.2.1", 24}: "192.0.2.0/24", {"198.51.100.77", 25}: "198.51.100.0/25", {"x", 24}: "",
	} {
		if got := castSubnet(in[0].(string), in[1].(int)); got != want {
			t.Errorf("%v: %q", in, got)
		}
	}
}

func TestCastValidate(t *testing.T) {
	nets := castNets()
	c, err := castValidate(CastConfig{Enabled: true, Phones: []string{"lan", "guests", "lan"}, TVs: []string{"tvs"},
		Devices: []CastDevice{{MAC: " 02:00:00:00:00:01 ", Name: "TV\x00 room", Kinds: []string{"youtube", "bogus"}, DialPorts: []int{8181}},
			{MAC: "02:00:00:00:00:01"}}}, nets)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Phones, ",") != "guests,lan" || len(c.Devices) != 1 || c.Devices[0].Name != "TV room" ||
		strings.Join(c.Devices[0].Kinds, ",") != "youtube" {
		t.Errorf("%+v", c)
	}
	for _, bad := range []CastConfig{
		{Enabled: true, Phones: []string{"lan"}, TVs: []string{"lan"}, Devices: []CastDevice{{MAC: castTV}}},
		{Enabled: true, Phones: []string{"nope"}, TVs: []string{"tvs"}, Devices: []CastDevice{{MAC: castTV}}},
		{Enabled: true, Phones: []string{"lan"}, TVs: []string{"tvs"}},
		{Enabled: true, Phones: []string{"lan"}, TVs: []string{"tvs"}, Devices: []CastDevice{{MAC: "zz"}}},
		{Enabled: true, Phones: []string{"lan"}, TVs: []string{"tvs"}, Devices: []CastDevice{{MAC: castTV, DialPorts: []int{70000}}}},
		{Enabled: true, Phones: []string{"lan; rm"}, TVs: []string{"tvs"}, Devices: []CastDevice{{MAC: castTV}}},
	} {
		if _, err := castValidate(bad, nets); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// Off: nothing required.
	if _, err := castValidate(CastConfig{}, nets); err != nil {
		t.Error(err)
	}
}

func castApplyOps(t *testing.T, f *fakeFW, ops []executor.Op) {
	t.Helper()
	for _, op := range ops {
		if err := executor.Validate(op); err != nil {
			t.Fatalf("invalid op %+v: %v", op, err)
		}
		if err := f.run(op); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCastRuleOps(t *testing.T) {
	f := castFW()
	c := CastConfig{Enabled: true, Phones: []string{"guests", "lan"}, TVs: []string{"tvs"}, MDNS: true, Internet: true,
		Devices: []CastDevice{{MAC: castTV, Kinds: []string{CastYouTube}, DialPorts: []int{8181}},
			{MAC: "02:00:00:00:00:02", Kinds: []string{CastChromecast}}}}
	castApplyOps(t, f, castRuleOps(parseUCIShow(f.show(), "firewall"), c, castNets(), "wan"))
	rules := map[string]*fakeSec{}
	for _, s := range f.secs {
		if strings.HasPrefix(s.name, castSectionPrefix) {
			rules[s.opts["name"][0]] = s
		}
	}
	want := map[string]map[string]string{
		"netgrip cast: tvs devices answer guests phones": {"src": "tvs", "dest": "guests", "proto": "udp"},
		"netgrip cast: tvs devices answer lan phones":    {"src": "tvs", "dest": "lan", "proto": "udp"},
		// guests may not reach tvs: the casting ports only; lan already may.
		"netgrip cast: guests phones control tvs devices":   {"dest_port": "8008 8009 8181 8443"},
		"netgrip cast: tvs devices to the Internet (HTTPS)": {"dest": "wan", "dest_port": "443"},
		// mDNS to the router where input is not accepted anyway.
		"netgrip cast: mDNS from guests to the router": {"dest_port": "5353"},
		"netgrip cast: mDNS from tvs to the router":    {"dest_port": "5353"},
	}
	if len(rules) != len(want) {
		var got []string
		for n := range rules {
			got = append(got, n)
		}
		t.Fatalf("rules %v", got)
	}
	for name, opts := range want {
		r := rules[name]
		if r == nil {
			t.Errorf("missing %q", name)
			continue
		}
		for k, v := range opts {
			if got := strings.Join(r.opts[k], " "); got != v {
				t.Errorf("%q %s = %q, want %q", name, k, got, v)
			}
		}
	}
	for _, n := range []string{"netgrip cast: tvs devices answer lan phones", "netgrip cast: tvs devices to the Internet (HTTPS)"} {
		if got := strings.Join(rules[n].opts["src_mac"], " "); got != "02:00:00:00:00:01 02:00:00:00:00:02" {
			t.Errorf("%q src_mac %q", n, got)
		}
	}
	// Applied again: the same rules, not twice.
	castApplyOps(t, f, castRuleOps(parseUCIShow(f.show(), "firewall"), c, castNets(), "wan"))
	n := 0
	for _, s := range f.secs {
		if strings.HasPrefix(s.name, castSectionPrefix) {
			n++
		}
	}
	if n != len(want) {
		t.Errorf("%d rules after a second apply", n)
	}
	// Off: all of them go, nothing else.
	c.Enabled = false
	castApplyOps(t, f, castRuleOps(parseUCIShow(f.show(), "firewall"), c, castNets(), "wan"))
	for _, s := range f.secs {
		if strings.HasPrefix(s.name, castSectionPrefix) {
			t.Errorf("left %s", s.name)
		}
	}
	if f.find("@rule[0]") == nil {
		t.Error("someone else's rule removed")
	}
}

func TestCastRepeaterWant(t *testing.T) {
	c := CastConfig{Enabled: true, MDNS: true, Phones: []string{"lan"}, TVs: []string{"tvs"},
		Repeater: CastRepeater{Taken: true, Kept: []string{"br-lan.33", "br-lan.30"}}}
	if got := strings.Join(castRepeaterWant(c, castNets()), ","); got != "br-lan.30,br-lan.32,br-lan.33" {
		t.Errorf("%s", got)
	}
	c.Enabled = false
	if got := strings.Join(castRepeaterWant(c, castNets()), ","); got != "br-lan.30,br-lan.33" {
		t.Errorf("off: %s", got)
	}
	for _, op := range castRepeaterOps([]string{"br-lan.30"}) {
		if err := executor.Validate(op); err != nil {
			t.Errorf("%+v: %v", op, err)
		}
	}
}

func TestCastRenderTable(t *testing.T) {
	got := castRenderTable([]string{"br-lan.30", "br-lan.31"}, []string{"br-lan.32"})
	for _, w := range []string{
		"table netdev netgrip_cast {",
		`type filter hook ingress devices = { "br-lan.30", "br-lan.31" } priority 0; policy accept;`,
		`ip daddr 239.255.255.250 udp dport 1900 counter dup to "br-lan.32"`,
		"netgrip cast:",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in\n%s", w, got)
		}
	}
	if castRenderTable(nil, []string{"br-lan.32"}) != "" || castRenderTable([]string{"br-lan.30"}, nil) != "" {
		t.Error("a table without both sides")
	}
	if s := castReplaceScript("X"); !strings.HasPrefix(s, "table netdev netgrip_cast\ndelete table netdev netgrip_cast\nX") {
		t.Errorf("%q", s)
	}
}

func TestCastParseSSDP(t *testing.T) {
	loc, dial := castParseSSDP([]byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://203.0.113.20:8181/ytcast/dd.xml\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n"))
	if loc != "http://203.0.113.20:8181/ytcast/dd.xml" || !dial {
		t.Errorf("%q %v", loc, dial)
	}
	if loc, _ := castParseSSDP([]byte("M-SEARCH * HTTP/1.1\r\nLOCATION: x\r\n")); loc != "" {
		t.Error("a search read as an answer")
	}
	if castPortOf("http://203.0.113.20:8181/x") != 8181 || castPortOf("http://203.0.113.20/x") != 80 {
		t.Error("port")
	}
}

func castMDNSAnswer(t *testing.T) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, Authoritative: true})
	_ = b.StartAnswers()
	svc := dnsmessage.MustNewName("_googlecast._tcp.local.")
	inst := dnsmessage.MustNewName(`Living\032Room-abc._googlecast._tcp.local.`)
	_ = b.PTRResource(dnsmessage.ResourceHeader{Name: svc, Class: dnsmessage.ClassINET, TTL: 120}, dnsmessage.PTRResource{PTR: inst})
	_ = b.StartAdditionals()
	_ = b.TXTResource(dnsmessage.ResourceHeader{Name: inst, Class: dnsmessage.ClassINET, TTL: 120},
		dnsmessage.TXTResource{TXT: []string{"id=abc", "md=Chromecast Ultra", "fn=Living Room TV"}})
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCastParseMDNS(t *testing.T) {
	kinds, name, model := castParseMDNS(castMDNSAnswer(t))
	if strings.Join(kinds, ",") != "chromecast" || name != "Living Room TV" || model != "Chromecast Ultra" {
		t.Errorf("%v %q %q", kinds, name, model)
	}
	if k, _, _ := castParseMDNS([]byte("junk")); k != nil {
		t.Error("junk parsed")
	}
	if l := castInstanceLabel(`Living\032Room-abc._googlecast._tcp.local.`); l != "Living Room-abc" {
		t.Errorf("%q", l)
	}
	q := castMDNSQuery()
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		t.Fatal(err)
	}
	qs, _ := p.AllQuestions()
	if len(qs) != 3 {
		t.Errorf("questions %v", qs)
	}
}

func castUDPPacket(src string, sport, dport int, payload []byte) []byte {
	b := make([]byte, 28+len(payload))
	b[0] = 0x45
	b[9] = 17
	copy(b[12:16], net.ParseIP(src).To4())
	copy(b[16:20], net.ParseIP("203.0.113.1").To4())
	b[20], b[21] = byte(sport>>8), byte(sport)
	b[22], b[23] = byte(dport>>8), byte(dport)
	l := 8 + len(payload)
	b[24], b[25] = byte(l>>8), byte(l)
	copy(b[28:], payload)
	return b
}

func TestCastParseUDP(t *testing.T) {
	p, ok := castParseUDP(castUDPPacket("203.0.113.20", 33000, 40000, []byte("hi")), 40000)
	if !ok || p.SrcIP != "203.0.113.20" || p.SrcPort != 33000 || string(p.Payload) != "hi" {
		t.Errorf("%+v %v", p, ok)
	}
	if _, ok := castParseUDP(castUDPPacket("203.0.113.20", 5353, 5353, nil), 40000); !ok {
		t.Error("mDNS answer dropped")
	}
	if _, ok := castParseUDP(castUDPPacket("203.0.113.20", 40001, 5353, nil), 40000); ok {
		t.Error("an mDNS query kept")
	}
	if _, ok := castParseUDP(castUDPPacket("203.0.113.20", 1, 2, nil), 40000); ok {
		t.Error("another port kept")
	}
	if _, ok := castParseUDP([]byte{0x45, 0}, 1); ok {
		t.Error("short packet")
	}
}

func TestCastFetchDescription(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Application-URL", "http://203.0.113.20:8182/apps/")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><root><device><friendlyName>Kitchen Display</friendlyName><modelName>DUMMY5</modelName></device></root>`))
	}))
	defer srv.Close()
	name, model, appPort, ok := castFetchDescription(srv.URL + "/dd.xml")
	if !ok || name != "Kitchen Display" || model != "DUMMY5" || appPort != 8182 {
		t.Errorf("%q %q %d %v", name, model, appPort, ok)
	}
	if _, _, _, ok := castFetchDescription("ftp://x"); ok {
		t.Error("non-http fetched")
	}
}

func TestCastDiscover(t *testing.T) {
	f := castFW()
	installFakeFW(t, f)
	oldNets, oldCap, oldFetch, oldClients, oldArp, oldSub, oldSup := castNetworksFn, castCaptureFn, castFetchFn, castClientsFn, arpFilePath, clientSubnetsFn, castSupportedFn
	t.Cleanup(func() {
		castNetworksFn, castCaptureFn, castFetchFn, castClientsFn, arpFilePath, clientSubnetsFn, castSupportedFn = oldNets, oldCap, oldFetch, oldClients, oldArp, oldSub, oldSup
	})
	castSupportedFn = func() bool { return true }
	oldGw := castGatewayFn
	t.Cleanup(func() { castGatewayFn = oldGw })
	castGatewayFn = func() bool { return true }
	castNetworksFn = castNets
	clientSubnetsFn = func() []ubus.Subnet {
		return []ubus.Subnet{{Interface: "tvs", Device: "br-lan.32", Address: "203.0.113.1", Mask: 24}}
	}
	captured := []castPacket{
		{SrcIP: "203.0.113.20", SrcPort: 40123, DstPort: 50000, Payload: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://203.0.113.20:8181/ytcast/dd.xml\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n")},
		{SrcIP: "203.0.113.21", SrcPort: 5353, DstPort: 5353, Payload: castMDNSAnswer(t)},
		{SrcIP: "198.51.100.9", SrcPort: 5353, DstPort: 5353, Payload: castMDNSAnswer(t)}, // not on the network
	}
	castCaptureFn = castCaptureFnFake(captured)
	castFetchFn = func(string) (string, string, int, bool) { return "Kitchen Display", "DUMMY5", 8181, true }
	castClientsFn = func() []Client {
		return []Client{
			{MAC: "02:00:00:00:00:21", Name: "Living room TV (named here)", Network: "tvs", IP: "203.0.113.21"},
			{MAC: "02:00:00:00:00:30", Name: "02:00:00:00:00:30", Network: "tvs", IP: "203.0.113.30"},
			{MAC: "02:00:00:00:00:40", Name: "Laptop", Network: "lan"},
		}
	}
	dir := t.TempDir()
	arpFilePath = filepath.Join(dir, "arp")
	_ = os.WriteFile(arpFilePath, []byte("IP address HW type Flags HW address Mask Device\n"+
		"203.0.113.20 0x1 0x2 02:00:00:00:00:20 * br-lan.32\n203.0.113.21 0x1 0x2 02:00:00:00:00:21 * br-lan.32\n"), 0o644)
	found, err := CastDiscover([]string{"tvs"})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]CastFound{}
	for _, d := range found {
		by[d.MAC] = d
	}
	if d := by["02:00:00:00:00:20"]; d.Name != "Kitchen Display" || strings.Join(d.Kinds, ",") != "youtube" || len(d.DialPorts) != 1 || d.DialPorts[0] != 8181 || !d.Answered {
		t.Errorf("DIAL device %+v", d)
	}
	if d := by["02:00:00:00:00:21"]; d.Name != "Living room TV (named here)" || strings.Join(d.Kinds, ",") != "chromecast" {
		t.Errorf("Chromecast %+v", d)
	}
	if d, ok := by["02:00:00:00:00:30"]; !ok || len(d.Kinds) != 0 || d.Answered {
		t.Errorf("a known but silent device %+v %v", d, ok)
	}
	if _, ok := by["02:00:00:00:00:40"]; ok {
		t.Error("a device of another network listed")
	}
	if len(found) != 3 || len(found[0].Kinds) == 0 || len(found[2].Kinds) != 0 {
		t.Errorf("order %+v", found)
	}
	if _, err := CastDiscover([]string{"nope"}); err == nil {
		t.Error("unknown network accepted")
	}
}

func TestSetCastOnOffAndRollback(t *testing.T) {
	f := castFW()
	installFakeFW(t, f)
	dir := t.TempDir()
	saved := struct {
		store                                   string
		apply                                   func([]executor.Op, []executor.Op) error
		snap                                    func(string) (string, error)
		restore                                 func(string, string) error
		run                                     func(executor.Op) error
		pending, mod, bin, init, sup, gw, svcFn any
		applyT                                  func(CastConfig, []CastNetwork) error
		removeT                                 func()
		present                                 func() (bool, int64)
		list                                    func() []string
		show                                    func() string
		nets                                    func() []CastNetwork
	}{castStorePath, castApplyFn, castSnapshotFn, castRestoreFn, castRunFn, castPendingFn, castNftModuleFn, castRepeaterBinFn, castRepeaterInitFn, castSupportedFn, castGatewayFn, castServiceEnabled,
		castApplyTableFn, castRemoveTableFn, castTablePresentFn, castRepeaterListFn, castFirewallShowFn, castNetworksFn}
	t.Cleanup(func() {
		castStorePath, castApplyFn, castSnapshotFn, castRestoreFn, castRunFn = saved.store, saved.apply, saved.snap, saved.restore, saved.run
		castPendingFn, castNftModuleFn = saved.pending.(func() bool), saved.mod.(func() bool)
		castRepeaterBinFn, castRepeaterInitFn = saved.bin.(func() bool), saved.init.(func() bool)
		castSupportedFn, castGatewayFn = saved.sup.(func() bool), saved.gw.(func() bool)
		castServiceEnabled = saved.svcFn.(func(string) bool)
		castApplyTableFn, castRemoveTableFn, castTablePresentFn = saved.applyT, saved.removeT, saved.present
		castRepeaterListFn, castFirewallShowFn, castNetworksFn = saved.list, saved.show, saved.nets
	})
	castStorePath = filepath.Join(dir, "cast.json")
	castSupportedFn = func() bool { return true }
	castGatewayFn = func() bool { return true }
	castPendingFn = func() bool { return false }
	castNetworksFn = castNets
	castFirewallShowFn = f.show
	modPresent, binPresent := false, false
	castNftModuleFn = func() bool { return modPresent }
	castRepeaterBinFn = func() bool { return binPresent }
	castRepeaterInitFn = func() bool { return binPresent }
	castServiceEnabled = func(string) bool { return true }
	repeater := []string{"br-lan.33"} // set up by hand before
	castRepeaterListFn = func() []string { return repeater }
	var installed []string
	var snap *fakeFW
	castSnapshotFn = func(c string) (string, error) {
		if c == "firewall" {
			snap = f.clone()
		}
		return "snap", nil
	}
	castRestoreFn = func(c, _ string) error {
		if c == "firewall" && snap != nil {
			f.secs = snap.secs
		}
		return nil
	}
	castApplyFn = func(ops []executor.Op, _ []executor.Op) error {
		for _, op := range ops {
			if err := executor.Validate(op); err != nil {
				return err
			}
			if strings.HasPrefix(op.Args[0], "mdns_repeater.main.interface") {
				if op.Kind == "uci_delete" {
					repeater = nil
				} else if op.Kind == "uci_add_list" {
					repeater = append(repeater, op.Args[1])
				}
				continue
			}
			if strings.HasPrefix(op.Args[0], "mdns_repeater") || op.Kind == "initd" {
				continue
			}
			if err := f.run(op); err != nil {
				return err
			}
		}
		return nil
	}
	castRunFn = func(op executor.Op) error {
		if op.Kind == "pkg_add" {
			installed = append(installed, op.Args...)
			for _, p := range op.Args {
				if p == "kmod-nft-netdev" {
					modPresent = true
				}
				if p == "mdns-repeater" {
					binPresent = true
				}
			}
		}
		return nil
	}
	tableOn := false
	tableFails := false
	castApplyTableFn = func(CastConfig, []CastNetwork) error {
		if tableFails {
			return errors.New("no such device")
		}
		tableOn = true
		return nil
	}
	castRemoveTableFn = func() { tableOn = false }
	castTablePresentFn = func() (bool, int64) { return tableOn, 7 }
	before := f.show()

	on := CastConfig{Enabled: true, Phones: []string{"lan"}, TVs: []string{"tvs"}, MDNS: true,
		Devices: []CastDevice{{MAC: castTV, Kinds: []string{CastYouTube}, DialPorts: []int{8181}}}}
	p, rb, err := SetCast(on)
	if err != nil || rb {
		t.Fatalf("on: rb=%v %v", rb, err)
	}
	if strings.Join(installed, ",") != "kmod-nft-netdev,mdns-repeater" || !tableOn {
		t.Errorf("installed %v table %v", installed, tableOn)
	}
	if strings.Join(repeater, ",") != "br-lan.30,br-lan.32,br-lan.33" {
		t.Errorf("repeater %v", repeater)
	}
	if !p.Status.CopyActive || !p.Status.RulesPresent || p.Status.Searches != 7 {
		t.Errorf("status %+v", p.Status)
	}
	if c := castLoad(); !c.Repeater.Taken || strings.Join(c.Repeater.Kept, ",") != "br-lan.33" {
		t.Errorf("repeater not remembered: %+v", c.Repeater)
	}

	// A failing copy: everything put back.
	tableFails = true
	afterOn := f.show()
	on.Devices = append(on.Devices, CastDevice{MAC: "02:00:00:00:00:02"})
	if _, rb, err := SetCast(on); err == nil || !rb {
		t.Fatalf("failure not rolled back: rb=%v %v", rb, err)
	}
	if f.show() != afterOn || len(castLoad().Devices) != 1 {
		t.Errorf("not restored")
	}
	tableFails = false

	// Off: the rules go, mdns-repeater back as it was, the table gone.
	if _, _, err := SetCast(CastConfig{}); err != nil {
		t.Fatal(err)
	}
	if f.show() != before {
		t.Errorf("firewall not as before:\n%s", f.show())
	}
	if strings.Join(repeater, ",") != "br-lan.33" || tableOn {
		t.Errorf("repeater %v table %v", repeater, tableOn)
	}
	if c := castLoad(); c.Repeater.Taken {
		t.Error("repeater still marked taken")
	}

	// Staged firewall changes elsewhere: refused.
	castPendingFn = func() bool { return true }
	if _, _, err := SetCast(on); !errors.Is(err, errAllowPending) {
		t.Errorf("pending: %v", err)
	}
}

func castCaptureFnFake(pkts []castPacket) func(string, net.IP, time.Duration, [][]byte) ([]castPacket, error) {
	return func(string, net.IP, time.Duration, [][]byte) ([]castPacket, error) { return pkts, nil }
}
