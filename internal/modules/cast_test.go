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
		if strings.HasPrefix(s.name, castSectionPrefix) && s.typ == "rule" {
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
		if strings.HasPrefix(s.name, castSectionPrefix) && s.typ == "rule" {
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
	for _, op := range castRepeaterOps("main", []string{"br-lan.30"}) {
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
	appHost := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := appHost
		if h == "" {
			h, _, _ = net.SplitHostPort(r.Host)
		}
		w.Header().Set("Application-URL", "http://"+h+":8182/apps/")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><root><device><friendlyName>Kitchen Display</friendlyName><modelName>DUMMY5</modelName></device></root>`))
	}))
	defer srv.Close()
	name, model, appPort, ok := castFetchDescription(srv.URL + "/dd.xml")
	if !ok || name != "Kitchen Display" || model != "DUMMY5" || appPort != 8182 {
		t.Errorf("%q %q %d %v", name, model, appPort, ok)
	}
	// An Application-URL on another host: its port is not the device's.
	appHost = "203.0.113.99"
	if _, _, appPort, _ := castFetchDescription(srv.URL + "/dd.xml"); appPort != 0 {
		t.Errorf("foreign Application-URL port %d", appPort)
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

// castSetRig fakes the router for SetCast: the firewall config, a running
// firewall built from it, mdns-repeater (its list and its service), the
// packages, the table and the ARP table.
type castSetRig struct {
	f                      *fakeFW
	modPresent, binPresent bool
	repeater               []string
	svcEnabled, svcRunning bool
	svcOps                 []string
	installed              []string
	tableOn, tableFails    bool
	dropRunning            bool // the running firewall leaves the rules out
	nftScripts             []string
	nets                   []CastNetwork
}

func newCastSetRig(t *testing.T) *castSetRig {
	r := &castSetRig{f: castFW(), repeater: []string{"br-lan.33"}, nets: castNets()}
	installFakeFW(t, r.f)
	dir := t.TempDir()
	// Every seam put back after the test.
	vars := []func() func(){
		func() func() { v := castStorePath; return func() { castStorePath = v } },
		func() func() { v := castApplyFn; return func() { castApplyFn = v } },
		func() func() { v := castSnapshotFn; return func() { castSnapshotFn = v } },
		func() func() { v := castRestoreFn; return func() { castRestoreFn = v } },
		func() func() { v := castRunFn; return func() { castRunFn = v } },
		func() func() { v := castPendingFn; return func() { castPendingFn = v } },
		func() func() { v := castNftModuleFn; return func() { castNftModuleFn = v } },
		func() func() { v := castRepeaterBinFn; return func() { castRepeaterBinFn = v } },
		func() func() { v := castRepeaterInitFn; return func() { castRepeaterInitFn = v } },
		func() func() { v := castSupportedFn; return func() { castSupportedFn = v } },
		func() func() { v := castGatewayFn; return func() { castGatewayFn = v } },
		func() func() { v := castServiceEnabled; return func() { castServiceEnabled = v } },
		func() func() { v := castServiceRunning; return func() { castServiceRunning = v } },
		func() func() { v := castApplyTableFn; return func() { castApplyTableFn = v } },
		func() func() { v := castRemoveTableFn; return func() { castRemoveTableFn = v } },
		func() func() { v := castTablePresentFn; return func() { castTablePresentFn = v } },
		func() func() { v := castRepeaterListFn; return func() { castRepeaterListFn = v } },
		func() func() { v := castLeaseFilesFn; return func() { castLeaseFilesFn = v } },
		func() func() { v := castFwStatePath; return func() { castFwStatePath = v } },
		func() func() { v := castFwStamp; return func() { castFwStamp = v } },
		func() func() { v := castFirewallShowFn; return func() { castFirewallShowFn = v } },
		func() func() { v := castNetworksFn; return func() { castNetworksFn = v } },
		func() func() { v := castRulesetFn; return func() { castRulesetFn = v } },
		func() func() { v := castNftFn; return func() { castNftFn = v } },
		func() func() { v := castRunDir; return func() { castRunDir = v } },
		func() func() { v := arpFilePath; return func() { arpFilePath = v } },
		func() func() { v := leasesFilePath; return func() { leasesFilePath = v } },
		func() func() { v := castDevLast; return func() { castDevLast = v } },
	}
	for _, save := range vars {
		t.Cleanup(save())
	}
	castStorePath = filepath.Join(dir, "cast.json")
	castRunDir = filepath.Join(dir, "run")
	leasesFilePath = filepath.Join(dir, "leases")
	arpFilePath = filepath.Join(dir, "arp")
	_ = os.WriteFile(arpFilePath, []byte("IP address HW type Flags HW address Mask Device\n"+
		"203.0.113.20 0x1 0x2 "+castTV+" * br-lan.32\n198.51.100.5 0x1 0x2 02:00:00:00:00:09 * br-lan.31\n"), 0o644)
	castDevLast = ""
	castSupportedFn = func() bool { return true }
	castGatewayFn = func() bool { return true }
	castPendingFn = func() bool { return false }
	castNetworksFn = func() []CastNetwork { return r.nets }
	castFirewallShowFn = r.f.show
	castNftModuleFn = func() bool { return r.modPresent }
	castRepeaterBinFn = func() bool { return r.binPresent }
	castRepeaterInitFn = func() bool { return r.binPresent }
	castServiceEnabled = func(string) bool { return r.svcEnabled }
	castServiceRunning = func(string) bool { return r.svcRunning }
	castRepeaterListFn = func() []string { return append([]string{}, r.repeater...) }
	castLeaseFilesFn = func() []string { return []string{leasesFilePath} }
	castFwStatePath = filepath.Join(dir, "fw4.state")
	castFwStamp = 0
	var snapFW *fakeFW
	snapRep := ""
	castSnapshotFn = func(c string) (string, error) {
		if c == "firewall" {
			snapFW = r.f.clone()
		} else {
			snapRep = strings.Join(r.repeater, ",")
		}
		return "snap", nil
	}
	castRestoreFn = func(c, _ string) error {
		if c == "firewall" {
			r.f.secs = snapFW.secs
		} else {
			r.repeater = strings.Fields(strings.ReplaceAll(snapRep, ",", " "))
		}
		return nil
	}
	service := func(op executor.Op) {
		r.svcOps = append(r.svcOps, op.Args[1])
		switch op.Args[1] {
		case "enable":
			r.svcEnabled = true
		case "disable":
			r.svcEnabled = false
		case "restart":
			r.svcRunning = true
		case "stop":
			r.svcRunning = false
		}
	}
	castApplyFn = func(ops []executor.Op, _ []executor.Op) error {
		for _, op := range ops {
			if err := executor.Validate(op); err != nil {
				return err
			}
			switch {
			case op.Kind == "initd" && op.Args[0] == "mdns-repeater":
				service(op)
			case op.Kind == "initd":
			case op.Args[0] == "mdns_repeater.main.interface" && op.Kind == "uci_delete":
				r.repeater = nil
			case op.Args[0] == "mdns_repeater.main.interface" && op.Kind == "uci_add_list":
				r.repeater = append(r.repeater, op.Args[1])
			case strings.HasPrefix(op.Args[0], "mdns_repeater"):
			default:
				if err := r.f.run(op); err != nil {
					return err
				}
			}
		}
		return nil
	}
	castRunFn = func(op executor.Op) error {
		switch op.Kind {
		case "pkg_add":
			r.installed = append(r.installed, op.Args...)
			for _, p := range op.Args {
				r.modPresent = r.modPresent || p == "kmod-nft-netdev"
				r.binPresent = r.binPresent || p == "mdns-repeater"
			}
		case "initd":
			if op.Args[0] == "mdns-repeater" {
				service(op)
			}
		}
		return nil
	}
	castApplyTableFn = func(CastConfig, []CastNetwork) error {
		if r.tableFails {
			return errors.New("no such device")
		}
		r.tableOn = true
		return nil
	}
	castRemoveTableFn = func() { r.tableOn = false }
	castTablePresentFn = func() (bool, int64) { return r.tableOn, 7 }
	castRulesetFn = func() (string, error) {
		var b strings.Builder
		for _, sec := range r.f.secs {
			if sec.typ == "rule" && len(sec.opts["name"]) > 0 && !r.dropRunning {
				b.WriteString(`ip saddr 192.0.2.9 accept comment "!fw4: ` + sec.opts["name"][0] + `"` + "\n")
			}
		}
		return b.String(), nil
	}
	castNftFn = func(s string) error { r.nftScripts = append(r.nftScripts, s); return nil }
	return r
}

func castOnConfig() CastConfig {
	return CastConfig{Enabled: true, Phones: []string{"guests", "lan"}, TVs: []string{"tvs"}, MDNS: true,
		Devices: []CastDevice{{MAC: castTV, Kinds: []string{CastYouTube}, DialPorts: []int{8181}}}}
}

func TestSetCastOnOffAndRollback(t *testing.T) {
	r := newCastSetRig(t)
	before := r.f.show()
	on := castOnConfig()
	p, rb, err := SetCast(on)
	if err != nil || rb {
		t.Fatalf("on: rb=%v %v", rb, err)
	}
	if strings.Join(r.installed, ",") != "kmod-nft-netdev,mdns-repeater" || !r.tableOn {
		t.Errorf("installed %v table %v", r.installed, r.tableOn)
	}
	if strings.Join(r.repeater, ",") != "br-lan.30,br-lan.31,br-lan.32,br-lan.33" {
		t.Errorf("repeater %v", r.repeater)
	}
	if !r.svcEnabled || !r.svcRunning {
		t.Errorf("repeater service %v", r.svcOps)
	}
	if !p.Status.CopyActive || !p.Status.RulesPresent || p.Status.Searches != 7 || len(p.Status.Problems) != 0 {
		t.Errorf("status %+v", p.Status)
	}
	c := castLoad()
	if !c.Repeater.Taken || strings.Join(c.Repeater.Kept, ",") != "br-lan.33" || c.Repeater.WasEnabled || c.Repeater.WasRunning {
		t.Errorf("repeater not remembered: %+v", c.Repeater)
	}
	// guests may not reach tvs: the control rule, to the devices' set only,
	// and the set's file holds the TV's address (not the other network's).
	if !c.DevSet {
		t.Error("the devices' set not used")
	}
	if set := r.f.find(castDevSet); set == nil || set.opts["match"][0] != "dest_ip" {
		t.Errorf("set section %+v", set)
	}
	var ctl *fakeSec
	for _, s := range r.f.secs {
		if strings.HasPrefix(s.name, castSectionPrefix+"ctl_") {
			ctl = s
		}
	}
	if ctl == nil || strings.Join(ctl.opts["ipset"], "") != castDevSet || ctl.opts["family"][0] != "ipv4" {
		t.Errorf("control rule %+v", ctl)
	}
	if b, _ := os.ReadFile(castDevSetFile()); string(b) != "203.0.113.20\n" {
		t.Errorf("set file %q", b)
	}

	// A failing copy: everything put back, the repeater too.
	r.tableFails = true
	afterOn, repOn := r.f.show(), strings.Join(r.repeater, ",")
	more := on
	more.Devices = append(append([]CastDevice{}, on.Devices...), CastDevice{MAC: "02:00:00:00:00:02"})
	if _, rb, err := SetCast(more); err == nil || !rb {
		t.Fatalf("failure not rolled back: rb=%v %v", rb, err)
	}
	if r.f.show() != afterOn || len(castLoad().Devices) != 1 || strings.Join(r.repeater, ",") != repOn {
		t.Errorf("not restored")
	}
	r.tableFails = false

	// The running firewall leaves the rules out: rolled back.
	r.dropRunning = true
	if _, rb, err := SetCast(more); err == nil || !rb || !strings.Contains(err.Error(), "left out") {
		t.Fatalf("missing running rules accepted: rb=%v %v", rb, err)
	}
	if r.f.show() != afterOn || len(castLoad().Devices) != 1 {
		t.Errorf("not restored after the check")
	}
	r.dropRunning = false

	// Off, with the TVs' network gone meanwhile: still works; the rules go,
	// mdns-repeater back as it was (it was neither enabled nor running),
	// the table and the set's file gone.
	r.nets = castNets()[:2]
	r.svcOps = nil
	if _, _, err := SetCast(CastConfig{Phones: on.Phones, TVs: on.TVs, Devices: on.Devices}); err != nil {
		t.Fatal(err)
	}
	if r.f.show() != before {
		t.Errorf("firewall not as before:\n%s", r.f.show())
	}
	if strings.Join(r.repeater, ",") != "br-lan.33" || r.tableOn || r.svcEnabled || r.svcRunning {
		t.Errorf("repeater %v (%v) table %v", r.repeater, r.svcOps, r.tableOn)
	}
	if c := castLoad(); c.Repeater.Taken || c.DevSet {
		t.Errorf("still marked: %+v", c)
	}
	if _, err := os.Stat(castDevSetFile()); err == nil {
		t.Error("the set's file left")
	}

	// Staged changes elsewhere: refused.
	r.nets = castNets()
	castPendingFn = func() bool { return true }
	if _, _, err := SetCast(on); !errors.Is(err, errAllowPending) {
		t.Errorf("pending: %v", err)
	}
}

// The repeater was running and enabled before: given back running and
// enabled, with the user's own list.
func TestSetCastRepeaterGivenBack(t *testing.T) {
	r := newCastSetRig(t)
	r.binPresent, r.modPresent, r.svcEnabled, r.svcRunning = true, true, true, true
	if _, _, err := SetCast(castOnConfig()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SetCast(CastConfig{}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.repeater, ",") != "br-lan.33" || !r.svcEnabled || !r.svcRunning {
		t.Errorf("repeater %v %v", r.repeater, r.svcOps)
	}
	// Running before with no list of its own: nothing to repeat, stopped.
	r = newCastSetRig(t)
	r.repeater = nil
	r.binPresent, r.modPresent, r.svcEnabled, r.svcRunning = true, true, true, true
	if _, _, err := SetCast(castOnConfig()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SetCast(CastConfig{}); err != nil {
		t.Fatal(err)
	}
	if len(r.repeater) != 0 || r.svcRunning || !r.svcEnabled {
		t.Errorf("repeater %v %v", r.repeater, r.svcOps)
	}
}

// Phones and TVs in one firewall zone: no rule needed (the copy is), and
// switching on works.
func TestSetCastSameZone(t *testing.T) {
	r := newCastSetRig(t)
	r.modPresent = true
	r.nets = append(castNets(), CastNetwork{Interface: "lan2", Device: "br-lan.34", Zone: "lan", Subnet: "192.0.2.128/25"})
	on := CastConfig{Enabled: true, Phones: []string{"lan"}, TVs: []string{"lan2"},
		Devices: []CastDevice{{MAC: castTV, Kinds: []string{CastYouTube}, DialPorts: []int{8181}}}}
	p, _, err := SetCast(on)
	if err != nil {
		t.Fatal(err)
	}
	if !r.tableOn || !p.Status.RulesPresent {
		t.Errorf("table %v status %+v", r.tableOn, p.Status)
	}
}

// The router no longer qualifies: switching on refused, switching off works.
func TestSetCastOffWhenUnsupported(t *testing.T) {
	r := newCastSetRig(t)
	if _, _, err := SetCast(castOnConfig()); err != nil {
		t.Fatal(err)
	}
	castGatewayFn = func() bool { return false }
	if _, _, err := SetCast(castOnConfig()); err == nil {
		t.Error("on accepted on a router that does not qualify")
	}
	if _, _, err := SetCast(CastConfig{}); err != nil {
		t.Fatal(err)
	}
	if r.tableOn || castLoad().Enabled {
		t.Error("not off")
	}
}

func TestCastDevSet(t *testing.T) {
	r := newCastSetRig(t)
	_ = r
	_ = os.WriteFile(leasesFilePath, []byte("1999999999 02:00:00:00:00:02 203.0.113.30 tv2 *\n"), 0o644)
	c := castOnConfig()
	c.Devices = append(c.Devices, CastDevice{MAC: "02:00:00:00:00:02"}, CastDevice{MAC: "02:00:00:00:00:09"})
	got := castDevSetList(c, castNets())
	// The other network's address of a picked device is not the TVs'.
	if strings.Join(got, ",") != "203.0.113.20,203.0.113.30" {
		t.Errorf("%v", got)
	}
	castSyncDevSet(c, castNets(), false)
	castSyncDevSet(c, castNets(), false) // unchanged: nothing run
	if len(r.nftScripts) != 1 || r.nftScripts[0] != "flush set inet fw4 netgrip_cast_devs\nadd element inet fw4 netgrip_cast_devs { 203.0.113.20, 203.0.113.30 }\n" {
		t.Errorf("%q", r.nftScripts)
	}
	if castDevSetScript(nil) != "flush set inet fw4 netgrip_cast_devs\n" {
		t.Error("empty set script")
	}
}

func TestCastLocationOf(t *testing.T) {
	for loc, want := range map[string]bool{
		"http://203.0.113.20:8181/dd.xml": true,
		"http://203.0.113.20/dd.xml":      true,
		"http://127.0.0.1:80/":            false,
		"http://203.0.113.21:8181/":       false,
		"https://203.0.113.20:8181/":      false,
	} {
		if castLocationOf(loc, "203.0.113.20") != want {
			t.Errorf("%s", loc)
		}
	}
}

func castCaptureFnFake(pkts []castPacket) func(string, net.IP, time.Duration, [][]byte) ([]castPacket, error) {
	return func(string, net.IP, time.Duration, [][]byte) ([]castPacket, error) { return pkts, nil }
}

// One zone for both sides: rules only when its forward policy does not
// accept, and the mDNS rule once.
func TestCastRuleOpsSameZone(t *testing.T) {
	nets := append(castNets(), CastNetwork{Interface: "guests2", Device: "br-lan.35", Zone: "guests", Subnet: "198.51.100.128/25"})
	c := CastConfig{Enabled: true, Phones: []string{"guests"}, TVs: []string{"guests2"}, MDNS: true,
		Devices: []CastDevice{{MAC: castTV, Kinds: []string{CastYouTube}, DialPorts: []int{8181}}}}
	names := func(f *fakeFW) []string {
		var out []string
		for _, op := range castRuleOps(parseUCIShow(f.show(), "firewall"), c, nets, "wan") {
			if strings.HasSuffix(op.Args[0], ".name") && strings.HasPrefix(op.Args[1], castRuleNamePrefix) {
				out = append(out, op.Args[1])
			}
		}
		return out
	}
	f := castFW() // guests: no forward policy set (not ACCEPT)
	got := strings.Join(names(f), "|")
	if got != "netgrip cast: guests devices answer guests phones|netgrip cast: guests phones control guests devices|netgrip cast: mDNS from guests to the router" {
		t.Errorf("%s", got)
	}
	f = &fakeFW{}
	f.add("", "zone", "name", "guests", "network", "guests guests2", "input", "REJECT", "forward", "ACCEPT")
	if got := strings.Join(names(f), "|"); got != "netgrip cast: mDNS from guests to the router" {
		t.Errorf("forward accepted: %s", got)
	}
}

// A first take-over that fails: the package just installed is left as it
// was before (off), the firewall and the list as they were.
func TestSetCastFirstTakeOverRollback(t *testing.T) {
	r := newCastSetRig(t)
	r.tableFails = true
	before := r.f.show()
	if _, rb, err := SetCast(castOnConfig()); err == nil || !rb {
		t.Fatalf("rb=%v %v", rb, err)
	}
	if r.svcEnabled || r.svcRunning || r.f.show() != before || strings.Join(r.repeater, ",") != "br-lan.33" {
		t.Errorf("service %v (%v) repeater %v", r.svcEnabled || r.svcRunning, r.svcOps, r.repeater)
	}
	if castLoad().Enabled {
		t.Error("saved as on")
	}
	if _, err := os.Stat(castDevSetFile()); err == nil {
		t.Error("the set's file left")
	}
	// Enabled and running before: back to that after a failure.
	r = newCastSetRig(t)
	r.binPresent, r.modPresent, r.svcEnabled, r.svcRunning = true, true, true, true
	r.tableFails = true
	if _, _, err := SetCast(castOnConfig()); err == nil {
		t.Fatal("no error")
	}
	if !r.svcEnabled || !r.svcRunning {
		t.Errorf("service %v", r.svcOps)
	}
}

func TestCastProbeNoAddress(t *testing.T) {
	r := newCastSetRig(t)
	if _, _, err := SetCast(castOnConfig()); err != nil {
		t.Fatal(err)
	}
	c := castLoad()
	c.Devices = append(c.Devices, CastDevice{MAC: "02:00:00:00:00:03", Name: "Bedroom TV"})
	if err := castSave(c); err != nil {
		t.Fatal(err)
	}
	p := ProbeCast()
	if strings.Join(p.Status.NoAddress, ",") != "Bedroom TV" {
		t.Errorf("%+v", p.Status)
	}
	_ = r
}

// The two-minute check: the table loaded again only when a device changed,
// also when one device serves both sides; idle with no device.
func TestCastEnsure(t *testing.T) {
	r := newCastSetRig(t)
	_ = r
	dir := t.TempDir()
	oldSys, oldSub, oldSig, oldErr := castSysNet, clientSubnetsFn, castWatchSig, castLastErr
	t.Cleanup(func() { castSysNet, clientSubnetsFn, castWatchSig, castLastErr = oldSys, oldSub, oldSig, oldErr })
	castSysNet = dir
	mk := func(dev, idx string) {
		_ = os.MkdirAll(filepath.Join(dir, dev), 0o755)
		_ = os.WriteFile(filepath.Join(dir, dev, "ifindex"), []byte(idx+"\n"), 0o644)
	}
	mk("br-lan.30", "10")
	mk("br-lan.32", "12")
	subs := []ubus.Subnet{
		{Interface: "lan", Device: "br-lan.30", Address: "192.0.2.1", Mask: 24},
		{Interface: "lan6", Device: "br-lan.30", Address: "192.0.2.129", Mask: 25},
		{Interface: "tvs", Device: "br-lan.32", Address: "203.0.113.1", Mask: 24},
	}
	clientSubnetsFn = func() []ubus.Subnet { return subs }
	loads := 0
	castApplyTableFn = func(c CastConfig, nets []CastNetwork) error {
		loads++
		err := castApplyTable(c, nets)
		return err
	}
	castWatchSig, castLastErr = "", ""
	on := castOnConfig()
	on.Phones, on.TVs = []string{"lan"}, []string{"lan6", "tvs"} // lan6 shares lan's device
	on.Enabled, on.DevSet = true, true
	_ = castSave(on)
	castEnsure(true)
	castEnsure(false)
	castEnsure(false)
	if loads != 1 {
		t.Errorf("loaded %d times", loads)
	}
	if len(r.nftScripts) == 0 || !strings.Contains(r.nftScripts[len(r.nftScripts)-1], `dup to "br-lan.32"`) ||
		strings.Contains(r.nftScripts[len(r.nftScripts)-1], `dup to "br-lan.30"`) {
		t.Errorf("%q", r.nftScripts)
	}
	// A firewall reload (its state file rewritten): the set filled again,
	// the table left alone.
	fills := func() int {
		n := 0
		for _, sc := range r.nftScripts {
			if strings.HasPrefix(sc, "flush set inet fw4 "+castDevSet) {
				n++
			}
		}
		return n
	}
	before := fills()
	castEnsure(false)
	if fills() != before {
		t.Error("set filled again with nothing changed")
	}
	_ = os.WriteFile(castFwStatePath, []byte("{}"), 0o644)
	castEnsure(false)
	if fills() != before+1 || loads != 1 {
		t.Errorf("after a firewall reload: fills %d->%d, loads %d", before, fills(), loads)
	}
	mk("br-lan.32", "42") // recreated
	castEnsure(false)
	if loads != 2 {
		t.Errorf("not loaded again after a change: %d", loads)
	}
	// The TVs' device gone: tried once, then idle.
	_ = os.RemoveAll(filepath.Join(dir, "br-lan.32"))
	castEnsure(false)
	castEnsure(false)
	castEnsure(false)
	if loads != 3 {
		t.Errorf("no device: loaded %d times", loads)
	}
}

func TestCastLeaseFiles(t *testing.T) {
	for show, want := range map[string]string{
		"":                           leasesFilePath, // dnsmasq's default
		"dhcp.@dnsmasq[0]=dnsmasq\n": leasesFilePath,
		"dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].leasefile='/tmp/a.leases'\ndhcp.guest=dnsmasq\ndhcp.guest.leasefile='/tmp/b.leases'\n": "/tmp/a.leases,/tmp/b.leases",
	} {
		SetUciExecForTest(t, func(args ...string) ([]byte, error) {
			if len(args) == 2 && args[0] == "show" && args[1] == "dhcp" {
				return []byte(show), nil
			}
			return nil, errors.New("not found")
		})
		InvalidateKey("ucishow|dhcp")
		if got := strings.Join(castLeaseFiles(), ","); got != want {
			t.Errorf("%q: %s", show, got)
		}
	}
	InvalidateKey("ucishow|dhcp")
}
