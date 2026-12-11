package modules

// Cast across networks: a phone on one network (VLAN) casts to a TV or a
// speaker on another, which a router with separate networks otherwise
// stops twice:
//
//   - discovery is multicast and does not cross networks. YouTube's DIAL
//     search (SSDP, 239.255.255.250:1900) is copied by the kernel from the
//     phones' networks onto the TVs' (an nftables netdev "dup", see
//     cast_nft.go: no daemon, the phone's address kept so the TV answers it
//     directly). Chromecast and AirPlay announce themselves over mDNS, which
//     mdns-repeater carries between the chosen networks.
//   - the TV's answer is a new UDP packet from the TVs' network to the
//     phones', which the firewall rejects. One rule lets the devices the
//     user picked, by MAC (no fixed address needed), answer the phones'
//     networks: the TVs' network stays closed to them for everything else.
//
// When phones may not already reach the TVs' network, a rule opens only the
// ports casting uses (each device's DIAL port, Chromecast's, AirPlay's).
// Optionally, the devices get HTTPS to the Internet (what the video plays
// from) when their network has none.
//
// Everything is labelled "netgrip cast: ..." (UCI sections netgrip_cast_*,
// the netdev table netgrip_cast); switching off removes exactly that and
// puts mdns-repeater back as it was.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/gnacho/netgrip/internal/executor"
)

const (
	castSectionPrefix = "netgrip_cast_"
	castMaxDevices    = 32
	castNameMax       = 63
)

// The kinds of casting a device was found to support.
const (
	CastYouTube    = "youtube"    // DIAL (YouTube, Netflix... on TVs, Echo Show)
	CastChromecast = "chromecast" // Google Cast (_googlecast._tcp)
	CastAirPlay    = "airplay"    // AirPlay (_airplay._tcp, _raop._tcp)
)

// Ports a phone opens to the device, per kind (DIAL's own port is the
// device's, found when it is discovered).
var castKindPorts = map[string][]int{
	CastChromecast: {8008, 8009, 8443},
	CastAirPlay:    {7000, 7100},
}

// Seams (tests).
var (
	castStorePath      = "/etc/netgrip/cast.json"
	castApplyFn        = executor.Apply
	castSnapshotFn     = executor.Snapshot
	castRestoreFn      = executor.Restore
	castRunFn          = executor.Run
	castPendingFn      = allowFirewallPending
	castNftModuleFn    = castNftModulePresent
	castRepeaterBinFn  = func() bool { return fileExists("/usr/sbin/mdns-repeater") }
	castRepeaterInitFn = func() bool { return fileExists("/etc/init.d/mdns-repeater") }
	castServiceEnabled = executor.ServiceEnabled
	castSupportedFn    = func() bool { return fileExists("/usr/sbin/nft") || fileExists("/usr/bin/nft") }
	castGatewayFn      = func() bool { p := ProbeFwd(); return p.HasWan && p.Firewall }
	castApplyTableFn   = castApplyTable
	castRemoveTableFn  = castRemoveTable
	castTablePresentFn = castTablePresent
	castRepeaterListFn = castReadRepeaterList
	castFirewallShowFn = func() string { InvalidateKey("ucishow|firewall"); s, _ := uciShowCached("firewall"); return s }
	castNetworksFn     = castNetworks
	reCastMAC          = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
	reCastNetName      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
)

// CastDevice is a device the user picked: phones may discover it and it may
// answer them.
type CastDevice struct {
	MAC   string   `json:"mac"`
	Name  string   `json:"name,omitempty"`
	Kinds []string `json:"kinds,omitempty"`
	// DialPorts: the ports its DIAL service uses (description, launch),
	// as found when it was discovered.
	DialPorts []int `json:"dial_ports,omitempty"`
}

// CastRepeater remembers mdns-repeater as it was before the feature took it
// over, so switching off puts it back.
type CastRepeater struct {
	Taken      bool     `json:"taken"`
	Kept       []string `json:"kept,omitempty"`        // its interfaces before
	WasEnabled bool     `json:"was_enabled,omitempty"` // its service before
}

// CastConfig is the feature as the user set it.
type CastConfig struct {
	Enabled bool `json:"enabled"`
	// Phones and TVs: netifd interfaces (lan, iot, ...).
	Phones  []string     `json:"phones"`
	TVs     []string     `json:"tvs"`
	Devices []CastDevice `json:"devices"`
	// MDNS: carry Chromecast/AirPlay announcements (mdns-repeater).
	MDNS bool `json:"mdns"`
	// Internet: let the devices reach the Internet over HTTPS when their
	// network has no way out (YouTube plays from there).
	Internet bool         `json:"internet"`
	Repeater CastRepeater `json:"repeater"`
}

// CastNetwork is a network a phone or a TV can be on.
type CastNetwork struct {
	Interface string `json:"interface"` // netifd name
	Device    string `json:"device"`    // its device (br-lan.32)
	Zone      string `json:"zone"`      // its firewall zone
	Subnet    string `json:"subnet"`    // 192.0.2.0/24
}

// CastStatus says what is actually in place.
type CastStatus struct {
	CopyActive      bool     `json:"copy_active"`
	RulesPresent    bool     `json:"rules_present"`
	RepeaterRunning bool     `json:"repeater_running"`
	Searches        int64    `json:"searches"` // copied since the last change
	Problems        []string `json:"problems,omitempty"`
}

// CastProbe is the card.
type CastProbe struct {
	Supported bool          `json:"supported"`
	Reason    string        `json:"reason,omitempty"`
	Config    CastConfig    `json:"config"`
	Networks  []CastNetwork `json:"networks"`
	Status    CastStatus    `json:"status"`
	// NeedsPackages: what switching on will install.
	NeedsPackages []string `json:"needs_packages,omitempty"`
}

var castMu sync.Mutex

// ---- store ----

func castLoad() CastConfig {
	var c CastConfig
	b, err := os.ReadFile(castStorePath)
	if err != nil {
		return c
	}
	if json.Unmarshal(b, &c) != nil {
		log.Printf("cast: %s is not valid JSON, ignored", castStorePath)
		return CastConfig{}
	}
	return c
}

func castSave(c CastConfig) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(castStorePath), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(castStorePath, b)
}

// ---- networks ----

// castNetworks lists the networks that can take part: every router network
// with an IPv4 subnet and a firewall zone, but not one facing the Internet
// nor one of NetGrip's own (the quarantine).
func castNetworks() []CastNetwork {
	secs := parseUCIShow(castFirewallShowFn(), "firewall")
	zoneOf := map[string]string{}
	for _, s := range secs {
		if s.Type != "zone" {
			continue
		}
		for _, v := range s.Options["network"] {
			for _, n := range strings.Fields(v) {
				zoneOf[n] = s.Option("name")
			}
		}
	}
	wan := allowInternetNetworks()
	seen := map[string]bool{}
	var out []CastNetwork
	for _, s := range clientSubnetsFn() {
		if wan[s.Interface] || strings.HasPrefix(s.Interface, "netgrip_") || seen[s.Interface] {
			continue
		}
		zone := zoneOf[s.Interface]
		if zone == "" || s.Device == "" || s.Mask < 1 || s.Mask > 30 {
			continue
		}
		seen[s.Interface] = true
		out = append(out, CastNetwork{
			Interface: s.Interface, Device: s.Device, Zone: zone,
			Subnet: castSubnet(s.Address, s.Mask),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Interface < out[j].Interface })
	return out
}

func castSubnet(addr string, mask int) string {
	ip := strings.Split(addr, ".")
	if len(ip) != 4 {
		return ""
	}
	var n uint32
	for _, p := range ip {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return ""
		}
		n = n<<8 | uint32(v)
	}
	n &= ^uint32(0) << (32 - mask)
	return fmt.Sprintf("%d.%d.%d.%d/%d", n>>24, n>>16&255, n>>8&255, n&255, mask)
}

func castNetworkByName(nets []CastNetwork) map[string]CastNetwork {
	m := map[string]CastNetwork{}
	for _, n := range nets {
		m[n.Interface] = n
	}
	return m
}

// ---- validation ----

func castValidate(c CastConfig, nets []CastNetwork) (CastConfig, error) {
	by := castNetworkByName(nets)
	clean := func(list []string, what string) ([]string, error) {
		seen := map[string]bool{}
		var out []string
		for _, n := range list {
			if !reCastNetName.MatchString(n) {
				return nil, fmt.Errorf("%q is not a network name", n)
			}
			if _, ok := by[n]; !ok {
				return nil, fmt.Errorf("the network %q (%s) does not exist or cannot take part", n, what)
			}
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		sort.Strings(out)
		return out, nil
	}
	var err error
	if c.Phones, err = clean(c.Phones, "phones"); err != nil {
		return c, err
	}
	if c.TVs, err = clean(c.TVs, "TVs"); err != nil {
		return c, err
	}
	for _, p := range c.Phones {
		for _, t := range c.TVs {
			if p == t {
				return c, fmt.Errorf("%q is both a phones' and a TVs' network: on one network casting needs nothing", p)
			}
		}
	}
	if len(c.Devices) > castMaxDevices {
		return c, fmt.Errorf("at most %d devices", castMaxDevices)
	}
	seen := map[string]bool{}
	var devs []CastDevice
	for _, d := range c.Devices {
		d.MAC = strings.ToLower(strings.TrimSpace(d.MAC))
		if !reCastMAC.MatchString(d.MAC) {
			return c, fmt.Errorf("%q is not a MAC address", d.MAC)
		}
		if seen[d.MAC] {
			continue
		}
		seen[d.MAC] = true
		d.Name = allowCleanText(d.Name, castNameMax)
		var ports []int
		for _, p := range d.DialPorts {
			if p < 1 || p > 65535 {
				return c, fmt.Errorf("%d is not a port", p)
			}
			ports = append(ports, p)
		}
		sort.Ints(ports)
		d.DialPorts = ports
		var kinds []string
		for _, k := range d.Kinds {
			if k == CastYouTube || k == CastChromecast || k == CastAirPlay {
				kinds = append(kinds, k)
			}
		}
		d.Kinds = kinds
		devs = append(devs, d)
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].MAC < devs[j].MAC })
	c.Devices = devs
	if c.Enabled {
		switch {
		case len(c.Phones) == 0:
			return c, errors.New("choose the network your phones are on")
		case len(c.TVs) == 0:
			return c, errors.New("choose the network your TVs or speakers are on")
		case len(c.Devices) == 0:
			return c, errors.New("choose at least one TV or speaker")
		}
	}
	return c, nil
}

// ---- the firewall rules (pure) ----

// castForwarded: forwardings from zone to zone already in the config.
func castForwarded(secs map[string]uciSection) map[[2]string]bool {
	out := map[[2]string]bool{}
	for _, s := range secs {
		if s.Type == "forwarding" && s.Option("enabled") != "0" {
			out[[2]string{s.Option("src"), s.Option("dest")}] = true
		}
	}
	return out
}

func castZoneInput(secs map[string]uciSection, zone string) string {
	for _, s := range secs {
		if s.Type == "zone" && s.Option("name") == zone {
			return strings.ToUpper(s.Option("input"))
		}
	}
	return ""
}

// castPorts: the ports phones use to reach the devices.
func castPorts(devs []CastDevice) []int {
	set := map[int]bool{}
	for _, d := range devs {
		for _, p := range d.DialPorts {
			set[p] = true
		}
		for _, k := range d.Kinds {
			for _, p := range castKindPorts[k] {
				set[p] = true
			}
		}
	}
	var out []int
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// castRuleOps builds the firewall sections of a configuration (nothing
// when it is off), deleting the ones of the last one first.
func castRuleOps(secs map[string]uciSection, c CastConfig, nets []CastNetwork, internetZone string) []executor.Op {
	var ops []executor.Op
	var old []string
	for name := range secs {
		if strings.HasPrefix(name, castSectionPrefix) {
			old = append(old, name)
		}
	}
	sort.Strings(old)
	for _, name := range old {
		ops = append(ops, executor.Op{Kind: "uci_delete", Args: []string{"firewall." + name}})
	}
	if !c.Enabled {
		return ops
	}
	by := castNetworkByName(nets)
	zonesOf := func(ifaces []string) []string {
		set := map[string]bool{}
		for _, i := range ifaces {
			if n, ok := by[i]; ok {
				set[n.Zone] = true
			}
		}
		var out []string
		for z := range set {
			out = append(out, z)
		}
		sort.Strings(out)
		return out
	}
	phoneZones, tvZones := zonesOf(c.Phones), zonesOf(c.TVs)
	var macs []string
	for _, d := range c.Devices {
		macs = append(macs, d.MAC)
	}
	fwd := castForwarded(secs)
	ports := castPorts(c.Devices)
	n := 0
	add := func(kind string, opts [][2]string, lists map[string][]string) {
		n++
		base := fmt.Sprintf("firewall.%s%s_%d", castSectionPrefix, kind, n)
		ops = append(ops, setOp(base, "rule"))
		for _, o := range opts {
			ops = append(ops, setOp(base+"."+o[0], o[1]))
		}
		keys := make([]string, 0, len(lists))
		for k := range lists {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range lists[k] {
				ops = append(ops, executor.Op{Kind: "uci_add_list", Args: []string{base + "." + k, v}})
			}
		}
	}
	for _, tz := range tvZones {
		for _, pz := range phoneZones {
			if tz == pz {
				continue
			}
			// The devices answer the phones (the SSDP reply is a new
			// UDP packet, AirPlay's timing too): only those picked.
			add("ans", [][2]string{
				{"name", "netgrip cast: " + tz + " devices answer " + pz + " phones"},
				{"src", tz}, {"dest", pz}, {"proto", "udp"}, {"target", "ACCEPT"},
			}, map[string][]string{"src_mac": macs})
			// The phones reach the devices' casting ports, unless they
			// may already reach that network.
			if !fwd[[2]string{pz, tz}] && len(ports) > 0 {
				var ps []string
				for _, p := range ports {
					ps = append(ps, strconv.Itoa(p))
				}
				add("ctl", [][2]string{
					{"name", "netgrip cast: " + pz + " phones control " + tz + " devices"},
					{"src", pz}, {"dest", tz}, {"proto", "tcp"},
					{"dest_port", strings.Join(ps, " ")}, {"target", "ACCEPT"},
				}, nil)
			}
		}
		if c.Internet && internetZone != "" && !fwd[[2]string{tz, internetZone}] {
			add("web", [][2]string{
				{"name", "netgrip cast: " + tz + " devices to the Internet (HTTPS)"},
				{"src", tz}, {"dest", internetZone}, {"proto", "tcp"},
				{"dest_port", "443"}, {"target", "ACCEPT"},
			}, map[string][]string{"src_mac": macs})
		}
	}
	// mdns-repeater listens on every chosen network: mDNS must reach the
	// router there.
	if c.MDNS {
		for _, z := range append(append([]string{}, phoneZones...), tvZones...) {
			if castZoneInput(secs, z) == "ACCEPT" {
				continue
			}
			add("mdns", [][2]string{
				{"name", "netgrip cast: mDNS from " + z + " to the router"},
				{"src", z}, {"proto", "udp"}, {"dest_port", "5353"}, {"target", "ACCEPT"},
			}, nil)
		}
	}
	return ops
}

// ---- mdns-repeater ----

func castReadRepeaterList() []string {
	out, err := uciExec("-q", "get", "mdns_repeater.main.interface")
	if err != nil {
		return nil
	}
	return strings.Fields(strings.TrimSpace(string(out)))
}

// castRepeaterWant is the interface list mdns-repeater must have.
func castRepeaterWant(c CastConfig, nets []CastNetwork) []string {
	set := map[string]bool{}
	for _, k := range c.Repeater.Kept {
		set[k] = true
	}
	if c.Enabled && c.MDNS {
		by := castNetworkByName(nets)
		for _, i := range append(append([]string{}, c.Phones...), c.TVs...) {
			if n, ok := by[i]; ok {
				set[n.Device] = true
			}
		}
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func castRepeaterOps(want []string) []executor.Op {
	ops := []executor.Op{
		{Kind: "uci_delete", Args: []string{"mdns_repeater.main.interface"}},
		setOp2("mdns_repeater.main", "mdns_repeater"),
	}
	for _, i := range want {
		ops = append(ops, executor.Op{Kind: "uci_add_list", Args: []string{"mdns_repeater.main.interface", i}})
	}
	return append(ops, executor.Op{Kind: "uci_commit", Args: []string{"mdns_repeater"}})
}

func setOp2(key, val string) executor.Op {
	return executor.Op{Kind: "uci_set", Args: []string{key, val}}
}

// ---- probe ----

func castUnsupportedReason() string {
	if !castSupportedFn() {
		return "needs nftables (firewall4): OpenWrt 22.03 or newer"
	}
	if !castGatewayFn() {
		return "only applies on the gateway router, where the networks meet"
	}
	return ""
}

// ProbeCast reads the card.
func ProbeCast() *CastProbe {
	castMu.Lock()
	defer castMu.Unlock()
	return castProbeLocked()
}

func castProbeLocked() *CastProbe {
	p := &CastProbe{Config: castLoad(), Networks: []CastNetwork{}}
	if p.Config.Phones == nil {
		p.Config.Phones = []string{}
	}
	if p.Config.TVs == nil {
		p.Config.TVs = []string{}
	}
	if p.Config.Devices == nil {
		p.Config.Devices = []CastDevice{}
	}
	if r := castUnsupportedReason(); r != "" {
		p.Reason = r
		return p
	}
	p.Supported = true
	p.Networks = castNetworksFn()
	if !castNftModuleFn() {
		p.NeedsPackages = append(p.NeedsPackages, "kmod-nft-netdev")
	}
	if !castRepeaterBinFn() {
		p.NeedsPackages = append(p.NeedsPackages, "mdns-repeater")
	}
	if !p.Config.Enabled {
		return p
	}
	// What is actually there, not what was asked for.
	st := &p.Status
	st.CopyActive, st.Searches = castTablePresentFn()
	secs := parseUCIShow(castFirewallShowFn(), "firewall")
	for name := range secs {
		if strings.HasPrefix(name, castSectionPrefix) {
			st.RulesPresent = true
			break
		}
	}
	if p.Config.MDNS {
		st.RepeaterRunning = executor.ServiceRunning("mdns-repeater")
	}
	if !st.CopyActive {
		st.Problems = append(st.Problems, "discovery copy not active")
	}
	if !st.RulesPresent {
		st.Problems = append(st.Problems, "firewall rules missing")
	}
	if p.Config.MDNS && !st.RepeaterRunning {
		st.Problems = append(st.Problems, "mdns-repeater not running")
	}
	return p
}

// ---- apply ----

// SetCast stores and applies a configuration: packages, firewall rules,
// mdns-repeater, the discovery copy. Anything failing puts the firewall and
// mdns-repeater back as they were.
func SetCast(req CastConfig) (*CastProbe, bool, error) {
	castMu.Lock()
	defer castMu.Unlock()
	if r := castUnsupportedReason(); r != "" {
		return castProbeLocked(), false, errors.New(r)
	}
	nets := castNetworksFn()
	old := castLoad()
	req.Repeater = old.Repeater
	c, err := castValidate(req, nets)
	if err != nil {
		return castProbeLocked(), false, err
	}
	if castPendingFn() {
		return castProbeLocked(), false, errAllowPending
	}

	// Packages first (nothing changes if they cannot be had).
	if c.Enabled && !castNftModuleFn() {
		if err := castRunFn(executor.Op{Kind: "pkg_add", Args: []string{"kmod-nft-netdev"}}); err != nil || !castNftModuleFn() {
			return castProbeLocked(), false, fmt.Errorf("could not install kmod-nft-netdev, which carries discovery across networks: %v", err)
		}
	}
	if c.Enabled && c.MDNS && !castRepeaterBinFn() {
		if err := castRunFn(executor.Op{Kind: "pkg_add", Args: []string{"mdns-repeater"}}); err != nil || !castRepeaterBinFn() {
			return castProbeLocked(), false, fmt.Errorf("could not install mdns-repeater (Chromecast and AirPlay across networks): %v", err)
		}
	}

	// mdns-repeater: taken over the first time it is needed, given back
	// when not.
	repeaterUsed := c.Enabled && c.MDNS
	touchRepeater := repeaterUsed || c.Repeater.Taken
	if repeaterUsed && !c.Repeater.Taken {
		c.Repeater = CastRepeater{Taken: true, Kept: castRepeaterListFn(), WasEnabled: castServiceEnabled("mdns-repeater")}
	}

	snapFW, err := castSnapshotFn("firewall")
	if err != nil {
		return castProbeLocked(), false, fmt.Errorf("snapshot firewall: %w", err)
	}
	snapRep := ""
	if touchRepeater && castRepeaterInitFn() {
		snapRep, _ = castSnapshotFn("mdns_repeater")
	}
	rollback := func() {
		_ = castRestoreFn("firewall", snapFW)
		_ = castRunFn(executor.Op{Kind: "initd", Args: []string{"firewall", "reload"}})
		if snapRep != "" {
			_ = castRestoreFn("mdns_repeater", snapRep)
			_ = castRunFn(executor.Op{Kind: "initd", Args: []string{"mdns-repeater", "restart"}})
		}
		_ = castSave(old)
		if old.Enabled {
			_ = castApplyTableFn(old, nets)
		} else {
			castRemoveTableFn()
		}
		InvalidateKey("ucishow|firewall")
	}

	secs := parseUCIShow(castFirewallShowFn(), "firewall")
	ops := castRuleOps(secs, c, nets, pickInternetZone(internetZones()))
	ops = append(ops,
		executor.Op{Kind: "uci_commit", Args: []string{"firewall"}},
		executor.Op{Kind: "initd", Args: []string{"firewall", "reload"}})
	if touchRepeater && castRepeaterInitFn() {
		want := castRepeaterWant(c, nets)
		ops = append(ops, castRepeaterOps(want)...)
		switch {
		case len(want) > 0:
			ops = append(ops,
				executor.Op{Kind: "initd", Args: []string{"mdns-repeater", "enable"}},
				executor.Op{Kind: "initd", Args: []string{"mdns-repeater", "restart"}})
		case !c.Repeater.WasEnabled:
			ops = append(ops,
				executor.Op{Kind: "initd", Args: []string{"mdns-repeater", "stop"}},
				executor.Op{Kind: "initd", Args: []string{"mdns-repeater", "disable"}})
		}
	}
	if !repeaterUsed && c.Repeater.Taken {
		c.Repeater = CastRepeater{} // given back
	}
	if err := castSave(c); err != nil {
		return castProbeLocked(), false, fmt.Errorf("save the settings: %w", err)
	}
	if err := castApplyFn(ops, nil); err != nil {
		rollback()
		return castProbeLocked(), true, err
	}
	InvalidateKey("ucishow|firewall")
	if c.Enabled {
		if err := castApplyTableFn(c, nets); err != nil {
			rollback()
			return castProbeLocked(), true, fmt.Errorf("the discovery copy could not be set up: %w", err)
		}
	} else {
		castRemoveTableFn()
	}
	// Check what the firewall has now.
	if c.Enabled {
		after := parseUCIShow(castFirewallShowFn(), "firewall")
		found := false
		for name := range after {
			if strings.HasPrefix(name, castSectionPrefix) {
				found = true
				break
			}
		}
		if !found {
			rollback()
			return castProbeLocked(), true, errors.New("the firewall rules are not there after the change; the previous configuration was restored")
		}
	}
	log.Printf("cast: %s", map[bool]string{true: "on", false: "off"}[c.Enabled])
	return castProbeLocked(), false, nil
}
