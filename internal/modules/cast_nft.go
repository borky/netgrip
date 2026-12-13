package modules

// Cast across networks: the discovery copy (see cast.go).
//
// YouTube's DIAL search is multicast (SSDP, 239.255.255.250:1900) and stays
// on the network it was sent on. A netdev table, at the ingress of the
// phones' network devices, copies it onto the TVs' (nftables "dup to"): the
// kernel does it, no daemon runs, and the copy keeps the phone's address,
// so the TV answers the phone itself (the firewall rule in cast.go lets that
// answer through).
//
// The table is not part of firewall4's ruleset on purpose: a chain bound to
// network devices fails to load when one of them does not exist yet (at
// boot, or a VLAN being reconfigured), and inside fw4 that would stop the
// whole firewall from loading. NetGrip loads it itself, when it starts and
// after a change, only for devices that exist, and loads it again when one
// of them is recreated (its interface index changes). Should that fail,
// only discovery across networks stops.

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gnacho/netgrip/internal/ubus"
)

const castTable = "netgrip_cast"

var (
	castNftFn = func(script string) error {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	castNftListFn = func() (string, error) {
		out, err := exec.Command("nft", "list", "table", "netdev", castTable).CombinedOutput()
		return string(out), err
	}
	castRunDir       = "/var/run/netgrip-cast"
	castLeaseFilesFn = castLeaseFiles
	// firewall4 writes its state file on every start and reload.
	castFwStatePath  = "/var/run/fw4.state"
	castSysNet       = "/sys/class/net"
	castModulesGlob  = "/lib/modules/*/nft_dup_netdev.ko"
	reCastCounter    = regexp.MustCompile(`counter packets (\d+)`)
	reCastDeviceName = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,15}$`)
)

// castNftModulePresent: the kernel can dup at netdev ingress.
func castNftModulePresent() bool {
	if castPathExists("/sys/module/nft_dup_netdev") {
		return true
	}
	m, _ := filepath.Glob(castModulesGlob)
	return len(m) > 0
}

func castDeviceExists(dev string) bool {
	return reCastDeviceName.MatchString(dev) && castPathExists(filepath.Join(castSysNet, dev))
}

// castDevices: the existing devices of some networks.
func castDevices(ifaces []string, nets []CastNetwork) []string {
	by := castNetworkByName(nets)
	set := map[string]bool{}
	for _, i := range ifaces {
		if n, ok := by[i]; ok && castDeviceExists(n.Device) {
			set[n.Device] = true
		}
	}
	var out []string
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// castTableDevices: the existing phones' and TVs' devices the table binds
// to. Two networks on one device: never copy a search back where it came
// from, so such a device is a phones' one only.
func castTableDevices(c CastConfig, nets []CastNetwork) (phones, tvs []string) {
	phones = castDevices(c.Phones, nets)
	isPhone := map[string]bool{}
	for _, d := range phones {
		isPhone[d] = true
	}
	for _, d := range castDevices(c.TVs, nets) {
		if !isPhone[d] {
			tvs = append(tvs, d)
		}
	}
	return phones, tvs
}

// castRenderTable is the table for some phones' and TVs' devices: one
// ingress chain on the phones' devices, one copy per TV device. "" when
// either side has none.
func castRenderTable(phoneDevs, tvDevs []string) string {
	if len(phoneDevs) == 0 || len(tvDevs) == 0 {
		return ""
	}
	q := func(list []string) string {
		var out []string
		for _, d := range list {
			out = append(out, `"`+d+`"`)
		}
		return strings.Join(out, ", ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table netdev %s {\n", castTable)
	b.WriteString("\tcomment \"netgrip cast: copies the phones' casting search to the TVs' networks\"\n")
	b.WriteString("\tchain ssdp_from_phones {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook ingress devices = { %s } priority 0; policy accept;\n", q(phoneDevs))
	for _, t := range tvDevs {
		fmt.Fprintf(&b, "\t\tip daddr 239.255.255.250 udp dport 1900 counter dup to \"%s\" comment \"netgrip cast: SSDP search to %s\"\n", t, t)
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// castReplaceScript swaps the table in one transaction (declaring it first,
// so deleting it never fails when it is not there).
func castReplaceScript(table string) string {
	s := fmt.Sprintf("table netdev %s\ndelete table netdev %s\n", castTable, castTable)
	return s + table
}

var (
	castWatchMu  sync.Mutex
	castWatchSig string // the devices' interface indexes the table was loaded for
	castLastErr  string // the last loading error (logged once)
	castDevLast  string // what the devices' set was last filled with
	castFwStamp  int64  // the firewall's state file time at that fill
)

// castApplyTable loads the table for a configuration.
func castApplyTable(c CastConfig, nets []CastNetwork) error {
	phones, tvs := castTableDevices(c, nets)
	table := castRenderTable(phones, tvs)
	if table == "" {
		castRemoveTable()
		return fmt.Errorf("none of the chosen networks' devices exists now")
	}
	if err := castNftFn(castReplaceScript(table)); err != nil {
		return err
	}
	castWatchMu.Lock()
	castWatchSig = castSignature(append(append([]string{}, phones...), tvs...))
	castWatchMu.Unlock()
	return nil
}

// castRemoveTable removes the table (nothing if it is not there).
func castRemoveTable() {
	_ = castNftFn(fmt.Sprintf("table netdev %s\ndelete table netdev %s\n", castTable, castTable))
	castWatchMu.Lock()
	castWatchSig = ""
	castWatchMu.Unlock()
}

// castTablePresent: the table is loaded, and how many searches it copied.
func castTablePresent() (bool, int64) {
	out, err := castNftListFn()
	if err != nil {
		return false, 0
	}
	var total int64
	for _, m := range reCastCounter.FindAllStringSubmatch(out, -1) {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		total += n
	}
	return true, total
}

// castSignature: the devices and their interface indexes (sysfs, no
// command). A device deleted and created again gets a new index, and the
// table bound to the old one no longer sees it.
func castSignature(devs []string) string {
	sort.Strings(devs)
	var b strings.Builder
	for _, d := range devs {
		idx, _ := os.ReadFile(filepath.Join(castSysNet, d, "ifindex"))
		fmt.Fprintf(&b, "%s=%s;", d, strings.TrimSpace(string(idx)))
	}
	return b.String()
}

var castOnce sync.Once

// StartCast loads the discovery copy when the feature is on, and keeps it
// bound to the devices: every two minutes their interface indexes are read
// from sysfs and the table is loaded again only when they changed. With the
// feature off nothing runs but the wait.
func StartCast() {
	castOnce.Do(func() {
		go func() {
			castEnsure(true)
			for {
				time.Sleep(2 * time.Minute)
				castEnsure(false)
			}
		}()
	})
}

func castEnsure(force bool) {
	castMu.Lock()
	defer castMu.Unlock()
	c := castLoad()
	if !c.Enabled || !castSupportedFn() {
		return
	}
	// The networks' devices from the subnets NetGrip reads anyway (ubus,
	// cached): no command every two minutes.
	nets := castNetDevices()
	phones, tvs := castTableDevices(c, nets)
	devs := append(append([]string{}, phones...), tvs...)
	if len(phones) == 0 || len(tvs) == 0 {
		devs = nil // no table possible: idle until that changes
	}
	if c.DevSet {
		// A firewall reloaded since the last fill reloaded the set too
		// (from its file, or empty where firewall4 has no loadfile):
		// filled again, from a stat, no command.
		stamp := int64(0)
		if fi, err := os.Stat(castFwStatePath); err == nil {
			stamp = fi.ModTime().UnixNano()
		}
		castWatchMu.Lock()
		reloaded := stamp != castFwStamp
		castFwStamp = stamp
		castWatchMu.Unlock()
		castSyncDevSet(c, nets, force || reloaded)
	}
	castWatchMu.Lock()
	same := castWatchSig != "" && castWatchSig == castSignature(devs)
	// No device to bind to yet (and nothing changed since): the next
	// round, not an nft run and a log line every two minutes.
	idle := castWatchSig == "" && len(devs) == 0 && castLastErr != ""
	castWatchMu.Unlock()
	if (same || idle) && !force {
		return
	}
	err := castApplyTableFn(c, nets)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	castWatchMu.Lock()
	changed := msg != castLastErr
	castLastErr = msg
	castWatchMu.Unlock()
	if err != nil && changed {
		log.Printf("cast: discovery copy: %v", err)
	}
}

// castNetDevices: every network's device, from the subnets alone (no zone).
func castNetDevices() []CastNetwork {
	var out []CastNetwork
	for _, sn := range clientSubnetsFn() {
		if sn.Device != "" {
			out = append(out, CastNetwork{Interface: sn.Interface, Device: sn.Device,
				Subnet: castSubnet(sn.Address, sn.Mask)})
		}
	}
	return out
}

// castPathExists: a file or a directory (fileExists takes files only).
func castPathExists(p string) bool { _, err := os.Stat(p); return err == nil }

// ---- the devices' address set ----

// castDevSetFile is the set's file, which the firewall reads when it loads
// the set (tmpfs: NetGrip writes it again when it starts).
func castDevSetFile() string { return filepath.Join(castRunDir, castDevSet+".txt") }

// castDeviceIPs: each picked device's current IPv4 addresses on the TVs'
// networks, by MAC, from the ARP table and the DHCP leases (files only).
func castDeviceIPs(c CastConfig, nets []CastNetwork) map[string]string {
	by := castNetworkByName(nets)
	var subnets []string
	for _, t := range c.TVs {
		if n, ok := by[t]; ok && n.Subnet != "" {
			subnets = append(subnets, n.Subnet)
		}
	}
	picked := map[string]bool{}
	for _, d := range c.Devices {
		picked[d.MAC] = true
	}
	ips := map[string]map[string]bool{}
	note := func(mac, ip string) {
		mac = strings.ToLower(mac)
		if !picked[mac] || net.ParseIP(ip).To4() == nil {
			return
		}
		for _, sn := range subnets {
			if castInSubnet(ip, sn) {
				if ips[mac] == nil {
					ips[mac] = map[string]bool{}
				}
				ips[mac][ip] = true
				return
			}
		}
	}
	for ip, mac := range castArpMACs() {
		note(mac, ip)
	}
	for _, f := range castLeaseFilesFn() {
		if leases, err := ubus.ReadLeases(f); err == nil {
			for _, l := range leases {
				note(l.MAC, l.IP)
			}
		}
	}
	out := map[string]string{}
	for mac, set := range ips {
		var list []string
		for ip := range set {
			list = append(list, ip)
		}
		sort.Strings(list)
		out[mac] = strings.Join(list, " ")
	}
	return out
}

// castDevSetList: the set's addresses, sorted.
func castDevSetList(c CastConfig, nets []CastNetwork) []string {
	var out []string
	for _, ips := range castDeviceIPs(c, nets) {
		out = append(out, strings.Fields(ips)...)
	}
	sort.Strings(out)
	return out
}

// castWriteDevSetFile writes the set's file (before the firewall loads it).
func castWriteDevSetFile(c CastConfig, nets []CastNetwork) error {
	list := castDevSetList(c, nets)
	if err := castWriteDevFile(list); err != nil {
		return err
	}
	castWatchMu.Lock()
	castDevLast = strings.Join(list, "\n")
	castWatchMu.Unlock()
	return nil
}

func castWriteDevFile(list []string) error {
	if err := os.MkdirAll(castRunDir, 0o755); err != nil {
		return err
	}
	body := ""
	if len(list) > 0 {
		body = strings.Join(list, "\n") + "\n"
	}
	return writeFileAtomic(castDevSetFile(), []byte(body))
}

// castSyncDevSet fills the running set with the devices' addresses when
// they changed (or when forced): the file for the next firewall reload, the
// set itself with nft, no reload.
func castSyncDevSet(c CastConfig, nets []CastNetwork, force bool) {
	list := castDevSetList(c, nets)
	key := strings.Join(list, "\n")
	castWatchMu.Lock()
	same := key == castDevLast
	castWatchMu.Unlock()
	if same && !force {
		return
	}
	// The running set first, whatever happens to the file: it must never
	// keep addresses no longer the devices'. A file not written goes, so a
	// reload loads an empty set (closed) rather than an old one.
	if err := castWriteDevFile(list); err != nil {
		log.Printf("cast: %v", err)
		_ = os.Remove(castDevSetFile())
	}
	if err := castNftFn(castDevSetScript(list)); err != nil {
		log.Printf("cast: the devices' address set: %v", err)
		return
	}
	castWatchMu.Lock()
	castDevLast = key
	castWatchMu.Unlock()
}

// castDevSetScript refills the set in one transaction.
func castDevSetScript(list []string) string {
	s := "flush set inet fw4 " + castDevSet + "\n"
	if len(list) > 0 {
		s += "add element inet fw4 " + castDevSet + " { " + strings.Join(list, ", ") + " }\n"
	}
	return s
}

// castLeaseFiles: where dnsmasq keeps its leases, from its config (each
// instance's leasefile; dnsmasq's default when none is set). The ARP table
// covers devices whose address came from elsewhere.
func castLeaseFiles() []string {
	show, _ := uciShowCached("dhcp")
	set := map[string]bool{}
	for _, s := range parseUCIShow(show, "dhcp") {
		if s.Type == "dnsmasq" {
			if f := s.Option("leasefile"); f != "" {
				set[f] = true
			}
		}
	}
	if len(set) == 0 {
		set[leasesFilePath] = true
	}
	var out []string
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}
