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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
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
)

// castApplyTable loads the table for a configuration.
func castApplyTable(c CastConfig, nets []CastNetwork) error {
	phones, tvs := castDevices(c.Phones, nets), castDevices(c.TVs, nets)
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
	devs := append(castDevices(c.Phones, nets), castDevices(c.TVs, nets)...)
	castWatchMu.Lock()
	same := castWatchSig != "" && castWatchSig == castSignature(devs)
	castWatchMu.Unlock()
	if same && !force {
		return
	}
	if err := castApplyTableFn(c, nets); err != nil {
		log.Printf("cast: discovery copy: %v", err)
	}
}

// castNetDevices: every network's device, from the subnets alone (no zone).
func castNetDevices() []CastNetwork {
	var out []CastNetwork
	for _, sn := range clientSubnetsFn() {
		if sn.Device != "" {
			out = append(out, CastNetwork{Interface: sn.Interface, Device: sn.Device})
		}
	}
	return out
}

// castPathExists: a file or a directory (fileExists takes files only).
func castPathExists(p string) bool { _, err := os.Stat(p); return err == nil }
