package modules

// Cast across networks: finding the devices (see cast.go).
//
// On each TV network the router sends YouTube's DIAL search (SSDP) and an
// mDNS query for Chromecast and AirPlay, and listens for the answers for a
// few seconds. The answers are new UDP packets to the router, which a
// network whose firewall zone rejects input drops before any socket sees
// them: they are read from a packet socket instead (cast_capture_linux.go),
// below the firewall, and only for those seconds. Each DIAL device's
// description gives its name and its ports.
//
// Run only when asked (the card's "Find devices"), never in the background.

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	castListen      = 3 * time.Second
	castDescMax     = 64 << 10
	castDescTimeout = 2 * time.Second
	castFetchBudget = 4 * time.Second
)

// CastFound is a device on a TV network: one NetGrip knows, one that
// answered the search, or both.
type CastFound struct {
	MAC       string   `json:"mac"`
	IP        string   `json:"ip,omitempty"`
	Network   string   `json:"network"`
	Name      string   `json:"name,omitempty"`
	Model     string   `json:"model,omitempty"`
	Kinds     []string `json:"kinds"`
	DialPorts []int    `json:"dial_ports,omitempty"`
	// Answered: it answered the search now (it is on and can cast).
	Answered bool `json:"answered"`
}

// castPacket is one UDP packet read from the capture.
type castPacket struct {
	SrcIP   string
	SrcPort int
	DstPort int
	Payload []byte
}

// Seams.
var (
	castCaptureFn = castCapture
	castFetchFn   = castFetchDescription
	castClientsFn = func() []Client { return ListClients("") }
)

const castSSDPSearch = "M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 2\r\n" +
	"ST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n"

var castMDNSServices = map[string]string{
	"_googlecast._tcp.local.": CastChromecast,
	"_airplay._tcp.local.":    CastAirPlay,
	"_raop._tcp.local.":       CastAirPlay,
}

// castMDNSQuery is a one-shot ("legacy unicast") query: sent from a port
// other than 5353, the devices answer that port directly.
func castMDNSQuery() []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	_ = b.StartQuestions()
	names := make([]string, 0, len(castMDNSServices))
	for n := range castMDNSServices {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(n), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET})
	}
	out, _ := b.Finish()
	return out
}

// castParseSSDP reads an SSDP answer's LOCATION, and whether it is DIAL.
func castParseSSDP(p []byte) (location string, dial bool) {
	sc := bufio.NewScanner(strings.NewReader(string(p)))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			if !strings.HasPrefix(strings.ToUpper(line), "HTTP/1.1 200") {
				return "", false
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "location":
			location = v
		case "st":
			dial = strings.Contains(strings.ToLower(v), "dial-multiscreen-org")
		}
	}
	return location, dial
}

// castParseMDNS reads what an mDNS answer says: the kinds of casting, a
// friendly name, a model.
func castParseMDNS(p []byte) (kinds []string, name, model string) {
	var parser dnsmessage.Parser
	if _, err := parser.Start(p); err != nil {
		return nil, "", ""
	}
	_ = parser.SkipAllQuestions()
	seen := map[string]bool{}
	instanceKind := map[string]string{}
	var txts []struct {
		owner string
		txt   []string
	}
	read := func(next func() (dnsmessage.ResourceHeader, error), skip func() error) {
		for {
			h, err := next()
			if err != nil {
				return
			}
			owner := strings.ToLower(h.Name.String())
			switch h.Type {
			case dnsmessage.TypePTR:
				r, err := parser.PTRResource()
				if err != nil {
					return
				}
				if k, ok := castMDNSServices[owner]; ok {
					if !seen[k] {
						seen[k] = true
						kinds = append(kinds, k)
					}
					inst := r.PTR.String()
					instanceKind[strings.ToLower(inst)] = k
					if name == "" {
						name = castInstanceLabel(inst)
					}
				}
			case dnsmessage.TypeTXT:
				r, err := parser.TXTResource()
				if err != nil {
					return
				}
				txts = append(txts, struct {
					owner string
					txt   []string
				}{owner, r.TXT})
			default:
				if err := skip(); err != nil {
					return
				}
			}
		}
	}
	read(parser.AnswerHeader, parser.SkipAnswer)
	_ = parser.SkipAllAuthorities()
	read(parser.AdditionalHeader, parser.SkipAdditional)
	for _, t := range txts {
		for _, kv := range t.txt {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			switch strings.ToLower(k) {
			case "fn": // Chromecast's friendly name
				if v != "" {
					name = v
				}
			case "md", "model", "am":
				if model == "" {
					model = v
				}
			}
		}
	}
	sort.Strings(kinds)
	return kinds, allowCleanText(name, castNameMax), allowCleanText(model, castNameMax)
}

// castInstanceLabel: an instance's own label ("Living Room._googlecast...")
// without the escapes DNS names carry.
func castInstanceLabel(inst string) string {
	var b strings.Builder
	for i := 0; i < len(inst); i++ {
		c := inst[i]
		if c == '\\' && i+1 < len(inst) {
			if i+3 < len(inst) && isDigit(inst[i+1]) && isDigit(inst[i+2]) && isDigit(inst[i+3]) {
				n, _ := strconv.Atoi(inst[i+1 : i+4])
				b.WriteByte(byte(n))
				i += 3
				continue
			}
			b.WriteByte(inst[i+1])
			i++
			continue
		}
		if c == '.' {
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

var (
	reCastFriendly = regexp.MustCompile(`(?is)<friendlyName>\s*([^<]*?)\s*</friendlyName>`)
	reCastModel    = regexp.MustCompile(`(?is)<modelName>\s*([^<]*?)\s*</modelName>`)
)

// castFetchDescription reads a DIAL device's description: its name and
// model, and the port its Application-URL launches on.
func castFetchDescription(location string) (name, model string, appPort int, ok bool) {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "http" {
		return "", "", 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), castDescTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return "", "", 0, false
	}
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return "", "", 0, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, castDescMax))
	if m := reCastFriendly.FindSubmatch(body); m != nil {
		name = string(m[1])
	}
	if m := reCastModel.FindSubmatch(body); m != nil {
		model = string(m[1])
	}
	if a := resp.Header.Get("Application-URL"); a != "" {
		// Its port only when it is on the device itself.
		if au, err := url.Parse(a); err == nil && au.Hostname() == u.Hostname() {
			appPort, _ = strconv.Atoi(au.Port())
		}
	}
	return allowCleanText(name, castNameMax), allowCleanText(model, castNameMax), appPort, true
}

// castLocationOf: a description URL is on the device that sent it (plain
// http, its own address, a port).
func castLocationOf(location, srcIP string) bool {
	u, err := url.Parse(location)
	return err == nil && u.Scheme == "http" && u.Hostname() == srcIP && castPortOf(location) > 0
}

// castPortOf: the port of a URL (80 when it has none).
func castPortOf(location string) int {
	u, err := url.Parse(location)
	if err != nil {
		return 0
	}
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	if u.Scheme == "http" {
		return 80
	}
	return 0
}

// castArpMACs: the ARP table's address -> MAC.
func castArpMACs() map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(arpFilePath)
	if err != nil {
		return out
	}
	for i, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 4 || f[2] == "0x0" {
			continue
		}
		out[f[0]] = strings.ToLower(f[3])
	}
	return out
}

// CastDiscover finds the devices on some TV networks: those NetGrip lists
// there, and those that answer the search now.
func CastDiscover(networks []string) ([]CastFound, error) {
	if r := castUnsupportedReason(); r != "" {
		return nil, fmt.Errorf("%s", r)
	}
	all := castNetworkByName(castNetworksFn())
	type target struct {
		net CastNetwork
		ip  net.IP
	}
	var targets []target
	for _, n := range networks {
		cn, ok := all[n]
		if !ok {
			return nil, fmt.Errorf("the network %q does not exist or cannot take part", n)
		}
		ip := castRouterIP(cn)
		if ip == nil {
			continue
		}
		targets = append(targets, target{cn, ip})
	}
	found := map[string]*CastFound{} // by IP while discovering
	fetched := map[string]bool{}     // each description once
	// Descriptions are read only until then: devices answer two or three
	// times and a network may hold many, a search stays a few seconds.
	fetchUntil := time.Now().Add(castListen + castFetchBudget)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(t target) {
			defer wg.Done()
			pkts, err := castCaptureFn(t.net.Device, t.ip, castListen, [][]byte{[]byte(castSSDPSearch), castMDNSQuery()})
			if err != nil {
				return
			}
			for _, p := range pkts {
				if !castInSubnet(p.SrcIP, t.net.Subnet) {
					continue
				}
				mu.Lock()
				f := found[p.SrcIP]
				if f == nil {
					f = &CastFound{IP: p.SrcIP, Network: t.net.Interface, Answered: true, Kinds: []string{}}
					found[p.SrcIP] = f
				}
				mu.Unlock()
				if loc, dial := castParseSSDP(p.Payload); loc != "" && dial {
					// Only a device's own description: a LOCATION pointing
					// elsewhere (the router, another host) is not followed.
					if !castLocationOf(loc, p.SrcIP) {
						continue
					}
					mu.Lock()
					first := !fetched[loc] && time.Now().Before(fetchUntil)
					fetched[loc] = true
					mu.Unlock()
					var name, model string
					var appPort int
					ok := false
					if first {
						name, model, appPort, ok = castFetchFn(loc)
					}
					mu.Lock()
					castAddKind(f, CastYouTube)
					if ok {
						if f.Name == "" {
							f.Name = name
						}
						if f.Model == "" {
							f.Model = model
						}
					}
					for _, port := range []int{castPortOf(loc), appPort} {
						if port > 0 && !containsInt(f.DialPorts, port) {
							f.DialPorts = append(f.DialPorts, port)
						}
					}
					mu.Unlock()
					continue
				}
				if p.SrcPort == 5353 {
					kinds, name, model := castParseMDNS(p.Payload)
					mu.Lock()
					for _, k := range kinds {
						castAddKind(f, k)
					}
					if f.Name == "" {
						f.Name = name
					}
					if f.Model == "" {
						f.Model = model
					}
					mu.Unlock()
				}
			}
		}(t)
	}
	wg.Wait()

	arp := castArpMACs()
	byMAC := map[string]*CastFound{}
	for ip, f := range found {
		if len(f.Kinds) == 0 {
			continue // answered, but with nothing about casting
		}
		mac := arp[ip]
		if mac == "" {
			continue
		}
		f.MAC = mac
		sort.Strings(f.Kinds)
		sort.Ints(f.DialPorts)
		byMAC[mac] = f
	}
	// The devices NetGrip lists on those networks: tickable too (one that is
	// off now still casts later), named as NetGrip names them.
	want := map[string]bool{}
	for _, t := range targets {
		want[t.net.Interface] = true
	}
	for _, c := range castClientsFn() {
		if !want[c.Network] || c.MAC == "" {
			continue
		}
		mac := strings.ToLower(c.MAC)
		f := byMAC[mac]
		if f == nil {
			f = &CastFound{MAC: mac, IP: c.IP, Network: c.Network, Kinds: []string{}}
			byMAC[mac] = f
		}
		if c.Name != "" && !strings.EqualFold(c.Name, c.MAC) {
			f.Name = c.Name
		}
	}
	out := make([]CastFound, 0, len(byMAC))
	for _, f := range byMAC {
		out = append(out, *f)
	}
	// Cast devices first, then by name.
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (len(a.Kinds) > 0) != (len(b.Kinds) > 0) {
			return len(a.Kinds) > 0
		}
		if a.Name != b.Name {
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		return a.MAC < b.MAC
	})
	return out, nil
}

func castAddKind(f *CastFound, k string) {
	for _, x := range f.Kinds {
		if x == k {
			return
		}
	}
	f.Kinds = append(f.Kinds, k)
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// castRouterIP: the router's address on a network.
func castRouterIP(n CastNetwork) net.IP {
	for _, s := range clientSubnetsFn() {
		if s.Interface == n.Interface {
			if ip := net.ParseIP(s.Address).To4(); ip != nil {
				return ip
			}
		}
	}
	return nil
}

func castInSubnet(ip, subnet string) bool {
	_, n, err := net.ParseCIDR(subnet)
	a := net.ParseIP(ip)
	return err == nil && a != nil && n.Contains(a)
}

// castParseUDP reads an IPv4/UDP packet: kept when it is an answer to the
// search's port, or an mDNS answer (from 5353 to 5353).
func castParseUDP(b []byte, port int) (castPacket, bool) {
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != 17 {
		return castPacket{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl+8 {
		return castPacket{}, false
	}
	u := b[ihl:]
	sport, dport := int(u[0])<<8|int(u[1]), int(u[2])<<8|int(u[3])
	ulen := int(u[4])<<8 | int(u[5])
	if ulen < 8 || ulen > len(u) {
		return castPacket{}, false
	}
	if dport != port && !(dport == 5353 && sport == 5353) {
		return castPacket{}, false
	}
	return castPacket{
		SrcIP:   net.IPv4(b[12], b[13], b[14], b[15]).String(),
		SrcPort: sport, DstPort: dport,
		Payload: append([]byte(nil), u[8:ulen]...),
	}, true
}
