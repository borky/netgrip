# Cast across networks

Lets phones on one network (VLAN) cast to TVs and speakers on another:
YouTube and other DIAL apps, Chromecast, AirPlay. Local network → "Cast
across networks".

The card asks three things: where the phones are, where the TVs and
speakers are, and which of them (found with "Find devices"). Everything
behind it is set up and removed by NetGrip.

## Why casting stops at a VLAN

1. **Discovery is multicast.** The phone's search (SSDP for YouTube's DIAL,
   `239.255.255.250:1900`; mDNS for Chromecast and AirPlay, `224.0.0.251:5353`)
   stays on the phone's network.
2. **The answer is a new packet.** The TV answers the phone with a new UDP
   packet from the TVs' network, which the firewall rejects when that
   network may not reach the phones'.
3. **Control and playback.** The phone then talks to the TV over TCP (a DIAL
   port such as 8181 on an Echo Show, 8008/8009/8443 for Chromecast,
   7000/7100 for AirPlay), and the TV plays the video from the Internet.

## What NetGrip sets up

| Piece | How | Labelled |
| --- | --- | --- |
| SSDP search copied to the TVs' networks | a netdev table at the ingress of the phones' network devices, `dup to` each TV network device; the phone's address is kept, so the TV answers it directly | table `netgrip_cast` |
| The chosen devices answer the phones | firewall rule TVs' zone → phones' zone, UDP over IPv4, `src_mac` of the chosen devices (no static lease needed) | `netgrip_cast_ans_*` |
| Casting ports, phones → TVs | only when the phones' zone has no forwarding to the TVs' zone already: the devices' DIAL ports plus Chromecast's and AirPlay's, **to the chosen devices' addresses only** (the set below); the rest of the TVs' network stays closed to the phones | `netgrip_cast_ctl_*` |
| The chosen devices' addresses | a firewall4 set (`match dest_ip`), filled by NetGrip with each chosen device's current IPv4 address, read by MAC from the ARP table and the DHCP leases (checked every two minutes; only addresses inside the TVs' networks). Its file is on tmpfs (`/var/run/netgrip-cast`); until a device's address is known, the phones cannot reach its ports, and the card says so | set `netgrip_cast_devs` |
| HTTPS to the Internet (optional) | only when the TVs' zone has no forwarding to the Internet: TCP 443 for the chosen devices | `netgrip_cast_web_*` |
| Chromecast / AirPlay announcements | `mdns-repeater` on the chosen networks' devices, plus UDP 5353 to the router where the zone rejects input | `netgrip_cast_mdns_*` |

When the phones' and the TVs' networks are in the same firewall zone, the
zone's own forward policy decides between them: the answer and control
rules are added only when that policy is not ACCEPT.

Rule names read "netgrip cast: …". Switching off removes exactly these, and
puts `mdns-repeater` back as it was before NetGrip took it over (its
interface list, whether it was enabled and whether it was running).
Switching off works even when a chosen network has since been removed, or
the router no longer qualifies (the card then shows only the reason and a
"Switch off" button).

After a change NetGrip checks the **running** firewall (the `nft` ruleset),
not only the configuration: if firewall4 left a rule out, the previous
configuration is restored and the card says which rule.

The copy table is loaded by NetGrip itself, not by firewall4: a chain bound
to network devices fails when one of them does not exist yet (at boot, or a
VLAN being reconfigured), and inside firewall4 that would stop the whole
firewall from loading. NetGrip loads it when it starts and after a change,
for the devices that exist, and again when one of them is recreated
(checked every two minutes from sysfs, no command). After a firewall
reload (firewall4's state file changes) the devices' address set is filled
again too. Should it fail, only
discovery across networks stops.

## Finding devices

"Find devices" sends the DIAL search and an mDNS query (Chromecast,
AirPlay) from the router on the TVs' networks and listens for three seconds.
The answers are read with a packet socket, below the firewall (a zone that
rejects input drops them before any normal socket). Each DIAL device's
description gives its name and ports. The devices NetGrip already lists on
those networks are shown too, so one that is off can still be picked.

"Find devices" only reads a description from the device that answered (its
LOCATION must point at its own address), each one once, and stops reading
descriptions a few seconds after the search.

Nothing runs in the background apart from the two-minute check (device
indexes from sysfs, the ARP table and the leases file: no command unless
something changed).

## Requirements

- OpenWrt 22.03 or newer with firewall4 (nftables); a router still on
  firewall3 (iptables) is told so and nothing is changed.
- The kernel package `kmod-nft-netdev`, installed when the feature is
  switched on (OpenWrt's standard feed; apk or opkg, whichever the
  release uses).
- `mdns-repeater` for Chromecast and AirPlay, installed when needed. Its
  init script reads only the `main` section of `/etc/config/mdns_repeater`
  (22.03 to 25.12), so that is the section NetGrip changes; its
  `interface` list holds network devices, taken from netifd.
- The gateway router: the networks must meet on it.

Nothing is tied to one router: networks, their devices and subnets come
from netifd (ubus), zones and forwardings from the firewall config, the
Internet zone from the active uplink (no Internet rule when none is
found), DHCP leases from dnsmasq's configured lease files (plus the ARP
table), and any bridge, VLAN or plain interface layout works, since the
copy only needs the network's device name.

If a package cannot be installed, nothing is changed and the card says why.

## If it does not work

- The TV is not in the phone's cast list: the phone must be on a network
  chosen as a phones' network, and the TV ticked.
- It is listed but connecting fails: find the devices again and apply (a
  port may have changed).
- It connects but the video never starts: allow the devices HTTPS to the
  Internet.
- Everything shows OK but the TV still never appears: a rule of your own
  that blocks the TVs' zone from the phones' zone, placed earlier in the
  firewall's rule list, wins over NetGrip's (which are added at the end).
  Move NetGrip's "netgrip cast: …" rules above it, or narrow your rule.

AirPlay 2 may open more connections than these (from the receiver back to
the phone, on changing ports); it is carried as far as the answer rule
allows (UDP from the chosen devices to the phones).
