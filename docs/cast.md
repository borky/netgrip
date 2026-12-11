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
| The chosen devices answer the phones | firewall rule TVs' zone → phones' zone, UDP, `src_mac` of the chosen devices (no static lease needed; the rest of the TVs' network stays closed to the phones) | `netgrip_cast_ans_*` |
| Casting ports, phones → TVs | only when the phones' zone has no forwarding to the TVs' zone already: the devices' DIAL ports plus Chromecast's and AirPlay's | `netgrip_cast_ctl_*` |
| HTTPS to the Internet (optional) | only when the TVs' zone has no forwarding to the Internet: TCP 443 for the chosen devices | `netgrip_cast_web_*` |
| Chromecast / AirPlay announcements | `mdns-repeater` on the chosen networks' devices, plus UDP 5353 to the router where the zone rejects input | `netgrip_cast_mdns_*` |

Rule names read "netgrip cast: …". Switching off removes exactly these, and
puts `mdns-repeater` back as it was before NetGrip took it over (its
interface list and whether it was enabled).

The copy table is loaded by NetGrip itself, not by firewall4: a chain bound
to network devices fails when one of them does not exist yet (at boot, or a
VLAN being reconfigured), and inside firewall4 that would stop the whole
firewall from loading. NetGrip loads it when it starts and after a change,
for the devices that exist, and again when one of them is recreated
(checked every two minutes from sysfs, no command). Should it fail, only
discovery across networks stops.

## Finding devices

"Find devices" sends the DIAL search and an mDNS query (Chromecast,
AirPlay) from the router on the TVs' networks and listens for three seconds.
The answers are read with a packet socket, below the firewall (a zone that
rejects input drops them before any normal socket). Each DIAL device's
description gives its name and ports. The devices NetGrip already lists on
those networks are shown too, so one that is off can still be picked.

Nothing runs in the background apart from the two-minute device check.

## Requirements

- firewall4 (nftables) and the kernel package `kmod-nft-netdev`, installed
  when the feature is switched on (OpenWrt's standard feed).
- `mdns-repeater` for Chromecast and AirPlay, installed when needed.
- The gateway router: the networks must meet on it.

If a package cannot be installed, nothing is changed and the card says why.

## If it does not work

- The TV is not in the phone's cast list: the phone must be on a network
  chosen as a phones' network, and the TV ticked.
- It is listed but connecting fails: find the devices again and apply (a
  port may have changed).
- It connects but the video never starts: allow the devices HTTPS to the
  Internet.

AirPlay 2 may open more connections than these (from the receiver back to
the phone, on changing ports); it is carried as far as the answer rule
allows (UDP from the chosen devices to the phones).
