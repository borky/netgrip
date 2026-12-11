# What this fork changes, and why it is not upstream

This branch (`develop`) is upstream's `main` plus the patches below. Anything
generally useful is offered upstream first; what remains here is listed with
the reason it stays.

Keep this file current — it is what tells you, months later, which divergence
was deliberate.

## Branches

| branch | meaning |
|---|---|
| `main` | a mirror of upstream. Fast-forward only, never commit to it. |
| `develop` | the product: upstream plus the patches below. |
| `feature/<name>` | new work, cut from `main` so it can become a PR unchanged. |

Releases are tags on `develop`. Rebasing `develop` during a sync never
disturbs them.

## Syncing with upstream

```sh
git fetch upstream
# Read what the new commits send out of the network BEFORE anything moves -
# see "No call home" below. Once main is fast-forwarded there is nothing
# left to compare.
git checkout main && git merge --ff-only upstream/main && git push origin main
git rebase -i upstream/main develop
```

During the rebase, drop any commit upstream has already taken. GitHub
squash-merges, so your original commits do not disappear by themselves and
will conflict. Identify them by content, not by subject:

```sh
git grep -c '<a symbol the commit introduced>' upstream/main -- '*.go'
```

Then: `GOWORK=off go build ./...`, `go test ./...`, deploy to a router, and
only then tag.

## Fork-only patches

| patch | why it is not upstream |
|---|---|
| Confirm-rollback fixes (`internal/server/confirm.go`, `rollback.tsx`; branch `fix/confirm-rollback`) | New, not offered yet. Upstream #557/#566 reverted Wi-Fi through a nonexistent `/etc/init.d/wireless`, so a timed-out Wi-Fi change stayed live on the radios; armed a timer with nothing to restore when a snapshot failed; discarded revert errors; and silently kept an unconfirmed change when a second one came in. Worth offering. |
| Self-update verifies a signed manifest (`selfupdate.go`, `deploy/sign-release.go`, release workflow; branch `fix/selfupdate-manifest`) | New, not offered yet. Upstream #561 signs the digest alone, which accepts any binary it ever signed, another architecture's or an older release's. The manifest binds asset, tag and hash; releases keep the `.sha256` pair for devices on the old verifier. This fork's own update source publishes no signed releases, and the embedded key is upstream's, so in-panel self-update offers nothing here; deploys stay manual. Worth offering. |
| Configurable update source, defaulting to this fork (`selfupdate.go`, `cmd/netgrip/main.go`, `netgrip.init` and its embedded copy in `internal/modules/selfupdate_init/`) | Offered as gnacho/netgrip#345 and **declined**: upstream ties self-update to its own releases on purpose and would rather a non-upstream build switched self-update off than carry a config surface for a case it does not have. Kept anyway, for a narrower reason than the PR claimed: this fork is built from source and keeps the scheduler off (`netgrip.selfupdate.enabled='0'`), but that flag only governs the **scheduler** — `POST /api/selfupdate` applies an update without consulting it, so the panel would still offer upstream's release (a source build reports version `dev`, which compares as older than any tag) and one click would replace it. The patch removes the false "update available" and makes that click harmless. |
| A self-update needs room for both copies of the binary (`isRunningBinary` in `selfupdate.go`) | Upstream #548 counts the current binary as freed by its unlink, but self-update replaces the *running* binary, whose blocks stay allocated until the process exits. On a near-full overlay (say ~9 MB free for a 14 MB binary) the check passed, the old binary was removed and the copy hit ENOSPC, leaving a truncated binary for the next start; before #548 the update was refused. A binary that is not running still counts. Generic, worth offering. |
| Matrix notification channel (`matrix.go`, `secretseal.go`, `MatrixSettings.tsx`), its homeserver URL, room id and token sealed under `/etc/netgrip/secrets.key` | New, not offered yet; branch `feature/matrix-notifications`, cut from `main`, is the PR as is. It calls only the homeserver the admin enters, nothing by default. The key is kept by sysupgrade with the config on purpose, so a backup archive carries both: the sealing protects the config file on its own, not a full backup. |
| Manual NetPulse pairing card shown (`app/src/pages/System.tsx`) | Upstream hides it on purpose. We need it: the monitoring server is on another subnet, so the LAN-broadcast discovery can never find it. |
| Router buttons (`buttons.go`, `buttons/netgrip-button.sh`, `ButtonsCard.tsx`; branch `feature/router-buttons`; see `docs/router-buttons.md`) | New, not offered yet. Actions for the router's physical buttons (switch a Wi-Fi network for a while, restart the firewall or the access services), through wrappers around `/etc/rc.button` that keep every unassigned press and the factory reset hold. Generic, worth offering. |
| The binary does not install `netgrip-heal-register` (`helperSkip` in `selfupdate_helpers.go`; upstream #584 makes every start install the packaged helpers) | Fork-only. The heal reinstalls the package from upstream's GitHub releases when apk does not list it, which is always so on a hand-installed router: it can only pull upstream's package over this build. `netgrip-restore-rules` is still installed. |
| Allow lists (`allowlists*.go`, `AllowLists.tsx`, the "Allowed from" control on port forwards and remote access, `uci_rename` in the executor; branch `feature/allowlists`; see `docs/allowlists.md`) | New, not offered yet. Limits a port open to the Internet to named lists of addresses, ranges and host names (dynamic DNS), as fw4 sets filled from tmpfs; replaces hand-made sets filled by cron scripts. |
| Cast across networks (`cast*.go`, `CastCard.tsx`; branch `feature/cast`; see `docs/cast.md`) | New, not offered yet. Phones on one VLAN cast (DIAL/YouTube, Chromecast, AirPlay) to devices on another: SSDP copied by an nftables netdev `dup` table, picked devices may answer by MAC, mdns-repeater taken over and given back. Adds `golang.org/x/net` as a direct requirement (already linked through the agent). |
| `.gitignore` for local build outputs and `go.work` | Only relevant to this working style. |

Upstream said it would reconsider "if a real downstream with its own release
channel ever shows up". Not worth pursuing while this fork is built from
source for its own devices: there is no release channel to keep current, and
`fork-release.yml` exists for the day there is. Revisit if the fork gets
users who install binaries rather than build them.

Nine PRs have merged upstream, including the whole multi-WAN feature
(gnacho/netgrip#337, merged as a merge commit rather than a squash — which is
why a rebase dropped all thirteen of this branch's copies automatically).
Since then the multi-WAN probe performance (#387) and the panel's own HTTPS
(#423, squashed from `feat/panel-https`) have merged too. A squash does not
drop this branch's originals by itself: the sync of 2026-10-03 dropped the 24
commits #423 covers by hand, after checking that its change was identical to
the branch file by file, and kept the ones that also carried fork-only lines
(the update source in `netgrip.init`, the NetPulse panel reporting).

### The embedded init script

Since upstream #469/#494/#544 the binary carries a copy of the init script
and rewrites `/etc/init.d/netgrip` with it, at self-update and at every start,
when the installed script has the `# netgrip init - managed` marker or
byte-matches an old packaged one. That copy must be the fork's script: with
upstream's, the rewrite drops `NETGRIP_UPDATE_REPO` and the panel goes back to
offering upstream's releases. Upstream's own
`TestSelfUpdateEmbeddedInitMatchesPackaged` fails when the two drift, so a
sync that touches `netgrip.init` shows it. Committing the copy needs
`--no-verify`: the default update source is this fork's repository name,
which the identifying-data hook matches.

A script installed before the marker existed, carrying the fork's lines,
matches neither rule and is never rewritten.

The script hands the repository over as `NETGRIP_UPDATE_REPO` in the
environment, not as `-update-repo`: a binary without the fork's flag (an
upstream one, after an update pointed there) would exit on the unknown flag
and leave the panel down, while an unknown variable is ignored. The binary
still accepts the flag, which scripts installed before this change pass.
Such a pre-marker script is never rewritten, so on that router the
unknown-flag risk remains: install the current script from
`deploy/openwrt/netgrip/files/netgrip.init` once, and later ones arrive by
themselves.

**A local edit to a script with the marker is undone at the next start**,
with the old one kept as `/etc/init.d/netgrip.bak-<version>`. To keep an edit,
delete the marker line, which makes the script "customized" and leaves it
alone - and also stops it receiving later init changes.

The device role (upstream #457), which the navigation follows, is decided by
`classifyMode` here, so a box with firewall and dnsmasq off is an access
point in the menus too, not only in the mode card.

## Upstream behaviour this fork accepts as-is

| behaviour | decision |
|---|---|
| The panel polls `https://netgrip.cloudless.club/announcements.json` every 6 hours and renders the result as a ribbon (upstream #389) | **Left alone, deliberately.** It means this build makes a recurring outbound call to upstream's domain and upstream can show text and a link inside the panel. Acceptable while the only user is the person who builds it — and it is how a security notice would arrive. No patch is needed to change course later: upstream already honours `NETGRIP_ANNOUNCEMENTS_URL`, so the init script can point it elsewhere (with its managed marker removed, or the next start reverts the edit), or at something unreachable to silence it (there is no explicit off switch). Revisit if the fork gets other users. |
| The embedded agent registers the executor token with the configured NetPulse server at every start (upstream #412) | **Left alone.** It stays inside the network, going only to the server the owner configured - but with the agent on plain `http://` it goes **in clear**, as does the copy sent with every backup upload (`X-Executor-Token`). The remedy is the agent's channel, not this call: point `NETPULSE_SERVER` at https with `NETPULSE_SERVER_FP`. Two more things to know: it now goes through the agent's pinned transport (see "Reaching NetPulse over HTTPS" below), so on https it reaches only the server the agent trusts; NetPulse still stores it (`/api/agents/executor-token`, upstream #838), but since NetPulse #1595 nothing uses it there: plans, MQTT propagation included, reach this router as the embedded agent's own `apply` command over its event stream, no longer through this panel's `/api/executor/apply`. |

Read at the 2026-11-12 sync (v0.78.0): no new outbound address. Self-update
now verifies an ed25519 signature (#561, tightened here, see above); the
confirm-rollback timer (#557, #566) comes in fixed, see above.

Read at the 2026-11-02 sync (upstream `8a92cfa`, after v0.77.3): no new
outbound address; MQTT can now talk TLS to the broker the owner configures
(#555). The embedded agent comes from NetPulse at agent 3.0.30, which refuses
privileged commands over plain HTTP unless told otherwise; this router's
agent talks to NetPulse over pinned HTTPS, so nothing changes here.

Read at the 2026-10-25 sync (v0.77.3): no new outbound address. The one new
request, the self-update reports to NetPulse (#551), goes to the configured
server only, and now through the pinned client; upstream's plain client could
not reach a server on its private CA and would have followed a redirect with
the agent token. NetPulse's remote `config_backup` (#553) reuses the pinned
backup upload.

Read at the 2026-10-17 sync (v0.77.0): no new outbound address and no new
runtime-built request. New features that install packages (miniupnpd, snmpd,
`tc` for storm control) reach the OpenWrt package mirrors only when turned
on; the MCP endpoint (#440) is inbound, off unless `netgrip.mcp.enabled=1`.

## No call home

This fork sends no identifying data anywhere. The sibling project upstream
added an anonymous daily instance ping carrying a persistent id (netpulse
#822, on by default); NetPulse's fork keeps it unwired, and nothing like it
exists here. Two things keep it that way.

**An outbound check at every sync.** Upstream adds outbound calls without the
subject line saying so. Right after `git fetch upstream`, before the
fast-forward:

```sh
base=$(git merge-base origin/develop upstream/main)   # the develop you last pushed
pat='[a-z][a-z0-9+.-]*://[a-zA-Z0-9.%/_?=&:-]+'   # any scheme: MQTT is tcp://
git grep -hoE "$pat" "$base"       -- '*.go' '*.ts' '*.tsx' ':!*_test.go' ':!*.test.ts' ':!*.test.tsx' | sort -u > /tmp/ng-before
git grep -hoE "$pat" upstream/main -- '*.go' '*.ts' '*.tsx' ':!*_test.go' ':!*.test.ts' ':!*.test.tsx' | sort -u > /tmp/ng-after
diff /tmp/ng-before /tmp/ng-after
```

It compares against the base of the `develop` you last pushed, which
does not move until you push again, so it still gives the right answer
partway through a sync - after the fast-forward, even after the rebase.
Once the new `develop` is pushed there is nothing left to compare, so run
it before then. Read every new endpoint
before merging: what it sends, whether it is on by default, and whether it
carries anything that identifies the installation. The NetPulse agent this
panel embeds is covered by the same check in NetPulse's fork.

What it cannot see is a URL assembled at runtime. The executor-token call
(#412) is one: it is built from the configured server address, so on the sync
that added it this check reported only MQTT's `tcp://%s:%d`, and the call was
found by reading the diff. For anything touching the agent, networking or
`http.` in the upstream range, read the code, not just this output.

**Two guard tests**, both new fork-only files, so neither can conflict:

- `cmd/netgrip/no_call_home_test.go` reads every non-test `.go` file and fails
  on any mention of the projects' domain, `cloudless.club`, other than the
  announcements feed, and on any reference to NetPulse's telemetry switch. The
  domain rule catches a new host and a host name split across strings; the
  allowed feed is matched as a whole quoted literal, so nothing can be tacked
  onto it in the source. It reads source rather than asking the toolchain what
  it would link, because a dependency-graph check sees only the host platform,
  and this binary ships for ARM and MIPS routers. It fails if it scans
  implausibly few files, since a guard that reads nothing passes everything -
  an early version of NetPulse's did exactly that.
- `internal/modules/no_call_home_announcements_test.go` covers what a source
  scan cannot: something built onto the feed's request in code. It drives the
  real `StartAnnouncements` against a local server and fails unless the
  request is a plain GET of the static file - no query string, no body, only
  the expected user agent. Proven against an id appended by the caller, an
  extra header, and an id folded into the user agent. If upstream renames the
  function, the test stops compiling: loud, and a one-line fix.

## Waiting on upstream, not fork-only

These would go upstream tomorrow if they could:

| patch | blocked by |
|---|---|
| Reporting the panel port and the uplink policy to the monitoring agent (`SetPanelPort`, `netpulseMultiWanHook`) | `PanelPort` and `MultiWan` are released in agent v1.5.2; the wiring is not offered upstream yet. |
| Reporting that the panel serves HTTPS, and the key of its certificate | Needs `PanelTLS` and `PanelSPKI` in a released `netpulse/agent`; these are the only fields the panel still needs from an unreleased agent (`PanelPort`, `MultiWan`, `ServerTransport` and `ValidatePins` are in agent v1.5.2), so only they keep `go.work` necessary. NetPulse pins that key before sending this panel its executor token, and links to the panel with https. HTTPS is reported from `-https` itself, recorded before the agent starts, so the panel never looks like plain HTTP while its certificate is still being opened; the key is read from the certificate reloader at every push, so it follows a rotation. The pin is only as trustworthy as the agent's channel to NetPulse: sound over https with the server's key pinned, not over plain http - where, as noted above, the executor token already crosses in clear by other routes. |
| Reaching NetPulse over HTTPS: NetGrip's own requests (enrolment, the executor token, backup uploads, the self-update reports of upstream #551) pinned like the embedded agent; enrolment over https when discovery offers it; a fingerprint field in the NetPulse card, kept when a save leaves it empty | `runtime.ServerTransport` and `runtime.ValidatePins` are released in agent v1.5.2; not offered yet. A backup push to a server other than the agent's, with no fingerprint of its own, still checks system CAs as before. Enrolment's pin comes from an unauthenticated UDP reply, so it is trust on first use and is logged as such - and an agent already pinned to an https server is never re-enrolled from one, even by upstream's stale-server fallback; a pairing reply's own `server_fp` is no longer stored for a plain-http server, where anyone could have put it there. See NetPulse's `docs/https.md`. |
| AdGuard Home as it is set up (`dns_adguard*.go`, `AdguardCard.tsx`): the web UI port from its sockets, AdGuard serving :53 itself counted as filtering, and every config write keeping the file's owner | Not offered yet. Upstream #427 now resolves the config path itself (its `adGuardConfigPathNow` replaced the fork's), but writes the config as root with mode 0600 - including the atomic rewrite that provisions the web credential - which locks out an AdGuard the package runs as its own user. The fork routes all of those writes through `writeAdGuardConfig`/`copyAdGuardOwner`. |
| The DHCP fingerprint of each client (`paramReqList` on the lease, read from the hook the package ships at `/etc/hotplug.d/dhcp/50-netpulse-agent`) | `DhcpLease.ParamReqList` and `CmdDhcpFingerprints` are in the fork's `netpulse/agent`, offered upstream with NetPulse's `feature/dhcp-fingerprint`; `go.work` builds against that checkout. The hook file alone is harmless on an older agent: nothing reads it. |

## The identifying-data hooks

`.git/hooks/pre-commit` scans the staged diff and `.git/hooks/commit-msg`
scans the message, both against the patterns in
`~/.claude/no-identifying-data.txt` — addresses from the LAN, hardware and
host names, credentials, personal identifiers. A match blocks the commit and
names the pattern that fired.

Hooks are not versioned, so **a fresh clone has no protection until they are
reinstalled**. Copy `no-identifying-data.py`, `no-ai-trailers.py`,
`pre-commit` and `commit-msg` into the new clone's `.git/hooks/` and mark them
executable. The pattern file
stays outside every repository on purpose: a list of what you want hidden is
itself a description of your network.

A missing pattern file warns instead of blocking, so a clone on another
machine can still commit. `git commit --no-verify` overrides once, deliberately.

## The AI-trailer hook

`.git/hooks/no-ai-trailers.py`, also run from `commit-msg`, refuses a message
carrying `Co-Authored-By` for an AI tool, a `generated with` footer or the
robot emoji. Upstream asked for this on PR #387: *"This repo keeps AI tooling
out of the recorded history."*

It is a hook rather than a note to self because the cost of forgetting is not
a tidy-up. Upstream force-pushed `main` to strip such trailers from an
already-merged branch: the content was byte-identical, verified by tree hash,
but every commit hash from the multiWAN merge onward changed, which silently
broke every open PR based on the old history — GitHub fell back to a merge
base 200 commits earlier and showed 342 changed files instead of 27. Three
branches had to be rebased with `git rebase --onto upstream/main <old-base>`
and force-pushed.

Unlike the identifying-data check it needs no pattern file, so it works in a
fresh clone as soon as the hooks are copied in. A human co-author is still
allowed; only values naming a tool or an assistant's service address match.

**It cannot catch every path.** `git rebase` and `git filter-branch` do not run
`commit-msg`, so a trailer can still arrive through a replay of older commits.
To clean a branch:

```sh
FILTER_BRANCH_SQUELCH_WARNING=1 git filter-branch -f \
  --msg-filter 'sed "/^Co-Authored-By: Claude/d"' upstream/main..HEAD
```

## Building

The agent-reporting commits need the monitoring repo checked out beside this
one:

```sh
go work init . ../netpulse/agent   # once, and go.work stays untracked
go build ./...
```

Without the workspace, `GOWORK=off go build ./...` must still pass on `main`
and on any `feature/` branch — that is what proves a branch is PR-ready.

## Invariants learned the hard way

Both of these cost a lockout on a live router before they were written down.
They are enforced in code and pinned by tests; this is the short version of
why, so nobody relaxes them by accident.

**A cookie name that has ever been issued with `Secure` can never be used
from a plaintext origin again.** A browser refuses to let an insecure origin
overwrite a `Secure` cookie of the same name (RFC 6265bis 5.4, "leave secure
cookies alone"), and the same rule blocks deleting it — so no server can
clean it up. Turning the panel's HTTPS off therefore made a correct password
produce a 204 and no session, with nothing in any log to say why. The session
cookie now has one name per transport and **neither is the name it used to
have**: `__Secure-netgrip_session` over TLS, `netgrip_http_session` over
plain HTTP, and the old `netgrip_session` is read but never issued.
See `internal/server/server.go` and `session_cookie_test.go`.

**"Can it be served", "should it be offered" and "what is on the wire" are
three different questions.** Answering any of them with a proxy for another
is how the Access card came to offer a certificate that saving refused, to
report a pair that was not in use, and to say "Serving plain HTTP" over
HTTPS. `internal/certs` holds the two predicates — `LoadPair` for *can this
be served*, `Usable` for *is it worth keeping* — so the listener and the card
cannot drift apart. Reporting follows what the listener would really do;
offering follows what saving will really accept.

The general rule behind both: report what is observable, never what was
configured or intended, and where a check stands in for the real thing, make
it the same check the real consumer makes.
