import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Cast, Check, Search } from "lucide-react";
import { api } from "../../api";
import type { CastConfig, CastFound, CastKind, CastNetwork, CastProbe } from "../../types";
import { ActionBanner, Banner, Button, Card, Pill, SkeletonRows, Toggle } from "../ui";
import { useActionCycle } from "../wifi/action";

/* Cast across networks (modules/cast.go): phones on some networks cast
   (YouTube, Chromecast, AirPlay) to TVs and speakers on others. The card
   asks three plain questions; what it sets up behind them stays hidden. */

const KIND_LABEL: Record<CastKind, string> = { youtube: "YouTube", chromecast: "Chromecast", airplay: "AirPlay" };

function NetChips({ nets, chosen, other, onToggle }: {
  nets: CastNetwork[];
  chosen: string[];
  other: string[];
  onToggle: (n: string) => void;
}) {
  return (
    <div className="flex flex-wrap gap-2">
      {nets.map((n) => {
        const on = chosen.includes(n.interface);
        const taken = other.includes(n.interface);
        return (
          <button
            key={n.interface}
            type="button"
            role="checkbox"
            aria-checked={on}
            disabled={taken}
            onClick={() => onToggle(n.interface)}
            title={n.subnet}
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-small ring-focus transition-colors duration-[var(--dur-fast)]
              disabled:opacity-40 ${on ? "border-accent bg-accent-soft text-text" : "border-border bg-surface-2 text-muted hover:bg-surface"}`}
          >
            {on && <Check size={14} className="text-accent" aria-hidden="true" />}
            <span className="font-medium">{n.interface}</span>
            <span className="font-mono text-caption text-faint">{n.subnet}</span>
          </button>
        );
      })}
    </div>
  );
}

export function CastCard({ index = 4 }: { index?: number }) {
  const { t } = useTranslation();
  const { phase, detail, busy, run, clear } = useActionCycle();
  const [probe, setProbe] = useState<CastProbe>();
  const [draft, setDraft] = useState<CastConfig>();
  const [found, setFound] = useState<CastFound[]>();
  const [finding, setFinding] = useState(false);
  const [findError, setFindError] = useState<string>();

  const load = () => api.cast().then((p) => { setProbe(p); setDraft(p.config); }).catch(() => {});
  useEffect(() => { load(); }, []);

  // The devices to show: those found now, plus those chosen before (one
  // that is off now still casts later).
  const rows = useMemo(() => {
    const byMac = new Map<string, CastFound>();
    for (const f of found ?? []) byMac.set(f.mac, f);
    for (const d of draft?.devices ?? []) {
      if (!byMac.has(d.mac)) {
        byMac.set(d.mac, { mac: d.mac, name: d.name, network: "", kinds: d.kinds ?? [], dial_ports: d.dial_ports, answered: false });
      }
    }
    return [...byMac.values()];
  }, [found, draft?.devices]);

  if (!probe || !draft) {
    return <Card index={index} icon={Cast} title={t("cast.title")}><SkeletonRows rows={3} /></Card>;
  }
  if (!probe.supported) {
    // Still on from before (the router changed role): it can be switched off.
    return (
      <Card index={index} icon={Cast} iconTone="muted" title={t("cast.title")} className={probe.config.enabled ? "" : "opacity-70"}>
        <div className="flex flex-col gap-3">
          <p className="text-small text-muted">{probe.reason}</p>
          {probe.config.enabled && (
            <div>
              <Button variant="ghost" loading={busy} disabled={busy}
                onClick={() => run(() => api.setCast({ ...probe.config, enabled: false })).then((res) => {
                  if (res?.state) { setProbe(res.state); setDraft(res.state.config); } else load();
                })}>
                {t("cast.turnOff")}
              </Button>
            </div>
          )}
          {phase && <ActionBanner phase={phase} detail={detail} onDone={clear} />}
        </div>
      </Card>
    );
  }

  const toggleIn = (key: "phones" | "tvs", n: string) =>
    setDraft((d) => d && ({ ...d, [key]: d[key].includes(n) ? d[key].filter((x) => x !== n) : [...d[key], n] }));

  const chosen = new Set(draft.devices.map((d) => d.mac));
  const toggleDevice = (f: CastFound) =>
    setDraft((d) => {
      if (!d) return d;
      if (d.devices.some((x) => x.mac === f.mac)) return { ...d, devices: d.devices.filter((x) => x.mac !== f.mac) };
      const next = [...d.devices, { mac: f.mac, name: f.name, kinds: f.kinds, dial_ports: f.dial_ports }];
      // Chromecast and AirPlay need their announcements carried too.
      const mdns = d.mdns || f.kinds.some((k) => k === "chromecast" || k === "airplay");
      return { ...d, devices: next, mdns };
    });

  const find = async () => {
    setFinding(true);
    setFindError(undefined);
    try {
      const r = await api.castDiscover(draft.tvs);
      setFound(r.devices);
    } catch (e) {
      setFindError(e instanceof Error ? e.message : String(e));
    } finally {
      setFinding(false);
    }
  };

  const save = (enabled: boolean) => {
    run(() => api.setCast({ ...draft, enabled })).then((res) => {
      if (res?.state) { setProbe(res.state); setDraft(res.state.config); }
      else load();
    });
  };

  const st = probe.status;
  const on = probe.config.enabled;
  const ready = draft.phones.length > 0 && draft.tvs.length > 0 && draft.devices.length > 0;
  // Compared as the router stores it (networks and devices sorted).
  const norm = (c: CastConfig) => JSON.stringify({
    ...c, enabled: on,
    phones: [...c.phones].sort(), tvs: [...c.tvs].sort(),
    devices: [...c.devices].sort((a, b) => a.mac.localeCompare(b.mac)),
  });
  const changed = norm(draft) !== norm(probe.config);

  return (
    <Card
      index={index}
      icon={Cast}
      title={t("cast.title")}
      help="cast"
      action={<Toggle checked={on} busy={busy} disabled={!on && !ready} onChange={(v) => save(v)} label={t("cast.title")} />}
    >
      <div className="flex flex-col gap-5">
        <p className="text-small text-muted">{t("cast.intro")}</p>

        <section>
          <p className="text-small font-medium mb-2">1. {t("cast.phonesQ")}</p>
          <NetChips nets={probe.networks} chosen={draft.phones} other={draft.tvs} onToggle={(n) => toggleIn("phones", n)} />
        </section>

        <section>
          <p className="text-small font-medium mb-2">2. {t("cast.tvsQ")}</p>
          <NetChips nets={probe.networks} chosen={draft.tvs} other={draft.phones} onToggle={(n) => { toggleIn("tvs", n); setFound(undefined); }} />
        </section>

        <section>
          <div className="flex items-center gap-2 mb-2 flex-wrap">
            <p className="text-small font-medium">3. {t("cast.devicesQ")}</p>
            <span className="flex-1" />
            <Button size="sm" variant="ghost" icon={Search} onClick={find} loading={finding} disabled={draft.tvs.length === 0}>
              {t("cast.find")}
            </Button>
          </div>
          {findError && <Banner tone="danger">{findError}</Banner>}
          {rows.length === 0 ? (
            <p className="text-caption text-muted">{draft.tvs.length === 0 ? t("cast.pickTvsFirst") : t("cast.pressFind")}</p>
          ) : (
            <div className="flex flex-col gap-1.5">
              {rows.map((f) => (
                <button
                  key={f.mac}
                  type="button"
                  role="checkbox"
                  aria-checked={chosen.has(f.mac)}
                  onClick={() => toggleDevice(f)}
                  className={`flex items-center gap-2.5 rounded-md border p-2.5 text-left ring-focus transition-colors duration-[var(--dur-fast)]
                    ${chosen.has(f.mac) ? "border-accent bg-accent-soft" : "border-border bg-surface-2 hover:bg-surface"}`}
                >
                  <span className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-sm border ${chosen.has(f.mac) ? "border-accent bg-accent text-white" : "border-border"}`}>
                    {chosen.has(f.mac) && <Check size={12} aria-hidden="true" />}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block text-small font-medium truncate">{f.name || f.mac}</span>
                    <span className="block text-caption text-muted font-mono truncate">
                      {[f.ip, f.mac, f.model].filter(Boolean).join(" · ")}
                    </span>
                  </span>
                  <span className="flex flex-wrap justify-end gap-1">
                    {f.kinds.map((k) => <Pill key={k} tone="accent">{KIND_LABEL[k]}</Pill>)}
                    {found && !f.answered && <Pill tone="muted">{t("cast.silent")}</Pill>}
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>

        <section className="flex flex-col gap-2">
          <label className="flex items-start gap-2 text-small cursor-pointer">
            <input type="checkbox" className="mt-0.5 accent-[var(--color-accent)]" checked={draft.mdns}
              onChange={(e) => setDraft({ ...draft, mdns: e.target.checked })} />
            <span>{t("cast.mdns")}<span className="block text-caption text-muted">{t("cast.mdnsHint")}</span></span>
          </label>
          <label className="flex items-start gap-2 text-small cursor-pointer">
            <input type="checkbox" className="mt-0.5 accent-[var(--color-accent)]" checked={draft.internet}
              onChange={(e) => setDraft({ ...draft, internet: e.target.checked })} />
            <span>{t("cast.internet")}<span className="block text-caption text-muted">{t("cast.internetHint")}</span></span>
          </label>
        </section>

        {!on && probe.needs_packages && probe.needs_packages.length > 0 && (
          <p className="text-caption text-muted">{t("cast.willInstall", { pkgs: probe.needs_packages.join(", ") })}</p>
        )}

        <div className="flex items-center gap-2 flex-wrap">
          {on ? (
            <Button onClick={() => save(true)} disabled={!changed || !ready || busy} loading={busy}>{t("cast.apply")}</Button>
          ) : (
            <Button onClick={() => save(true)} disabled={!ready || busy} loading={busy}>{t("cast.turnOn")}</Button>
          )}
          {!ready && <span className="text-caption text-muted">{t("cast.notReady")}</span>}
        </div>

        {phase && (
          <ActionBanner phase={phase}
            text={phase === "done" ? t("cast.applied") : phase === "failed" ? t("cast.failed") : undefined}
            detail={detail} onDone={clear} />
        )}

        {on && (
          <div className="rounded-md border border-border/60 p-3 flex flex-col gap-1.5 text-small">
            <span className="flex items-center gap-2">
              <Pill tone={st.copy_active ? "ok" : "danger"}>{st.copy_active ? t("cast.ok") : t("cast.missing")}</Pill>
              {t("cast.stCopy", { count: st.searches })}
            </span>
            <span className="flex items-center gap-2">
              <Pill tone={st.rules_present ? "ok" : "danger"}>{st.rules_present ? t("cast.ok") : t("cast.missing")}</Pill>
              {t("cast.stRules")}
            </span>
            {(st.no_address ?? []).length > 0 && (
              <span className="flex items-center gap-2">
                <Pill tone="warn">{t("cast.waiting")}</Pill>
                {t("cast.stNoAddress", { names: (st.no_address ?? []).join(", ") })}
              </span>
            )}
            {probe.config.mdns && (
              <span className="flex items-center gap-2">
                <Pill tone={st.repeater_running ? "ok" : "danger"}>{st.repeater_running ? t("cast.ok") : t("cast.missing")}</Pill>
                {t("cast.stMdns")}
              </span>
            )}
            <details className="mt-1">
              <summary className="cursor-pointer text-caption text-muted">{t("cast.troubleTitle")}</summary>
              <ul className="mt-1 ml-4 list-disc text-caption text-muted flex flex-col gap-0.5">
                <li>{t("cast.trouble1")}</li>
                <li>{t("cast.trouble2")}</li>
                <li>{t("cast.trouble3")}</li>
              </ul>
            </details>
          </div>
        )}
      </div>
    </Card>
  );
}
