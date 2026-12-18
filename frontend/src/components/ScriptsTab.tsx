import React, { useEffect, useMemo, useRef, useState } from 'react';
import type { AnalysisSummary, ExpiredScan, NotKeptScript, ScanScripts, ScriptKind, ScriptOccurrence, ScriptRow, ScriptSort } from '../lib/api';
import { expiredFrom, scanScripts, statusOf } from '../lib/api';
import { defangHost } from '../lib/defang';
import { profileShort } from '../lib/format';
import { scriptHash } from '../lib/route';
import { Bar, EmptyWell, ErrorNote } from './states';

/**
 * A scan's Scripts tab: one row per distinct script the scan kept, nothing hidden. Filters and
 * the sort go to the API, which also folds scripts seen unchanged on many sites into one group
 * (dissolved while a filter is on). Every URL, caller and host here is page-supplied text and is
 * rendered as text only; the only hrefs are hash routes built from the job id and the SHA-256.
 */

/** What the tab remembers per job, kept by the dashboard so returning from a script restores it. */
export interface ScriptsViewState {
  finding: string | null; // one JSDecoder finding id
  host: string | null; // one recovered host
  obfuscation: boolean; // only scripts that show obfuscation
  scanner: boolean; // only scripts a scanner finding points at
  sort: ScriptSort;
  hideSmall: boolean; // hide inline scripts under 200 bytes
  groupOpen: boolean;
  scrollY: number | null;
}

export const DEFAULT_SCRIPTS_VIEW: ScriptsViewState = {
  finding: null,
  host: null,
  obfuscation: false,
  scanner: false,
  sort: 'page',
  hideSmall: false,
  groupOpen: false,
  scrollY: null,
};

const POLL_MS = 5000;

/* ---------- shared pieces (the analysis page uses them too) ---------- */

export function plural(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

/** Bytes in the mono, as a researcher reads them. */
export function bytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function highestSeverity(findings: Array<{ severity?: string | null }>): string | null {
  let best: string | null = null;
  for (const f of findings) {
    const s = typeof f.severity === 'string' ? f.severity : null;
    if (s && (best == null || (SEVERITY_RANK[s] ?? -1) > (SEVERITY_RANK[best] ?? -1))) best = s;
  }
  return best;
}

/** A JSDecoder severity: a mono word with a small square, never the scanner's verdict pills. */
export function Severity({ value }: { value: string | null | undefined }) {
  if (!value) return null;
  const strong = value === 'high' || value === 'critical';
  return (
    <span className={`inline-flex items-center gap-1.5 font-mono text-[12px] ${strong ? 'text-ink' : 'text-muted'}`}>
      <span aria-hidden="true" className={`w-1.5 h-1.5 flex-none ${strong ? 'bg-ink' : 'bg-muted'}`} />
      {value}
    </span>
  );
}

const KIND_TAGS: Record<string, string> = { external: 'EXTERNAL', inline: 'INLINE', runtime: 'RUNTIME', document: 'DOCUMENT', paste: 'PASTE' };

export function KindTag({ kind }: { kind: ScriptKind | string }) {
  return (
    <span
      className="font-mono text-[12px] leading-none tracking-[0.06em] px-1.5 py-[3px] rounded-chip flex-none"
      style={{ background: 'var(--pill-neutral-bg)', color: 'var(--pill-neutral-ink)' }}
    >
      {KIND_TAGS[kind] ?? String(kind).toUpperCase()}
    </span>
  );
}

/** Where a script ran, in words: its URL, its place in the page, or the code that built it. */
export function occurrenceWhere(o: ScriptOccurrence | NotKeptScript): string {
  const line = 'start_line' in o && typeof o.start_line === 'number' ? o.start_line + 1 : null;
  switch (o.kind) {
    case 'external':
      return o.url || '(no URL)';
    case 'inline':
      return `${o.page_url || o.url || 'inline'}${line != null ? ` · line ${line}` : ''}`;
    case 'runtime':
      return o.caller ? `reported initiator: ${o.caller}` : `built at runtime on ${o.page_url || 'the page'}`;
    case 'document':
      return o.page_url || o.url || 'the page';
    case 'paste':
      return o.url || 'pasted text';
    default:
      return o.url || o.page_url || '';
  }
}

/** "3 pages · Desktop, iOS": the pages and visitor types that ran a script. */
export function pagesAndVisitors(occurrences: ScriptOccurrence[]): string {
  const pages = new Set(occurrences.map((o) => o.page_url).filter(Boolean));
  const visitors = [...new Set(occurrences.map((o) => o.profile).filter((p): p is string => !!p))].map((p) => profileShort(p));
  return [pages.size ? plural(pages.size, 'page') : null, visitors.length ? visitors.join(', ') : null].filter(Boolean).join(' · ');
}

/** The analysis cell of a row: never blank. */
function AnalysisCell({ analysis, build }: { analysis: AnalysisSummary | null; build: string | null }) {
  const word = (text: string, tone = 'text-muted') => <span className={`text-[13px] whitespace-nowrap ${tone}`}>{text}</span>;
  if (!analysis) return word(build ? 'Reading…' : 'Not analysed', 'text-faint');
  const findings = analysis.findings ?? [];
  switch (analysis.state) {
    case 'pending':
    case 'running':
      return word('Reading…', 'text-faint');
    case 'nothing_recognised':
      return word('Nothing recognised');
    case 'could_not_read':
      return word('Could not read', 'text-warning');
    case 'too_large':
      return word('Too large', 'text-warning');
    case 'failed':
      return word('Run failed', 'text-warning');
    case 'partly_read':
    case 'read': {
      const partly = analysis.state === 'partly_read';
      if (findings.length === 0) {
        const hosts = analysis.hosts ?? [];
        if (partly) return word('Partly read', 'text-warning');
        return word(hosts.length ? `${plural(hosts.length, 'host')} recovered` : 'Read');
      }
      return (
        <span className="inline-flex items-center gap-2 whitespace-nowrap">
          {partly ? <span className="text-[13px] text-warning">Partly read ·</span> : null}
          <span className="font-mono num text-[13px] text-ink">{plural(findings.length, 'finding')}</span>
          <Severity value={highestSeverity(findings)} />
        </span>
      );
    }
    default:
      return word(String(analysis.state));
  }
}

/* ---------- links from findings to kept scripts ---------- */

/** A scan's kept scripts by hash: a finding links only to a script its scan kept. */
export interface KeptScripts {
  jobId: string;
  rows: Map<string, ScriptRow>;
}

export function keptScripts(jobId: string, data: ScanScripts | null): KeptScripts | null {
  if (!data) return null;
  const rows = new Map<string, ScriptRow>();
  for (const r of [...data.scripts, ...data.common]) rows.set(r.sha256, r);
  return { jobId, rows };
}

/** Kept scripts whose scanner marks name this YARA rule (an exact match, not a substring). */
export function scriptsMatchingRule(kept: KeptScripts, rule: string): string[] {
  const mark = `yara:${rule}`;
  return [...kept.rows.values()].filter((r) => r.scanner_marks.includes(mark)).map((r) => r.sha256);
}

/**
 * Links from a finding to the analysis pages of the kept scripts it rests on, each labelled by
 * the page and visitor that ran it. Hashes the scan didn't keep get no link.
 */
export function ScriptLinks({ kept, hashes }: { kept: KeptScripts | null; hashes: string[] }) {
  if (!kept) return null;
  const rows = [...new Set(hashes)].map((h) => kept.rows.get(h)).filter((r): r is ScriptRow => !!r);
  if (rows.length === 0) return null;
  return (
    <div className="text-[13px]">
      <p className="text-[12px] text-faint m-0 mb-0.5">{rows.length === 1 ? 'Script analysis' : `Script analysis · ${rows.length} scripts`}</p>
      <ul className="m-0 p-0 list-none space-y-0.5">
        {rows.map((r) => {
          const o = r.occurrences[0];
          const page = o?.page_url || o?.url || '';
          const where = o && (o.kind === 'external' || o.kind === 'runtime') ? occurrenceWhere(o) : null;
          return (
            <li key={r.sha256} className="min-w-0">
              <a
                href={scriptHash(kept.jobId, r.sha256, 'report')}
                className="text-accent-ink hover:text-ink border-b border-accent/40 hover:border-accent transition-colors break-all"
              >
                <span className="font-mono text-[12px]">{page || r.sha256.slice(0, 16)}</span>
                {o?.profile ? <span> · {profileShort(o.profile)}</span> : null}
              </a>
              {where && where !== page ? <span className="font-mono text-[12px] text-faint break-all"> · {where}</span> : null}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/* ---------- rows ---------- */

function RowMeta({ row, common }: { row: ScriptRow; common?: boolean }) {
  const bits: React.ReactNode[] = [];
  bits.push(<span key="size" className="font-mono num">{bytes(row.size)}</span>);
  const pv = pagesAndVisitors(row.occurrences);
  if (pv) bits.push(<span key="pv">{pv}</span>);
  if (common) bits.push(<span key="sites" className="font-mono num">on {plural(row.site_count, 'site')}</span>);
  if (row.cut_from) {
    bits.push(
      <span key="cut" className="text-warning">
        cut: only the first <span className="font-mono num">{bytes(row.size)}</span> of <span className="font-mono num">{bytes(row.cut_from)}</span> was kept
      </span>,
    );
  }
  if (row.differing) bits.push(<span key="diff" className="text-warning">its URL served other code to other loads</span>);
  if (row.scanner_finding) bits.push(<span key="scan" className="text-accent-ink">scanner finding</span>);
  if (row.obfuscation) bits.push(<span key="obf">obfuscated</span>);
  if (row.analysis?.stale) bits.push(<span key="stale">older JSDecoder</span>);
  return (
    <p className="m-0 mt-1 text-[12px] text-faint flex flex-wrap gap-x-1.5 gap-y-0.5">
      {bits.map((b, i) => (
        <React.Fragment key={i}>
          {i > 0 ? <span aria-hidden="true">·</span> : null}
          {b}
        </React.Fragment>
      ))}
    </p>
  );
}

function RowView({ row, jobId, build, common }: { row: ScriptRow; jobId: string; build: string | null; common?: boolean }) {
  const first = row.occurrences[0];
  const kinds = row.kinds.length ? row.kinds : first ? [first.kind] : [];
  return (
    <li className="border-b border-rule last:border-b-0">
      <a
        href={scriptHash(jobId, row.sha256)}
        className={`block px-4 py-2.5 hover:bg-raised/60 transition-colors ${row.scanner_finding ? 'shadow-[inset_1px_0_0_var(--accent)]' : ''}`}
      >
        <span className="flex flex-wrap md:flex-nowrap items-baseline justify-between gap-x-4 gap-y-1">
          <span className="flex items-baseline gap-2 min-w-0 basis-full md:basis-auto">
            {kinds.map((k) => (
              <KindTag key={k} kind={k} />
            ))}
            <span className="font-mono text-[13px] text-ink break-all min-w-0">{first ? occurrenceWhere(first) : row.sha256.slice(0, 16)}</span>
          </span>
          <span className="flex-none">
            <AnalysisCell analysis={row.analysis} build={build} />
          </span>
        </span>
        <RowMeta row={row} common={common} />
      </a>
    </li>
  );
}

const NOT_KEPT_REASONS: Record<string, string> = {
  page_cap: 'not kept: the page ran more scripts than a probe keeps',
  byte_budget: "not kept: the load's script byte budget was used up",
  too_large: 'not kept: larger than the scanner keeps',
  body_unavailable: "not kept: the browser couldn't give us its code",
  stage_budget: "not kept: past the load's budget for runtime code",
  replaced: 'not kept: its slot went to obfuscated runtime code',
};

function NotKeptRow({ s }: { s: NotKeptScript }) {
  const visitor = s.profile ? profileShort(s.profile) : null;
  return (
    <li className="px-4 py-2.5 border-b border-rule last:border-b-0">
      <span className="flex items-baseline gap-2 min-w-0">
        <KindTag kind={s.kind} />
        <span className="font-mono text-[13px] text-muted break-all min-w-0">{occurrenceWhere(s)}</span>
      </span>
      <p className="m-0 mt-1 text-[12px] text-faint flex flex-wrap gap-x-1.5">
        <span className="text-warning">{(s.reason && NOT_KEPT_REASONS[s.reason]) || `not kept${s.reason ? `: ${s.reason}` : ''}`}</span>
        {s.size != null ? (
          <>
            <span aria-hidden="true">·</span>
            <span className="font-mono num">{bytes(s.size)}</span>
          </>
        ) : null}
        {s.kind !== 'document' && s.kind !== 'inline' && s.page_url ? (
          <>
            <span aria-hidden="true">·</span>
            <span className="break-all">on <span className="font-mono">{s.page_url}</span></span>
          </>
        ) : null}
        {visitor ? (
          <>
            <span aria-hidden="true">·</span>
            <span>{visitor}</span>
          </>
        ) : null}
      </p>
    </li>
  );
}

/* ---------- controls ---------- */

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      className={`h-[30px] px-3 rounded-full border text-[13px] cursor-pointer transition-colors
        ${on ? 'border-accent text-ink bg-active' : 'border-control text-muted bg-transparent hover:text-ink'}`}
    >
      {children}
    </button>
  );
}

function Picker({
  label,
  value,
  options,
  onChange,
  anyLabel,
  mono,
}: {
  label: string;
  value: string | null;
  options: Array<{ value: string; label: string }>;
  onChange: (v: string | null) => void;
  anyLabel: string;
  mono?: boolean;
}) {
  return (
    <label className={`relative inline-flex items-center h-[30px] rounded-full border ${value ? 'border-accent bg-active' : 'border-control'} max-w-full`}>
      <span className="sr-only">{label}</span>
      <select
        value={value ?? ''}
        onChange={(e) => onChange(e.target.value || null)}
        className={`h-full bg-transparent appearance-none pl-3 pr-8 text-[13px] cursor-pointer outline-none max-w-[260px] truncate ${value ? 'text-ink' : 'text-muted'} ${mono && value ? 'font-mono' : ''}`}
      >
        <option value="" className="bg-surface text-ink">{anyLabel}</option>
        {options.map((o) => (
          <option key={o.value} value={o.value} className="bg-surface text-ink">
            {o.label}
          </option>
        ))}
      </select>
      <svg aria-hidden="true" viewBox="0 0 10 6" className="absolute right-3 w-[10px] h-[6px] text-faint pointer-events-none">
        <path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </label>
  );
}

const SORTS: Array<{ value: ScriptSort; label: string }> = [
  { value: 'page', label: 'In page order' },
  { value: 'findings', label: 'JSDecoder findings first' },
  { value: 'scanner', label: 'Scanner findings first' },
  { value: 'size', label: 'Largest first' },
];

/** Finding ids and recovered hosts seen in any list of this scan, so a filter's choices don't vanish as it narrows. */
function collectOptions(data: ScanScripts | null, into: { findings: Set<string>; hosts: Set<string> }) {
  if (!data) return;
  for (const r of [...data.scripts, ...data.common]) {
    for (const f of r.analysis?.findings ?? []) if (typeof f.id === 'string') into.findings.add(f.id);
    for (const h of r.analysis?.hosts ?? []) if (typeof h === 'string') into.hosts.add(h);
  }
}

/* ---------- the tab ---------- */

export default function ScriptsTab({
  jobId,
  state,
  onState,
  onExpired,
  seed,
}: {
  jobId: string;
  state: ScriptsViewState;
  onState: (update: (prev: ScriptsViewState) => ScriptsViewState) => void;
  onExpired: (record: ExpiredScan) => void;
  seed: ScanScripts | null; // the card's unfiltered list, for the filters' choices
}) {
  const params = useMemo(
    () => ({
      finding: state.finding,
      host: state.host,
      obfuscation: state.obfuscation ? true : null,
      scanner: state.scanner ? true : null,
      hide_small_inline: state.hideSmall,
      sort: state.sort,
    }),
    [state.finding, state.host, state.obfuscation, state.scanner, state.hideSmall, state.sort],
  );
  const key = JSON.stringify(params);
  const [data, setData] = useState<{ key: string; value: ScanScripts } | null>(null);
  // the last failed request, by the filters' key: a poll of a list already on screen (retried on its
  // own), or a first load of those filters (retried by hand)
  const [failed, setFailed] = useState<{ key: string; poll: boolean } | null>(null);
  const [attempt, setAttempt] = useState(0);
  const options = useRef({ findings: new Set<string>(), hosts: new Set<string>() });
  collectOptions(seed, options.current);
  collectOptions(data?.value ?? null, options.current);

  // fetch on every change of filters, and every 5 s while anything is still being analysed
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let polling = false; // this list for these filters is on screen and still being analysed
    const run = async () => {
      try {
        const value = await scanScripts(jobId, params);
        if (!alive) return;
        setData({ key, value });
        setFailed(null);
        // with no JSDecoder on the server nothing will ever finish, so there is nothing to wait for
        polling = value.counts.pending > 0 && value.build != null;
        if (polling) timer = setTimeout(run, POLL_MS);
      } catch (err) {
        if (!alive) return;
        const record = expiredFrom(err);
        if (record) {
          onExpired(record);
          return;
        }
        const status = statusOf(err);
        const poll = polling && status !== 404 && status !== 410;
        setFailed({ key, poll });
        // a failed poll keeps polling, so "Analysed x of y" doesn't freeze on one dropped request
        if (poll) timer = setTimeout(run, POLL_MS);
      }
    };
    setFailed(null); // a new request (or a Retry) is on its way
    run();
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
    };
    // params is keyed by `key`; onExpired is stable
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jobId, key, attempt]);

  // the list's scroll position: saved when the tab goes (to a script), restored when it comes back
  const onStateRef = useRef(onState);
  onStateRef.current = onState;
  const restore = useRef(state.scrollY);
  useEffect(() => () => {
    const y = window.scrollY;
    onStateRef.current((prev) => ({ ...prev, scrollY: y }));
  }, []);
  useEffect(() => {
    if (data && restore.current != null) {
      const y = restore.current;
      restore.current = null;
      window.scrollTo(0, y);
    }
  }, [data]);

  const retry = () => setAttempt((a) => a + 1);
  const failedNow = failed && failed.key === key ? failed : null;
  if (failedNow && !data) {
    return <ErrorNote message="Couldn't load this probe's scripts. No signal." onRetry={retry} />;
  }
  if (!data) {
    return (
      <div className="space-y-3" aria-busy="true">
        <Bar h={13} w="40%" />
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="space-y-1.5">
            <Bar h={13} w="80%" />
            <Bar h={12} w="45%" />
          </div>
        ))}
      </div>
    );
  }

  const d = data.value;
  // the new filters' list is on its way, or it failed and the earlier list is still what's shown
  const stale = data.key !== key && !failedNow;
  if (d.notes.before_scripts_were_kept) {
    return (
      <EmptyWell
        title="Probed before scripts were kept."
        sub="This probe ran before the scanner kept the code a page runs, so there is nothing to list."
        className="min-h-[140px]"
      />
    );
  }

  const set = (patch: Partial<ScriptsViewState>) => onState((prev) => ({ ...prev, ...patch }));
  const anyFilter = !!(state.finding || state.host || state.obfuscation || state.scanner);
  const findingOptions = [...options.current.findings].sort().map((f) => ({ value: f, label: f }));
  const hostOptions = [...options.current.hosts].sort().map((h) => ({ value: h, label: defangHost(h) }));
  const { counts } = d;
  const notKeptMore = counts.not_kept_more ?? 0; // past the 200 listed per load; older responses lack it
  const rows = d.scripts;

  return (
    <div className="flex flex-col gap-4" aria-busy={stale}>
      {/* where the list stands */}
      <div className="text-[13px] text-muted space-y-1">
        <p className="m-0">
          {counts.pending > 0 && d.build != null ? (
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-accent pulse-dot" />
              Analysed <span className="font-mono num text-ink">{counts.analysed}</span> of <span className="font-mono num text-ink">{counts.scripts}</span>
            </span>
          ) : (
            <>
              Analysed <span className="font-mono num text-ink">{counts.analysed}</span> of <span className="font-mono num text-ink">{counts.scripts}</span>
            </>
          )}
          {counts.not_kept > 0 ? (
            <>
              {' · '}
              <span className="font-mono num">{counts.not_kept}</span> not kept
            </>
          ) : null}
          {d.build == null ? <span className="text-warning"> · JSDecoder isn't installed on this server</span> : null}
        </p>
        <p className="m-0">This list counts kept code bodies, including documents, inline scripts and runtime code.{d.job.kind === 'site' ? ' The report counts distinct script URLs observed in survey loads.' : ''}</p>
        <p className="m-0">JSDecoder findings describe code patterns for review; their severity is not a malware verdict. Scanner findings are signals from the scan.</p>
        {d.notes.partial ? <p className="m-0 text-warning">The probe failed, so this list is partial: it holds the scripts its loads collected before it stopped.</p> : null}
        {d.notes.missing_loads > 0 ? (
          <p className="m-0 text-warning">
            <span className="font-mono num">{d.notes.missing_loads}</span> {d.notes.missing_loads === 1 ? 'load' : 'loads'} ran out of time before {d.notes.missing_loads === 1 ? 'it' : 'they'} finished; {d.notes.missing_loads === 1 ? 'its' : 'their'} scripts are missing.
          </p>
        ) : null}
        {failedNow?.poll ? <ErrorNote message="Couldn't refresh; retrying." /> : null}
      </div>

      {/* filters (they combine), the sort and the small-inline switch */}
      <div className="flex flex-col gap-2.5">
        <div role="group" aria-label="Filter scripts" className="flex flex-wrap items-center gap-2">
          <Picker label="JSDecoder finding" value={state.finding} options={findingOptions} onChange={(v) => set({ finding: v })} anyLabel="JSDecoder finding: any" mono />
          <Picker label="Recovered host" value={state.host} options={hostOptions} onChange={(v) => set({ host: v })} anyLabel="Recovered host: any" mono />
          <Chip on={state.obfuscation} onClick={() => set({ obfuscation: !state.obfuscation })}>Obfuscated</Chip>
          <Chip on={state.scanner} onClick={() => set({ scanner: !state.scanner })}>Scanner finding</Chip>
          {anyFilter ? (
            <button
              type="button"
              onClick={() => set({ finding: null, host: null, obfuscation: false, scanner: false })}
              className="text-[13px] text-accent-ink bg-transparent border-0 p-0 cursor-pointer"
            >
              Clear
            </button>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <Picker label="Sort" value={state.sort === 'page' ? null : state.sort} options={SORTS.slice(1)} onChange={(v) => set({ sort: (v as ScriptSort) || 'page' })} anyLabel={SORTS[0].label} />
          <label className="flex items-center gap-2 text-[13px] text-muted cursor-pointer">
            <input
              type="checkbox"
              checked={state.hideSmall}
              onChange={(e) => set({ hideSmall: e.target.checked })}
              className="w-4 h-4 flex-none accent-accent cursor-pointer"
            />
            Hide inline scripts under 200 bytes
          </label>
        </div>
      </div>

      {failedNow && !failedNow.poll ? (
        <ErrorNote
          message={
            data.key !== key
              ? "Couldn't load the list for these filters. No signal. What's below is the earlier list."
              : "Couldn't refresh this list. No signal."
          }
          onRetry={retry}
        />
      ) : null}

      {/* the list */}
      {rows.length === 0 && d.common.length === 0 ? (
        d.filtering ? (
          <div role="status" className="border border-dashed border-control rounded-card flex flex-col items-center justify-center text-center px-6 py-6">
            <p className="text-[14px] text-muted m-0">No script matches these filters.</p>
            <button
              type="button"
              onClick={() => set({ finding: null, host: null, obfuscation: false, scanner: false })}
              className="mt-2 text-[13px] font-medium text-accent-ink bg-transparent border-0 p-0 cursor-pointer"
            >
              Clear
            </button>
          </div>
        ) : counts.scripts === 0 && counts.not_kept === 0 ? (
          <EmptyWell title="No scripts were kept for this probe." className="min-h-[100px]" />
        ) : counts.scripts > 0 && state.hideSmall ? (
          <EmptyWell title="Every kept script here is an inline script under 200 bytes, and those are hidden." className="min-h-[100px]" />
        ) : null
      ) : (
        <div className="border border-line rounded-card overflow-hidden">
          {rows.length > 0 ? (
            <ul className="m-0 p-0 list-none">
              {rows.map((r) => (
                <RowView key={r.sha256} row={r} jobId={jobId} build={d.build} />
              ))}
            </ul>
          ) : null}
          {d.common.length > 0 ? (
            <details
              open={state.groupOpen}
              onToggle={(e) => {
                const open = (e.currentTarget as HTMLDetailsElement).open;
                if (open !== state.groupOpen) set({ groupOpen: open });
              }}
              className={rows.length > 0 ? 'border-t border-rule' : ''}
            >
              <summary className="px-4 py-2.5 cursor-pointer select-none text-[13px] text-muted hover:bg-raised/60 transition-colors">
                <span className="text-ink">Common scripts</span>
                <span className="font-mono num"> · {d.common.length}</span>
                <span> · each ran unchanged on 5 or more sites</span>
              </summary>
              <ul className="m-0 p-0 list-none border-t border-rule">
                {d.common.map((r) => (
                  <RowView key={r.sha256} row={r} jobId={jobId} build={d.build} common />
                ))}
              </ul>
            </details>
          ) : null}
        </div>
      )}

      {d.not_kept.length > 0 ? (
        <div>
          <p className="text-[13px] text-muted m-0 mb-1.5">
            <span className="text-ink">Seen but not kept</span> · <span className="font-mono num">{d.not_kept.length}</span>
            {notKeptMore > 0 ? (
              <span>
                {' '}
                and <span className="font-mono num">{notKeptMore}</span> more not listed
              </span>
            ) : null}
            <span> · no analysis page</span>
          </p>
          <ul className="m-0 p-0 list-none border border-line rounded-card overflow-hidden">
            {d.not_kept.map((s, i) => (
              <NotKeptRow key={i} s={s} />
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
