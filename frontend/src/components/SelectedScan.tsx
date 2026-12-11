import React, { useEffect, useState } from 'react';
import type { ArtifactEntry, ExpiredScan, ScanScripts, TaskState } from '../lib/api';
import { artifactUrl, expiredFrom, scanScripts } from '../lib/api';
import { defang } from '../lib/defang';
import { routeHash, SHA256 } from '../lib/route';
import ScriptAnalysis from './ScriptAnalysis';
import ScriptsTab, { keptScripts, ScriptLinks, scriptsMatchingRule } from './ScriptsTab';
import type { KeptScripts, ScriptsViewState } from './ScriptsTab';
import { hostnameOf, profileLabel, redirectCount, relativeTime, verdictOf } from '../lib/format';
import DepthGauge from './DepthGauge';
import FieldScene, { EmptyGround } from './FieldScene';
import PageSourceLinks, { sourceFiles, sourceFolders } from './PageSourceLinks';
import ProfileSplit from './ProfileSplit';
import RedirectChain from './RedirectChain';
import SiteReport, { SiteVerdictPill } from './SiteReport';
import { Bar, ErrorNote } from './states';

/**
 * The lead block: the selected probe. Answers the screen's one question —
 * "Where did that URL actually go, and how deep is it?" — with the chain node
 * graph (the signature) and the score as a depth gauge.
 */

/** What the lead block holds: a job, or what is left of one opened by its link. */
export type LeadState =
  | { kind: 'task'; task: TaskState }
  | { kind: 'expired'; record: ExpiredScan }
  | { kind: 'missing'; id: string }
  | { kind: 'fetching'; id: string }
  | { kind: 'error'; id: string }
  | { kind: 'none' };

/** Which part of a scan the card shows. */
export type ScanView = { tab: 'report' } | { tab: 'scripts' } | { tab: 'script'; sha: string; from: 'scripts' | 'report' };

const KIND_WORDS: Record<string, string> = { url: 'URL probe', site: 'Site survey', paste: 'Paste' };

/** A date and time in full, for when a scan ran and when it was deleted. */
function fullDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/** The title row's heading: focus lands here when the card switches between a job's report, scripts and a script. */
function Heading({ children, title }: { children: React.ReactNode; title?: string }) {
  return (
    <p
      id="selected-probe-heading"
      tabIndex={-1}
      className="text-[24px] sm:text-[28px] leading-tight font-semibold text-ink m-0 truncate outline-none"
      title={title}
    >
      {children}
    </p>
  );
}

/**
 * A scan the 30-day purge deleted, opened by its link: it reads as expired, not as missing, says
 * what was scanned and when, and offers the same scan again. A pasted text can't be run again:
 * its text went with it.
 */
function ExpiredView({ record, onRescan }: { record: ExpiredScan; onRescan: (r: ExpiredScan) => Promise<string | null> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pastedText = record.kind === 'paste' && !record.target_url;
  const target = record.kind === 'site' ? record.site_host || record.target_url : record.target_url;
  const rows: Array<[string, React.ReactNode]> = [
    ['Kind', KIND_WORDS[record.kind] ?? record.kind],
    ['Scanned', pastedText ? 'Pasted text' : <span className="font-mono text-[13px] break-all">{target ? defang(target) : '—'}</span>],
    ...(record.kind === 'url' && record.profile ? ([['Visitor', profileLabel(record.profile)]] as Array<[string, React.ReactNode]>) : []),
    ...(record.kind === 'url' && record.compare ? ([['Options', 'Compared every visitor type']] as Array<[string, React.ReactNode]>) : []),
    ...(record.kind === 'site' && record.checkout ? ([['Options', 'Also ran a checkout test']] as Array<[string, React.ReactNode]>) : []),
    ['Ran', <span className="font-mono num text-[13px]">{fullDate(record.created_at)}</span>],
    ['Deleted', <span className="font-mono num text-[13px]">{fullDate(record.expired_at)}</span>],
  ];
  return (
    <>
      <div className="min-w-0 max-w-full">
        <Heading>This scan expired</Heading>
        <p className="font-mono text-[13px] text-muted m-0 mt-1.5">{record.kind === 'paste' ? 'paste' : 'probe'} {record.task_id.slice(0, 8)}</p>
      </div>
      <div className="flex flex-col gap-4">
        <p className="text-[14px] text-muted m-0">
          Scans and the scripts they kept are deleted 30 days after they ran. Nothing this one found is left.
          {pastedText ? ' Its pasted text was deleted with it.' : null}
        </p>
        <dl className="m-0 space-y-1 text-[14px]">
          {rows.map(([k, v]) => (
            <div key={k} className="grid grid-cols-[96px_minmax(0,1fr)] gap-3">
              <dt className="text-faint">{k}</dt>
              <dd className="m-0 min-w-0 text-ink">{v}</dd>
            </div>
          ))}
        </dl>
        {pastedText ? (
          <a href="#/paste" className="w-fit text-[14px] font-medium text-accent-ink border-b border-accent/40 hover:border-accent transition-colors">
            Open the paste box
          </a>
        ) : (
          <div>
            <button
              type="button"
              disabled={busy}
              aria-busy={busy}
              onClick={async () => {
                setBusy(true);
                setError(null);
                const err = await onRescan(record);
                setBusy(false);
                if (err) setError(err);
              }}
              className={`h-[40px] px-5 rounded-full text-[14px] font-semibold flex items-center gap-2 bg-button text-ink hover:bg-button/85 disabled:bg-button/60 ${busy ? 'cursor-wait' : 'cursor-pointer'}`}
            >
              {busy ? 'Starting…' : 'Run this scan again'}
            </button>
            {error ? (
              <p role="alert" className="flex items-baseline gap-2 text-[13px] text-ink m-0 mt-2.5">
                <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-negative flex-none translate-y-[-1px]" />
                {error}
              </p>
            ) : null}
          </div>
        )}
      </div>
    </>
  );
}

/** A URL paste's fetch that failed, worded by its reason; never "could not read", which is JSDecoder's. */
export function pasteFetchError(error: string | null | undefined): string {
  const e = error ?? '';
  if (e === 'blocked_host') return "The script wasn't fetched: its host is not a public address.";
  if (e === 'timeout') return 'The script could not be fetched: the request timed out.';
  if (e === 'not_a_script') return "The URL didn't return a script.";
  if (e === 'too_large') return "The script is over the 2 MiB limit, so it wasn't kept.";
  const http = /^http_status(?::(\d+))?$/.exec(e);
  if (http) return http[1] ? `The script could not be fetched: the server answered HTTP ${http[1]}.` : 'The script could not be fetched: the server answered with an error.';
  return e ? `The script could not be fetched: ${e}` : 'The script could not be fetched.';
}

/** A paste's own status: no verdict, score or landing. */
function PasteMark({ task }: { task: TaskState }) {
  if (task.status === 'queued' || task.status === 'running') {
    return (
      <span className="flex items-center gap-1.5 text-[13px] text-muted whitespace-nowrap">
        <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-accent pulse-dot" />
        Fetching
      </span>
    );
  }
  if (task.status === 'failed') {
    return (
      <span className="px-2.5 py-1 text-[13px] leading-none font-medium rounded-full whitespace-nowrap" style={{ background: 'var(--pill-neutral-bg)', color: 'var(--pill-neutral-ink)' }}>
        Failed
      </span>
    );
  }
  return <span className="text-[13px] text-muted whitespace-nowrap">Pasted script</span>;
}

function StatusMark({ task }: { task: TaskState }) {
  if (task.kind === 'paste') return <PasteMark task={task} />;
  switch (task.status) {
    case 'queued':
      return <span className="text-[13px] text-faint whitespace-nowrap">Queued</span>;
    case 'running':
      return (
        <span className="flex items-center gap-1.5 text-[13px] text-muted whitespace-nowrap">
          <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-accent pulse-dot" />
          Probing
        </span>
      );
    case 'failed':
      return (
        <span className="px-2.5 py-1 text-[13px] leading-none font-medium rounded-full whitespace-nowrap" style={{ background: 'var(--pill-neutral-bg)', color: 'var(--pill-neutral-ink)' }}>
          Failed
        </span>
      );
    default: {
      if (task.kind === 'site') {
        // a site's verdict is its own, never derived from the score (Couldn't check scores 0)
        const sv = task.result?.site?.verdict;
        return sv ? <SiteVerdictPill verdict={sv.verdict} label={sv.label} rulesLoaded={sv.rules_loaded} /> : <span className="text-[13px] text-faint whitespace-nowrap">No report</span>;
      }
      const v = verdictOf(task.result?.malicious_score ?? 0);
      const style =
        v === 'Malicious'
          ? { background: 'var(--negative-fill)', color: 'var(--text)' }
          : v === 'Suspicious'
            ? { background: 'var(--pill-warning-bg)', color: 'var(--warning)' }
            : v === 'Watch'
              ? { background: 'var(--pill-neutral-bg)', color: 'var(--pill-neutral-ink)' }
              : { background: 'var(--pill-positive-bg)', color: 'var(--positive)' };
      return (
        <span className="px-2.5 py-1 text-[13px] leading-none font-medium rounded-full whitespace-nowrap" style={style}>
          {v}
        </span>
      );
    }
  }
}

/** Whose page source a folder holds: screenshots/source is the requested profile's, profiles/<name>/source the others'. */
function sourceProfile(folder: string, requested: string | undefined): string {
  const m = /^profiles\/([^/]+)\/source$/.exec(folder);
  if (m) return profileLabel(m[1]);
  return requested ? profileLabel(requested) : 'Landing page';
}

/** The landing screenshot: the newest PNG under screenshots/ (names carry a timestamp). */
function pickShot(artifacts: ArtifactEntry[]): ArtifactEntry | null {
  const shots = artifacts.filter((a) => a.rel_path.startsWith('screenshots/') && /\.png$/i.test(a.rel_path));
  return shots.length ? [...shots].sort((a, b) => a.rel_path.localeCompare(b.rel_path))[shots.length - 1] : null;
}

/**
 * Where the browser surfaced, as a picture: the strongest evidence the product has.
 * Cropped from the top (the page is captured full length); the whole capture opens in a tab.
 */
function LandingShot({ taskId, shot, host }: { taskId: string; shot: ArtifactEntry | null; host: string }) {
  const [failed, setFailed] = useState(false);
  useEffect(() => setFailed(false), [taskId, shot?.rel_path]);

  if (!shot || failed) {
    return (
      <div className="aspect-[4/3] border border-dashed border-control rounded-chip flex items-center justify-center px-4 text-center">
        <p className="text-[13px] text-faint m-0">{shot ? 'The screenshot could not be loaded.' : 'No screenshot was taken.'}</p>
      </div>
    );
  }
  const href = artifactUrl(taskId, shot.rel_path);
  return (
    <figure className="m-0">
      <a href={href} target="_blank" rel="noreferrer" className="block group rounded-chip overflow-hidden border border-line hover:border-accent transition-colors">
        <img
          src={href}
          alt={`Screenshot of the landing page${host ? ` on ${host}` : ''}`}
          loading="lazy"
          onError={() => setFailed(true)}
          className="block w-full aspect-[4/3] object-cover object-top bg-ground"
        />
      </a>
      <figcaption className="flex items-center justify-between gap-2 mt-1.5 text-[12px] text-faint">
        <span>Landing screenshot</span>
        <a href={href} target="_blank" rel="noreferrer" className="text-muted hover:text-accent-ink transition-colors">
          Open full page
        </a>
      </figcaption>
    </figure>
  );
}

/** The rule a probe's YARA finding names ("YARA <rule> (…" or "Decisive: known malicious code, YARA <rule> (…"). */
function yaraRule(finding: string): string | null {
  return /\bYARA (\S+) \(/.exec(finding)?.[1] ?? null;
}

/** A completed URL probe's report: the gauge, the trail, the landing, its findings and artifacts. */
function ProbeReport({ task, now, kept }: { task: TaskState; now: number; kept: KeptScripts | null }) {
  const artifacts = task.result?.artifacts?.artifacts ?? [];
  const shot = pickShot(artifacts);
  // Page source is kept only for a probe that found a threat: the requested profile's first.
  const sources = sourceFolders(artifacts)
    .sort((a, b) => Number(b === 'screenshots/source') - Number(a === 'screenshots/source') || a.localeCompare(b))
    .map((folder) => ({ folder, files: sourceFiles(artifacts, folder) }));
  // per-profile shots are linked from the Profiles table instead
  const otherArtifacts = artifacts.filter(
    (a) => a !== shot && !a.rel_path.startsWith('profiles/') && !a.rel_path.startsWith('screenshots/source/'),
  );

  return (
        <>
          {task.result ? (
            <DepthGauge score={task.result.malicious_score ?? 0} />
          ) : null}

          {task.result ? (
            <div className="grid grid-cols-1 md:grid-cols-[minmax(0,1fr)_minmax(0,272px)] gap-6 items-start">
              <div className="min-w-0">
                <p className="text-[15px] font-semibold text-ink m-0 mb-3">
                  Trail
                  <span className="font-normal text-muted">
                    {' · '}
                    <span className="font-mono num">{redirectCount(task.result.hops)}</span>
                    {redirectCount(task.result.hops) === 1 ? ' redirect' : ' redirects'}
                  </span>
                </p>
                <RedirectChain
                  target={task.target_url}
                  hops={task.result.hops ?? []}
                  finalUrl={task.result.final_url ?? null}
                  chainDetected={task.result.is_redirect_chain_detected ?? false}
                />
              </div>
              <LandingShot taskId={task.task_id} shot={shot} host={hostnameOf(task.result.final_url) || hostnameOf(task.target_url)} />
            </div>
          ) : null}

          {task.result?.raw_error ? (
            <p className="text-[13px] text-warning m-0 break-all">Page did not load: {task.result.raw_error}</p>
          ) : null}

          {task.result?.findings && task.result.findings.length > 0 ? (
            <div>
              <p className="text-[15px] font-semibold text-ink m-0 mb-2.5">Findings</p>
              <ul className="m-0 p-0 list-none space-y-1.5">
                {task.result.findings.map((f, i) => {
                  const decisive = task.result?.decisive?.includes(f) ?? false;
                  const rule = kept ? yaraRule(f) : null;
                  return (
                  <li key={i} className="flex flex-col gap-1">
                    <span className={`flex items-baseline gap-2 text-[14px] ${decisive ? 'text-negative' : 'text-ink'}`}>
                      <span aria-hidden="true" className={`w-1 h-1 flex-none translate-y-[-2px] ${decisive ? 'bg-negative' : 'bg-faint'}`} />
                      <span className="break-words min-w-0">{f}</span>
                    </span>
                    {rule && kept ? (
                      <span className="pl-3">
                        <ScriptLinks kept={kept} hashes={scriptsMatchingRule(kept, rule)} />
                      </span>
                    ) : null}
                  </li>
                  );
                })}
              </ul>
            </div>
          ) : null}

          {task.result?.variants && task.result.variants.length > 1 ? (
            <ProfileSplit
              taskId={task.task_id}
              variants={task.result.variants}
              cloaking={task.result.cloaking}
              artifacts={artifacts}
            />
          ) : null}

          {sources.length > 0 ? (
            <div>
              <p className="text-[15px] font-semibold text-ink m-0 mb-2.5">Page source</p>
              <div className="flex flex-col gap-1.5">
                {sources.map((s) => (
                  <PageSourceLinks
                    key={s.folder}
                    taskId={task.task_id}
                    files={s.files}
                    label={sourceProfile(s.folder, task.result?.variants?.[0]?.profile)}
                  />
                ))}
              </div>
            </div>
          ) : null}

          {otherArtifacts.length > 0 ? (
            <div>
              <p className="text-[15px] font-semibold text-ink m-0 mb-2.5">Other artifacts</p>
              <div className="flex flex-wrap gap-1.5">
                {otherArtifacts.map((a) => (
                  <a
                    key={a.rel_path}
                    href={artifactUrl(task.task_id, a.rel_path)}
                    target="_blank"
                    rel="noreferrer"
                    className="font-mono text-[12px] text-muted bg-ground border border-line rounded-full px-2.5 py-1 hover:border-accent hover:text-ink transition-colors"
                  >
                    {a.name}
                  </a>
                ))}
              </div>
            </div>
          ) : null}

          <p className="font-mono text-[12px] text-faint m-0 mt-auto pt-2 border-t border-rule">
            probe {task.task_id.slice(0, 8)} · {relativeTime(task.created_at, now)}
          </p>
        </>
  );
}

function LoadingHeader() {
  return (
    <div className="flex items-center justify-between gap-4">
      <div className="space-y-2 min-w-0">
        <Bar h={24} w="38%" />
        <Bar h={12} w="55%" className="mt-2" />
      </div>
      <Bar h={20} w="72px" />
    </div>
  );
}

function LoadingBody() {
  return (
    <div className="space-y-4">
      <Bar h={32} w="180px" />
      <Bar h={40} w="100%" />
      <div className="flex gap-3">
        <Bar h={12} w="90px" />
        <Bar h={12} w="70px" />
      </div>
    </div>
  );
}

/** A paste's page: no scan context, no verdict. */
function PasteBody({ task, onExpired }: { task: TaskState; onExpired: (record: ExpiredScan) => void }) {
  if (task.status === 'queued' || task.status === 'running') {
    return (
      <p role="status" className="flex items-center gap-2 text-[14px] text-muted m-0">
        <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-accent pulse-dot" />
        Fetching the script…
      </p>
    );
  }
  if (task.status === 'failed') {
    return <p className="text-[14px] text-ink m-0 break-words">{pasteFetchError(task.error)}</p>;
  }
  return <PastePage jobId={task.task_id} onExpired={onExpired} />;
}

/** A paste keeps one script; its hash comes from the paste's script list, so a reloaded link finds it too. */
function PastePage({ jobId, onExpired }: { jobId: string; onExpired: (record: ExpiredScan) => void }) {
  const [found, setFound] = useState<{ jobId: string; sha: string | null } | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const onExpiredRef = React.useRef(onExpired);
  onExpiredRef.current = onExpired;
  useEffect(() => {
    let alive = true;
    setFailed(false);
    scanScripts(jobId)
      .then((d) => {
        const row = d.scripts[0] ?? d.common[0] ?? null;
        if (alive) setFound({ jobId, sha: row && SHA256.test(row.sha256) ? row.sha256 : null });
      })
      .catch((err) => {
        if (!alive) return;
        const record = expiredFrom(err);
        if (record) onExpiredRef.current(record);
        else setFailed(true);
      });
    return () => {
      alive = false;
    };
  }, [jobId, attempt]);

  if (failed) return <ErrorNote message="Couldn't load the pasted script. No signal." onRetry={() => setAttempt((a) => a + 1)} />;
  if (!found || found.jobId !== jobId) {
    return (
      <div className="space-y-3" aria-busy="true">
        <Bar h={14} w="50%" />
        <Bar h={160} w="100%" />
      </div>
    );
  }
  if (!found.sha) return <p className="text-[14px] text-muted m-0">This paste kept no script.</p>;
  return <ScriptAnalysis sha={found.sha} jobId={jobId} paste onExpired={onExpired} />;
}

/** The title row of a job: what was scanned, then its status. A paste's URL is attacker text, so it is defanged. */
function TaskHeader({ task }: { task: TaskState }) {
  const paste = task.kind === 'paste';
  const title = paste
    ? 'Pasted script'
    : (task.kind === 'site' && task.result?.site?.site) || hostnameOf(task.target_url) || task.target_url;
  const sub = paste ? (task.target_url ? defang(task.target_url) : 'pasted text') : task.target_url;
  return (
    <div className="flex items-start justify-between gap-4 flex-wrap">
      <div className="min-w-0 max-w-full">
        <Heading title={paste ? undefined : task.target_url}>{title}</Heading>
        <p className="font-mono text-[13px] text-muted m-0 mt-1.5 truncate max-w-full" title={paste ? undefined : task.target_url}>
          {sub}
        </p>
      </div>
      <StatusMark task={task} />
    </div>
  );
}

/** A survey or probe that finished (or failed: what its loads collected is kept) has scripts to list. */
function hasScripts(task: TaskState | null): task is TaskState {
  return !!task && task.kind !== 'paste' && (task.status === 'completed' || task.status === 'failed');
}

/** The scan's unfiltered script list: the switcher's count, the filters' choices and the links from findings. */
function useScriptIndex(task: TaskState | null, onExpired: (record: ExpiredScan) => void): ScanScripts | null {
  const [index, setIndex] = useState<{ jobId: string; data: ScanScripts } | null>(null);
  const jobId = hasScripts(task) ? task.task_id : null;
  const onExpiredRef = React.useRef(onExpired);
  onExpiredRef.current = onExpired;
  useEffect(() => {
    if (!jobId) return;
    let alive = true;
    scanScripts(jobId)
      .then((data) => {
        if (alive) setIndex({ jobId, data });
      })
      .catch((err) => {
        const record = expiredFrom(err);
        if (alive && record) onExpiredRef.current(record);
      });
    return () => {
      alive = false;
    };
  }, [jobId, task?.status]);
  return index && index.jobId === jobId ? index.data : null;
}

/** Report | Scripts: two links, the current one marked with the 1px accent line exactly as wide as its label. */
function Switcher({ jobId, view, count }: { jobId: string; view: ScanView; count: number | null }) {
  const items = [
    { label: 'Report', href: routeHash({ name: 'scan', id: jobId, tab: 'report' }), on: view.tab === 'report', count: null as number | null },
    { label: 'Scripts', href: routeHash({ name: 'scan', id: jobId, tab: 'scripts' }), on: view.tab === 'scripts', count },
  ];
  return (
    <nav aria-label="Scan views" className="flex items-center gap-6 -mt-2 border-b border-rule">
      {items.map((it) => (
        <a
          key={it.label}
          href={it.href}
          aria-current={it.on ? 'page' : undefined}
          className={`pb-1.5 text-[15px] transition-colors ${it.on ? 'text-ink font-medium shadow-[inset_0_-1px_0_var(--accent)]' : 'text-muted hover:text-ink'}`}
        >
          {it.label}
          {it.count != null ? <span className="font-mono num text-[13px] text-faint font-normal"> {it.count}</span> : null}
        </a>
      ))}
    </nav>
  );
}

function TaskBody({
  task,
  now,
  jobDate,
  kept,
  onExpired,
}: {
  task: TaskState;
  now: number;
  jobDate?: (id: string) => string | null | undefined;
  kept: KeptScripts | null;
  onExpired: (record: ExpiredScan) => void;
}) {
  // a paste branches first: it has no result row, verdict or scene
  if (task.kind === 'paste') return <PasteBody task={task} onExpired={onExpired} />;
  if (task.status === 'queued' || task.status === 'running') return <FieldScene key={task.task_id} task={task} />;
  if (task.status === 'failed') {
    return (
      <div className="flex-1 flex flex-col justify-center gap-2">
        <p className="text-[14px] text-negative m-0 break-all">{task.error || 'Analysis interrupted'}</p>
        <p className="font-mono text-[12px] text-faint m-0">probe {task.task_id.slice(0, 8)}</p>
      </div>
    );
  }
  if (task.kind === 'site') {
    return (
      <>
        {task.result ? <SiteReport taskId={task.task_id} result={task.result} jobDate={jobDate} kept={kept} /> : <p className="text-[14px] text-muted m-0">This site survey has no report.</p>}
        <p className="font-mono text-[12px] text-faint m-0 mt-auto pt-2 border-t border-rule">
          site survey {task.task_id.slice(0, 8)} · {relativeTime(task.created_at, now)}
        </p>
      </>
    );
  }
  return <ProbeReport task={task} now={now} kept={kept} />;
}

export default function SelectedScan({
  lead,
  view,
  phase,
  onRetry,
  onRetryJob,
  onRescan,
  onExpired,
  scriptsState,
  onScriptsState,
  now = Date.now(),
  jobDate,
}: {
  lead: LeadState;
  view: ScanView;
  phase: 'loading' | 'ready' | 'error';
  onRetry?: () => void;
  onRetryJob: (id: string) => void;
  onRescan: (record: ExpiredScan) => Promise<string | null>;
  onExpired: (record: ExpiredScan) => void;
  scriptsState: ScriptsViewState;
  onScriptsState: (update: (prev: ScriptsViewState) => ScriptsViewState) => void;
  now?: number;
  jobDate?: (id: string) => string | null | undefined;
}) {
  const task = lead.kind === 'task' ? lead.task : null;
  const index = useScriptIndex(task, onExpired);
  const kept = task ? keptScripts(task.task_id, index) : null;
  // the list's own loading and error states cover the default pick; a job opened by its link has its own
  const listState = lead.kind === 'task' || lead.kind === 'none' ? phase : 'ready';

  let header: React.ReactNode;
  let body: React.ReactNode;
  if (listState === 'loading' || lead.kind === 'fetching') {
    header = <LoadingHeader />;
    body = <LoadingBody />;
  } else if (listState === 'error') {
    header = <ErrorNote message="Couldn't load the probe. No signal." onRetry={onRetry} />;
    body = null;
  } else if (lead.kind === 'error') {
    header = <ErrorNote message="Couldn't load the probe. No signal." onRetry={() => onRetryJob(lead.id)} />;
    body = null;
  } else if (lead.kind === 'missing') {
    header = <Heading>Scan not found</Heading>;
    body = (
      <p className="text-[14px] text-muted m-0">
        No scan has the id <span className="font-mono text-[13px] text-ink break-all">{lead.id}</span>.
      </p>
    );
  } else if (lead.kind === 'expired') {
    header = null;
    body = <ExpiredView key={lead.record.task_id} record={lead.record} onRescan={onRescan} />;
  } else if (!task) {
    header = (
      <div className="flex items-center justify-between gap-4">
        <p className="text-[18px] font-semibold text-muted m-0">No probe selected</p>
      </div>
    );
    body = <EmptyGround />;
  } else if (hasScripts(task) && view.tab === 'script') {
    // a kept script's analysis page takes the card's body, headed by the way back
    header = <TaskHeader task={task} />;
    body = (
      <ScriptAnalysis
        key={`${task.task_id}:${view.sha}`}
        sha={view.sha}
        jobId={task.task_id}
        back={
          view.from === 'report'
            ? { href: routeHash({ name: 'scan', id: task.task_id, tab: 'report' }), label: 'Back to report' }
            : { href: routeHash({ name: 'scan', id: task.task_id, tab: 'scripts' }), label: 'Back to scripts' }
        }
        onExpired={onExpired}
      />
    );
  } else if (hasScripts(task)) {
    header = (
      <>
        <TaskHeader task={task} />
        <Switcher jobId={task.task_id} view={view} count={index ? index.counts.scripts : null} />
      </>
    );
    body =
      view.tab === 'scripts' ? (
        <ScriptsTab key={task.task_id} jobId={task.task_id} state={scriptsState} onState={onScriptsState} onExpired={onExpired} seed={index} />
      ) : (
        <TaskBody task={task} now={now} jobDate={jobDate} kept={kept} onExpired={onExpired} />
      );
  } else {
    header = <TaskHeader task={task} />;
    body = <TaskBody task={task} now={now} jobDate={jobDate} kept={kept} onExpired={onExpired} />;
  }

  return (
    <section id="selected-probe" aria-label="Selected probe" className="bg-surface border border-line rounded-card p-6 flex flex-col gap-6 min-h-[380px] h-full">
      {header}
      {body}
    </section>
  );
}
