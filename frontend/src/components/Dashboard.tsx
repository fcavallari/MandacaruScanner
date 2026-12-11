import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import Mark from './Mark';
import KpiStrip from './KpiStrip';
import ScanForm from './ScanForm';
import type { FormMode } from './ScanForm';
import type { PasteInput } from './PasteBox';
import SelectedScan from './SelectedScan';
import type { LeadState, ScanView } from './SelectedScan';
import IntelPanel from './IntelPanel';
import ScanList from './ScanList';
import type { OlderState } from './ScanList';
import { DEFAULT_SCRIPTS_VIEW } from './ScriptsTab';
import type { ScriptsViewState } from './ScriptsTab';
import { API_BASE, expiredFrom, fetchJob, listTasks, startPaste, startScan, startSiteScan, statusOf, taskResults, taskStatus } from '../lib/api';
import type { ExpiredScan, TaskState } from '../lib/api';
import { clockTime, computeFinding, computeIntel, computeKpis } from '../lib/format';
import { jobHash, navigate, routeJobId, useRoute } from '../lib/route';

type Phase = 'loading' | 'ready' | 'error';

/** The newest jobs, fetched on load and on refresh; the KPI strip and intel panel count these. */
const PAGE = 20;
/** Rows the list reveals at first and per "Show older". */
const STEP = 10;

/**
 * The overview screen. One question: "Where did that URL actually go, and how
 * deep is it?" — answered first by the selected probe (chain graph + depth
 * gauge), with the job one click away and every figure computed from the rows.
 * The selected job lives in the URL's hash (lib/route.ts), so a reload or a shared link reopens it.
 */

function FindingLine({ text }: { text: string }) {
  // red is a signal, not a texture: only the failure clause carries it
  return (
    <p className="text-[14px] text-muted m-0 mt-2">
      {text.split(' · ').map((part, i) => (
        <React.Fragment key={i}>
          {i > 0 ? <span className="text-faint"> · </span> : null}
          {/failed/i.test(part) ? <span className="text-negative">{part}</span> : part}
        </React.Fragment>
      ))}
    </p>
  );
}

/** The API's reason for a rejected job, framed for the form. `fallback` covers pydantic's list of field errors. */
export function rejection(err: unknown, fallback: string): string {
  const detail = err && typeof err === 'object' && 'response' in err
    ? (err as { response?: { data?: { detail?: unknown } } }).response?.data?.detail
    : null;
  if (typeof detail === 'string') return `Can't inspect that. ${/[.!?]$/.test(detail) ? detail : `${detail}.`}`;
  if (Array.isArray(detail)) {
    const msgs = detail
      .map((d) => (d && typeof d === 'object' && typeof (d as { msg?: unknown }).msg === 'string' ? (d as { msg: string }).msg : ''))
      .filter(Boolean);
    return `Can't inspect that. ${msgs.length ? `${msgs.join('; ')}.` : fallback}`;
  }
  return `No signal from the field station. No answer from ${API_BASE}.`;
}

export default function Dashboard() {
  const route = useRoute();
  const [tasks, setTasks] = useState<Record<string, TaskState>>({});
  // ids from the newest page (and jobs started here): the KPIs and intel keep counting only these
  const [newestIds, setNewestIds] = useState<Set<string>>(() => new Set());
  const [expired, setExpired] = useState<Record<string, ExpiredScan>>({});
  const [missing, setMissing] = useState<Set<string>>(() => new Set());
  const [jobErrors, setJobErrors] = useState<Set<string>>(() => new Set());
  const [phase, setPhase] = useState<Phase>('loading');
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [now, setNow] = useState(() => Date.now());
  // older pages: the cursor is the last row of the last page fetched, never the oldest job in hand
  // (a job opened by its link may be far older and would skip everything between)
  const [shown, setShown] = useState(STEP);
  const [older, setOlder] = useState<{ cursor: string | null; state: OlderState }>({ cursor: null, state: 'idle' });
  // useId() yields colons or guillemets depending on the React version; url(#…) needs a plain id.
  const carveId = `mandacaru-carve-${useId().replace(/[^A-Za-z0-9_-]/g, '')}`;

  const routeId = routeJobId(route);
  const routeIdRef = useRef<string | null>(routeId);
  routeIdRef.current = routeId;

  // the form's kind; #/paste opens the paste box and puts the cursor in it
  const [formMode, setFormMode] = useState<FormMode>(() => (route.name === 'paste' ? 'paste' : 'site'));
  useEffect(() => {
    if (route.name !== 'paste') return;
    setFormMode('paste');
    requestAnimationFrame(() => document.getElementById('probe-target')?.focus());
  }, [route]);

  /** A job the 30-day purge deleted: its record replaces it wherever it was shown. */
  const markExpired = useCallback((record: ExpiredScan) => {
    setExpired((prev) => ({ ...prev, [record.task_id]: record }));
    setTasks((prev) => {
      if (!(record.task_id in prev)) return prev;
      const next = { ...prev };
      delete next[record.task_id];
      return next;
    });
  }, []);

  /* ---------- data ---------- */

  const load = useCallback(async (initial: boolean) => {
    if (initial) setPhase('loading'); // a refresh keeps the old values and updates the stamp
    try {
      const list = await listTasks(PAGE);
      setTasks((prev) => {
        const next = { ...prev };
        for (const t of list) next[t.task_id] = t; // the API is the source of truth
        return next;
      });
      setNewestIds(new Set(list.map((t) => t.task_id)));
      // the first page that arrives sets where older pages start (a refresh after a failed first load too)
      setOlder((o) => (o.cursor != null || o.state === 'done' ? o : { cursor: list.length ? list[list.length - 1].created_at ?? null : null, state: list.length < PAGE ? 'done' : 'idle' }));
      setLastUpdated(new Date());
      setPhase('ready');
      // the open scan may have been deleted since it was loaded
      const open = routeIdRef.current;
      if (!initial && open) {
        taskStatus(open).catch((err) => {
          const record = expiredFrom(err);
          if (record) markExpired(record);
        });
      }
    } catch {
      // an error only replaces the screen if nothing is on it yet; otherwise keep the data
      setPhase((p) => (initial && p === 'loading' ? 'error' : p));
    }
  }, [markExpired]);

  useEffect(() => {
    load(true);
  }, [load]);

  // keep relative times honest
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 30_000);
    return () => clearInterval(t);
  }, []);

  // single polling loop for in-flight tasks; no interval while idle
  useEffect(() => {
    const inFlight = Object.values(tasks).filter((t) => t.status === 'queued' || t.status === 'running');
    if (inFlight.length === 0) return;

    const interval = setInterval(async () => {
      for (const task of inFlight) {
        try {
          const st = await taskStatus(task.task_id);
          if (st.status === task.status) continue;
          if (st.status === 'completed' && task.kind !== 'paste') {
            const result = await taskResults(task.task_id);
            setTasks((prev) => (prev[task.task_id] ? { ...prev, [task.task_id]: { ...prev[task.task_id], status: st.status, result } } : prev));
          } else if (st.status === 'failed') {
            setTasks((prev) => (prev[task.task_id] ? { ...prev, [task.task_id]: { ...prev[task.task_id], status: st.status, error: st.error || 'Analysis interrupted' } } : prev));
          } else {
            // a paste has no result row: its page reads its one script itself
            setTasks((prev) => (prev[task.task_id] ? { ...prev, [task.task_id]: { ...prev[task.task_id], status: st.status, error: st.error ?? null } } : prev));
          }
        } catch (err) {
          const record = expiredFrom(err);
          if (record) markExpired(record);
          /* otherwise an API blip — the next tick retries */
        }
      }
    }, 3000);

    return () => clearInterval(interval);
  }, [tasks, markExpired]);

  // a job opened by its link that isn't among the loaded pages: fetch it once
  const fetching = useRef<Set<string>>(new Set());
  useEffect(() => {
    if (!routeId || phase === 'loading') return;
    if (tasks[routeId] || expired[routeId] || missing.has(routeId) || jobErrors.has(routeId) || fetching.current.has(routeId)) return;
    fetching.current.add(routeId);
    fetchJob(routeId)
      .then((task) => setTasks((prev) => ({ ...prev, [task.task_id]: prev[task.task_id] ?? task })))
      .catch((err) => {
        const record = expiredFrom(err);
        if (record) markExpired(record);
        else if (statusOf(err) === 404) setMissing((prev) => new Set(prev).add(routeId));
        else setJobErrors((prev) => new Set(prev).add(routeId));
      })
      .finally(() => fetching.current.delete(routeId));
  }, [routeId, phase, tasks, expired, missing, jobErrors, markExpired]);

  const retryJob = useCallback((id: string) => {
    setJobErrors((prev) => {
      const next = new Set(prev);
      next.delete(id);
      return next;
    });
  }, []);

  /** A job accepted by the API: it joins the newest rows and the lead block follows it. */
  const adopt = useCallback((task: TaskState) => {
    setTasks((prev) => ({ ...prev, [task.task_id]: task }));
    setNewestIds((prev) => new Set(prev).add(task.task_id));
    navigate(jobHash(task.task_id, task.kind));
  }, []);

  /** Resolves to an error sentence for the form to show inline, or null once the probe is queued. */
  const handleScan = async (url: string, profile: string): Promise<string | null> => {
    try {
      const taskId = await startScan(url, profile);
      adopt({ task_id: taskId, status: 'queued', kind: 'url', target_url: url, profile });
      return null;
    } catch (err) {
      // 400/503 carry the API's sentence; 422 carries pydantic's list of field errors.
      // A short phrase frames it, the real reason always follows.
      const detail = err && typeof err === 'object' && 'response' in err ? (err as { response?: { data?: { detail?: unknown } } }).response?.data?.detail : null;
      if (Array.isArray(detail)) return "Can't inspect that. Only http(s) URLs can be probed.";
      return rejection(err, 'Only http(s) URLs can be probed.');
    }
  };

  /** Same contract for a site survey; polling and the list treat it like any other job. */
  const handleSiteScan = async (site: string, checkout: boolean): Promise<string | null> => {
    try {
      const taskId = await startSiteScan(site, checkout);
      adopt({ task_id: taskId, status: 'queued', kind: 'site', target_url: site, profile: 'default' });
      return null;
    } catch (err) {
      // 422 carries the normaliser's sentence (a string) or pydantic's list of field errors.
      return rejection(err, 'Enter a site such as example.com.');
    }
  };

  /** The paste box: text is analysed at once, a URL is fetched by a worker; either opens #/paste/<id>. */
  const handlePaste = async (input: PasteInput): Promise<string | null> => {
    try {
      const res = await startPaste(input);
      adopt({ task_id: res.task_id, status: res.status, kind: 'paste', target_url: 'url' in input ? input.url : '' });
      return null;
    } catch (err) {
      // 413 names the 2 MiB limit, 400 a private host, 422 what was wrong with the input
      return rejection(err, 'Paste script text or one http(s) script URL.');
    }
  };

  /** "Run this scan again" on an expired scan: the same kind, target and options, through the same endpoints. */
  const handleRescan = async (record: ExpiredScan): Promise<string | null> => {
    try {
      if (record.kind === 'site') {
        const site = record.target_url || record.site_host || '';
        const taskId = await startSiteScan(site, record.checkout);
        adopt({ task_id: taskId, status: 'queued', kind: 'site', target_url: site, profile: 'default' });
      } else if (record.kind === 'url' && record.target_url) {
        const profile = record.profile || 'default';
        const taskId = await startScan(record.target_url, profile, record.compare);
        adopt({ task_id: taskId, status: 'queued', kind: 'url', target_url: record.target_url, profile });
      } else if (record.kind === 'paste' && record.target_url) {
        // a pasted script URL is fetched again; pasted text was deleted with its paste
        const res = await startPaste({ url: record.target_url });
        adopt({ task_id: res.task_id, status: res.status, kind: 'paste', target_url: record.target_url });
      } else {
        return "Can't inspect that. Nothing is left of this scan to run again.";
      }
      return null;
    } catch (err) {
      return rejection(err, 'The scan was refused.');
    }
  };

  /* ---------- derived (one source of truth: the rows) ---------- */

  const ordered = useMemo(() => {
    return Object.values(tasks).sort((a, b) => {
      const ta = a.created_at ? new Date(a.created_at).getTime() : Number.MAX_SAFE_INTEGER;
      const tb = b.created_at ? new Date(b.created_at).getTime() : Number.MAX_SAFE_INTEGER;
      return tb - ta; // newest first; optimistic (no timestamp) float to the top
    });
  }, [tasks]);

  // the totals and intel count scans, not pastes, and only the newest page: older pages are for finding a scan
  const counted = useMemo(() => ordered.filter((t) => t.kind !== 'paste' && newestIds.has(t.task_id)), [ordered, newestIds]);
  const kpis = useMemo(() => computeKpis(counted), [counted]);
  const finding = useMemo(() => computeFinding(counted), [counted]);
  const intel = useMemo(() => computeIntel(counted), [counted]);

  // the lead block: the routed job; with none, prefer a completed probe; else the newest
  const lead: LeadState = useMemo(() => {
    if (routeId) {
      if (expired[routeId]) return { kind: 'expired', record: expired[routeId] };
      if (tasks[routeId]) return { kind: 'task', task: tasks[routeId] };
      if (missing.has(routeId)) return { kind: 'missing', id: routeId };
      if (jobErrors.has(routeId)) return { kind: 'error', id: routeId };
      return { kind: 'fetching', id: routeId };
    }
    const completed = ordered.filter((t) => t.status === 'completed' && t.result);
    if (completed.length > 0) {
      return { kind: 'task', task: completed.reduce((a, b) => ((b.result?.malicious_score ?? 0) > (a.result?.malicious_score ?? 0) ? b : a)) };
    }
    return ordered[0] ? { kind: 'task', task: ordered[0] } : { kind: 'none' };
  }, [routeId, expired, tasks, missing, jobErrors, ordered]);
  const selected = lead.kind === 'task' ? lead.task : null;

  // the Scripts tab's filters, sort, group and scroll, kept per job so returning from a script restores them;
  // another job starts from the defaults
  const [scriptsView, setScriptsView] = useState<{ jobId: string; state: ScriptsViewState } | null>(null);
  const leadId = selected?.task_id ?? null;
  useEffect(() => {
    if (scriptsView && scriptsView.jobId !== leadId) setScriptsView(null);
  }, [leadId, scriptsView]);
  const scriptsState = scriptsView && scriptsView.jobId === leadId ? scriptsView.state : DEFAULT_SCRIPTS_VIEW;
  const onScriptsState = useCallback(
    (update: (prev: ScriptsViewState) => ScriptsViewState) => {
      if (!leadId) return;
      setScriptsView((prev) => ({ jobId: leadId, state: update(prev && prev.jobId === leadId ? prev.state : DEFAULT_SCRIPTS_VIEW) }));
    },
    [leadId],
  );
  const savedScroll = useRef(false);
  savedScroll.current = scriptsState.scrollY != null;

  const view: ScanView = route.name === 'script'
    ? { tab: 'script', sha: route.sha, from: route.from }
    : route.name === 'scan' && route.tab === 'scripts'
      ? { tab: 'scripts' }
      : { tab: 'report' };

  const retry = useCallback(() => load(false), [load]);

  /* ---------- older pages ---------- */

  const showOlder = useCallback(async () => {
    if (shown < ordered.length) {
      setShown((s) => s + STEP);
      return;
    }
    if (older.state === 'done' || older.state === 'loading') return;
    setOlder((o) => ({ ...o, state: 'loading' }));
    try {
      const page = await listTasks(PAGE, older.cursor);
      setTasks((prev) => {
        const next = { ...prev };
        for (const t of page) if (!next[t.task_id]) next[t.task_id] = t;
        return next;
      });
      setOlder({ cursor: page.length ? page[page.length - 1].created_at ?? older.cursor : older.cursor, state: page.length < PAGE ? 'done' : 'idle' });
      if (page.length > 0) setShown((s) => s + STEP);
    } catch {
      setOlder((o) => ({ ...o, state: 'error' }));
    }
  }, [shown, ordered.length, older]);

  /* ---------- selection, scroll and focus ---------- */

  // Choosing a row writes its route. Below xl the probe block sits above the list, so a route
  // change brings it into view when it is off-screen; beside the list (xl) it already is. Switching
  // within one job (Report, Scripts, a script) moves focus to the card's heading instead.
  const selectProbe = useCallback((id: string) => {
    navigate(jobHash(id, tasks[id]?.kind));
  }, [tasks]);

  const lastRoute = useRef<string | null>(null);
  useEffect(() => {
    const key = window.location.hash;
    const prev = lastRoute.current;
    lastRoute.current = key;
    if (prev === null || !routeId) return; // the first render: a reload keeps the page where it opens
    const prevId = /^#\/(?:scan|paste)\/([^/?]+)/.exec(prev)?.[1] ?? null;
    const el = document.getElementById('selected-probe');
    // back on a Scripts tab that remembers where its list was: the tab restores that itself
    const restoring = route.name === 'scan' && route.tab === 'scripts' && prevId === routeId && savedScroll.current;
    if (el && !restoring) {
      const top = el.getBoundingClientRect().top;
      if (top < 0 || top > window.innerHeight * 0.6) {
        const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
      }
    }
    if (prevId === routeId) document.getElementById('selected-probe-heading')?.focus({ preventScroll: true });
  }, [route, routeId]);

  // Terminal keys: "/" jumps to the prompt; j / k walk the probe list (the rows revealed).
  // Ignored while typing in a field or with a modifier held, so the browser's own keys still work.
  const visibleIds = useMemo(() => ordered.slice(0, shown).map((t) => t.task_id), [ordered, shown]);
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selected?.task_id ?? routeId ?? null;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const el = e.target as HTMLElement | null;
      if (el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))) return;
      if (e.key === '/') {
        e.preventDefault();
        document.getElementById('probe-target')?.focus();
      } else if ((e.key === 'j' || e.key === 'k') && visibleIds.length > 0) {
        e.preventDefault();
        const at = visibleIds.indexOf(selectedRef.current ?? '');
        const next = e.key === 'j' ? Math.min(visibleIds.length - 1, at + 1) : Math.max(0, at - 1);
        selectProbe(visibleIds[at === -1 ? 0 : next]);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [visibleIds, selectProbe]);

  /* ---------- layout: rail is in App; canvas gutter 32, one gap of 24 ---------- */

  return (
    <div className="max-w-[1408px] mx-auto px-4 sm:px-8 pt-6 sm:pt-7 pb-12">
      {/* title row: the product is named, then a noun, then the finding */}
      <div className="flex items-start justify-between gap-4 mb-7">
        {/* the lockup: the cactus and the wordmark are the title; the screen's noun sits beside it.
            The wordmark stays real text; the carve filter roughens its outline like a gouge on wood. */}
        <div className="min-w-0 flex items-center gap-3.5 sm:gap-4">
          <Mark size={44} className="text-accent flex-none hidden sm:block" />
          <Mark size={36} className="text-accent flex-none sm:hidden" />
          <div className="min-w-0">
            <svg width="0" height="0" aria-hidden="true" focusable="false" style={{ position: 'absolute' }}>
              <filter id={carveId} x="-5%" y="-10%" width="110%" height="120%">
                <feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" seed="7" result="n" />
                <feDisplacementMap in="SourceGraphic" in2="n" scale="2.2" xChannelSelector="R" yChannelSelector="G" />
              </filter>
            </svg>
            <h1 className="m-0 flex items-baseline gap-x-3 gap-y-0.5 flex-wrap leading-none">
              <span
                className="font-display text-[26px] sm:text-[30px] tracking-[0.05em] text-ink"
                style={{ filter: `url(#${carveId})` }}
              >
                MANDACARU
              </span>
              <span className="text-[17px] sm:text-[18px] font-medium text-muted">Field Station</span>
            </h1>
            {phase === 'ready' ? <FindingLine text={finding} /> : null}
          </div>
        </div>

        {lastUpdated ? (
          <div className="flex items-center gap-2.5 flex-none pt-2">
            <span className="hidden sm:inline font-mono num text-[13px] text-muted whitespace-nowrap">Updated {clockTime(lastUpdated)}</span>
            <button
              type="button"
              onClick={() => load(false)}
              aria-label="Refresh"
              title="Refresh"
              className="w-[32px] h-[32px] flex items-center justify-center rounded-full border border-control bg-transparent text-muted hover:text-ink hover:border-faint transition-colors cursor-pointer"
            >
              <RefreshCw size={15} strokeWidth={1.5} />
            </button>
          </div>
        ) : null}
      </div>

      <ScanForm onSubmit={handleScan} onSubmitSite={handleSiteScan} onSubmitPaste={handlePaste} mode={formMode} onMode={setFormMode} />

      {/* main row: 12 cols, gap 24 — left 8 (the selected probe) + right 4 (the list that
          picks it); sums to the canvas. Intel's aggregates and the totals run full width beneath. */}
      <div className="mt-6 grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <div className="xl:col-span-8 min-w-0">
          <SelectedScan
            lead={lead}
            view={view}
            phase={phase}
            onRetry={retry}
            onRetryJob={retryJob}
            onRescan={handleRescan}
            onExpired={markExpired}
            scriptsState={scriptsState}
            onScriptsState={onScriptsState}
            now={now}
            jobDate={(id) => tasks[id]?.created_at}
          />
        </div>
        <div className="xl:col-span-4 min-w-0">
          <ScanList
            tasks={ordered}
            shown={shown}
            older={older.state}
            onShowOlder={showOlder}
            selectedId={selected?.task_id ?? null}
            onSelect={selectProbe}
            phase={phase}
            onRetry={retry}
            now={now}
          />
        </div>
      </div>

      <div className="mt-6">
        <IntelPanel intel={intel} phase={phase} onRetry={retry} />
      </div>

      {/* running totals across every probe: useful for a team watching many sites over time,
          not for the one-off check, so they close the page instead of opening it */}
      <div className="mt-6">
        <KpiStrip kpis={kpis} phase={phase} onRetry={retry} />
      </div>
    </div>
  );
}
