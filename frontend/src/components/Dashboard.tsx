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
import type { OlderState, ShowFilter } from './ScanList';
import { DEFAULT_SCRIPTS_VIEW } from './ScriptsTab';
import type { ScriptsViewState } from './ScriptsTab';
import { API_BASE, detailOf, expiredFrom, fetchJob, listTasks, startPaste, startScan, startSiteScan, statusOf, taskResults, taskStatus } from '../lib/api';
import type { AlertFilter, ExpiredScan, TaskState } from '../lib/api';
import { alertLevelOf, clockTime, computeFinding, computeIntel, computeKpis } from '../lib/format';
import { jobHash, navigate, routeJobId, useRoute } from '../lib/route';

type Phase = 'loading' | 'ready' | 'error';

/** The newest jobs, fetched on load and on refresh; the KPI strip and intel panel count these. */
const PAGE = 20;
/** Rows the list reveals at first and per "Show older". */
const STEP = 10;

/**
 * What a filter has fetched: its own "older" cursor and state, whether its first page has come back
 * (`first`), and whether a refresh has made that page out of date (`stale`: fetched again on the
 * next switch to the filter).
 */
interface FilterPage {
  cursor: string | null;
  state: OlderState;
  first: 'idle' | 'loading' | 'ready' | 'error';
  stale: boolean;
}
const FRESH_FILTER: FilterPage = { cursor: null, state: 'idle', first: 'idle', stale: false };

function firstPageOf(first: FilterPage['first']): 'loading' | 'ready' | 'error' {
  return first === 'ready' || first === 'error' ? first : 'loading';
}

/** The Recent probes filter lives in the query string (`?show=`), which the hash router leaves alone. */
function readShow(): ShowFilter {
  const v = new URLSearchParams(window.location.search).get('show');
  return v === 'flagged' || v === 'compromised' ? v : 'all';
}

function writeShow(show: ShowFilter): void {
  const url = new URL(window.location.href);
  if (show === 'all') url.searchParams.delete('show');
  else url.searchParams.set('show', show);
  window.history.replaceState(window.history.state, '', `${url.pathname}${url.search}${url.hash}`);
}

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
  const detail = detailOf(err);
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
  // the rows the unfiltered list owns: its loads and older pages, adopted jobs and jobs opened by link.
  // A filter's pages share the task map but not this set, so what they fetch never lands in All out of order.
  const [ownedIds, setOwnedIds] = useState<Set<string>>(() => new Set());
  const [show, setShowState] = useState<ShowFilter>(readShow);
  const showRef = useRef(show);
  showRef.current = show;
  const [filterPages, setFilterPages] = useState<Record<AlertFilter, FilterPage>>({ flagged: FRESH_FILTER, compromised: FRESH_FILTER });
  const firstInFlight = useRef<Set<AlertFilter>>(new Set());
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

  /**
   * A filter's newest page, fetched on its first switch and again after a refresh. The cursor for its
   * older pages restarts from this page. Once a filter has been shown, a refetch is silent (rows stay).
   */
  const fetchFirst = useCallback(async (filter: AlertFilter) => {
    if (firstInFlight.current.has(filter)) return;
    firstInFlight.current.add(filter);
    setFilterPages((prev) => (prev[filter].first === 'ready' ? prev : { ...prev, [filter]: { ...prev[filter], first: 'loading' } }));
    try {
      const page = await listTasks(PAGE, null, filter);
      setTasks((prev) => {
        const next = { ...prev };
        for (const t of page) next[t.task_id] = t;
        return next;
      });
      setFilterPages((prev) => {
        // a refetch keeps the cursor and state older pages already advanced (and an in-flight "Show older");
        // only a first load takes them from the new page
        if (prev[filter].first === 'ready') return { ...prev, [filter]: { ...prev[filter], first: 'ready', stale: false } };
        return {
          ...prev,
          [filter]: { cursor: page.length ? page[page.length - 1].created_at ?? null : null, state: page.length < PAGE ? 'done' : 'idle', first: 'ready', stale: false },
        };
      });
    } catch {
      // a refetch behind rows already shown keeps them; a first page that never came back says so
      setFilterPages((prev) => (prev[filter].first === 'ready' ? prev : { ...prev, [filter]: { ...prev[filter], first: 'error', stale: false } }));
    } finally {
      firstInFlight.current.delete(filter);
    }
  }, []);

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
      setOwnedIds((prev) => {
        const next = new Set(prev);
        for (const t of list) next.add(t.task_id);
        return next;
      });
      if (!initial) {
        // a refresh reloads only the newest unfiltered page: fetch the open filter's first page again,
        // and mark the other filters' as out of date so their next switch fetches theirs
        const active = showRef.current;
        setFilterPages((prev) => ({
          flagged: active !== 'flagged' && prev.flagged.first !== 'idle' ? { ...prev.flagged, stale: true } : prev.flagged,
          compromised: active !== 'compromised' && prev.compromised.first !== 'idle' ? { ...prev.compromised, stale: true } : prev.compromised,
        }));
        if (active !== 'all') fetchFirst(active);
      }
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
  }, [markExpired, fetchFirst]);

  useEffect(() => {
    load(true);
  }, [load]);

  // a filter is switched to: fetch its first page the first time, and again when a refresh left it out of date
  useEffect(() => {
    if (show === 'all') return;
    const f = filterPages[show];
    if (f.first === 'idle' || f.stale) fetchFirst(show);
  }, [show, filterPages, fetchFirst]);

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
      .then((task) => {
        setTasks((prev) => ({ ...prev, [task.task_id]: prev[task.task_id] ?? task }));
        setOwnedIds((prev) => new Set(prev).add(task.task_id));
      })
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
    setOwnedIds((prev) => new Set(prev).add(task.task_id));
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
  const handleSiteScan = async (site: string, checkout: boolean, wordpressMode: 'passive' | 'broad'): Promise<string | null> => {
    try {
      const taskId = await startSiteScan(site, checkout, wordpressMode);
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
        const taskId = await startSiteScan(site, record.checkout, record.wordpress_mode ?? 'passive');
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
        return "Can't inspect that. Nothing is left of this probe to run again.";
      }
      return null;
    } catch (err) {
      return rejection(err, 'The probe was refused.');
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

  // The All list, its count, its "Show older" check and the lead block's fallback read only the rows the
  // unfiltered list owns (plus the routed job), so a filter's older matches don't join All out of order.
  const ownedOrdered = useMemo(
    () => ordered.filter((t) => ownedIds.has(t.task_id) || t.task_id === routeId),
    [ordered, ownedIds, routeId],
  );
  // The filtered lists are the map's rows whose alert level matches, so a polled probe that turns
  // Compromised joins at once. Only the open one is built. Until the filter has paged to the end, it
  // stops at its own cursor: an older match that All's pages brought in would otherwise sit right
  // after the filter's newest page, ahead of the matches between them it hasn't fetched yet.
  const listed = useMemo(() => {
    if (show === 'all') return ownedOrdered;
    // ScanList shows a skeleton or an error note until the filter's first page is ready, so no row is listed
    if (filterPages[show].first !== 'ready') return [];
    const { cursor, state } = filterPages[show];
    const edge = cursor != null && state !== 'done' ? Date.parse(cursor) : null;
    return ordered.filter((t) => {
      const level = alertLevelOf(t);
      if (show === 'flagged' ? level == null : level !== 'compromised') return false;
      return edge == null || !t.created_at || Date.parse(t.created_at) >= edge;
    });
  }, [show, ownedOrdered, ordered, filterPages]);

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
    const completed = ownedOrdered.filter((t) => t.status === 'completed' && t.result);
    if (completed.length > 0) {
      return { kind: 'task', task: completed.reduce((a, b) => ((b.result?.malicious_score ?? 0) > (a.result?.malicious_score ?? 0) ? b : a)) };
    }
    return ownedOrdered[0] ? { kind: 'task', task: ownedOrdered[0] } : { kind: 'none' };
  }, [routeId, expired, tasks, missing, jobErrors, ownedOrdered]);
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

  const olderOf = show === 'all' ? older : filterPages[show];

  const showOlder = useCallback(async () => {
    if (shown < listed.length) {
      setShown((s) => s + STEP);
      return;
    }
    const f = show;
    const cur = olderOf;
    if (cur.state === 'done' || cur.state === 'loading') return;
    const patch = (p: Partial<{ cursor: string | null; state: OlderState }>) => {
      if (f === 'all') setOlder((o) => ({ ...o, ...p }));
      else setFilterPages((prev) => ({ ...prev, [f]: { ...prev[f], ...p } }));
    };
    patch({ state: 'loading' });
    try {
      const page = await listTasks(PAGE, cur.cursor, f === 'all' ? undefined : f);
      setTasks((prev) => {
        const next = { ...prev };
        for (const t of page) if (!next[t.task_id]) next[t.task_id] = t;
        return next;
      });
      if (f === 'all') {
        setOwnedIds((prev) => {
          const next = new Set(prev);
          for (const t of page) next.add(t.task_id);
          return next;
        });
      }
      patch({ cursor: page.length ? page[page.length - 1].created_at ?? cur.cursor : cur.cursor, state: page.length < PAGE ? 'done' : 'idle' });
      if (page.length > 0 && showRef.current === f) setShown((s) => s + STEP);
    } catch {
      patch({ state: 'error' });
    }
  }, [shown, listed.length, show, olderOf]);

  const changeShow = useCallback((next: ShowFilter) => {
    setShowState(next);
    setShown(STEP);
    writeShow(next);
  }, []);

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
  const visibleIds = useMemo(() => listed.slice(0, shown).map((t) => t.task_id), [listed, shown]);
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
            tasks={listed}
            shown={shown}
            older={olderOf.state}
            onShowOlder={showOlder}
            selectedId={selected?.task_id ?? null}
            onSelect={selectProbe}
            phase={phase}
            onRetry={retry}
            show={show}
            onShow={changeShow}
            firstPage={show === 'all' ? 'ready' : firstPageOf(filterPages[show].first)}
            onRetryFirstPage={show === 'all' ? undefined : () => fetchFirst(show)}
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
