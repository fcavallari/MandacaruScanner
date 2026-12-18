import React from 'react';
import type { TaskState } from '../lib/api';
import { defangHost } from '../lib/defang';
import { hostnameOf, profileLabel, profileShort, redirectCount, relativeTime, scoreTone, shortHost, verdictOf } from '../lib/format';
import { siteVerdictTone } from './SiteReport';
import { Bar, EmptyWell, ErrorNote } from './states';

/**
 * Recent probes as two-line rows, beside the selected probe on wide screens and under it
 * on narrow ones (one component, so no width loses a field):
 *   line 1  target host ................................ score
 *   line 2  status · persona · → landing host ........ redirects · age
 * Rules between rows, no zebra; numbers right-aligned in the mono. The selected row is
 * marked by a 1px accent line exactly as tall as the row (the style's move).
 * The list shows its first rows, and "Show older" reveals more, fetching older pages back
 * to the 30 days scans are kept.
 */

/** idle: an older page may exist; done: the 30-day edge was reached. */
export type OlderState = 'idle' | 'loading' | 'done' | 'error';

/** A paste: what was pasted, never a verdict. */
function PasteStatus({ task }: { task: TaskState }) {
  if (task.status === 'queued' || task.status === 'running') {
    return (
      <span className="inline-flex items-center gap-1.5 text-muted">
        <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-accent pulse-dot" />
        Fetching
      </span>
    );
  }
  if (task.status === 'failed') {
    return (
      <span className="inline-flex items-center gap-1.5 text-muted">
        <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-faint" />
        Failed
      </span>
    );
  }
  return <span className="text-muted">Pasted script</span>;
}

function Status({ task }: { task: TaskState }) {
  if (task.kind === 'paste') return <PasteStatus task={task} />;
  switch (task.status) {
    case 'queued':
      return <span className="text-faint">Queued</span>;
    case 'running':
      return (
        <span className="inline-flex items-center gap-1.5 text-muted">
          <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-accent pulse-dot" />
          Probing
        </span>
      );
    case 'failed':
      return (
        <span className="inline-flex items-center gap-1.5 text-muted">
          <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-faint" />
          Failed
        </span>
      );
    default: {
      if (task.kind === 'site') {
        // a site's verdict is its own, never derived from the score (Couldn't check scores 0)
        const sv = task.result?.site?.verdict;
        const t = siteVerdictTone(sv?.verdict, sv?.rules_loaded);
        return (
          <span className={`inline-flex items-center gap-1.5 ${t === 'negative' ? 'text-negative' : t === 'warning' ? 'text-warning' : 'text-muted'}`}>
            <span aria-hidden="true" className={`w-1.5 h-1.5 rounded-full flex-none ${t === 'negative' ? 'bg-negative' : t === 'warning' ? 'bg-warning' : t === 'positive' ? 'bg-positive' : 'bg-faint'}`} />
            {sv?.label ?? 'No report'}
          </span>
        );
      }
      const s = task.result?.malicious_score ?? 0;
      const tone = scoreTone(s);
      return (
        <span className={`inline-flex items-center gap-1.5 ${tone === 'negative' ? 'text-negative' : tone === 'warning' ? 'text-warning' : 'text-muted'}`}>
          <span aria-hidden="true" className={`w-1.5 h-1.5 rounded-full flex-none ${tone === 'negative' ? 'bg-negative' : tone === 'warning' ? 'bg-warning' : 'bg-positive'}`} />
          {verdictOf(s)}
        </span>
      );
    }
  }
}

function Key({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="inline-flex h-[18px] min-w-[18px] px-1 items-center justify-center font-mono text-[12px] leading-none text-faint border border-control rounded-[4px]">
      {children}
    </kbd>
  );
}

/** "→ host": when it must cut, it cuts the start (rtl box, ltr text) and keeps the apex/TLD. */
function Landing({ landing, finalUrl }: { landing: string; finalUrl: string }) {
  return (
    <>
      <span aria-hidden="true" className="font-mono text-[12px] text-muted">→</span>
      <span className="sr-only">landed on </span>
      <span className="font-mono text-[12px] text-muted truncate min-w-0 [direction:rtl] text-left" title={finalUrl}>
        <bdi dir="ltr">{shortHost(landing, 40)}</bdi>
      </span>
    </>
  );
}

/** Which kind of job a row is: a whole-site survey, a single-URL probe or a pasted script. */
function KindTag({ kind }: { kind: TaskState['kind'] }) {
  return (
    <span
      className="font-mono text-[12px] leading-none tracking-[0.06em] px-1.5 py-[3px] rounded-chip flex-none translate-y-[-1px]"
      style={{ background: 'var(--pill-neutral-bg)', color: 'var(--pill-neutral-ink)' }}
    >
      {kind === 'site' ? 'SITE' : kind === 'paste' ? 'PASTE' : 'URL'}
    </span>
  );
}

/** What a row is called: the site, the probed host, or for a paste the script's host (defanged) or "Pasted text". */
function rowName(task: TaskState): string {
  if (task.kind === 'paste') return task.target_url ? defangHost(hostnameOf(task.target_url)) : 'Pasted text';
  return (task.kind === 'site' && task.result?.site?.site) || hostnameOf(task.target_url) || task.target_url;
}

function Row({ task, selected, onSelect, now }: { task: TaskState; selected: boolean; onSelect: (id: string) => void; now: number }) {
  const site = task.kind === 'site';
  // a site survey has a verdict, a paste neither; only a URL probe has a score, persona, landing or hop count
  const probe = task.kind !== 'site' && task.kind !== 'paste';
  const host = rowName(task);
  const done = task.status === 'completed' && task.result;
  const score = done && probe ? task.result!.malicious_score ?? 0 : null;
  const tone = score != null ? scoreTone(score) : 'ink';
  const landing = done && probe ? hostnameOf(task.result!.final_url) : '';
  const redirects = done && probe ? redirectCount(task.result!.hops) : null;

  return (
    <li className="border-b border-rule last:border-b-0">
      <button
        type="button"
        aria-current={selected ? 'true' : undefined}
        onClick={() => onSelect(task.task_id)}
        title={task.kind === 'paste' ? undefined : task.target_url}
        className={`w-full text-left px-5 py-3 cursor-pointer transition-colors border-0 block
          ${selected ? 'bg-active shadow-[inset_1px_0_0_var(--accent)]' : 'bg-transparent hover:bg-raised/60'}`}
      >
        <span className="flex items-baseline justify-between gap-3">
          <span className="flex items-baseline gap-2 min-w-0">
            <KindTag kind={task.kind} />
            {task.client ? (
              <span className="font-mono text-[12px] leading-none text-faint flex-none max-w-[10rem] truncate" title={`Started by API client ${task.client}`}>
                {task.client}
              </span>
            ) : null}
            <span className={`text-[14px] truncate min-w-0 ${selected ? 'text-ink font-medium' : 'text-ink'}`}>{shortHost(host, 40)}</span>
          </span>
          <span className={`font-mono num text-[14px] flex-none ${tone === 'negative' ? 'text-negative' : tone === 'warning' ? 'text-warning' : score != null ? 'text-ink' : 'text-faint'}`}>
            {score != null ? score.toFixed(2) : '—'}
          </span>
        </span>
        <span className="flex items-baseline justify-between gap-3 mt-1 text-[13px]">
          <span className="flex items-baseline gap-1.5 min-w-0 whitespace-nowrap">
            <Status task={task} />
            {site || task.kind === 'paste' ? null : (
              <>
                <span className="text-faint" aria-hidden="true">·</span>
                <span className="text-faint" title={profileLabel(task.profile)}>{profileShort(task.profile)}</span>
              </>
            )}
            {landing ? (
              <span className="hidden sm:contents">
                <span className="text-faint" aria-hidden="true">·</span>
                <Landing landing={landing} finalUrl={task.result?.final_url ?? ''} />
              </span>
            ) : null}
          </span>
          <span className="font-mono num text-[12px] text-faint whitespace-nowrap flex-none">
            {redirects != null ? `${redirects} hop${redirects === 1 ? '' : 's'} · ` : null}
            {relativeTime(task.created_at, now)}
          </span>
        </span>
        {landing ? (
          <span className="flex items-baseline gap-1.5 mt-1 sm:hidden">
            <Landing landing={landing} finalUrl={task.result?.final_url ?? ''} />
          </span>
        ) : null}
      </button>
    </li>
  );
}

/** Which Recent probes are listed: all of them, or only the compromised and suspicious ones, or only the compromised. */
export type ShowFilter = 'all' | 'flagged' | 'compromised';

const SHOW_OPTIONS: Array<{ value: ShowFilter; label: string; title?: string }> = [
  { value: 'all', label: 'All' },
  { value: 'flagged', label: 'Flagged', title: 'Compromised or suspicious' },
  { value: 'compromised', label: 'Compromised' },
];

function ShowControl({ show, onShow }: { show: ShowFilter; onShow: (show: ShowFilter) => void }) {
  return (
    <div role="group" aria-label="Show probes" className="mt-3 inline-flex border border-control rounded-[4px] overflow-hidden">
      {SHOW_OPTIONS.map((o) => {
        const on = o.value === show;
        return (
          <button
            key={o.value}
            type="button"
            aria-pressed={on}
            title={o.title}
            onClick={() => onShow(o.value)}
            className={`min-h-[32px] px-3 text-[13px] border-0 cursor-pointer transition-colors
              ${on ? 'bg-active text-ink font-medium shadow-[inset_0_-1px_0_var(--accent)]' : 'bg-transparent text-muted hover:text-ink'}`}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

function Skeleton() {
  return (
    <div className="px-5 py-3 space-y-4">
      {[0, 1, 2, 3, 4].map((i) => (
        <div key={i} className="space-y-1.5">
          <div className="flex justify-between">
            <Bar h={13} w="45%" />
            <Bar h={13} w="32px" />
          </div>
          <Bar h={12} w="70%" />
        </div>
      ))}
    </div>
  );
}

function ShowOlder({ older, more, onShowOlder, show }: { older: OlderState; more: boolean; onShowOlder: () => void; show: ShowFilter }) {
  if (!more) {
    return (
      <p className="m-0 px-5 py-3 border-t border-rule text-[12px] text-faint">
        {show === 'all' ? 'Probes are kept for 30 days' : `No older ${show} probes. Probes are kept for 30 days`}
      </p>
    );
  }
  return (
    <div className="px-5 py-2.5 border-t border-rule flex items-center gap-3">
      <button
        type="button"
        onClick={onShowOlder}
        disabled={older === 'loading'}
        aria-busy={older === 'loading'}
        className="text-[13px] font-medium text-accent-ink bg-transparent border-0 p-0 cursor-pointer disabled:cursor-wait disabled:text-muted"
      >
        {older === 'loading' ? 'Loading older…' : 'Show older'}
      </button>
      {older === 'error' ? <span className="text-[12px] text-muted">Couldn't load older probes. No signal.</span> : null}
    </div>
  );
}

export default function ScanList({
  tasks,
  shown,
  older,
  onShowOlder,
  selectedId,
  onSelect,
  phase,
  onRetry,
  show = 'all',
  onShow,
  firstPage = 'ready',
  onRetryFirstPage,
  now = Date.now(),
}: {
  tasks: TaskState[]; // newest first; with a filter on, only the rows it matches
  shown: number; // rows revealed
  older: OlderState;
  onShowOlder: () => void;
  selectedId: string | null;
  onSelect: (id: string) => void;
  phase: 'loading' | 'ready' | 'error';
  onRetry?: () => void;
  show?: ShowFilter;
  onShow?: (show: ShowFilter) => void;
  /** A filter's first page: 'loading' until it has returned once, 'error' when it failed. Always 'ready' for All. */
  firstPage?: 'loading' | 'ready' | 'error';
  onRetryFirstPage?: () => void;
  now?: number;
}) {
  const visible = tasks.slice(0, shown);
  const more = shown < tasks.length || older !== 'done';
  const filtered = show !== 'all';

  return (
    <section aria-label="Recent probes" className="bg-surface border border-line rounded-card overflow-hidden h-full flex flex-col">
      <div className="px-5 pt-5 pb-3 border-b border-rule">
        <div className="flex items-baseline justify-between">
          <h2 className="text-[18px] font-semibold text-ink m-0">
            Recent probes{phase === 'ready' ? <span className="font-mono num text-[14px] font-normal text-faint"> · {tasks.length}</span> : null}
          </h2>
          {phase === 'ready' && tasks.length > 0 ? (
            <span className="flex items-center gap-3 text-[12px] text-faint">
              {tasks.length > visible.length ? <span>showing {visible.length} of {tasks.length}</span> : null}
              {/* keyboard hint; phones have no keyboard */}
              <span className="hidden md:flex items-center gap-1" title="Move through the list with j and k">
                <Key>j</Key>
                <Key>k</Key>
                <span className="ml-0.5">to move</span>
              </span>
            </span>
          ) : null}
        </div>
        {phase === 'ready' && onShow ? <ShowControl show={show} onShow={onShow} /> : null}
      </div>

      {phase === 'loading' ? (
        <Skeleton />
      ) : phase === 'error' ? (
        <div className="px-5 py-4">
          <ErrorNote message="Couldn't load recent probes. No signal." onRetry={onRetry} />
        </div>
      ) : filtered && firstPage === 'error' ? (
        <div className="px-5 py-4">
          <ErrorNote message={`Couldn't load ${show} probes. No signal.`} onRetry={onRetryFirstPage} />
        </div>
      ) : filtered && firstPage === 'loading' ? (
        <Skeleton />
      ) : tasks.length === 0 && filtered && older === 'done' ? (
        <EmptyWell
          title={`No ${show} probes in the last 30 days.`}
          sub={show === 'flagged' ? 'Nothing came back compromised or suspicious.' : 'Nothing came back compromised.'}
          className="m-5 min-h-[120px] flex-1"
        />
      ) : tasks.length === 0 && !filtered ? (
        <EmptyWell title="Nothing collected yet." sub="Looks empty. It rarely is. Submit a site above to look closer." className="m-5 min-h-[120px] flex-1" />
      ) : (
        <>
          <ul className="m-0 p-0 list-none">
            {visible.map((t) => (
              <Row key={t.task_id} task={t} selected={t.task_id === selectedId} onSelect={onSelect} now={now} />
            ))}
          </ul>
          <ShowOlder older={older} more={more} onShowOlder={onShowOlder} show={show} />
        </>
      )}
    </section>
  );
}
