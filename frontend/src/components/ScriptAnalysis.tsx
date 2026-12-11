import React, { useEffect, useRef, useState } from 'react';
import type {
  AnalysisState,
  EmulateReferrer,
  ExpiredScan,
  JsEmulationEvent,
  JsFinding,
  JsReport,
  ScriptAnalysisData,
  ScriptDetail,
  ScriptEmulation,
  ScriptOccurrence,
} from '../lib/api';
import { emulateScript, expiredFrom, rawScriptUrl, retryAnalysis, scriptDetail, statusOf } from '../lib/api';
import { defang, defangText } from '../lib/defang';
import { profileLabel, relativeTime } from '../lib/format';
import { KindTag, Severity, bytes, occurrenceWhere, plural } from './ScriptsTab';
import { Bar, ErrorNote } from './states';

/**
 * One kept script's analysis page, in its scan's context (or a paste's, with none). JSDecoder
 * informs and the analyst decides: its overall risk and score are never shown (they are not in the
 * payload either), its severities are plain words, and nothing here touches the scan's verdict.
 * Every field JSDecoder returns, the script's own text and every URL are attacker text: they are
 * rendered as React text nodes only, hosts and URLs defanged, code verbatim in a framed block.
 */

const POLL_MS = 3000;
/** The code block shows this much at first; "Show the rest" shows all of it. */
const FIRST_CHARS = 200 * 1024;
const MAX_LIST = 100;

const WAITING: AnalysisState[] = ['pending', 'running'];

function isFinal(a: ScriptAnalysisData | ScriptEmulation | null | undefined): boolean {
  return !!a && !WAITING.includes(a.state);
}

/* ---------- small pieces ---------- */

function Section({ title, meta, children }: { title: string; meta?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="text-[15px] font-semibold text-ink m-0 mb-2.5">
        {title}
        {meta != null ? <span className="font-normal text-muted"> · {meta}</span> : null}
      </p>
      {children}
    </div>
  );
}

/** Verbatim code: a framed, bounded-height block that scrolls both ways and never wraps. */
function CodeBlock({ code, label }: { code: string; label: string }) {
  const [all, setAll] = useState(false);
  const long = code.length > FIRST_CHARS;
  const shown = all || !long ? code : code.slice(0, FIRST_CHARS);
  return (
    <div>
      <pre
        aria-label={label}
        tabIndex={0}
        className="m-0 bg-ground border border-line rounded-chip px-3 py-2 font-mono text-[12px] leading-[1.6] text-muted whitespace-pre overflow-auto max-h-[480px]"
      >
        {shown}
      </pre>
      {long ? (
        <p className="m-0 mt-1.5 text-[12px] text-faint flex items-center gap-3">
          <span>
            {all ? 'Showing all' : 'Showing the first'} <span className="font-mono num">{bytes(all ? code.length : FIRST_CHARS)}</span> of{' '}
            <span className="font-mono num">{bytes(code.length)}</span>
          </span>
          {all ? null : (
            <button type="button" onClick={() => setAll(true)} className="text-[13px] font-medium text-accent-ink bg-transparent border-0 p-0 cursor-pointer">
              Show the rest
            </button>
          )}
        </p>
      ) : null}
    </div>
  );
}

function Waiting({ children }: { children: React.ReactNode }) {
  return (
    <p role="status" className="flex items-center gap-2 text-[14px] text-muted m-0">
      <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-accent pulse-dot" />
      {children}
    </p>
  );
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

/* ---------- the state message ---------- */

/** Plain words for every analysis state. A failed run is never "could not read"; a cut script says so. */
function StateMessage({
  state,
  error,
  cut,
  size,
  noBuild,
  onRetry,
  retrying,
}: {
  state: AnalysisState | null;
  error: string | null;
  cut: number | null;
  size: number;
  noBuild: boolean;
  onRetry: () => void;
  retrying: boolean;
}) {
  if (state == null) {
    return noBuild ? (
      <p className="text-[14px] text-ink m-0">JSDecoder isn't installed on this server, so this script wasn't analysed.</p>
    ) : (
      <Waiting>Waiting for the analysis worker…</Waiting>
    );
  }
  switch (state) {
    case 'pending':
      return <Waiting>Waiting for the analysis worker…</Waiting>;
    case 'running':
      return <Waiting>Reading…</Waiting>;
    case 'read':
      return null;
    case 'nothing_recognised':
      return (
        <p className="text-[14px] text-ink m-0">
          JSDecoder found nothing it recognises in this script: no findings and no recovered hosts. That does not mean the script is safe.
        </p>
      );
    case 'partly_read':
      return <p className="text-[14px] text-warning m-0">JSDecoder read only part of this script. What it found is below; the rest was not checked.</p>;
    case 'could_not_read':
      return cut ? (
        <p className="text-[14px] text-warning m-0">
          JSDecoder could not read this script, most likely because the scanner kept only its first <span className="font-mono num">{bytes(size)}</span> and
          the cut ends in the middle of the code. Its kept text is below.
        </p>
      ) : (
        <p className="text-[14px] text-warning m-0">JSDecoder could not read this script, so there are no findings to show. Its text is below, as it was kept.</p>
      );
    case 'too_large':
      return <p className="text-[14px] text-warning m-0">This script is over JSDecoder's 2 MiB limit, so it wasn't analysed. Its text is below, as it was kept.</p>;
    case 'failed':
      return (
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <p className="text-[14px] text-warning m-0 break-words min-w-0">
            The analysis run failed{error ? <>: <span className="font-mono text-[13px]">{error}</span></> : '.'}
          </p>
          <button
            type="button"
            onClick={onRetry}
            disabled={retrying}
            className="text-[13px] font-medium text-accent-ink bg-transparent border-0 p-0 cursor-pointer disabled:text-muted disabled:cursor-wait"
          >
            {retrying ? 'Retrying…' : 'Run it again'}
          </button>
        </div>
      );
    default:
      return <p className="text-[14px] text-muted m-0">{String(state)}</p>;
  }
}

/* ---------- JSDecoder findings and recovered hosts ---------- */

function FindingView({ f }: { f: JsFinding }) {
  const occurrences = Array.isArray(f.evidence?.occurrences) ? f.evidence!.occurrences! : [];
  const loc = f.location && typeof f.location.line === 'number' ? f.location : null;
  return (
    <li className="py-3 first:pt-0 last:pb-0 border-b border-rule last:border-b-0 flex flex-col gap-1.5">
      <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
        <Severity value={typeof f.severity === 'string' ? f.severity : null} />
        <span className="text-[14px] text-ink break-words min-w-0">{typeof f.title === 'string' && f.title ? f.title : f.id}</span>
        <span className="font-mono text-[12px] text-faint">{f.id}</span>
      </div>
      {typeof f.description === 'string' && f.description ? <p className="text-[13px] text-muted m-0 break-words">{f.description}</p> : null}
      {loc ? (
        <p className="font-mono num text-[12px] text-faint m-0">
          line {loc.line}
          {typeof loc.column === 'number' ? `:${loc.column}` : ''}
        </p>
      ) : null}
      {occurrences.length === 0 && typeof f.evidence?.snippet === 'string' && f.evidence.snippet ? (
        <pre className="m-0 bg-ground border border-line rounded-chip px-3 py-2 font-mono text-[12px] leading-[1.6] text-muted whitespace-pre overflow-auto max-h-[140px]">
          {f.evidence.snippet}
        </pre>
      ) : null}
      {occurrences.length > 0 ? (
        <details>
          <summary className="text-[13px] text-muted hover:text-ink cursor-pointer select-none w-fit">{plural(occurrences.length, 'place')}</summary>
          <ul className="m-0 mt-2 p-0 list-none space-y-2">
            {occurrences.slice(0, 50).map((o, i) => (
              <li key={i} className="flex flex-col gap-1">
                <p className="font-mono num text-[12px] text-faint m-0">
                  {typeof o.line === 'number' ? `line ${o.line}${typeof o.column === 'number' ? `:${o.column}` : ''}` : 'position unknown'}
                  {typeof o.layer === 'number' ? ` · in decoded layer ${o.layer}` : ''}
                </p>
                {typeof o.detail === 'string' && o.detail ? <p className="text-[12px] text-muted m-0 break-all">{defangText(o.detail)}</p> : null}
                {typeof o.snippet === 'string' && o.snippet ? (
                  <pre className="m-0 bg-ground border border-line rounded-chip px-3 py-1.5 font-mono text-[12px] leading-[1.6] text-muted whitespace-pre overflow-auto max-h-[120px]">
                    {o.snippet}
                  </pre>
                ) : null}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </li>
  );
}

function Findings({ report }: { report: JsReport }) {
  const findings = Array.isArray(report.findings) ? report.findings.filter((f): f is JsFinding => !!f && typeof f.id === 'string') : [];
  return (
    <Section title="JSDecoder findings" meta={findings.length === 0 ? 'none' : String(findings.length)}>
      {findings.length > 0 ? (
        <ul className="m-0 p-0 list-none">
          {findings.map((f, i) => (
            <FindingView key={`${f.id}:${i}`} f={f} />
          ))}
        </ul>
      ) : (
        <p className="text-[13px] text-muted m-0">No findings.</p>
      )}
    </Section>
  );
}

function DefangedList({ items }: { items: string[] }) {
  return (
    <ul className="m-0 p-0 list-none space-y-0.5">
      {items.slice(0, MAX_LIST).map((h, i) => (
        <li key={i} className="font-mono text-[12px] text-ink break-all">
          {defang(h)}
        </li>
      ))}
      {items.length > MAX_LIST ? <li className="text-[12px] text-faint">and {items.length - MAX_LIST} more</li> : null}
    </ul>
  );
}

/** Hosts and URLs JSDecoder recovered from the code and its decoded layers, defanged. */
function Hosts({ report }: { report: JsReport }) {
  const ind = report.indicators ?? {};
  const hosts = [...new Set([...strings(ind.domains), ...strings(ind.ipAddresses)])];
  const urls = [...new Set([...strings(ind.urls), ...strings(ind.websocketUrls)])];
  return (
    <Section title="Recovered hosts" meta={hosts.length === 0 && urls.length === 0 ? 'none' : String(hosts.length)}>
      <div className="flex flex-col gap-3">
        {hosts.length > 0 ? <DefangedList items={hosts} /> : <p className="text-[13px] text-muted m-0">No hosts.</p>}
        {urls.length > 0 ? (
          <div>
            <p className="text-[12px] text-faint m-0 mb-1">URLs</p>
            <DefangedList items={urls} />
          </div>
        ) : null}
      </div>
    </Section>
  );
}

function Layers({ report }: { report: JsReport }) {
  const layers = Array.isArray(report.deobfuscated?.layers) ? report.deobfuscated!.layers! : [];
  if (layers.length === 0) return null;
  return (
    <Section title="Decoded layers" meta={String(layers.length)}>
      <div className="border border-line rounded-card overflow-hidden">
        {layers.map((l, i) => (
          <details key={i} open={i === layers.length - 1} className="border-b border-rule last:border-b-0">
            <summary className="px-4 py-2 cursor-pointer select-none text-[13px] text-muted hover:bg-raised/60 transition-colors">
              <span className="text-ink">Layer {typeof l.depth === 'number' ? l.depth : i + 1}</span>
              {typeof l.via === 'string' && l.via ? (
                <>
                  {' · via '}
                  <span className="font-mono text-[12px]">{l.via}</span>
                </>
              ) : null}
              {typeof l.line === 'number' ? <span className="font-mono num text-[12px] text-faint"> · line {l.line}</span> : null}
            </summary>
            <div className="px-4 pb-3 pt-1">
              <CodeBlock code={typeof l.code === 'string' ? l.code : ''} label={`Decoded layer ${i + 1}`} />
            </div>
          </details>
        ))}
      </div>
    </Section>
  );
}

/* ---------- scanner findings on this script ---------- */

function markWords(mark: string): React.ReactNode {
  if (mark.startsWith('yara:')) {
    return (
      <>
        YARA rule <span className="font-mono text-[12px] text-ink break-all">{mark.slice(5)}</span> matched it
      </>
    );
  }
  if (mark.startsWith('obfuscator:')) {
    return (
      <>
        Obfuscator marker <span className="font-mono text-[12px] text-ink">{mark.slice(11)}</span>
      </>
    );
  }
  switch (mark) {
    case 'runtime_code':
      return 'Runtime code with obfuscator markers that no rule matched';
    case 'injection':
      return 'Injected into the page by code with obfuscator markers';
    case 'flagged_script':
      return 'A CDN refused it as malware';
    default:
      return <span className="font-mono text-[12px]">{mark}</span>;
  }
}

function ScannerFindings({ marks }: { marks: string[] }) {
  return (
    <Section title="Scanner findings on this script">
      {marks.length > 0 ? (
        <ul className="m-0 p-0 list-none space-y-1">
          {marks.map((m) => (
            <li key={m} className="flex items-baseline gap-2 text-[14px] text-ink">
              <span aria-hidden="true" className="w-1 h-1 flex-none translate-y-[-2px] bg-faint" />
              <span className="min-w-0 break-words">{markWords(m)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-[13px] text-muted m-0">No scanner finding points at this script.</p>
      )}
    </Section>
  );
}

/* ---------- context ---------- */

const KIND_WORDS: Record<string, string> = { url: 'URL probe', site: 'Site survey', paste: 'Paste' };

function Occurrence({ o }: { o: ScriptOccurrence }) {
  return (
    <li className="flex flex-col gap-0.5">
      <span className="flex items-baseline gap-2 min-w-0">
        <KindTag kind={o.kind} />
        <span className="font-mono text-[12px] text-ink break-all min-w-0">{occurrenceWhere(o)}</span>
      </span>
      <span className="text-[12px] text-faint break-all">
        {o.kind !== 'inline' && o.kind !== 'document' && o.page_url ? (
          <>
            on <span className="font-mono">{o.page_url}</span>
            {' · '}
          </>
        ) : null}
        {profileLabel(o.profile)}
        {o.phase === 'click' ? ' · after the click probe' : ''}
        {o.final_url && o.page_url && o.final_url !== o.page_url ? (
          <>
            {' · landed on '}
            <span className="font-mono">{o.final_url}</span>
          </>
        ) : null}
      </span>
    </li>
  );
}

function Context({ detail, paste }: { detail: ScriptDetail; paste: boolean }) {
  const occ = detail.occurrences ?? [];
  const pasteUrl = paste ? occ.find((o) => o.url)?.url ?? detail.job.target_url : null;
  return (
    <div className="flex flex-col gap-2">
      {paste ? (
        <p className="text-[14px] text-ink m-0 break-all">
          {pasteUrl ? (
            <>
              Fetched from <span className="font-mono text-[13px]">{defang(pasteUrl)}</span>
            </>
          ) : (
            'Pasted text'
          )}
        </p>
      ) : (
        <>
          <p className="text-[14px] text-muted m-0">
            <span className="text-ink">{detail.job.site || detail.job.target_url}</span>
            {' · '}
            {KIND_WORDS[detail.job.kind] ?? detail.job.kind} <span className="font-mono text-[13px]">{detail.job.task_id.slice(0, 8)}</span>
            {detail.job.created_at ? <span className="font-mono num text-[13px] text-faint"> · {relativeTime(detail.job.created_at)}</span> : null}
          </p>
          <ul className="m-0 p-0 list-none space-y-1.5">
            {occ.slice(0, 10).map((o, i) => (
              <Occurrence key={i} o={o} />
            ))}
            {occ.length > 10 ? <li className="text-[12px] text-faint">and {occ.length - 10} more places</li> : null}
          </ul>
        </>
      )}
      <p className="font-mono text-[12px] text-faint m-0 break-all">
        <span className="num">{bytes(detail.size)}</span> · sha256 {detail.sha256}
        {detail.build ? ` · JSDecoder ${detail.build.slice(0, 12)}` : ''}
      </p>
      {detail.cut_from ? (
        <p className="text-[13px] text-warning m-0">
          Only the first <span className="font-mono num">{bytes(detail.size)}</span> of <span className="font-mono num">{bytes(detail.cut_from)}</span> were
          kept, so this analysis covers only that part.
        </p>
      ) : null}
    </div>
  );
}

/* ---------- emulation ---------- */

const REFERRER_WORDS: Record<EmulateReferrer, string> = {
  none: 'No referrer',
  search: 'From a Google search',
  page: 'From the scanned page',
};

function referrerWords(referrer: string): React.ReactNode {
  if (referrer === 'none') return 'no referrer';
  if (referrer === 'https://www.google.com/') return 'from a Google search';
  return (
    <>
      from <span className="font-mono text-[12px] break-all">{referrer}</span>
    </>
  );
}

const STOPPED: Record<string, string> = {
  completed: 'The run reached its end.',
  timeout: 'The run ran out of time; later behaviour was not seen.',
  memory: 'The run ran out of memory; later behaviour was not seen.',
  limit: 'The run stopped with callbacks still waiting; later behaviour was not seen.',
  error: 'The script stopped with an error in the sandbox; later behaviour was not seen.',
  killed: 'The run was stopped from outside; later behaviour was not seen.',
};

function EventView({ e }: { e: JsEmulationEvent }) {
  const code = typeof e.code === 'string' && e.code ? e.code : typeof e.html === 'string' && e.html ? e.html : null;
  return (
    <li className="flex flex-col gap-1">
      <p className="m-0 text-[12px] text-muted break-all">
        <span className="font-mono text-ink">{typeof e.kind === 'string' ? e.kind : 'event'}</span>
        {typeof e.method === 'string' && e.method ? <span className="font-mono"> {e.method}</span> : null}
        {typeof e.url === 'string' && e.url ? <span className="font-mono"> {defang(e.url)}</span> : null}
        {strings(e.sensitive).length ? <span> · carries {strings(e.sensitive).join(', ')}</span> : null}
      </p>
      {typeof e.body === 'string' && e.body ? (
        <pre className="m-0 bg-ground border border-line rounded-chip px-3 py-1.5 font-mono text-[12px] leading-[1.6] text-muted whitespace-pre overflow-auto max-h-[120px]">
          {defangText(e.body)}
        </pre>
      ) : null}
      {code ? (
        <pre className="m-0 bg-ground border border-line rounded-chip px-3 py-1.5 font-mono text-[12px] leading-[1.6] text-muted whitespace-pre overflow-auto max-h-[200px]">
          {code}
        </pre>
      ) : null}
    </li>
  );
}

function EmulationView({ em }: { em: ScriptEmulation }) {
  const r = em.report;
  const emu = r?.emulation;
  const events = Array.isArray(emu?.events) ? emu!.events! : [];
  const findings = Array.isArray(r?.findings) ? r!.findings!.filter((f): f is JsFinding => !!f && typeof f.id === 'string') : [];
  return (
    <li className="px-4 py-3 border-b border-rule last:border-b-0 flex flex-col gap-2">
      <p className="m-0 text-[13px] text-muted">
        <span className="text-ink">Emulated run</span> · {referrerWords(em.referrer)}
        {em.updated_at ? <span className="font-mono num text-[12px] text-faint"> · {relativeTime(em.updated_at)}</span> : null}
      </p>
      {em.state === 'pending' ? <Waiting>Waiting for the analysis worker…</Waiting> : null}
      {em.state === 'running' ? <Waiting>Running in the sandbox…</Waiting> : null}
      {em.state === 'failed' ? (
        <p className="text-[13px] text-warning m-0 break-words">The emulated run failed{em.error ? `: ${em.error}` : '.'} Emulate again to retry.</p>
      ) : null}
      {em.state === 'too_large' ? <p className="text-[13px] text-warning m-0">The script is over JSDecoder's 2 MiB limit, so it wasn't run.</p> : null}
      {isFinal(em) && r ? (
        <>
          {emu?.stopped ? <p className="text-[13px] text-muted m-0">{STOPPED[emu.stopped] ?? emu.stopped}</p> : null}
          {emu?.truncated ? <p className="text-[13px] text-muted m-0">The sandbox recorded more actions than it keeps; the list is cut short.</p> : null}
          <div>
            <p className="text-[12px] text-faint m-0 mb-1">What it tried to do · {events.length === 0 ? 'nothing recorded' : plural(events.length, 'action')}</p>
            {events.length > 0 ? (
              <ul className="m-0 p-0 list-none space-y-2">
                {events.slice(0, 100).map((e, i) => (
                  <EventView key={i} e={e} />
                ))}
                {events.length > 100 ? <li className="text-[12px] text-faint">and {events.length - 100} more</li> : null}
              </ul>
            ) : null}
          </div>
          {findings.length > 0 ? (
            <div>
              <p className="text-[12px] text-faint m-0 mb-1">JSDecoder findings with what the run showed</p>
              <ul className="m-0 p-0 list-none space-y-0.5">
                {findings.map((f, i) => (
                  <li key={i} className="flex flex-wrap items-baseline gap-x-2.5 text-[13px]">
                    <Severity value={typeof f.severity === 'string' ? f.severity : null} />
                    <span className="text-ink break-words">{typeof f.title === 'string' && f.title ? f.title : f.id}</span>
                    <span className="font-mono text-[12px] text-faint">{f.id}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </>
      ) : null}
    </li>
  );
}

function EmulateControl({
  choices,
  referrer,
  onReferrer,
  onEmulate,
  busy,
}: {
  choices: EmulateReferrer[];
  referrer: EmulateReferrer;
  onReferrer: (r: EmulateReferrer) => void;
  onEmulate: () => void;
  busy: boolean;
}) {
  return (
    <span className="flex items-center gap-2">
      <label className="relative inline-flex items-center h-[32px] rounded-full border border-control">
        <span className="sr-only">Referrer for the emulated run</span>
        <select
          value={referrer}
          onChange={(e) => onReferrer(e.target.value as EmulateReferrer)}
          className="h-full bg-transparent appearance-none pl-3 pr-8 text-[13px] text-ink cursor-pointer outline-none"
        >
          {choices.map((c) => (
            <option key={c} value={c} className="bg-surface text-ink">
              {REFERRER_WORDS[c]}
            </option>
          ))}
        </select>
        <svg aria-hidden="true" viewBox="0 0 10 6" className="absolute right-3 w-[10px] h-[6px] text-faint pointer-events-none">
          <path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </label>
      <button
        type="button"
        onClick={onEmulate}
        disabled={busy}
        aria-busy={busy}
        className={`h-[32px] px-4 rounded-full text-[13px] font-semibold bg-button text-ink hover:bg-button/85 disabled:bg-button/60 ${busy ? 'cursor-wait' : 'cursor-pointer'}`}
      >
        {busy ? 'Emulating…' : 'Emulate'}
      </button>
    </span>
  );
}

/* ---------- the page ---------- */

export default function ScriptAnalysis({
  sha,
  jobId,
  paste = false,
  back,
  onExpired,
}: {
  sha: string;
  jobId: string;
  paste?: boolean; // a paste's page: no scan context, no scanner findings, no "scanned page" referrer
  back?: { href: string; label: string } | null;
  onExpired: (record: ExpiredScan) => void;
}) {
  const [detail, setDetail] = useState<ScriptDetail | null>(null);
  const [problem, setProblem] = useState<'missing' | 'error' | null>(null);
  const [tick, setTick] = useState(0);
  const [retrying, setRetrying] = useState(false);
  const [referrer, setReferrer] = useState<EmulateReferrer | null>(null);
  const [emulating, setEmulating] = useState(false);
  const [emulateError, setEmulateError] = useState<string | null>(null);
  // an emulation asked for here, by the referrer string the API answered with, until its row is final
  const awaited = useRef<string | null>(null);
  // the last finished analysis: it stays on screen while a newer build's (or a retried) analysis runs
  const lastFinal = useRef<ScriptAnalysisData | null>(null);
  const onExpiredRef = useRef(onExpired);
  onExpiredRef.current = onExpired;

  useEffect(() => {
    lastFinal.current = null;
    awaited.current = null;
    setDetail(null);
    setProblem(null);
  }, [sha, jobId]);

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const run = async () => {
      try {
        const d = await scriptDetail(sha, jobId);
        if (!alive) return;
        if (isFinal(d.analysis)) lastFinal.current = d.analysis;
        setDetail(d);
        setProblem(null);
        const analysisWaiting = (d.analysis == null && d.build != null) || !isFinal(d.analysis) || !!d.analysis?.stale;
        const awaitedRow = awaited.current ? d.emulations.find((e) => e.referrer === awaited.current) : undefined;
        if (awaited.current && awaitedRow && isFinal(awaitedRow)) awaited.current = null;
        const emulationWaiting = !!awaited.current || d.emulations.some((e) => !isFinal(e));
        if ((analysisWaiting && d.build != null) || emulationWaiting) timer = setTimeout(run, POLL_MS);
      } catch (err) {
        if (!alive) return;
        const record = expiredFrom(err);
        if (record) onExpiredRef.current(record);
        else setProblem(statusOf(err) === 404 ? 'missing' : 'error');
      }
    };
    run();
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
    };
  }, [sha, jobId, tick]);

  if (problem === 'missing') {
    return (
      <div className="flex flex-col gap-4">
        {back ? <BackLink back={back} /> : null}
        <p className="text-[14px] text-muted m-0">This scan didn't keep that script, so it has no analysis page.</p>
      </div>
    );
  }
  if (problem === 'error' && !detail) {
    return (
      <div className="flex flex-col gap-4">
        {back ? <BackLink back={back} /> : null}
        <ErrorNote message="Couldn't load the script's analysis. No signal." onRetry={() => setTick((t) => t + 1)} />
      </div>
    );
  }
  if (!detail) {
    return (
      <div className="flex flex-col gap-4" aria-busy="true">
        {back ? <BackLink back={back} /> : null}
        <Bar h={14} w="60%" />
        <Bar h={12} w="40%" />
        <Bar h={160} w="100%" />
      </div>
    );
  }

  const current = detail.analysis;
  // What the page reads from: the current analysis when it is finished; while a newer build's (or a
  // retried) analysis runs, the last finished report stays on screen and is swapped when the new one lands.
  const held = !isFinal(current) && lastFinal.current?.report ? lastFinal.current : null;
  const shown = isFinal(current) ? current : held;
  const waiting = shown != null && (shown.stale || !isFinal(current)) && detail.build != null;
  const report = shown?.report ?? null;
  const state: AnalysisState | null = shown?.state ?? current?.state ?? null;

  const pageReferrer = !paste && detail.occurrences.some((o) => !!o.page_url && /^https?:\/\//i.test(o.page_url));
  const choices: EmulateReferrer[] = pageReferrer ? ['none', 'search', 'page'] : ['none', 'search'];
  // a search visitor's scan defaults to the search referrer; anything else to none
  const defaultReferrer: EmulateReferrer = detail.occurrences.some((o) => o.profile === 'search-clicker') ? 'search' : 'none';
  const chosen = referrer ?? defaultReferrer;

  const emulate = async () => {
    setEmulating(true);
    setEmulateError(null);
    try {
      const res = await emulateScript(sha, chosen, paste ? undefined : jobId);
      awaited.current = res.referrer;
      setTick((t) => t + 1);
    } catch (err) {
      const d = err && typeof err === 'object' && 'response' in err ? (err as { response?: { data?: { detail?: unknown } } }).response?.data?.detail : null;
      setEmulateError(typeof d === 'string' ? d : 'No signal from the field station.');
    } finally {
      setEmulating(false);
    }
  };

  const retry = async () => {
    setRetrying(true);
    try {
      await retryAnalysis(sha);
    } catch {
      /* the next poll shows where it stands */
    } finally {
      setRetrying(false);
      setTick((t) => t + 1);
    }
  };

  const code =
    state === 'could_not_read' || state === 'too_large'
      ? detail.source != null
        ? { text: detail.source, label: 'Script text, as kept' }
        : null
      : typeof report?.deobfuscated?.code === 'string'
        ? { text: report.deobfuscated.code, label: report.deobfuscated.changed === false ? 'Code (JSDecoder changed nothing)' : 'Decoded code' }
        : null;
  const reasons = strings(report?.verdict?.reasons);
  const readSomething = state === 'read' || state === 'partly_read' || state === 'nothing_recognised';

  return (
    <div className="flex flex-col gap-6 min-w-0">
      {/* the header: the way back, then the actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        {back ? <BackLink back={back} /> : <span />}
        <span className="flex flex-wrap items-center gap-3">
          <a
            href={rawScriptUrl(sha)}
            download={`script-${sha.slice(0, 16)}.txt`}
            className="h-[32px] px-4 rounded-full border border-control text-[13px] text-ink flex items-center hover:border-faint transition-colors"
          >
            Download raw
          </a>
          {detail.build ? <EmulateControl choices={choices} referrer={chosen} onReferrer={setReferrer} onEmulate={emulate} busy={emulating} /> : null}
        </span>
      </div>
      {emulateError ? (
        <p role="alert" className="text-[13px] text-ink m-0 -mt-3 flex items-baseline gap-2">
          <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-negative flex-none translate-y-[-1px]" />
          Couldn't start the emulated run. {emulateError}
        </p>
      ) : null}

      {/* 1. context and where the analysis stands */}
      <div className="flex flex-col gap-3">
        <Context detail={detail} paste={paste} />
        {waiting ? <Waiting>{shown?.stale ? 'Analysed by an older JSDecoder build; refreshing…' : 'Reading it again…'}</Waiting> : null}
        <StateMessage
          state={state}
          error={(shown ?? current)?.error ?? null}
          cut={detail.cut_from}
          size={detail.size}
          noBuild={detail.build == null}
          onRetry={retry}
          retrying={retrying}
        />
        {reasons.length > 0 && state !== 'nothing_recognised' ? (
          <ul className="m-0 p-0 list-none space-y-0.5">
            {reasons.map((r, i) => (
              <li key={i} className="text-[13px] text-muted break-words">
                {r}
              </li>
            ))}
          </ul>
        ) : null}
        {report?.mandacaru?.not_utf8 ? (
          <p className="text-[13px] text-muted m-0">The script isn't valid UTF-8; JSDecoder read it with replacement characters.</p>
        ) : null}
      </div>

      {/* 2. JSDecoder findings beside the recovered hosts (a nothing-recognised result says so instead) */}
      {report && (state === 'read' || state === 'partly_read') ? (
        <div className="grid grid-cols-1 md:grid-cols-[minmax(0,1fr)_minmax(0,260px)] gap-6 items-start">
          <Findings report={report} />
          <Hosts report={report} />
        </div>
      ) : null}

      {/* 3. the scanner's own findings on this script */}
      {paste ? null : <ScannerFindings marks={detail.scanner_marks ?? []} />}

      {/* emulated runs */}
      {detail.emulations.length > 0 ? (
        <Section title="Emulated runs" meta={String(detail.emulations.length)}>
          <ul className="m-0 p-0 list-none border border-line rounded-card overflow-hidden">
            {detail.emulations.map((em) => (
              <EmulationView key={em.referrer} em={em} />
            ))}
          </ul>
        </Section>
      ) : null}
      {detail.build ? (
        <p className="text-[12px] text-faint m-0 -mt-3">
          An emulated run executes the script only inside the analysis worker's sandbox. Its page address is fixed and only the referrer can be chosen, so code
          that checks the victim's hostname may not decode.
        </p>
      ) : null}

      {/* 4. decoded layers, the last one open */}
      {report && readSomething ? <Layers report={report} /> : null}

      {/* 5. the code */}
      {code ? (
        <Section title={code.label} meta={<span className="font-mono num">{bytes(code.text.length)}</span>}>
          <CodeBlock code={code.text} label={code.label} />
        </Section>
      ) : null}
    </div>
  );
}

function BackLink({ back }: { back: { href: string; label: string } }) {
  return (
    <a href={back.href} className="text-[14px] font-medium text-accent-ink hover:text-ink transition-colors inline-flex items-center gap-1.5">
      <span aria-hidden="true">←</span>
      {back.label}
    </a>
  );
}
