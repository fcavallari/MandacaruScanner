import React, { useEffect, useState } from 'react';
import type { ArtifactEntry, TaskState } from '../lib/api';
import { artifactUrl } from '../lib/api';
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

function StatusMark({ task }: { task: TaskState }) {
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

export default function SelectedScan({
  task,
  phase,
  onRetry,
  now = Date.now(),
  jobDate,
}: {
  task: TaskState | null;
  phase: 'loading' | 'ready' | 'error';
  onRetry?: () => void;
  now?: number;
  jobDate?: (id: string) => string | null | undefined;
}) {
  const artifacts = task?.result?.artifacts?.artifacts ?? [];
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
    <section id="selected-probe" aria-label="Selected probe" className="bg-surface border border-line rounded-card p-6 flex flex-col gap-6 min-h-[380px] h-full">
      {/* header: identity + status */}
      {phase === 'loading' ? (
        <div className="flex items-center justify-between gap-4">
          <div className="space-y-2 min-w-0">
            <Bar h={24} w="38%" />
            <Bar h={12} w="55%" className="mt-2" />
          </div>
          <Bar h={20} w="72px" />
        </div>
      ) : phase === 'error' ? (
        <ErrorNote message="Couldn't load the probe. No signal." onRetry={onRetry} />
      ) : !task ? (
        <div className="flex items-center justify-between gap-4">
          <p className="text-[18px] font-semibold text-muted m-0">No probe selected</p>
        </div>
      ) : (
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div className="min-w-0 max-w-full">
            <p className="text-[24px] sm:text-[28px] leading-tight font-semibold text-ink m-0 truncate" title={task.target_url}>
              {(task.kind === 'site' && task.result?.site?.site) || hostnameOf(task.target_url) || task.target_url}
            </p>
            <p className="font-mono text-[13px] text-muted m-0 mt-1.5 truncate max-w-full" title={task.target_url}>
              {task.target_url}
            </p>
          </div>
          <StatusMark task={task} />
        </div>
      )}

      {/* body */}
      {phase === 'loading' ? (
        <div className="space-y-4">
          <Bar h={32} w="180px" />
          <Bar h={40} w="100%" />
          <div className="flex gap-3">
            <Bar h={12} w="90px" />
            <Bar h={12} w="70px" />
          </div>
        </div>
      ) : phase === 'error' ? null : !task ? (
        <EmptyGround />
      ) : task.status === 'queued' || task.status === 'running' ? (
        <FieldScene key={task.task_id} task={task} />
      ) : task.status === 'failed' ? (
        <div className="flex-1 flex flex-col justify-center gap-2">
          <p className="text-[14px] text-negative m-0 break-all">{task.error || 'Analysis interrupted'}</p>
          <p className="font-mono text-[12px] text-faint m-0">probe {task.task_id.slice(0, 8)}</p>
        </div>
      ) : task.kind === 'site' ? (
        <>
          {task.result ? <SiteReport taskId={task.task_id} result={task.result} jobDate={jobDate} /> : <p className="text-[14px] text-muted m-0">This site survey has no report.</p>}
          <p className="font-mono text-[12px] text-faint m-0 mt-auto pt-2 border-t border-rule">
            site survey {task.task_id.slice(0, 8)} · {relativeTime(task.created_at, now)}
          </p>
        </>
      ) : (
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
                  return (
                  <li key={i} className={`flex items-baseline gap-2 text-[14px] ${decisive ? 'text-negative' : 'text-ink'}`}>
                    <span aria-hidden="true" className={`w-1 h-1 flex-none translate-y-[-2px] ${decisive ? 'bg-negative' : 'bg-faint'}`} />
                    <span className="break-words min-w-0">{f}</span>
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
      )}
    </section>
  );
}
