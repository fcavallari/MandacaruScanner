import type { ArtifactEntry } from '../lib/api';
import { artifactUrl } from '../lib/api';

/**
 * The page source kept for a flagged load (src/scanner/page_source.py): `<shot dir>/source/`
 * holds served.html.txt, rendered.html.txt, frame-NN.html.txt and index.json. The API serves
 * them as plain text only, so these links open the code to read, never the page.
 */

const ORDER = ['served.html.txt', 'rendered.html.txt'];

function rank(name: string): number {
  const i = ORDER.indexOf(name);
  if (i >= 0) return i;
  return name === 'index.json' ? 1000 : 100; // frames between the two documents and the index
}

export function sourceFileLabel(name: string): string {
  if (name === 'served.html.txt') return 'as served';
  if (name === 'rendered.html.txt') return 'as rendered';
  if (name === 'index.json') return 'index';
  const m = /^frame-(\d+)\.html\.txt$/.exec(name);
  return m ? `frame ${Number(m[1])}` : name;
}

/** The files of one source folder (rel path relative to the task folder), in reading order. */
export function sourceFiles(artifacts: ArtifactEntry[], folder: string): ArtifactEntry[] {
  const prefix = folder.replace(/\/+$/, '') + '/';
  return artifacts
    .filter((a) => a.rel_path.startsWith(prefix) && !a.rel_path.slice(prefix.length).includes('/'))
    .sort((a, b) => rank(a.name) - rank(b.name) || a.name.localeCompare(b.name));
}

/** Every source folder in a manifest, e.g. screenshots/source, profiles/googlebot/source. */
export function sourceFolders(artifacts: ArtifactEntry[]): string[] {
  const folders = new Set<string>();
  for (const a of artifacts) {
    const m = /^(.*\/source)\/[^/]+$/.exec(a.rel_path);
    if (m) folders.add(m[1]);
  }
  return [...folders].sort();
}

export default function PageSourceLinks({ taskId, files, label }: { taskId: string; files: ArtifactEntry[]; label?: string }) {
  if (files.length === 0) return null;
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      {label ? <span className="text-[12px] text-muted mr-0.5">{label}</span> : null}
      {files.map((a) => (
        <a
          key={a.rel_path}
          href={artifactUrl(taskId, a.rel_path)}
          target="_blank"
          rel="noreferrer"
          title="Opens as plain text"
          className="font-mono text-[12px] text-muted bg-ground border border-line rounded-full px-2.5 py-0.5 hover:border-accent hover:text-ink transition-colors"
        >
          {sourceFileLabel(a.name)}
        </a>
      ))}
    </span>
  );
}
