import { useEffect, useState } from 'react';

/**
 * Hash routes inside the single screen: they need no server change and survive a reload.
 *   #/scan/<id>                  a scan's report
 *   #/scan/<id>/scripts          its Scripts tab
 *   #/scan/<id>/script/<sha>     one kept script's analysis page (?from=report when a finding opened it)
 *   #/paste                      the paste box
 *   #/paste/<id>                 a paste's analysis page
 * Anything else (including the empty hash the rail's mark links to) is the overview.
 * Ids and hashes are checked against strict patterns before they become a route, so no href is
 * ever built from page-supplied text.
 */

export type Route =
  | { name: 'home' }
  | { name: 'scan'; id: string; tab: 'report' | 'scripts' }
  | { name: 'script'; id: string; sha: string; from: 'scripts' | 'report' }
  | { name: 'paste' }
  | { name: 'pasteJob'; id: string };

export const JOB_ID = /^[A-Za-z0-9_-]{1,64}$/;
export const SHA256 = /^[0-9a-f]{64}$/;

export function parseRoute(hash: string): Route {
  const raw = hash.replace(/^#/, '');
  const [path, query = ''] = raw.split('?', 2);
  const parts = path.split('/').filter(Boolean);
  if (parts[0] === 'scan' && parts[1] && JOB_ID.test(parts[1])) {
    const id = parts[1];
    if (parts.length === 2) return { name: 'scan', id, tab: 'report' };
    if (parts.length === 3 && parts[2] === 'scripts') return { name: 'scan', id, tab: 'scripts' };
    if (parts.length === 4 && parts[2] === 'script' && SHA256.test(parts[3])) {
      const from = new URLSearchParams(query).get('from') === 'report' ? 'report' : 'scripts';
      return { name: 'script', id, sha: parts[3], from };
    }
  }
  if (parts[0] === 'paste') {
    if (parts.length === 1) return { name: 'paste' };
    if (parts.length === 2 && JOB_ID.test(parts[1])) return { name: 'pasteJob', id: parts[1] };
  }
  return { name: 'home' };
}

export function routeHash(route: Route): string {
  switch (route.name) {
    case 'scan':
      return route.tab === 'scripts' ? `#/scan/${route.id}/scripts` : `#/scan/${route.id}`;
    case 'script':
      return `#/scan/${route.id}/script/${route.sha}${route.from === 'report' ? '?from=report' : ''}`;
    case 'paste':
      return '#/paste';
    case 'pasteJob':
      return `#/paste/${route.id}`;
    default:
      return '#';
  }
}

/** The job a route is about, if any. */
export function routeJobId(route: Route): string | null {
  return route.name === 'scan' || route.name === 'script' || route.name === 'pasteJob' ? route.id : null;
}

/** Where a job opens: a paste on its paste page, anything else on its report. */
export function jobHash(id: string, kind: string | undefined): string {
  return kind === 'paste' ? routeHash({ name: 'pasteJob', id }) : routeHash({ name: 'scan', id, tab: 'report' });
}

/** A kept script's analysis page within its scan. */
export function scriptHash(jobId: string, sha: string, from: 'scripts' | 'report' = 'scripts'): string {
  return routeHash({ name: 'script', id: jobId, sha, from });
}

export function navigate(hash: string): void {
  if (window.location.hash === hash || (hash === '#' && window.location.hash === '')) return;
  window.location.hash = hash;
}

/** The current route, read on load and on every hashchange. */
export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return route;
}
