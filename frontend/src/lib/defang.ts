/**
 * The one place hosts and URLs that came out of a script (JSDecoder's recovered hosts and
 * indicators, URLs inside finding details) or that were scanned are made unclickable and
 * uncopyable-by-accident before they are shown: "evil.example" -> "evil[.]example",
 * "https://" -> "hxxps://". The result is always rendered as a text node.
 */

const SCHEME = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//;

function dots(text: string): string {
  return text.replace(/\./g, '[.]');
}

/** A bare host (or IP address). */
export function defangHost(host: string): string {
  return dots(host);
}

/** A URL, or a host with a path: the scheme is bent (http -> hxxp, ws -> wxs) and the authority's dots bracketed. */
export function defangUrl(value: string): string {
  const m = SCHEME.exec(value);
  const rest = m ? value.slice(m[0].length) : value;
  const end = rest.search(/[/?#]/);
  const authority = end === -1 ? rest : rest.slice(0, end);
  const tail = end === -1 ? '' : rest.slice(end);
  let scheme = '';
  if (m) {
    const s = m[1].toLowerCase();
    scheme = (s.startsWith('http') ? `hxxp${s.slice(4)}` : s.startsWith('ws') ? `wx${s.slice(1)}` : s) + '://';
  }
  return scheme + dots(authority) + tail;
}

/** A host or a URL, whichever it is. */
export function defang(value: string): string {
  if (typeof value !== 'string') return '';
  return SCHEME.test(value) || value.includes('/') ? defangUrl(value) : defangHost(value);
}

const URL_IN_TEXT = /\b(?:https?|wss?):\/\/[^\s"'<>()]+/gi;

/** Free text (a finding's detail line): every URL inside it is defanged, the words around it kept. */
export function defangText(text: string): string {
  if (typeof text !== 'string') return '';
  return text.replace(URL_IN_TEXT, (u) => defangUrl(u));
}
