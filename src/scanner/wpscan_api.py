"""Individual WPScan API lookups. Responses are transient and never logged here."""
import re
import json
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import quote, urlsplit

import requests

_API = 'https://wpscan.com/api/v4/'
_SLUG = re.compile(r'^[a-z0-9][a-z0-9_-]{0,127}$')
_VERSION = re.compile(r'^\d{1,3}(?:\.\d{1,3}){1,3}$')


@dataclass
class Lookup:
    state: str
    data: Optional[Any] = None


def lookup(session, token: str, kind: str, component: str, proxy: str) -> Lookup:
    """Look up one component through the locally guarded SOCKS proxy.

    Do not persist or log the returned data unless the applicable licence permits it.
    HTTP 429 is an individual failure, not evidence that a component is clean.
    """
    parsed = urlsplit(proxy)
    try:
        local_proxy = parsed.scheme == 'socks5h' and parsed.hostname == '127.0.0.1' and bool(parsed.port)
    except ValueError:
        local_proxy = False
    if not local_proxy or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        return Lookup('unavailable')
    if not token:
        return Lookup('token_missing')
    if kind == 'wordpress' and _VERSION.fullmatch(component or ''):
        endpoint, key = 'wordpresses', component.replace('.', '')
    elif kind in ('plugin', 'theme') and _SLUG.fullmatch(component or '') and component != 'latest':
        endpoint, key = kind + 's', component
    else:
        return Lookup('invalid_component')
    try:
        response = session.get(_API + endpoint + '/' + quote(key, safe=''),
                               headers={'Authorization': 'Token token=' + token},
                               proxies={'https': proxy}, timeout=(5, 10), allow_redirects=False, stream=True)
        if response.status_code == 429:
            return Lookup('quota_exhausted')
        if response.status_code in (401, 403):
            return Lookup('token_invalid')
        if response.status_code != 200:
            return Lookup('unavailable')
        body = bytearray()
        for chunk in response.iter_content(65536):
            body.extend(chunk)
            if len(body) > 2 * 1024 * 1024:
                return Lookup('unavailable')
        payload = json.loads(body)
        data = payload.get(component) if isinstance(payload, dict) else None
        if not isinstance(data, dict) or not isinstance(data.get('vulnerabilities'), list):
            return Lookup('unavailable')
        return Lookup('checked', data)
    except (requests.RequestException, ValueError):
        return Lookup('unavailable')
    finally:
        if 'response' in locals():
            response.close()


def findings_for(version, data):
    """Return version-relevant advisories and whether all comparisons were conclusive."""
    from packaging.version import InvalidVersion, Version

    def parse(value):
        if not isinstance(value, str) or not re.fullmatch(r'\d+(?:\.\d+){0,3}', value):
            raise InvalidVersion(str(value))
        return Version(value)

    def clean(value, limit):
        if not isinstance(value, str):
            return None
        return value.replace('\x00', '').encode('utf-8', 'replace').decode('utf-8')[:limit]

    raw = data.get('vulnerabilities', [])
    try:
        parse(version)
        valid_version = True
    except InvalidVersion:
        valid_version = False
    findings, complete = [], len(raw) <= 100 and valid_version
    for vuln in raw[:100]:
        if not isinstance(vuln, dict):
            complete = False
            continue
        ranges = vuln.get('affected_versions')
        if not isinstance(ranges, list) or not ranges:
            ranges = [{'introduced_in': vuln.get('introduced_in'), 'fixed_in': vuln.get('fixed_in')}]
        relevant, unknown = None, False
        for entry in ranges:
            if not isinstance(entry, dict):
                unknown = True
                continue
            start, fixed = entry.get('introduced_in'), entry.get('fixed_in')
            if isinstance(start, str) and re.fullmatch(r'\d+(?:\.\d+){0,2}\.x', start, re.I):
                start = start[:-1] + '0'
            if not start and not fixed:
                unknown = True
                continue
            try:
                current = parse(version)
                if start and current < parse(str(start)):
                    continue
                if fixed and current >= parse(str(fixed)):
                    continue
                relevant = entry
                break
            except InvalidVersion:
                unknown = True
        if relevant is None and not unknown:
            continue
        if relevant is None:
            complete = False
        cvss = vuln.get('cvss') if isinstance(vuln.get('cvss'), dict) else {}
        try:
            score = float(cvss.get('score'))
            severity = ('critical' if score >= 9 else 'high' if score >= 7 else
                        'medium' if score >= 4 else 'low') if 0 <= score <= 10 else None
        except (TypeError, ValueError):
            severity = None
        findings.append({'id': clean(vuln.get('id'), 128), 'title': clean(vuln.get('title'), 1000),
                         'description': clean(vuln.get('description'), 3000),
                         'severity': severity, 'fixed_in': clean((relevant or {}).get('fixed_in'), 80),
                         'status': 'affected' if relevant is not None else 'uncertain'})
    return findings, complete
