"""Run the WPScan inventory behind the guarded proxy and an isolated namespace."""
import asyncio
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from .egress_proxy import EgressProxy
from .site_identity import host_of, on_site
from .wpscan_api import findings_for, lookup
import requests

_MAX_OUTPUT = 2 * 1024 * 1024
_TIMEOUT = 60
_SLUG = re.compile(r'^[a-z0-9][a-z0-9_-]{0,127}$')
_FORBIDDEN = 'The website returned HTTP 403 to WPScan, so WordPress vulnerabilities could not be checked.'
_CONNECTION_FAILED = 'WPScan could not connect to the website.'


def abort_reason(output):
    """Map known WPScan errors to fixed text; never expose scanner output verbatim."""
    error = output.get('scan_aborted') if isinstance(output, dict) else None
    if isinstance(error, str) and 'target is responding with a 403' in error.lower():
        return _FORBIDDEN
    if isinstance(error, str) and 'seems to be down' in error.lower():
        return _CONNECTION_FAILED
    return 'WordPress vulnerability check is not available.'


async def enrich_components(components, token, proxy):
    """Look up each version, stopping on exhausted quota or the time budget."""
    deadline = time.monotonic() + 45
    stopped = None
    enriched = []
    with requests.Session() as session:
        session.trust_env = False
        for component in components:
            item = dict(component, vulnerabilities=[])
            if stopped:
                item['check_state'] = stopped
            elif not token:
                stopped = item['check_state'] = 'token_missing'
            elif not component.get('version'):
                item['check_state'] = 'version_unknown'
            elif time.monotonic() >= deadline:
                stopped = item['check_state'] = 'time_budget'
            else:
                key = component['version'] if component['kind'] == 'wordpress' else component['slug']
                response = await asyncio.to_thread(lookup, session, token, component['kind'], key, proxy)
                item['check_state'] = response.state
                if response.state == 'checked':
                    item['vulnerabilities'], complete = findings_for(component['version'], response.data)
                    if not complete:
                        item['check_state'] = 'uncertain'
                elif response.state in ('quota_exhausted', 'token_missing', 'token_invalid'):
                    stopped = response.state
            enriched.append(item)
    return enriched


async def fallback_from_html(components, token, proxy, mode, reason=_FORBIDDEN):
    lead = 'WPScan received HTTP 403.' if reason == _FORBIDDEN else _CONNECTION_FAILED
    return {
        'state': 'incomplete', 'mode': mode,
        'reason': lead + ' Components below were inferred from page HTML; coverage is incomplete.',
        'components': await enrich_components(components, token, proxy),
    }


def components_from_output(output):
    result, seen = [], set()

    def add(kind, slug, data):
        if not isinstance(data, dict) or not isinstance(slug, str):
            return
        if kind != 'wordpress' and not _SLUG.fullmatch(slug):
            return
        version = data.get('version') if kind != 'wordpress' else data
        version = version.get('number') if isinstance(version, dict) else None
        if not isinstance(version, str) or len(version) > 80:
            version = None
        key = kind, slug
        if key not in seen and len(result) < 500:
            seen.add(key)
            result.append({'kind': kind, 'slug': slug, 'version': version})

    core = output.get('version')
    if isinstance(core, dict):
        add('wordpress', 'wordpress', core)
    elif output.get('target_url') and not output.get('scan_aborted'):
        add('wordpress', 'wordpress', {})
    for kind in ('plugin', 'theme'):
        items = output.get(kind + 's')
        if isinstance(items, dict):
            for slug, data in items.items():
                add(kind, slug, data)
        if kind == 'theme' and isinstance(output.get('main_theme'), dict):
            theme = output['main_theme']
            add('theme', theme.get('slug'), theme)
    return result


async def scan(url, mode='passive', fallback_components=None):
    result = {'state': 'incomplete', 'mode': mode,
              'reason': 'WordPress vulnerability check is not available.', 'components': []}
    if mode not in ('passive', 'broad') or not shutil.which('wpscan') or not shutil.which('unshare'):
        return result
    parts = urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password:
        return result
    metadata = Path('/opt/wpscan-db')
    if not metadata.is_dir():
        return result
    proxy = EgressProxy()
    proc = None
    try:
        with tempfile.TemporaryDirectory(prefix='wpsc-', dir='/tmp') as tmp:
            cache = Path(tmp, '.cache', 'wpscan')
            cache.mkdir(parents=True)
            await asyncio.to_thread(shutil.copytree, metadata, cache / 'db')
            path = os.path.join(tmp, 's')
            server = await asyncio.start_unix_server(proxy._client, path)
            try:
                detection = 'passive' if mode == 'passive' else 'mixed'
                args = ['unshare', '--user', '--map-root-user', '--net', sys.executable,
                        str(Path(__file__).with_name('wpscan_sandbox.py')), path,
                        shutil.which('wpscan'), '--url', url, '--no-update', '--no-banner',
                        '--format', 'json', '--enumerate', 'ap,at', '--detection-mode', detection,
                        '--plugins-detection', detection, '--themes-detection', detection,
                        '--max-threads', '2', '--request-timeout', '5', '--connect-timeout', '5',
                        '--max-scan-duration', '45']
                env = {'PATH': os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin'), 'HOME': tmp,
                       'GEM_HOME': '/usr/local/bundle', 'GEM_PATH': '/usr/local/bundle:/usr/local/lib/ruby/gems/3.4.0',
                       'LD_LIBRARY_PATH': '/usr/local/lib'}
                proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE,
                                                             stderr=asyncio.subprocess.DEVNULL,
                                                             env=env, start_new_session=True)
                try:
                    raw = await asyncio.wait_for(proc.stdout.readexactly(_MAX_OUTPUT + 1), timeout=_TIMEOUT)
                except asyncio.IncompleteReadError as exc:
                    raw = exc.partial
                await asyncio.wait_for(proc.wait(), timeout=5)
                if len(raw) > _MAX_OUTPUT:
                    return result
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    return result
                if proc.returncode != 0 or parsed.get('scan_aborted'):
                    result['reason'] = abort_reason(parsed)
                    if result['reason'] in (_FORBIDDEN, _CONNECTION_FAILED) and fallback_components:
                        port = await proxy.start()
                        return await fallback_from_html(fallback_components, os.getenv('WPSCAN_API_TOKEN', ''),
                                                        f'socks5h://127.0.0.1:{port}', mode, result['reason'])
                    return result
                if not on_site(host_of(parsed.get('effective_url')), host_of(url)):
                    return result
                result['components'] = components_from_output(parsed)
                if not result['components']:
                    result['reason'] = 'No WordPress components could be identified.'
                    return result
                port = await proxy.start()
                result['components'] = await enrich_components(
                    result['components'], os.getenv('WPSCAN_API_TOKEN', ''), f'socks5h://127.0.0.1:{port}')
                if len(result['components']) < 500 and all(item['check_state'] == 'checked' for item in result['components']):
                    result['state'] = 'complete'
                    result['reason'] = 'Identified components were checked against the vulnerability database.'
                else:
                    result['reason'] = 'Some components could not be checked against the vulnerability database.'
                return result
            finally:
                server.close()
                await server.wait_closed()
    except (OSError, ValueError, asyncio.TimeoutError):
        return result
    finally:
        if proc is not None and proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await proc.wait()
        await proxy.stop()
