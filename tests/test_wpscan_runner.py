import json

import pytest

from mandacaru.src.scanner.wpscan_runner import components_from_output, scan


def test_extracts_inventory_without_treating_unknown_versions_as_clean():
    output = {'version': {'number': '6.5.1'}, 'plugins': {'example': {'version': {'number': '1.2'}}},
              'main_theme': {'slug': 'theme', 'version': None}, 'themes': {}}
    assert components_from_output(output) == [
        {'kind': 'wordpress', 'slug': 'wordpress', 'version': '6.5.1'},
        {'kind': 'plugin', 'slug': 'example', 'version': '1.2'},
        {'kind': 'theme', 'slug': 'theme', 'version': None},
    ]


@pytest.mark.asyncio
async def test_missing_executable_returns_incomplete_without_network(monkeypatch):
    monkeypatch.setattr('mandacaru.src.scanner.wpscan_runner.shutil.which', lambda name: None)
    result = await scan('https://example.com/', 'passive')
    assert result['state'] == 'incomplete'
    assert result['reason'] == 'WordPress vulnerability check is not available.'


def test_rejects_bad_entries_and_deduplicates_main_theme():
    output = {'version': None, 'plugins': {'../bad': {}, 'good': {'version': None}},
              'main_theme': {'slug': 'sample', 'version': {'number': '2.0'}},
              'themes': {'sample': {'version': {'number': '2.0'}}}}
    assert components_from_output(output) == [
        {'kind': 'plugin', 'slug': 'good', 'version': None},
        {'kind': 'theme', 'slug': 'sample', 'version': '2.0'},
    ]


def test_detected_wordpress_without_version_is_kept():
    assert components_from_output({'target_url': 'https://example.com/', 'version': None}) == [
        {'kind': 'wordpress', 'slug': 'wordpress', 'version': None},
    ]


@pytest.mark.asyncio
async def test_enrichment_stops_on_quota_and_keeps_each_component_state(monkeypatch):
    from mandacaru.src.scanner import wpscan_runner
    from mandacaru.src.scanner.wpscan_api import Lookup
    calls = []

    def fake_lookup(session, token, kind, component, proxy):
        calls.append(component)
        if component == 'second':
            return Lookup('quota_exhausted')
        return Lookup('checked', {'vulnerabilities': [{'id': 'v1', 'title': 'A vulnerability', 'fixed_in': '2.0'}]})

    monkeypatch.setattr(wpscan_runner, 'lookup', fake_lookup)
    items = [{'kind': 'plugin', 'slug': n, 'version': '1.0'} for n in ('first', 'second', 'third')]
    result = await wpscan_runner.enrich_components(items, 'key', 'socks5h://127.0.0.1:1234')
    assert calls == ['first', 'second']
    assert [item['check_state'] for item in result] == ['checked', 'quota_exhausted', 'quota_exhausted']
    assert result[0]['vulnerabilities'][0]['fixed_in'] == '2.0'


@pytest.mark.asyncio
async def test_unknown_version_does_not_consume_quota(monkeypatch):
    from mandacaru.src.scanner import wpscan_runner

    def unexpected(*args):
        raise AssertionError('unknown version must not use API quota')

    monkeypatch.setattr(wpscan_runner, 'lookup', unexpected)
    result = await wpscan_runner.enrich_components(
        [{'kind': 'plugin', 'slug': 'demo', 'version': None}], 'key', 'socks5h://127.0.0.1:1234')
    assert result[0]['check_state'] == 'version_unknown'


def test_wpscan_403_is_reported_without_copying_untrusted_error():
    from mandacaru.src.scanner.wpscan_runner import abort_reason
    reason = abort_reason({'scan_aborted': 'The target is responding with a 403, this might be due to a WAF. sensitive text'})
    assert reason == 'The website returned HTTP 403 to WPScan, so WordPress vulnerabilities could not be checked.'
    assert 'sensitive text' not in reason
    assert abort_reason({'scan_aborted': 'unexpected error'}) == 'WordPress vulnerability check is not available.'


@pytest.mark.asyncio
async def test_html_fallback_queries_observed_components_but_stays_partial(monkeypatch):
    from mandacaru.src.scanner import wpscan_runner
    from mandacaru.src.scanner.wpscan_api import Lookup
    calls = []

    def fake_lookup(session, token, kind, component, proxy):
        calls.append((kind, component))
        return Lookup('checked', {'vulnerabilities': [{'id': 'v1', 'title': 'A vulnerability', 'fixed_in': '4.2.2'}]})

    monkeypatch.setattr(wpscan_runner, 'lookup', fake_lookup)
    items = [{'kind': 'plugin', 'slug': 'elementor-pro', 'version': '3.35.1', 'source': 'html_asset'}]
    report = await wpscan_runner.fallback_from_html(items, 'key', 'socks5h://127.0.0.1:1234', 'passive')
    assert calls == [('plugin', 'elementor-pro')]
    assert report['state'] == 'incomplete'
    assert report['components'][0]['source'] == 'html_asset'
    assert report['components'][0]['vulnerabilities'][0]['fixed_in'] == '4.2.2'
    assert '403' in report['reason']


def test_wpscan_connection_failure_gets_safe_reason():
    from mandacaru.src.scanner.wpscan_runner import abort_reason
    assert abort_reason({'scan_aborted': "The url supplied seems to be down (Stream error in the HTTP/2 framing layer)"}) == \
        'WPScan could not connect to the website.'


@pytest.mark.asyncio
async def test_html_fallback_explains_connection_failure_without_claiming_complete(monkeypatch):
    from mandacaru.src.scanner import wpscan_runner

    async def fake_enrich(components, token, proxy):
        return components

    monkeypatch.setattr(wpscan_runner, 'enrich_components', fake_enrich)
    result = await wpscan_runner.fallback_from_html([], 'key', 'socks5h://127.0.0.1:1234', 'passive',
                                                    'WPScan could not connect to the website.')
    assert result['state'] == 'incomplete'
    assert result['reason'].startswith('WPScan could not connect to the website.')
