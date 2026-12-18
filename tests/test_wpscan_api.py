from unittest.mock import Mock
import json

from mandacaru.src.scanner.wpscan_api import lookup


def response(status, data=None):
    result = Mock(status_code=status)
    result.iter_content.return_value = [json.dumps(data or {}).encode()]
    return result


def test_each_lookup_uses_guarded_proxy_and_reports_success():
    session = Mock()
    session.get.return_value = response(200, {'my-plugin': {'vulnerabilities': []}})
    result = lookup(session, 'token-example', 'plugin', 'my-plugin', 'socks5h://127.0.0.1:1234')
    assert result.state == 'checked'
    assert session.get.call_args.kwargs['allow_redirects'] is False
    assert session.get.call_args.kwargs['proxies']['https'] == 'socks5h://127.0.0.1:1234'


def test_quota_and_invalid_key_are_never_reported_as_no_vulnerabilities():
    session = Mock()
    for status, state in ((429, 'quota_exhausted'), (401, 'token_invalid'), (403, 'token_invalid'), (500, 'unavailable')):
        session.get.return_value = response(status)
        result = lookup(session, 'token-example', 'plugin', 'my-plugin', 'socks5h://127.0.0.1:1234')
        assert result.state == state and result.data is None


def test_invalid_slug_and_untrusted_proxy_are_refused_without_request():
    session = Mock()
    assert lookup(session, 'token', 'plugin', '../anything', 'socks5h://127.0.0.1:1234').state == 'invalid_component'
    assert lookup(session, 'token', 'plugin', 'demo', 'http://elsewhere:80').state == 'unavailable'
    session.get.assert_not_called()


def test_network_failure_is_not_clean():
    import requests
    session = Mock()
    session.get.side_effect = requests.RequestException('secret')
    result = lookup(session, 'token', 'theme', 'demo', 'socks5h://127.0.0.1:1234')
    assert result.state == 'unavailable' and result.data is None


def test_vulnerability_filter_uses_each_affected_range():
    from mandacaru.src.scanner.wpscan_api import findings_for
    advisories = {'vulnerabilities': [
        {'id': 'a', 'title': 'Known issue', 'affected_versions': [
            {'introduced_in': '1.0', 'fixed_in': '1.5'}, {'introduced_in': '2.0', 'fixed_in': '2.3'}],
         'cvss': {'score': '9.1'}},
        {'id': 'b', 'title': 'Already fixed', 'fixed_in': '1.2'},
    ]}
    findings, complete = findings_for('1.3', advisories)
    assert complete is True and len(findings) == 1
    assert findings[0]['id'] == 'a' and findings[0]['fixed_in'] == '1.5'
    assert findings[0]['severity'] == 'critical'


def test_uncomparable_versions_are_reported_as_uncertain():
    from mandacaru.src.scanner.wpscan_api import findings_for
    findings, complete = findings_for('custom-build', {'vulnerabilities': [{'title': 'Issue', 'fixed_in': '2.0'}]})
    assert complete is False and findings[0]['status'] == 'uncertain'


def test_advisory_without_version_bounds_is_uncertain():
    from mandacaru.src.scanner.wpscan_api import findings_for
    findings, complete = findings_for('1.0', {'vulnerabilities': [{'title': 'Issue'}]})
    assert complete is False and findings[0]['status'] == 'uncertain'




def test_wildcard_introduced_version_selects_correct_backport():
    from mandacaru.src.scanner.wpscan_api import findings_for
    data = {'vulnerabilities': [{'title': 'Issue', 'affected_versions': [
        {'introduced_in': '4.7.0', 'fixed_in': '7.9.1'},
        {'introduced_in': '8.0.x', 'fixed_in': '8.8.2'},
        {'introduced_in': '9.0.x', 'fixed_in': '9.1.0'}]}]}
    findings, complete = findings_for('8.3.0', data)
    assert complete is True
    assert findings[0]['fixed_in'] == '8.8.2' and findings[0]['status'] == 'affected'
    assert findings_for('8.8.2', data) == ([], True)
