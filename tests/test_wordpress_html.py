from mandacaru.src.scanner.wordpress_html import extract_components, merge_components


def test_extracts_on_site_plugin_asset_versions_and_unknown_versions():
    html = '''<link href="/wp-content/plugins/elementor-pro/assets/a.css?ver=3.35.1">
    <script src="/wp-content/plugins/health-check/a.js"></script>
    <script src="https://other.example/wp-content/plugins/evil/x.js?ver=1.0"></script>
    <a href="/wp-content/plugins/not-an-asset/readme.txt?ver=1.0">x</a>'''
    assert extract_components(html, 'https://example.com/') == [
        {'kind': 'plugin', 'slug': 'elementor-pro', 'version': '3.35.1', 'source': 'html_asset'},
        {'kind': 'plugin', 'slug': 'health-check', 'version': None, 'source': 'html_asset'},
    ]


def test_conflicting_or_non_version_values_are_not_guessed():
    a = extract_components('<script src="/wp-content/plugins/example/a.js?ver=1.0"></script>', 'https://s.com/')
    b = extract_components('<script src="/wp-content/plugins/example/b.js?ver=2.0"></script>', 'https://s.com/')
    assert merge_components([a, b])[0]['version'] is None
    c = extract_components('<script src="/wp-content/plugins/demo/a.js?ver=abcdef123"></script>', 'https://s.com/')
    assert c[0]['version'] is None
    assert merge_components([merge_components([a, b]), a])[0]['version'] is None


def test_does_not_count_offsite_or_non_html_mentions():
    assert extract_components('<!-- /wp-content/plugins/a/x.js?ver=2.0 -->', 'https://s.com/') == []


def test_bundled_library_version_does_not_override_plugin_asset_version():
    html = '''<link href="/wp-content/plugins/elementor-pro/assets/css/frontend.css?ver=3.35.1">
      <script src="/wp-content/plugins/elementor-pro/assets/lib/smartmenus/jquery.js?ver=1.2.1"></script>'''
    result = extract_components(html, 'https://s.com/')
    assert result == [{'kind': 'plugin', 'slug': 'elementor-pro', 'version': '3.35.1', 'source': 'html_asset'}]
