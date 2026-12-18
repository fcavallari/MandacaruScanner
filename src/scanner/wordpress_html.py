"""Bounded, passive WordPress component observations from served HTML."""
import re
from html.parser import HTMLParser
from urllib.parse import parse_qs, urljoin, urlsplit

from .site_identity import host_of, on_site

_MAX_HTML = 2_000_000
_MAX_COMPONENTS = 500
_PATH = re.compile(r'/(?:wp-content)/(plugins|themes)/([a-z0-9][a-z0-9_-]{0,127})/', re.I)
_VERSION = re.compile(r'^\d{1,4}(?:\.\d{1,4}){1,3}$')
_GENERATOR = re.compile(r'^WordPress\s+(\d{1,4}(?:\.\d{1,4}){1,3})$', re.I)


class _Assets(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.items = []

    def handle_starttag(self, tag, attrs):
        if len(self.items) >= _MAX_COMPONENTS:
            return
        attrs = dict(attrs[:50])
        if tag == 'meta' and (attrs.get('name') or '').lower() == 'generator':
            match = _GENERATOR.fullmatch((attrs.get('content') or '').strip())
            if match:
                self.items.append({'kind': 'wordpress', 'slug': 'wordpress', 'version': match.group(1), 'source': 'html_generator'})
            return
        if tag not in ('script', 'link'):
            return
        raw = attrs.get('src' if tag == 'script' else 'href')
        if not isinstance(raw, str) or len(raw) > 2048:
            return
        try:
            parsed = urlsplit(urljoin(self.base, raw))
            if parsed.scheme not in ('http', 'https') or not on_site(parsed.hostname or '', host_of(self.base)):
                return
            match = _PATH.search(parsed.path)
            if not match:
                return
            values = parse_qs(parsed.query, max_num_fields=50).get('ver', [])
            # Bundled libraries often publish their own version, not the plugin's.
            segments = parsed.path[match.end():].lower().split('/')
            is_library = any(part in ('lib', 'libs', 'vendor', 'node_modules') for part in segments[:-1])
            version = values[0] if not is_library and len(values) == 1 and _VERSION.fullmatch(values[0]) else None
            self.items.append({'kind': 'plugin' if match.group(1).lower() == 'plugins' else 'theme',
                               'slug': match.group(2).lower(), 'version': version, 'source': 'html_asset'})
        except ValueError:
            return


def extract_components(html, page_url):
    parser = _Assets(page_url)
    if isinstance(html, str):
        parser.feed(html[:_MAX_HTML])
    return merge_components([parser.items])


def merge_components(groups):
    result = {}
    for group in groups:
        for item in group:
            key = (item['kind'], item['slug'])
            if key not in result:
                if len(result) >= _MAX_COMPONENTS:
                    continue
                result[key] = dict(item, _versions=set(), _conflict=False)
            if item.get('version_conflict'):
                result[key]['_conflict'] = True
            if item.get('version'):
                result[key]['_versions'].add(item['version'])
    output = []
    for item in result.values():
        versions = item.pop('_versions')
        conflict = item.pop('_conflict') or len(versions) > 1
        item['version'] = next(iter(versions)) if len(versions) == 1 and not conflict else None
        if conflict:
            item['version_conflict'] = True
        output.append(item)
    return output
