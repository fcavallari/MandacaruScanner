import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import SiteReport from '../src/components/SiteReport';

const home = 'https://example.test/';
const probe = 'https://example.test/test-a/';
const alias = 'https://example.test/test-b/';
const load = (profile: string, landing: string, state = 'checked', reason: string | null = null) =>
  ({ profile, landing, state, reason, status: 200, screenshot: null, score: 0 });
const finding = (rule = 'js_wooskimmer_004') => ({
  id: rule, kind: 'yara', severity: 'compromised', message: 'skimmer', origin: 'served',
  visitors: ['default'], all_visitors: false, pages: [home], pages_more: 0,
  snippet: null, loaded: [], loaded_more: 0, loaded_by: [], loaded_by_more: 0,
  details: { rule, profiles: ['default'], sources: ['pages/0/default/source'], screenshots: [], scoring: [], initiator: null },
});
const block = (findings = [finding()]) => ({ location: home, location_kind: 'page', findings, findings_more: 0 });
const report = () => ({
  site: 'example.test', entered: home, redirected_from: null,
  verdict: { verdict: 'compromised', label: 'Compromised', summary: 'Compromised · 1 finding on 1 of 2 pages', rules_loaded: true },
  blocks: [block()], blocks_more: 0, findings_more_total: 0, notes: [], blocked_hosts: [],
  external_scripts: { hosts: [], hosts_more: 0, urls_more: 0 },
  checked: { rules: 1, total: 3, not_checked: 0, scripts_scanned: 0, frames_scanned: 0, pages: [
    { index: 0, url: home, loads: [load('default', home)] },
    { index: 1, url: probe, probe: true, loads: [load('default', probe), load('mobile-ios', alias)] },
  ] },
});
const render = (site: ReturnType<typeof report>) => renderToStaticMarkup(<SiteReport taskId="test" result={{ site } as any} />);

test('a finding on an alternate 404 URL prevents a clean label', () => {
  const site = report();
  site.blocks = [block([{ ...finding(), pages: [alias] }])];
  const html = render(site);
  assert.match(html, /page not found/);
  assert.doesNotMatch(html, /other page clean/);
});
test('an unrelated checked page may still be folded when no findings were omitted', () => {
  assert.match(render(report()), /other page clean/);
});
test('omitted findings or truncated pages cannot be labelled clean', () => {
  for (const kind of ['blocks', 'total', 'block', 'pages']) {
    const site = report();
    if (kind === 'blocks') site.blocks_more = 1;
    if (kind === 'total') site.findings_more_total = 1;
    if (kind === 'block') site.blocks[0].findings_more = 1;
    if (kind === 'pages') site.blocks[0].findings[0].pages_more = 1;
    assert.doesNotMatch(render(site), /other page clean/, kind);
  }
});
test('compatible skimmer rules are grouped and both details remain present', () => {
  const site = report();
  site.blocks = [block([finding('js_wooskimmer_004'), finding('js_wooskimmer_005')])];
  site.verdict.summary = 'Compromised · 2 findings on 1 of 2 pages';
  const html = render(site);
  assert.match(html, /2 rule matches on 1 of 2 pages/);
  assert.match(html, /2 skimmer signature matches/);
  assert.match(html, /js_wooskimmer_004/);
  assert.match(html, /js_wooskimmer_005/);
});
test('different severity or truncated pages keep signatures separate', () => {
  for (const different of [{ severity: 'suspicious' }, { pages_more: 1 }]) {
    const site = report();
    site.blocks = [block([finding(), { ...finding('js_wooskimmer_005'), ...different }])];
    assert.doesNotMatch(render(site), /2 skimmer signature matches/);
  }
});
test('partial homepage is distinguished from a blocked profile', () => {
  const site: any = report();
  site.challenge = { vendor: 'cloudflare', loads: 1, of: 3, homepage: true };
  site.checked.pages[0].loads = [load('default', home, 'partial'), load('mobile-ios', home, 'not_checked', 'challenge')];
  const html = render(site);
  assert.match(html, /partially checked with Default desktop/);
  assert.match(html, /1 profile blocked/);
});
test('omitted findings do not get renamed to rule matches', () => {
  const site = report();
  site.blocks[0].findings_more = 1;
  site.verdict.summary = 'Compromised · 2 findings on 1 of 2 pages';
  const html = render(site);
  assert.match(html, /2 findings on 1 of 2 pages/);
  assert.doesNotMatch(html, /2 rule matches/);
});
