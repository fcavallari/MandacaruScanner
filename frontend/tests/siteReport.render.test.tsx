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


test('clean verdict qualifies an interrupted checkout and gives recorded context', () => {
  const site: any = report();
  site.verdict = { verdict: 'clean', label: 'Clean', summary: 'Clean', rules_loaded: true };
  site.blocks = [];
  site.checkout = { requested: true, state: 'stopped', reason: 'The checkout page did not load', record: { checkout_url: 'https://example.test/checkout/', stopped: 'no_checkout', steps: [{step: 'checkout', ok: false, why: 'no_checkout'}] }, notes: [], scripts: [], scripts_more: 0, conditions: {} };
  const html = render(site);
  assert.match(html, /No findings were reported on the pages checked/);
  assert.match(html, /checkout test did not finish/);
  assert.match(html, /Checkout URL:/);
  assert.match(html, /no_checkout/);
});

test('a redirected passive checkout is qualified without claiming an active test ran', () => {
  const site: any = report();
  site.verdict = { verdict: 'clean', label: 'Clean', summary: 'Clean', rules_loaded: true };
  site.blocks = [];
  site.checked.pages[1] = { ...site.checked.pages[1], probe: false, checkout: true, checkout_state: 'redirected', checkout_landing: 'https://example.test/cart/' };
  const html = render(site);
  assert.match(html, /checkout itself was not checked in the survey/);
  assert.doesNotMatch(html, /checkout test did not finish/);
});

test('grouped signatures expose individual evidence and rule names', () => {
  const site = report();
  site.blocks = [block([finding('js_wooskimmer_004'), finding('js_wooskimmer_005')])];
  const html = render(site);
  assert.match(html, /Rule:.*js_wooskimmer_004/);
  assert.match(html, /Rule:.*js_wooskimmer_005/);
  assert.doesNotMatch(html, /Show individual evidence and rules/);
});


test('a missing passive checkout does not promise a final URL', () => {
  const site: any = report();
  site.verdict = { verdict: 'clean', label: 'Clean', summary: 'Clean', rules_loaded: true };
  site.blocks = [];
  site.checked.pages[1] = { ...site.checked.pages[1], probe: false, checkout: true, checkout_state: 'not_found', checkout_landing: null };
  const html = render(site);
  assert.match(html, /checkout itself was not checked in the survey; see What was checked/);
  assert.doesNotMatch(html, /requested and final URLs/);
});

test('a skipped checkout is not described as started', () => {
  const site: any = report();
  site.checkout = { requested: true, state: 'skipped', reason: null, record: null, notes: [], scripts: [], scripts_more: 0, conditions: {} };
  const html = render(site);
  assert.match(html, /checkout test was skipped/);
  assert.doesNotMatch(html, /checkout test did not finish/);
});

test('untrusted evidence stays inert and source links come from the artifact manifest', () => {
  const site: any = report();
  const payload = '<img src=x onerror=alert(1)>';
  site.blocks[0].findings[0].details.rule = payload;
  site.blocks[0].findings[0].details.sources = ['pages/0/default/source', 'pages/0/mobile-ios/source', 'pages/missing/source'];
  site.checkout = { requested: true, state: 'stopped', reason: null, record: { checkout_url: payload, stopped: payload, steps: [] }, notes: [], scripts: [], scripts_more: 0, conditions: {} };
  const artifacts = [
    { name: 'served.html.txt', rel_path: 'pages/0/default/source/served.html.txt' },
    { name: 'served.html.txt', rel_path: 'pages/0/mobile-ios/source/served.html.txt' },
  ];
  const html = renderToStaticMarkup(<SiteReport taskId="test" result={{ site, artifacts: { artifacts } } as any} />);
  assert.doesNotMatch(html, /<img src=x/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /pages\/0\/default\/source\/served\.html\.txt/);
  assert.match(html, /1 more in Details/);
  assert.doesNotMatch(html, /pages\/missing\/source/);
  assert.match(html, /rel="noreferrer"/);
});
