const { test } = require('node:test');
const assert = require('node:assert/strict');
const { repairPageCount } = require(process.env.REPORT_HELPER);

const pages = [
  { index: 0, url: 'https://s.test/', probe: false, loads: [] },
  { index: 1, url: 'https://s.test/test-a/', probe: true, loads: [
    { landing: 'https://s.test/test-a/' }, { landing: 'https://s.test/test-b/' },
  ] },
];
const blocks = [{ findings: [{ pages: ['https://s.test/', 'https://s.test/test-a/', 'https://s.test/test-b/'], pages_more: 0 }] }];

test('repairs a historical duplicate probe using recorded aliases', () => {
  assert.equal(repairPageCount(' · 1 finding on 3 of 2 pages', blocks, pages, false), ' · 1 finding on 2 of 2 pages');
});
test('does not guess when pages are omitted or an alias is unknown', () => {
  assert.match(repairPageCount(' · 1 finding on 3 of 2 pages', blocks, pages, true), /page count unavailable/);
  const unknown = [{ findings: [{ pages: ['https://s.test/test-unknown/'], pages_more: 0 }] }];
  assert.match(repairPageCount(' · 1 finding on 3 of 2 pages', unknown, pages, false), /page count unavailable/);
});
test('leaves valid historical and checkout totals untouched', () => {
  const summary = ' · 1 finding on 1 of 4 pages';
  assert.equal(repairPageCount(summary, blocks, pages, false), summary);
});
test('does not merge a probe redirected to another survey page', () => {
  const redirected = [pages[0], { ...pages[1], loads: [...pages[1].loads, { landing: pages[0].url }] }];
  assert.match(repairPageCount(' · 1 finding on 3 of 2 pages', blocks, redirected, false), /page count unavailable/);
});
