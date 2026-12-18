const esbuild = require('esbuild');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');

async function run() {
  const dir = mkdtempSync(join(tmpdir(), 'mandacaru-frontend-tests-'));
  try {
    const helper = join(dir, 'helper.cjs');
    const renderTests = join(dir, 'render.test.cjs');
    const common = { bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' };
    await esbuild.build({ ...common, entryPoints: ['src/lib/reportPresentation.ts'], outfile: helper });
    await esbuild.build({ ...common, entryPoints: ['tests/siteReport.render.test.tsx'], outfile: renderTests, define: { 'import.meta.env': '{}' } });
    const result = spawnSync(process.execPath, ['--test', 'tests/reportPresentation.test.cjs', renderTests], {
      stdio: 'inherit', env: { ...process.env, REPORT_HELPER: helper },
    });
    if (result.error) throw result.error;
    process.exitCode = result.status ?? 1;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
