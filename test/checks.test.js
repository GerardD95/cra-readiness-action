'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { evaluate, toMarkdown, RULES } = require('../src/checks');

function repo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cra-'));
  for (const [f, content] of Object.entries(files)) {
    const p = path.join(dir, f);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
  return dir;
}

test('empty repo scores 0', () => {
  const r = evaluate(repo({ 'a.txt': 'x' }));
  assert.strictEqual(r.score, 0);
  assert.strictEqual(r.passedCount, 0);
});

test('well-prepared repo scores 100', () => {
  const dir = repo({
    'SECURITY.md': '# Security\nSupported versions: 2.x\nEmail security@example.com. We publish advisories and CVE patches.',
    'LICENSE': 'MIT',
    'CHANGELOG.md': '# c',
    'package-lock.json': '{}',
    '.github/dependabot.yml': 'version: 2',
    '.github/workflows/ci.yml': 'jobs: {}\n# uses: anchore/sbom-action\n# github/codeql-action',
    'docs/threat-model.md': '# tm',
  });
  const r = evaluate(dir);
  assert.strictEqual(r.score, 100, JSON.stringify(r.results.filter((x) => !x.passed)));
});

test('SECURITY.md without contact fails contact rule only', () => {
  const r = evaluate(repo({ 'SECURITY.md': 'Please be nice.' }));
  const by = Object.fromEntries(r.results.map((x) => [x.id, x.passed]));
  assert.strictEqual(by['vuln-policy'], true);
  assert.strictEqual(by['vuln-contact'], false);
});

test('node_modules is ignored', () => {
  const r = evaluate(repo({ 'node_modules/x/SECURITY.md': 'a@b.co', 'node_modules/x/LICENSE': 'x' }));
  assert.strictEqual(r.score, 0);
});

test('markdown contains disclaimer and rule count', () => {
  const md = toMarkdown(evaluate(repo({})));
  assert.match(md, /not legal advice/);
  assert.strictEqual((md.match(/❌/g) || []).length, RULES.length);
});

test('CLI honors fail-under and writes outputs', () => {
  const dir = repo({ 'LICENSE': 'MIT' });
  const out = path.join(dir, 'out.txt');
  fs.writeFileSync(out, '');
  const run = (failUnder) =>
    spawnSync('node', [path.join(__dirname, '../src/main.js')], {
      env: { ...process.env, INPUT_PATH: dir, 'INPUT_FAIL-UNDER': failUnder, GITHUB_OUTPUT: out },
      encoding: 'utf8',
    });
  assert.strictEqual(run('0').status, 0);
  assert.match(fs.readFileSync(out, 'utf8'), /score=\d+/);
  assert.strictEqual(run('90').status, 1);
  assert.strictEqual(run('abc').status, 2);
});
