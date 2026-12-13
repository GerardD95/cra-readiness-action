'use strict';
const fs = require('fs');
const path = require('path');

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', 'target', '.venv']);

function walk(root, maxDepth = 4, depth = 0, out = []) {
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const full = path.join(root, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name) || depth >= maxDepth) continue;
      walk(full, maxDepth, depth + 1, out);
    } else if (e.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function buildContext(root) {
  const files = walk(root).map((f) => path.relative(root, f).split(path.sep).join('/'));
  const lower = files.map((f) => f.toLowerCase());
  const read = (rel) => {
    try {
      return fs.readFileSync(path.join(root, rel), 'utf8').slice(0, 200000);
    } catch {
      return '';
    }
  };
  const find = (re) => files.filter((f, i) => re.test(lower[i]));
  const workflows = find(/^\.github\/workflows\/[^/]+\.ya?ml$/);
  const workflowText = workflows.map(read).join('\n').toLowerCase();
  const securityFile = find(/^(\.github\/|docs\/)?security(\.md|\.rst|\.txt)?$/)[0];
  const securityText = securityFile ? read(securityFile).toLowerCase() : '';
  const docText = find(/^(readme|contributing|docs\/[^/]+)\.(md|rst|txt)$/)
    .map(read)
    .join('\n')
    .toLowerCase();
  return { root, files, lower, find, read, workflows, workflowText, securityFile, securityText, docText };
}

// Rules are indicative repo-hygiene signals mapped loosely to CRA themes.
// They are NOT a conformity assessment and NOT legal advice.
const RULES = [
  {
    id: 'vuln-policy',
    title: 'Vulnerability disclosure policy (SECURITY.md)',
    cra: 'Annex I Part II (5), Art. 13(8)',
    weight: 3,
    check: (c) => !!c.securityFile,
    fix: 'Add a SECURITY.md describing how to report vulnerabilities and what reporters can expect.',
  },
  {
    id: 'vuln-contact',
    title: 'Security contact or private reporting channel',
    cra: 'Annex I Part II (5)-(6)',
    weight: 3,
    check: (c) =>
      /[\w.+-]+@[\w-]+\.[\w.-]+/.test(c.securityText) ||
      /security\/advisories|private vulnerability|report a vulnerability|security advisor/.test(c.securityText),
    fix: 'In SECURITY.md, give a monitored email or enable GitHub private vulnerability reporting and link it.',
  },
  {
    id: 'support-period',
    title: 'Supported versions / support period stated',
    cra: 'Art. 13(8)',
    weight: 2,
    check: (c) => /supported versions|support period|end[- ]of[- ]life|\beol\b|security support/.test(c.securityText + '\n' + c.docText),
    fix: 'State which versions receive security updates and for how long.',
  },
  {
    id: 'sbom',
    title: 'Software Bill of Materials (SBOM) committed or generated in CI',
    cra: 'Annex I Part II (1)',
    weight: 3,
    check: (c) =>
      c.find(/(^|\/)(sbom|bom)[^/]*\.(json|xml)$|\.cdx\.(json|xml)$|\.spdx(\.json)?$/).length > 0 ||
      /syft|cyclonedx|spdx|sbom|anchore\/sbom-action/.test(c.workflowText),
    fix: 'Generate a CycloneDX or SPDX SBOM in CI (e.g. anchore/sbom-action) and attach it to releases.',
  },
  {
    id: 'lockfile',
    title: 'Dependency lockfile present',
    cra: 'Annex I Part II (1)',
    weight: 1,
    check: (c) =>
      c.find(/(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|pipfile\.lock|uv\.lock|cargo\.lock|go\.sum|gemfile\.lock|composer\.lock|packages\.lock\.json)$/).length > 0,
    fix: 'Commit a lockfile so dependency versions are reproducible and inventory-able.',
  },
  {
    id: 'dep-updates',
    title: 'Automated dependency updates (Dependabot / Renovate)',
    cra: 'Annex I Part II (2)',
    weight: 2,
    check: (c) => c.find(/^\.github\/dependabot\.ya?ml$|^renovate\.json5?$|^\.github\/renovate\.json5?$|^\.renovaterc/).length > 0,
    fix: 'Add .github/dependabot.yml or a Renovate config so known-vulnerable dependencies are updated promptly.',
  },
  {
    id: 'ci',
    title: 'Automated build/test pipeline (CI)',
    cra: 'Annex I Part I (secure development)',
    weight: 1,
    check: (c) => c.workflows.length > 0 || c.find(/^(\.gitlab-ci\.yml|azure-pipelines\.yml|\.circleci\/config\.yml|jenkinsfile)$/).length > 0,
    fix: 'Run builds and tests automatically on every change.',
  },
  {
    id: 'sast',
    title: 'Security scanning in CI (CodeQL, Scorecard, Trivy, etc.)',
    cra: 'Annex I Part II (3)',
    weight: 2,
    check: (c) => /codeql|scorecard|trivy|semgrep|snyk|grype|osv-scanner|bandit|gosec|dependency-review/.test(c.workflowText),
    fix: 'Add regular security testing, e.g. CodeQL, OSV-Scanner or Trivy, to CI.',
  },
  {
    id: 'security-updates',
    title: 'Security fix and advisory process described',
    cra: 'Annex I Part II (2), (4), (8)',
    weight: 2,
    check: (c) => /advisor|\bcve\b|patch|security (fix|update|release)|coordinated disclosure|disclosure/.test(c.securityText),
    fix: 'Describe how fixes are released and how users are informed (advisories, CVEs, release notes).',
  },
  {
    id: 'license',
    title: 'License file',
    cra: 'Art. 13 (component due diligence, open source)',
    weight: 1,
    check: (c) => c.find(/^(license|licence|copying)(\.[a-z]+)?$/).length > 0,
    fix: 'Add a LICENSE file so downstream manufacturers can assess use.',
  },
  {
    id: 'changelog',
    title: 'Changelog or release notes',
    cra: 'Annex II (user information), Annex I Part II (4)',
    weight: 1,
    check: (c) => c.find(/^(changelog|changes|history|news|releases)(\.[a-z]+)?$/).length > 0,
    fix: 'Keep a CHANGELOG so security-relevant changes are visible to users.',
  },
  {
    id: 'tech-doc',
    title: 'Technical documentation / risk assessment started',
    cra: 'Art. 13(2)-(3), Annex VII',
    weight: 2,
    check: (c) => c.find(/(^|\/)(threat[-_ ]?model|risk[-_ ]?assessment|technical[-_ ]?(file|documentation)|cra)[^/]*\.(md|rst|txt|pdf)$|^docs\/(security|cra)\//).length > 0,
    fix: 'Start a threat model / cybersecurity risk assessment document; the CRA technical file is built on it.',
  },
];

function evaluate(root) {
  const ctx = buildContext(root);
  const results = RULES.map((r) => ({
    id: r.id,
    title: r.title,
    cra: r.cra,
    weight: r.weight,
    passed: !!r.check(ctx),
    fix: r.fix,
  }));
  const total = results.reduce((a, r) => a + r.weight, 0);
  const got = results.reduce((a, r) => a + (r.passed ? r.weight : 0), 0);
  const score = Math.round((got / total) * 100);
  return { score, results, passedCount: results.filter((r) => r.passed).length, total: results.length };
}

const DISCLAIMER =
  'Indicative repository-hygiene signals only. This is not a CRA conformity assessment and not legal advice. ' +
  'Article references are loose pointers; check the regulation text (EU 2024/2847) and qualified counsel.';

function toMarkdown(report) {
  const lines = [];
  lines.push(`## EU CRA readiness check: ${report.score}/100`);
  lines.push('');
  lines.push(`${report.passedCount}/${report.total} signals found.`);
  lines.push('');
  lines.push('| | Signal | CRA theme | How to fix |');
  lines.push('|---|---|---|---|');
  for (const r of report.results) {
    lines.push(`| ${r.passed ? '✅' : '❌'} | ${r.title} | ${r.cra} | ${r.passed ? '' : r.fix} |`);
  }
  lines.push('');
  lines.push('Next: take the full questionnaire (process and product questions a repo scan cannot see) at https://gerardd95.github.io/cra-readiness-site/');
  lines.push('');
  lines.push(`_${DISCLAIMER}_`);
  return lines.join('\n');
}

module.exports = { evaluate, toMarkdown, RULES, DISCLAIMER };
