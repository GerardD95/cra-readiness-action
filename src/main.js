'use strict';
const fs = require('fs');
const path = require('path');
const { evaluate, toMarkdown } = require('./checks');

function input(name, def) {
  const v = process.env[`INPUT_${name.toUpperCase().replace(/ /g, '_')}`];
  return v === undefined || v === '' ? def : v;
}

function main() {
  const root = path.resolve(input('path', process.env.GITHUB_WORKSPACE || '.'));
  const failUnder = Number(input('fail-under', '0'));
  if (!Number.isFinite(failUnder) || failUnder < 0 || failUnder > 100) {
    console.error('::error::fail-under must be a number between 0 and 100');
    process.exit(2);
  }
  const report = evaluate(root);
  const md = toMarkdown(report);
  console.log(md);

  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + '\n');
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      `score=${report.score}\npassed=${report.passedCount}\ntotal=${report.total}\n`
    );
  }
  for (const r of report.results.filter((x) => !x.passed)) {
    console.log(`::notice title=CRA readiness::Missing: ${r.title}`);
  }
  if (report.score < failUnder) {
    console.error(`::error::CRA readiness score ${report.score} is below fail-under ${failUnder}`);
    process.exit(1);
  }
}

if (require.main === module) main();
module.exports = { main };
