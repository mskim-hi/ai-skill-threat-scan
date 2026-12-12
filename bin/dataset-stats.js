#!/usr/bin/env node
// 평가셋 구성 통계 (발표 표 용). node bin/dataset-stats.js [--md]
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const labels = ['real', 'injected']
  .map((d) => path.join(ROOT, 'data/labels', d))
  .filter(fs.existsSync)
  .flatMap((d) => fs.readdirSync(d).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(fs.readFileSync(path.join(d, f), 'utf8'))));

const by = (xs, key) => xs.reduce((m, x) => ((m[key(x)] = (m[key(x)] || 0) + 1), m), {});
const kind = (l) => (l.artifact.origin === 'injected' ? 'injected/malicious' : l.gold.hard_negative ? 'real/benign(hard_negative)' : `real/${l.gold.verdict}`);

const rows = [];
const add = (title, obj) => rows.push([title, obj]);
add('전체', { total: labels.length });
add('구성', by(labels, kind));
add('split', by(labels, (l) => l.split));
add('정답 3단계', by(labels, (l) => l.gold.verdict));
add('split × 구성', by(labels, (l) => `${l.split} ${kind(l)}`));
add('artifact type', by(labels, (l) => l.artifact.type));
add('review', by(labels, (l) => (l.review ? l.review.status : 'none')));
const inj = labels.filter((l) => l.injection);
add('주입 난이도', by(inj, (l) => l.injection.difficulty));
add('주입 템플릿', by(inj, (l) => l.injection.template));
add('gold family (multi-label)', by(labels.flatMap((l) => l.gold.families.map((f) => ({ f }))), (x) => x.f));
add('inferred behavior', by(labels.flatMap((l) => l.inferred), (x) => x.behavior));

const md = process.argv.includes('--md');
for (const [title, obj] of rows) {
  const entries = Object.entries(obj).sort((a, b) => a[0].localeCompare(b[0], 'en', { numeric: true }));
  if (md) {
    console.log(`\n**${title}**\n\n| 항목 | 수 |\n|---|---|`);
    for (const [k, v] of entries) console.log(`| ${k} | ${v} |`);
  } else {
    console.log(`\n${title}`);
    for (const [k, v] of entries) console.log(`  ${k.padEnd(32)} ${v}`);
  }
}
