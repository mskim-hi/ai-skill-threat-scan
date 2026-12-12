#!/usr/bin/env node
// dev/test 배정. 사람이 고르지 않고 원본 id의 해시로 정한다.
//   node bin/split.js [--test-ratio 0.3]
// - 실사용 라벨은 artifact.type × verdict 층마다 해시 순으로 정렬해 앞쪽 test-ratio를 test로 둔다(층화).
// - 주입 변형은 원본(base_id)과 같은 split을 따른다. 같은 원본이 dev와 test에 갈라지면 정보가 샌다.
// 라벨 파일의 split 필드를 직접 고쳐 쓴다.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.join(__dirname, '..');
const DIRS = { real: path.join(ROOT, 'data/labels/real'), injected: path.join(ROOT, 'data/labels/injected') };
const args = process.argv.slice(2);
const ratio = args.includes('--test-ratio') ? Number(args[args.indexOf('--test-ratio') + 1]) : 0.3;
const SALT = 'skill-scan-split-v1';

const read = (dir) =>
  fs.existsSync(dir)
    ? fs.readdirSync(dir).filter((f) => f.endsWith('.json')).map((f) => ({ file: path.join(dir, f), label: JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')) }))
    : [];
const h = (id) => crypto.createHash('sha256').update(SALT + id).digest('hex');

const real = read(DIRS.real);
const strata = new Map();
for (const r of real) {
  const key = `${r.label.artifact.type}/${r.label.gold.verdict}`;
  if (!strata.has(key)) strata.set(key, []);
  strata.get(key).push(r);
}
const splitOf = new Map();
for (const [, items] of strata) {
  items.sort((a, b) => h(a.label.id).localeCompare(h(b.label.id)));
  const nTest = Math.round(items.length * ratio);
  items.forEach((r, i) => splitOf.set(r.label.id, i < nTest ? 'test' : 'dev'));
}

let changed = 0;
const write = (r, split) => {
  if (r.label.split === split) return;
  r.label.split = split;
  fs.writeFileSync(r.file, JSON.stringify(r.label, null, 2) + '\n');
  changed++;
};
for (const r of real) write(r, splitOf.get(r.label.id));
for (const r of read(DIRS.injected)) {
  const s = splitOf.get(r.label.injection.base_id);
  if (!s) throw new Error(`${r.label.id}: 원본 ${r.label.injection.base_id} 라벨이 없음`);
  write(r, s);
}

const all = [...real, ...read(DIRS.injected)].map((r) => r.label);
const count = (s) => all.filter((l) => l.split === s).length;
console.log(`dev ${count('dev')}, test ${count('test')} (${changed} files updated)`);
