#!/usr/bin/env node
// Discovery 평가: 평가셋 manifest의 실사용 artifact가 원래 저장소 전체(고정 커밋)에서 자동으로 찾아지는지 잰다.
//   - artifact 재현율: manifest의 (type, root)가 discover 결과에 있는가
//   - 파일 재현율: manifest가 고른 파일(사람/규칙이 고른 핵심 파일)이 discover 파일 목록에 있는가
//   - 역할 일치율: 겹치는 파일의 role이 같은가
//   - 추가로 찾은 artifact: 라벨이 없는 것 (오탐이 아니라 평가셋에 안 넣은 것일 수 있다)
// 사용: node bin/eval-discovery.js [--md] [--ids real-001,real-002]
// 저장소 트리·파일은 data/corpus/cache/에 저장한다 (gitignore).
const fs = require('fs');
const path = require('path');
const { discover } = require('../src/discovery');
const { githubSource } = require('./discover');

const ROOT = path.join(__dirname, '..');
const CACHE = path.join(ROOT, 'data/corpus/cache');
const args = process.argv.slice(2);
const md = args.includes('--md');
const only = (args[args.indexOf('--ids') + 1] || '').split(',').filter((x) => args.includes('--ids') && x);
const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/corpus/manifest.json'), 'utf8')).artifacts.filter(
  (a) => !only.length || only.includes(a.id)
);

const norm = (r) => (!r || r === '.' ? '.' : r.replace(/\/$/, ''));
const byRepo = new Map();
for (const a of manifest) {
  const k = `${a.repo}@${a.commit}`;
  if (!byRepo.has(k)) byRepo.set(k, []);
  byRepo.get(k).push(a);
}

const rows = [];
const extra = {};
let i = 0;
for (const [k, arts] of byRepo) {
  i++;
  const [repo, commit] = k.split('@');
  process.stderr.write(`\r[${i}/${byRepo.size}] ${repo}`.padEnd(70));
  let res;
  try {
    res = discover(githubSource({ repo, ref: commit }, CACHE));
  } catch (e) {
    for (const a of arts) rows.push({ id: a.id, type: a.type, error: e.message.split('\n')[0] });
    continue;
  }
  const matched = new Set();
  for (const a of arts) {
    const root = norm(a.root);
    const same = res.artifacts.find((x) => x.type === a.type && norm(x.root) === root);
    const anyType = res.artifacts.find((x) => norm(x.root) === root);
    const hit = same || null;
    const row = { id: a.id, type: a.type, repo, root, found: Boolean(hit), foundAs: !hit && anyType ? anyType.type : null };
    if (hit) {
      matched.add(hit);
      // 하위 artifact(하위 skill 등)에 배정된 파일도 같은 설치 단위로 본다
      const got = new Map(hit.files.map((f) => [f.path, f.role]));
      for (const c of hit.children || []) {
        const kid = res.artifacts.find((x) => `${x.type}:${x.root}` === c);
        const pre = root === '.' ? kid.root : kid.root.slice(root.length + 1);
        for (const f of kid.files) if (!got.has(`${pre}/${f.path}`)) got.set(`${pre}/${f.path}`, f.role);
      }
      const want = a.files;
      const inFiles = want.filter((f) => got.has(f.path));
      row.fileRecall = [inFiles.length, want.length];
      row.roleAgree = [inFiles.filter((f) => got.get(f.path) === f.role).length, inFiles.length];
      row.missingFiles = want.filter((f) => !got.has(f.path)).map((f) => f.path);
      row.roleDiff = inFiles.filter((f) => got.get(f.path) !== f.role).map((f) => `${f.path}: ${f.role}→${got.get(f.path)}`);
      row.discoveredFiles = hit.files.length;
      row.hasDeclared = Boolean(hit.declared.readme || hit.declared.frontmatter || hit.declared.plugin || (hit.declared.package && hit.declared.package.description));
      row.children = (hit.children || []).length;
    }
    rows.push(row);
  }
  for (const x of res.artifacts) if (!matched.has(x)) extra[x.type] = (extra[x.type] || 0) + 1;
}
process.stderr.write('\r'.padEnd(72) + '\r');

const ok = rows.filter((r) => r.found);
const sum = (xs, f) => xs.reduce((s, x) => [s[0] + f(x)[0], s[1] + f(x)[1]], [0, 0]);
const pct = ([a, b]) => (b ? `${((100 * a) / b).toFixed(1)}% (${a}/${b})` : '-');
const types = [...new Set(rows.map((r) => r.type))];

const out = [];
const p = (s = '') => out.push(s);
p(md ? '## Discovery 평가' : 'Discovery 평가');
p();
p(`저장소 ${byRepo.size}개, 평가셋 artifact ${rows.length}개`);
p();
if (md) p('| 유형 | artifact 재현율 | 파일 재현율 | 역할 일치율 |'), p('|---|---|---|---|');
for (const t of [...types, '전체']) {
  const rs = t === '전체' ? rows : rows.filter((r) => r.type === t);
  const f = rs.filter((r) => r.found);
  const cells = [t, pct([f.length, rs.length]), pct(sum(f, (r) => r.fileRecall)), pct(sum(f, (r) => r.roleAgree))];
  p(md ? `| ${cells.join(' | ')} |` : `  ${cells[0].padEnd(11)} artifact ${cells[1].padEnd(16)} 파일 ${cells[2].padEnd(20)} 역할 ${cells[3]}`);
}
p();
p(`라벨 없는 artifact도 찾음: ${Object.entries(extra).map(([k, v]) => `${k} ${v}`).join(', ') || '없음'}`);
p();
const miss = rows.filter((r) => !r.found);
p(`${md ? '### ' : ''}못 찾은 artifact (${miss.length})`);
for (const r of miss) p(`- ${r.id} ${r.type} ${r.repo}/${r.root}${r.foundAs ? ` → ${r.foundAs}로 찾음` : ''}${r.error ? ` (오류: ${r.error})` : ''}`);
p();
const fmiss = ok.filter((r) => r.missingFiles.length);
p(`${md ? '### ' : ''}파일이 빠진 artifact (${fmiss.length})`);
for (const r of fmiss) p(`- ${r.id}: ${r.missingFiles.slice(0, 6).join(', ')}${r.missingFiles.length > 6 ? ` 외 ${r.missingFiles.length - 6}` : ''}`);
p();
const rdiff = ok.filter((r) => r.roleDiff.length);
p(`${md ? '### ' : ''}역할이 다른 파일 (${rdiff.reduce((s, r) => s + r.roleDiff.length, 0)})`);
for (const r of rdiff) p(`- ${r.id}: ${r.roleDiff.slice(0, 4).join('; ')}${r.roleDiff.length > 4 ? ` 외 ${r.roleDiff.length - 4}` : ''}`);
p();
p(`declared 출처 없음: ${ok.filter((r) => !r.hasDeclared).map((r) => r.id).join(', ') || '없음'}`);
console.log(out.join('\n'));
fs.writeFileSync(path.join(ROOT, 'data/corpus/discovery-eval.json'), JSON.stringify(rows, null, 1) + '\n');
