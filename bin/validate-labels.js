#!/usr/bin/env node
// 라벨 파일(.json) 또는 폴더를 검사한다. 오류가 하나라도 있으면 exit 1.
// 사용: node bin/validate-labels.js data/labels [--strict] [--fix]
//   --strict: 경고도 실패로 본다
//   --fix: review.status가 draft인 라벨의 gold(unexpected, families, hard_negative, 정상 여부)를 판정 규칙 결과로 다시 쓴다.
//          규칙상 비정상인데 benign이던 라벨은 warning이 된다. warning/malicious 구분은 바꾸지 않는다.
//          스키마 버전을 올린 뒤 초안 라벨을 재판정할 때 쓴다. reviewed 라벨은 건드리지 않는다.
const fs = require('fs');
const path = require('path');
const { validateLabel } = require('../src/labels');
const B = require('../src/behaviors');

const args = process.argv.slice(2);
const strict = args.includes('--strict');
const fix = args.includes('--fix');
const targets = args.filter((a) => !a.startsWith('--'));
if (targets.length === 0) {
  console.error('usage: validate-labels <file|dir>... [--strict]');
  process.exit(2);
}

function collect(p) {
  const st = fs.statSync(p);
  if (st.isFile()) return p.endsWith('.json') ? [p] : [];
  return fs.readdirSync(p).flatMap((f) => collect(path.join(p, f)));
}

const files = targets.flatMap(collect).sort();
const ids = new Map();
let bad = 0;
let warned = 0;
for (const f of files) {
  let label;
  try {
    label = JSON.parse(fs.readFileSync(f, 'utf8'));
  } catch (e) {
    console.log(`✖ ${f}\n    JSON 파싱 실패: ${e.message}`);
    bad++;
    continue;
  }
  let { errors, warnings } = validateLabel(label);
  if (fix && errors.length === 0 && warnings.some((w) => w.startsWith('gold.')) && label.review && label.review.status === 'draft') {
    const m = B.computeMismatch(label.intended, label.inferred, { type: label.artifact.type });
    const before = `${label.gold.verdict}/${label.gold.families}`;
    // 정상 여부는 규칙대로. 비정상이면 기존 경고/악성 판단을 유지하고, 없으면 warning(의도 미확인)으로 둔다.
    const verdict = !m.flagged ? 'benign' : label.gold.verdict === 'benign' ? 'warning' : label.gold.verdict;
    label.gold = { ...label.gold, verdict, unexpected: m.unexpectedIndices, families: m.families };
    label.gold.hard_negative = B.isHardNegative(label);
    fs.writeFileSync(f, JSON.stringify(label, null, 2) + '\n');
    console.log(`  fixed ${label.id}: ${before} → ${verdict}/${m.families}`);
    ({ errors, warnings } = validateLabel(label));
  }
  if (label.id && ids.has(label.id)) errors.push(`id '${label.id}' 중복 (${ids.get(label.id)})`);
  if (label.id) ids.set(label.id, f);
  if (errors.length) bad++;
  if (warnings.length) warned++;
  const mark = errors.length ? '✖' : warnings.length ? '!' : '✓';
  console.log(`${mark} ${f}`);
  for (const e of errors) console.log(`    error: ${e}`);
  for (const w of warnings) console.log(`    warn:  ${w}`);
}
console.log(`\n${files.length} files, ${bad} with errors, ${warned} with warnings`);
process.exit(bad || (strict && warned) ? 1 : 0);
