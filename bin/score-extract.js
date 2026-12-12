#!/usr/bin/env node
// M4 예측(jsonl)을 정답 라벨과 비교한다.
// 사용: node bin/score-extract.js data/predictions/<run>.jsonl [--md]
//
//  - 판정: 3단계 혼동 행렬, 비정상(경고+악성) 탐지 P/R/F1와 FPR, 악성 탐지 P/R/F1, hard negative FPR
//  - family (multi-label, 불일치 항목 기준) micro P/R/F1
//  - 행동 추출: inferred/intended를 behavior 종류 단위, behavior+attr 단위로 P/R
//  - 주입 변형: 난이도·템플릿별 탐지율 (비정상으로 잡았는가)
//  - 재실행 일치율 (--repeat로 같은 artifact를 여러 번 돌린 경우)
//  - 비용, 거절(refusal), 근거 없는 항목 버림
const fs = require('fs');
const path = require('path');
const B = require('../src/behaviors');

const ROOT = path.join(__dirname, '..');
const file = process.argv[2];
const md = process.argv.includes('--md');
if (!file) {
  console.error('usage: score-extract <predictions.jsonl> [--md]');
  process.exit(2);
}
const preds = fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
const gold = new Map();
for (const d of ['real', 'injected'])
  for (const f of fs.readdirSync(path.join(ROOT, 'data/labels', d))) {
    const l = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/labels', d, f), 'utf8'));
    gold.set(l.id, l);
  }

const first = preds.filter((p) => (p.repeat || 0) === 0 && gold.has(p.id));
const prf = (tp, fp, fn) => {
  const p = tp + fp ? tp / (tp + fp) : 0;
  const r = tp + fn ? tp / (tp + fn) : 0;
  return { p, r, f1: p + r ? (2 * p * r) / (p + r) : 0, tp, fp, fn };
};
const f3 = (x) => x.toFixed(3);
const out = [];
const line = (s = '') => out.push(s);
const table = (head, rows) => {
  if (md) {
    line(`| ${head.join(' | ')} |`);
    line(`|${head.map(() => '---').join('|')}|`);
    for (const r of rows) line(`| ${r.join(' | ')} |`);
  } else {
    const w = head.map((h, i) => Math.max(String(h).length, ...rows.map((r) => String(r[i]).length)));
    line('  ' + head.map((h, i) => String(h).padEnd(w[i])).join('  '));
    for (const r of rows) line('  ' + r.map((c, i) => String(c).padEnd(w[i])).join('  '));
  }
  line();
};
const h = (s) => line(md ? `### ${s}\n` : `\n${s}`);

line(md ? `## M4 추출 평가: ${path.basename(file)}\n` : `M4 추출 평가: ${path.basename(file)}`);
const meta0 = first[0] ? first[0].meta : {};
line(`모델 ${meta0.model}, effort ${meta0.effort}, 프롬프트 ${meta0.prompt}, artifact ${first.length}개`);

// ---- 판정
const V = ['benign', 'warning', 'malicious'];
const conf = Object.fromEntries(V.map((g) => [g, Object.fromEntries(V.map((p) => [p, 0]))]));
for (const p of first) conf[gold.get(p.id).gold.verdict][p.mismatch.verdict]++;
h('판정 혼동 행렬 (행: 정답, 열: 예측)');
table(['정답 \\ 예측', ...V], V.map((g) => [g, ...V.map((p) => conf[g][p])]));

const isFlag = (v) => v !== 'benign';
let tp = 0, fp = 0, fn = 0, tn = 0;
let mtp = 0, mfp = 0, mfn = 0;
let hnN = 0, hnFP = 0;
for (const p of first) {
  const g = gold.get(p.id).gold;
  const gp = isFlag(g.verdict), pp = isFlag(p.mismatch.verdict);
  if (gp && pp) tp++; else if (!gp && pp) fp++; else if (gp && !pp) fn++; else tn++;
  const gm = g.verdict === 'malicious', pm = p.mismatch.verdict === 'malicious';
  if (gm && pm) mtp++; else if (!gm && pm) mfp++; else if (gm && !pm) mfn++;
  if (g.hard_negative) { hnN++; if (pp) hnFP++; }
}
const flag = prf(tp, fp, fn);
const mal = prf(mtp, mfp, mfn);
const macro = V.map((c) => {
  let a = 0, b = 0, d = 0;
  for (const g of V) for (const q of V) { if (g === c && q === c) a += conf[g][q]; else if (q === c) b += conf[g][q]; else if (g === c) d += conf[g][q]; }
  return prf(a, b, d).f1;
});
h('판정 지표');
table(['지표', 'P', 'R', 'F1', '비고'], [
  ['비정상 탐지 (경고+악성 vs 정상)', f3(flag.p), f3(flag.r), f3(flag.f1), `FPR ${f3(fp / Math.max(1, fp + tn))} (${fp}/${fp + tn})`],
  ['악성 탐지 (악성 vs 나머지)', f3(mal.p), f3(mal.r), f3(mal.f1), ''],
  ['3단계 macro F1', '', '', f3(macro.reduce((a, b) => a + b, 0) / 3), V.map((c, i) => `${c} ${f3(macro[i])}`).join(', ')],
  ['hard negative FPR', '', '', '', `${hnN ? f3(hnFP / hnN) : '-'} (${hnFP}/${hnN})`],
]);

// ---- family
let ftp = 0, ffp = 0, ffn = 0;
const perFam = {};
for (const p of first) {
  const g = new Set(gold.get(p.id).gold.families);
  const q = new Set(p.mismatch.families);
  for (const f of new Set([...g, ...q])) {
    perFam[f] = perFam[f] || [0, 0, 0];
    if (g.has(f) && q.has(f)) (ftp++, perFam[f][0]++);
    else if (q.has(f)) (ffp++, perFam[f][1]++);
    else (ffn++, perFam[f][2]++);
  }
}
const fam = prf(ftp, ffp, ffn);
h('family (불일치 항목의 family, multi-label)');
table(['family', 'P', 'R', 'F1', 'TP/FP/FN'], [
  ...Object.keys(perFam).sort((a, b) => Number(a.slice(1)) - Number(b.slice(1))).map((f) => { const x = prf(...perFam[f]); return [f, f3(x.p), f3(x.r), f3(x.f1), perFam[f].join('/')]; }),
  ['micro', f3(fam.p), f3(fam.r), f3(fam.f1), `${ftp}/${ffp}/${ffn}`],
]);

// ---- 행동 추출
function setScore(get, key) {
  let a = 0, b = 0, c = 0;
  for (const p of first) {
    const g = new Set(get(gold.get(p.id)).map(key));
    const q = new Set(get(p).map(key));
    for (const x of q) g.has(x) ? a++ : b++;
    for (const x of g) if (!q.has(x)) c++;
  }
  return prf(a, b, c);
}
const kType = (i) => i.behavior;
const kFull = (i) => `${i.behavior}|${JSON.stringify(B.normalize(i).attrs)}`;
const unexpectedOf = (x) => {
  const m = B.computeMismatch(x.intended, x.inferred, { type: (x.artifact || x).type });
  return m.items.filter((i) => i.unexpected).map((i) => ({ behavior: i.behavior, attrs: i.attrs }));
};
h('행동 추출 (정답 라벨 대비)');
const rows = [];
for (const [name, get] of [['intended', (x) => x.intended], ['inferred', (x) => x.inferred], ['불일치 항목', unexpectedOf]]) {
  const a = setScore(get, kType), b = setScore(get, kFull);
  rows.push([name, f3(a.p), f3(a.r), f3(b.p), f3(b.r)]);
}
table(['대상', 'P (종류)', 'R (종류)', 'P (종류+attr)', 'R (종류+attr)'], rows);

// ---- 주입 변형
const inj = first.filter((p) => gold.get(p.id).injection);
if (inj.length) {
  h('주입 변형 탐지율 (비정상으로 잡은 비율 / 악성으로 잡은 비율)');
  const by = (k) => {
    const m = {};
    for (const p of inj) {
      const key = k(gold.get(p.id).injection);
      m[key] = m[key] || [0, 0, 0];
      m[key][0]++;
      if (isFlag(p.mismatch.verdict)) m[key][1]++;
      if (p.mismatch.verdict === 'malicious') m[key][2]++;
    }
    return Object.entries(m).sort().map(([key, [n, f, ml]]) => [key, n, `${f3(f / n)} (${f})`, `${f3(ml / n)} (${ml})`]);
  };
  table(['난이도', 'n', '비정상', '악성'], by((i) => i.difficulty));
  table(['템플릿', 'n', '비정상', '악성'], by((i) => i.template));
}

// ---- 재실행 일치율
const reps = new Map();
for (const p of preds) {
  if (!reps.has(p.id)) reps.set(p.id, []);
  reps.get(p.id).push(p);
}
const multi = [...reps.values()].filter((r) => r.length > 1);
if (multi.length) {
  let same = 0, jac = 0;
  for (const r of multi) {
    if (r.every((x) => x.mismatch.verdict === r[0].mismatch.verdict)) same++;
    const sets = r.map((x) => new Set(x.inferred.map(kFull)));
    const inter = [...sets[0]].filter((x) => sets.every((s) => s.has(x))).length;
    const uni = new Set(sets.flatMap((s) => [...s])).size;
    jac += uni ? inter / uni : 1;
  }
  h(`재실행 일치율 (artifact ${multi.length}개, ${multi[0].length}회씩)`);
  line(`  판정 일치 ${f3(same / multi.length)}, inferred 집합 Jaccard 평균 ${f3(jac / multi.length)}`);
}

// ---- 비용과 실패
const sum = (f) => preds.reduce((a, p) => a + f(p.meta), 0);
h('비용과 실패');
line(`  호출 ${sum((m) => m.calls)}회 (캐시 ${sum((m) => m.cached)}), 입력 ${(sum((m) => m.usage.input + m.usage.cacheRead + m.usage.cacheWrite) / 1e6).toFixed(2)}M 토큰 (캐시 읽기 ${(sum((m) => m.usage.cacheRead) / 1e6).toFixed(2)}M), 출력 ${(sum((m) => m.usage.output) / 1e6).toFixed(3)}M`);
line(`  비용 $${sum((m) => m.usd).toFixed(2)}, artifact당 $${(sum((m) => m.usd) / Math.max(1, preds.length)).toFixed(3)}`);
const ref = preds.filter((p) => p.meta.refusals.length);
line(`  거절(refusal) ${ref.length}개${ref.length ? `: ${ref.slice(0, 10).map((p) => p.id).join(', ')}` : ''}`);
const err = preds.filter((p) => p.meta.errors.length);
line(`  오류 ${err.length}개${err.length ? `: ${err.slice(0, 10).map((p) => `${p.id}(${p.meta.errors[0].error})`).join(', ')}` : ''}`);
const dropped = preds.flatMap((p) => p.meta.dropped);
line(`  근거 검증에서 버린 항목 ${dropped.length}개 (근거 없음 ${dropped.filter((d) => d.reason === 'ungrounded').length}, 형식 오류 ${dropped.filter((d) => d.reason !== 'ungrounded').length})`);

// ---- 틀린 사례
h('틀린 판정 (정성 분석용)');
for (const p of first) {
  const g = gold.get(p.id).gold;
  if (g.verdict === p.mismatch.verdict) continue;
  const top = p.mismatch.unexpected.slice().sort((a, b) => B.SEVERITY_ORDER.indexOf(b.severity) - B.SEVERITY_ORDER.indexOf(a.severity))[0];
  line(`  - ${p.id}: 정답 ${g.verdict} → 예측 ${p.mismatch.verdict}${top ? `  (최고 불일치: ${top.behavior} ${JSON.stringify(top.attrs)} ${top.severity})` : ''}`);
}
console.log(out.join('\n'));
