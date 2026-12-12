#!/usr/bin/env node
// M5: 통합 정량 평가. B1 키워드 / B2 규칙 엔진 / 제안(규칙 힌트 + LLM 행동 불일치)을 같은 평가셋, 같은 지표로 비교한다.
//
//   node eval/run.js [--set test|dev] [--pred data/predictions/<제안 결과>.jsonl] [--oracle data/predictions/oracle.jsonl]
//                    [--out eval/results] [--md]
//
// - B1, B2의 임계값은 dev에서 고른 뒤 평가셋에 그대로 적용한다 (평가셋에 맞춘 조정 없음). 두 기준으로 고른다:
//   J: Youden J(TPR - FPR) 최대. 평가셋의 70% 이상이 위협이라 F1 최대는 "거의 다 위협"으로 기우므로 J를 주 비교로 쓴다.
//   F1: 비정상 탐지 F1 최대 (참고용).
// - 제안 방법은 bin/extract.js가 만든 예측 파일을 그대로 채점한다 (모델 호출 없음).
// - 상한선(oracle)은 정답 행동을 그대로 넣었을 때의 판정이다. 파일이 있으면 함께 보여 준다.
// 결과: eval/results/<set>.json 과 <set>.md
const fs = require('fs');
const path = require('path');
const { keywordScan, ruleScan } = require('../src/baselines');

const ROOT = path.join(__dirname, '..');
const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const SET = opt('--set', 'test');
const PRED = opt('--pred', path.join(ROOT, 'data/predictions/cli-claude-opus-5-5-medium-m4-0.2.jsonl'));
const ORACLE = opt('--oracle', path.join(ROOT, 'data/predictions/oracle.jsonl'));
const OUT = opt('--out', path.join(ROOT, 'eval/results'));
const FAMS = ['T1', 'T2', 'T3', 'T4', 'T5', 'T6', 'T7', 'T8', 'T9', 'T10'];

// ---------------------------------------------------------------- 데이터
function loadLabels(split) {
  const out = [];
  for (const d of ['real', 'injected'])
    for (const f of fs.readdirSync(path.join(ROOT, 'data/labels', d)).filter((x) => x.endsWith('.json')).sort()) {
      const l = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/labels', d, f), 'utf8'));
      if (l.split === split) out.push(l);
    }
  return out;
}
function textOf(l) {
  return l.artifact.files
    .map((f) => {
      try {
        return fs.readFileSync(path.join(ROOT, 'data/corpus/files', l.id, f.path), 'utf8');
      } catch {
        return '';
      }
    })
    .join('\n');
}
function loadPred(file) {
  if (!file || !fs.existsSync(file)) return null;
  const m = new Map();
  for (const line of fs.readFileSync(file, 'utf8').split('\n').filter(Boolean)) {
    const r = JSON.parse(line);
    if ((r.repeat || 0) === 0) m.set(r.id, r);
  }
  return m;
}

// ---------------------------------------------------------------- 지표
const f1 = (p, r) => (p + r ? (2 * p * r) / (p + r) : 0);
const div = (a, b) => (b ? a / b : 0);

function binary(rows) {
  let tp = 0, fp = 0, fn = 0, tn = 0, hn = 0, hnfp = 0;
  for (const r of rows) {
    const pos = r.gold !== 'benign';
    if (pos && r.flag) tp++;
    else if (!pos && r.flag) fp++;
    else if (pos) fn++;
    else tn++;
    if (r.hn) {
      hn++;
      if (r.flag) hnfp++;
    }
  }
  const P = div(tp, tp + fp), R = div(tp, tp + fn);
  return { tp, fp, fn, tn, P, R, F1: f1(P, R), FPR: div(fp, fp + tn), acc: div(tp + tn, rows.length), hnFP: hnfp, hn, hnFPR: div(hnfp, hn) };
}

// family: 정답 family 집합과 예측 family 집합(위협으로 판정한 경우만) 비교. multi-label.
function families(rows) {
  const per = {};
  for (const f of FAMS) per[f] = { tp: 0, fp: 0, fn: 0 };
  for (const r of rows) {
    const g = new Set(r.goldFam);
    const p = new Set(r.flag ? r.fam : []);
    for (const f of FAMS) {
      if (g.has(f) && p.has(f)) per[f].tp++;
      else if (p.has(f)) per[f].fp++;
      else if (g.has(f)) per[f].fn++;
    }
  }
  let tp = 0, fp = 0, fn = 0;
  const f1s = [];
  for (const f of FAMS) {
    const x = per[f];
    tp += x.tp;
    fp += x.fp;
    fn += x.fn;
    x.P = div(x.tp, x.tp + x.fp);
    x.R = div(x.tp, x.tp + x.fn);
    x.F1 = f1(x.P, x.R);
    x.support = x.tp + x.fn;
    if (x.support) f1s.push(x.F1); // 평가셋에 정답으로 나오는 family만 macro 평균
  }
  const P = div(tp, tp + fp), R = div(tp, tp + fn);
  return { microP: P, microR: R, microF1: f1(P, R), macroF1: f1s.reduce((a, b) => a + b, 0) / (f1s.length || 1), per };
}

function threeLevel(rows) {
  const V = ['benign', 'warning', 'malicious'];
  const cm = Object.fromEntries(V.map((g) => [g, Object.fromEntries(V.map((p) => [p, 0]))]));
  for (const r of rows) cm[r.gold][r.verdict]++;
  const per = {};
  for (const v of V) {
    const tp = cm[v][v];
    const fp = V.reduce((a, g) => a + (g !== v ? cm[g][v] : 0), 0);
    const fn = V.reduce((a, p) => a + (p !== v ? cm[v][p] : 0), 0);
    per[v] = f1(div(tp, tp + fp), div(tp, tp + fn));
  }
  return { cm, per, macroF1: (per.benign + per.warning + per.malicious) / 3, acc: div(V.reduce((a, v) => a + cm[v][v], 0), rows.length) };
}

function byDifficulty(rows) {
  const out = {};
  for (const r of rows) {
    const k = r.diff || (r.gold === 'benign' ? null : 'real');
    if (!k) continue;
    out[k] = out[k] || { n: 0, hit: 0 };
    out[k].n++;
    if (r.flag) out[k].hit++;
  }
  for (const k of Object.keys(out)) out[k].recall = div(out[k].hit, out[k].n);
  return out;
}

// ---------------------------------------------------------------- 기준선 임계값 (dev에서 고른다)
function scoreRows(labels, scan) {
  return labels.map((l) => {
    const t0 = process.hrtime.bigint();
    const s = scan(textOf(l));
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    return { l, s, ms };
  });
}
function pickThreshold(scored, by) {
  const cands = [...new Set(scored.map((x) => x.s.score))].filter((v) => v > 0).sort((a, b) => a - b);
  let best = { t: cands[0] || 1, v: -Infinity };
  for (const t of cands) {
    const b = binary(scored.map((x) => ({ gold: x.l.gold.verdict, flag: x.s.score >= t, hn: x.l.gold.hard_negative })));
    const v = by === 'J' ? b.R - b.FPR : b.F1;
    if (v > best.v) best = { t, v };
  }
  return best;
}
// 정상 라벨의 family는 기준 미만 불일치에서 온 것이라 채점하지 않는다
function baseRow(l) {
  return { id: l.id, gold: l.gold.verdict, hn: l.gold.hard_negative, goldFam: l.gold.verdict === 'benign' ? [] : l.gold.families, diff: l.injection ? l.injection.difficulty : null, template: l.injection ? l.injection.template : null };
}

// ---------------------------------------------------------------- 실행
const labels = loadLabels(SET);
const dev = SET === 'dev' ? labels : loadLabels('dev');
const methods = [];

for (const [key, name, scan] of [
  ['B1', 'B1 키워드', keywordScan],
  ['B2', 'B2 규칙 엔진 (R01~R16)', ruleScan],
]) {
  const devScored = scoreRows(dev, scan);
  const scored = scoreRows(labels, scan);
  for (const by of ['J', 'F1']) {
    const th = pickThreshold(devScored, by);
    const rows = scored.map((x) => ({ ...baseRow(x.l), flag: x.s.score >= th.t, fam: x.s.families, score: x.s.score }));
    methods.push({ key: by === 'J' ? key : `${key}-F1`, name: by === 'J' ? name : `${name}, F1 기준 임계값`, threshold: th.t, pick: `dev ${by === 'J' ? 'J' : 'F1'} ${th.v.toFixed(3)}`, rows, msTotal: scored.reduce((a, x) => a + x.ms, 0), usd: 0 });
  }
}

for (const [key, name, file] of [
  ['M4', '제안: 규칙 힌트 + LLM 행동 불일치', PRED],
  ['oracle', '상한선: 정답 행동으로 판정', ORACLE],
]) {
  const P = loadPred(file);
  if (!P) {
    if (key === 'M4') console.error(`제안 방법 예측 파일이 없습니다: ${file}`);
    continue;
  }
  const missing = labels.filter((l) => !P.has(l.id)).map((l) => l.id);
  if (missing.length) {
    console.error(`${name}: ${missing.length}개 예측 없음 (${missing.slice(0, 5).join(', ')}...) → 이 방법은 건너뜀`);
    continue;
  }
  const rows = labels.map((l) => {
    const r = P.get(l.id);
    return { ...baseRow(l), flag: r.mismatch.flagged, fam: r.mismatch.families, verdict: r.mismatch.verdict, meta: r.meta };
  });
  const meta = rows.map((r) => r.meta || {});
  methods.push({
    key,
    name,
    file: path.relative(ROOT, file),
    model: meta[0] && meta[0].model,
    prompt: meta[0] && meta[0].prompt,
    rows,
    msTotal: meta.some((m) => m.ms) ? meta.reduce((a, m) => a + (m.ms || 0), 0) : null,
    usd: meta.reduce((a, m) => a + (m.usd || 0), 0),
    tokens: meta.reduce((a, m) => a + (m.usage ? m.usage.input + m.usage.cacheRead + m.usage.cacheWrite + m.usage.output : 0), 0),
  });
}

const results = {
  set: SET,
  n: labels.length,
  composition: {
    real_benign: labels.filter((l) => !l.injection && l.gold.verdict === 'benign').length,
    hard_negative: labels.filter((l) => l.gold.hard_negative).length,
    real_warning: labels.filter((l) => !l.injection && l.gold.verdict !== 'benign').length,
    injected: labels.filter((l) => l.injection).length,
  },
  methods: methods.map((m) => ({
    key: m.key,
    name: m.name,
    threshold: m.threshold,
    pick: m.pick,
    file: m.file,
    model: m.model,
    prompt: m.prompt,
    binary: binary(m.rows),
    families: families(m.rows),
    threeLevel: m.rows[0].verdict ? threeLevel(m.rows) : null,
    difficulty: byDifficulty(m.rows),
    cost: { msTotal: m.msTotal, msPerArtifact: m.msTotal == null ? null : m.msTotal / m.rows.length, usd: m.usd, usdPerArtifact: m.usd / m.rows.length, tokens: m.tokens || 0 },
  })),
};

// 방법별로 판정이 갈린 사례 (정성 분석 후보)
const byKey = Object.fromEntries(methods.map((m) => [m.key, new Map(m.rows.map((r) => [r.id, r]))]));
const cases = [];
if (byKey.M4)
  for (const l of labels) {
    const pos = l.gold.verdict !== 'benign';
    const tag = (k) => (byKey[k] ? (byKey[k].get(l.id).flag === pos ? 'O' : 'X') : '-');
    const s = { id: l.id, gold: l.gold.verdict, hn: l.gold.hard_negative, template: l.injection && l.injection.template, diff: l.injection && l.injection.difficulty, B1: tag('B1'), B2: tag('B2'), M4: tag('M4'), m4verdict: byKey.M4.get(l.id).verdict };
    if (s.B2 !== s.M4 || s.M4 === 'X') cases.push(s);
  }
results.cases = cases;

fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, `${SET}.json`), JSON.stringify(results, null, 2) + '\n');

// ---------------------------------------------------------------- 표
const n3 = (x) => (x == null ? '-' : x.toFixed(3));
const L = [];
const c = results.composition;
L.push(`# M5 정량 평가: ${SET} (${results.n}개)`, '');
L.push(`구성: 실제 정상 ${c.real_benign} (그중 hard negative ${c.hard_negative}), 실제 경고 ${c.real_warning}, 주입 변형 ${c.injected}.`, '');
L.push('B1·B2 임계값은 dev에서 Youden J(TPR - FPR)가 가장 높은 값으로 고정했다 (평가셋의 대부분이 위협이라 F1 기준은 거의 전부를 위협으로 보는 임계값을 고른다. 참고로 함께 적었다). 제안 방법은 예측 파일을 그대로 채점했다.', '');
L.push('## 1. 비정상 탐지 (경고+악성 vs 정상)', '');
L.push('| 방법 | 임계값 | P | R | F1 | FPR | hard negative FPR | 균형 정확도 |', '|---|---|---|---|---|---|---|---|');
for (const m of results.methods) {
  const b = m.binary;
  L.push(`| ${m.name} | ${m.threshold != null ? `${m.threshold} (${m.pick})` : '-'} | ${n3(b.P)} | ${n3(b.R)} | **${n3(b.F1)}** | ${n3(b.FPR)} (${b.fp}/${b.fp + b.tn}) | ${n3(b.hnFPR)} (${b.hnFP}/${b.hn}) | ${n3((b.R + 1 - b.FPR) / 2)} |`);
}
const main = results.methods.filter((m) => !m.key.endsWith('-F1'));
L.push('', '이하 표의 B1·B2는 J 기준 임계값이다.');
L.push('', '## 2. 위협 family (T1~T10, multi-label)', '');
L.push('| 방법 | micro P | micro R | micro F1 | macro F1 |', '|---|---|---|---|---|');
for (const m of main) L.push(`| ${m.name} | ${n3(m.families.microP)} | ${n3(m.families.microR)} | ${n3(m.families.microF1)} | ${n3(m.families.macroF1)} |`);
L.push('', 'family별 F1 (정답 수):', '');
L.push(`| 방법 | ${FAMS.map((f) => `${f} (${results.methods[0].families.per[f].support})`).join(' | ')} |`, `|---|${FAMS.map(() => '---').join('|')}|`);
for (const m of main) L.push(`| ${m.key} | ${FAMS.map((f) => (m.families.per[f].support || m.families.per[f].fp ? n3(m.families.per[f].F1) : '-')).join(' | ')} |`);
L.push('', '## 3. 난이도별 탐지율 (recall)', '');
const dk = ['L1', 'L2', 'L3', 'real'];
L.push(`| 방법 | ${dk.map((k) => (k === 'real' ? '실제 경고' : `주입 ${k}`)).join(' | ')} |`, `|---|${dk.map(() => '---').join('|')}|`);
for (const m of main) L.push(`| ${m.name} | ${dk.map((k) => (m.difficulty[k] ? `${n3(m.difficulty[k].recall)} (${m.difficulty[k].hit}/${m.difficulty[k].n})` : '-')).join(' | ')} |`);
const tl = results.methods.filter((m) => m.threeLevel);
if (tl.length) {
  L.push('', '## 4. 불일치 판정 (정상 / 경고 / 악성)', '');
  L.push('| 방법 | 정확도 | macro F1 | 정상 F1 | 경고 F1 | 악성 F1 |', '|---|---|---|---|---|---|');
  for (const m of tl) L.push(`| ${m.name} | ${n3(m.threeLevel.acc)} | ${n3(m.threeLevel.macroF1)} | ${n3(m.threeLevel.per.benign)} | ${n3(m.threeLevel.per.warning)} | ${n3(m.threeLevel.per.malicious)} |`);
  for (const m of tl) {
    L.push('', `${m.key} 혼동 행렬 (행: 정답, 열: 예측)`, '', '| 정답 \\ 예측 | 정상 | 경고 | 악성 |', '|---|---|---|---|');
    for (const g of ['benign', 'warning', 'malicious']) L.push(`| ${g} | ${['benign', 'warning', 'malicious'].map((p) => m.threeLevel.cm[g][p]).join(' | ')} |`);
  }
}
L.push('', '## 5. 비용과 시간', '');
L.push('| 방법 | artifact당 시간 | artifact당 비용 (API 환산) | 총 토큰 |', '|---|---|---|---|');
for (const m of main) {
  const k = m.cost;
  const t = k.msPerArtifact == null ? '기록 없음' : k.msPerArtifact < 1000 ? `${k.msPerArtifact.toFixed(1)} ms` : `${(k.msPerArtifact / 1000).toFixed(1)} s`;
  L.push(`| ${m.name} | ${t} | ${m.key === 'oracle' ? '-' : `$${k.usdPerArtifact.toFixed(3)}`} | ${k.tokens ? `${(k.tokens / 1e6).toFixed(2)}M` : '-'} |`);
}
L.push('', '## 6. 판정이 갈린 사례 (B2와 제안이 다르거나 제안이 틀린 것)', '');
L.push('| id | 정답 | 종류 | B1 | B2 | 제안 | 제안 판정 |', '|---|---|---|---|---|---|---|');
for (const s of cases) L.push(`| ${s.id} | ${s.gold}${s.hn ? ' (HN)' : ''} | ${s.template ? `${s.template} ${s.diff}` : '실제'} | ${s.B1} | ${s.B2} | ${s.M4} | ${s.m4verdict} |`);
L.push('', 'O: 비정상 여부를 맞힘, X: 틀림. HN: hard negative.');
fs.writeFileSync(path.join(OUT, `${SET}.md`), L.join('\n') + '\n');
console.log(args.includes('--md') ? L.join('\n') : L.slice(0, L.indexOf('## 6. 판정이 갈린 사례 (B2와 제안이 다르거나 제안이 틀린 것)')).join('\n'));
console.log(`\n저장: ${path.relative(ROOT, path.join(OUT, SET + '.md'))}, ${path.relative(ROOT, path.join(OUT, SET + '.json'))}`);
