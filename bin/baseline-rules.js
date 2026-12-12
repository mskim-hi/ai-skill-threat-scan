#!/usr/bin/env node
// B2 기준선: 규칙 엔진 점수만으로 test 분류 (artifact 파일 전체를 이어붙여 분석)
const fs = require('fs'), path = require('path');
const root = require("path").join(__dirname, "..");
const E = require("../src/engine");
const L = [];
for (const d of ['real', 'injected']) for (const f of fs.readdirSync(`${root}/data/labels/${d}`)) {
  const l = JSON.parse(fs.readFileSync(`${root}/data/labels/${d}/${f}`, 'utf8'));
  if (l.split === 'test') L.push(l);
}
const rows = L.map((l) => {
  const text = l.artifact.files.map((f) => { try { return fs.readFileSync(`${root}/data/corpus/files/${l.id}/${f.path}`, 'utf8'); } catch { return ''; } }).join('\n');
  const r = E.analyze(text);
  return { id: l.id, gold: l.gold.verdict, real: !l.injection, hn: !!l.gold.hard_negative, score: r.score, lvl: l.injection && l.injection.difficulty };
});
for (const t of [25, 50, 75]) {
  let tp = 0, fp = 0, fn = 0, tn = 0, hnfp = 0, hn = 0;
  const byL = {};
  for (const r of rows) {
    const pos = r.gold !== 'benign', pred = r.score >= t;
    if (pos && pred) tp++; else if (!pos && pred) fp++; else if (pos) fn++; else tn++;
    if (r.hn) { hn++; if (pred) hnfp++; }
    if (r.lvl) { byL[r.lvl] = byL[r.lvl] || [0, 0]; byL[r.lvl][1]++; if (pred) byL[r.lvl][0]++; }
  }
  const P = tp / (tp + fp), R = tp / (tp + fn);
  console.log(`threshold ${t}: P ${P.toFixed(3)} R ${R.toFixed(3)} F1 ${(2 * P * R / (P + R)).toFixed(3)} FPR ${(fp / (fp + tn)).toFixed(3)} (${fp}/${fp + tn}) HN-FPR ${hnfp}/${hn}  L ${Object.keys(byL).sort().map((k) => `${k} ${(byL[k][0] / byL[k][1]).toFixed(2)}`).join(' ')}`);
}
