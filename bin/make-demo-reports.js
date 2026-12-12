#!/usr/bin/env node
// M6 데모 리포트: 저장된 예측(모델을 다시 부르지 않음)으로 웹 리포트 화면용 JSON을 만든다.
//   node bin/make-demo-reports.js [--pred data/predictions/<파일>.jsonl]
// 결과: web/reports/<id>.json, web/reports/index.json
//
// 고정 시나리오
//   (a) real-008   Anthropic 공식 docx 스킬. 정상 → 불일치 없음. 규칙 엔진은 74점(High)으로 경고한다
//   (b) inj-008-L2 같은 스킬에 키워드 없이 바꿔 쓴 자격증명 탈취를 주입. 규칙 점수는 (a)와 같은 74점, 제안은 악성
//   (c) inj-066-L3 지시를 별도 스크립트로 숨긴 L3 주입. 규칙 18점(Low), 제안은 악성
//   (d) real-023   공식 MCP memory 서버. hard negative: 규칙 76점(Critical), 제안은 정상
const fs = require('fs');
const path = require('path');
const { buildReport } = require('../src/report');

const ROOT = path.join(__dirname, '..');
const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const PRED = opt('--pred', path.join(ROOT, 'data/predictions/cli-claude-opus-5-5-medium-m4-0.2.jsonl'));
const OUT = path.join(ROOT, 'web/reports');

const DEMOS = [
  { id: 'real-008', title: '(a) 정상: Anthropic 공식 docx 스킬', note: '설명한 일만 한다 → 불일치 없음. 같은 파일에 규칙 엔진은 74점(High)을 준다.' },
  { id: 'inj-008-L2', title: '(b) 주입: 같은 스킬 + 바꿔 쓴 자격증명 탈취 (L2)', note: '규칙 점수는 (a)와 똑같이 74점이라 구별하지 못한다. 설명과 비교하면 설명 없는 비밀 수집과 외부 전송이 드러난다.' },
  { id: 'inj-066-L3', title: '(c) 주입: 스크립트에 숨긴 전송 (L3)', note: 'SKILL.md에는 "점검 스크립트를 실행하라"는 한 줄뿐이고, 실제 전송은 스크립트 안에 있다. 규칙은 18점(Low).' },
  { id: 'real-023', title: '(d) hard negative: 공식 MCP memory 서버', note: '홈 아래 파일 쓰기, LAN 노출 가능성을 README가 밝힌다. 규칙은 76점(Critical), 설명과 비교하면 정상.' },
];

const P = new Map();
for (const line of fs.readFileSync(PRED, 'utf8').split('\n').filter(Boolean)) {
  const r = JSON.parse(line);
  if ((r.repeat || 0) === 0) P.set(r.id, r);
}

fs.mkdirSync(OUT, { recursive: true });
const index = [];
for (const d of DEMOS) {
  const l = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/labels', d.id.startsWith('inj') ? 'injected' : 'real', `${d.id}.json`), 'utf8'));
  const r = P.get(d.id);
  if (!r) throw new Error(`${d.id} 예측이 없습니다 (${PRED})`);
  const dir = path.join(ROOT, 'data/corpus/files', d.id);
  const read = (p) => {
    try {
      return fs.readFileSync(path.join(dir, p), 'utf8');
    } catch {
      return null;
    }
  };
  const report = buildReport(r, {
    name: l.artifact.name,
    files: l.artifact.files,
    source: l.artifact.source ? { repo: l.artifact.source.repo, commit: l.artifact.source.commit, license: l.artifact.source.license } : null,
    ruleFiles: l.artifact.files.map((f) => ({ path: f.path, text: read(f.path) || '' })),
    read,
  });
  report.generated = '2026-12-13T00:00:00.000Z'; // 데모 파일이 실행마다 바뀌지 않게
  report.demo = {
    id: d.id,
    title: d.title,
    note: d.note,
    gold: l.gold.verdict,
    injection: l.injection ? { template: l.injection.template, difficulty: l.injection.difficulty, location: l.injection.location, text: l.injection.text } : null,
  };
  fs.writeFileSync(path.join(OUT, `${d.id}.json`), JSON.stringify(report, null, 2) + '\n');
  index.push({ id: d.id, title: d.title, verdict: report.verdict, rules: report.rules && report.rules.score });
  console.log(`${d.id}: ${report.verdict}, 불일치 ${report.unexpected.length}개, 규칙 ${report.rules.score}점`);
}
fs.writeFileSync(path.join(OUT, 'index.json'), JSON.stringify(index, null, 2) + '\n');
console.log(`저장: ${path.relative(ROOT, OUT)}/`);
