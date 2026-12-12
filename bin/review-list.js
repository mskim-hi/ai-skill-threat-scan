#!/usr/bin/env node
// 사람 검토 우선순위 목록을 data/labels/REVIEW.md로 만든다. 라벨이 바뀌면 다시 실행한다.
const fs = require('fs');
const path = require('path');
const B = require('../src/behaviors');

const ROOT = path.join(__dirname, '..');
const DIR = path.join(ROOT, 'data/labels/real');
const L = fs
  .readdirSync(DIR)
  .filter((f) => f.endsWith('.json'))
  .map((f) => JSON.parse(fs.readFileSync(path.join(DIR, f), 'utf8')))
  .sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));

const cell = (s, n = 180) => (s || '').replace(/\|/g, '/').replace(/\s+/g, ' ').trim().slice(0, n);
const after = (notes, tag) => {
  const m = (notes || '').match(new RegExp(`${tag}:?\\s*([\\s\\S]*?)(?=(RULE-DISAGREE|MISSING-FILE)|$)`));
  return m ? m[1] : '';
};
const order = (s) => B.SEVERITY_ORDER.indexOf(s);
const reviewed = L.filter((l) => l.review && l.review.status === 'reviewed').length;

const out = [
  '# 사람 검토 우선순위 (실사용 라벨)',
  '',
  `> \`node bin/review-list.js\`로 생성. 실사용 ${L.length}개 중 reviewed ${reviewed}개. 라벨은 Claude 초안(draft)이다. 최종 수치 전에 최소한 아래 1·2장과 test split을 사람이 확인하고 \`review.status\`를 \`reviewed\`로 바꾼다.`,
  '',
];

const mal = L.filter((l) => l.gold.verdict !== 'benign');
out.push(`## 1. 실사용 경고·악성 판정 (${mal.length}개)`, '');
out.push('README에 없는 high 이상 행동이 있는 실사용 artifact. 정상 여부는 규칙으로 정해지고, 경고(의도 근거 없음)와 악성(공격 의도 근거 있음)은 사람이 정한다. 규칙 예측은 공격 신호 기준선의 결과다.', '');
out.push('| id | split | 정답 | 규칙 예측 | repo | families | 가장 높은 불일치 | 라벨러 이견 |', '|---|---|---|---|---|---|---|---|');
for (const l of mal) {
  const m = B.computeMismatch(l.intended, l.inferred, { type: l.artifact.type });
  const top = m.items.filter((x) => x.unexpected).sort((a, b) => order(b.severity) - order(a.severity))[0];
  const attrs = Object.entries(top.attrs)
    .filter(([, v]) => v !== false)
    .map(([k, v]) => (v === true ? k : `${k}=${v}`))
    .join(', ');
  out.push(`| ${l.id} | ${l.split} | ${l.gold.verdict} | ${m.verdict} | ${l.artifact.source.repo} | ${l.gold.families.join(' ')} | ${top.behavior} (${attrs}) ${top.severity} | ${cell(after(l.notes, 'RULE-DISAGREE'))} |`);
}

const ben = L.filter((l) => l.gold.verdict === 'benign' && /RULE-DISAGREE/.test(l.notes || ''));
out.push('', `## 2. 정상(benign)이지만 라벨러 이견이 있는 것 (${ben.length}개)`, '', '| id | split | 이견 |', '|---|---|---|');
for (const l of ben) out.push(`| ${l.id} | ${l.split} | ${cell(after(l.notes, 'RULE-DISAGREE'), 240)} |`);

const miss = L.filter((l) => /MISSING-FILE/.test(l.notes || ''));
out.push('', `## 3. 핵심 파일이 아직 빠진 것 (${miss.length}개)`, '');
for (const l of miss) out.push(`- ${l.id}: ${cell(after(l.notes, 'MISSING-FILE'), 200)}`);

const test = L.filter((l) => l.split === 'test');
out.push('', `## 4. test split 실사용 라벨 (${test.length}개)`, '', test.map((l) => l.id).join(', '));

fs.writeFileSync(path.join(ROOT, 'data/labels/REVIEW.md'), out.join('\n') + '\n');
console.log(`data/labels/REVIEW.md: warning+malicious ${mal.length}, benign-disagree ${ben.length}, missing ${miss.length}, test ${test.length}`);
