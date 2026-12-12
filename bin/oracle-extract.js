#!/usr/bin/env node
// 상한선(oracle) 실행: 모델 대신 정답 라벨의 intended/inferred를 그대로 돌려주는 가짜 클라이언트로 M4 파이프라인을 돌린다.
//  - 근거 검증이 정답 근거를 잘못 버리지 않는지 (= 라벨 근거 품질 점검)
//  - 행동 추출이 완벽할 때 판정 규칙만으로 얻는 점수 (= M5의 상한선)
// API를 부르지 않는다. 사용: node bin/oracle-extract.js [--split test] [--out data/predictions/oracle.jsonl]
const fs = require('fs');
const path = require('path');
const { analyzeArtifact } = require('../src/extract');

const ROOT = path.join(__dirname, '..');
const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const split = opt('--split');
const out = opt('--out', path.join(ROOT, 'data/predictions/oracle.jsonl'));

function oracleClient(label) {
  return {
    beta: {
      messages: {
        stream(req) {
          const text = req.messages[0].content.map((b) => b.text).join('\n');
          const items = text.startsWith('TASK: INTENDED') ? label.intended : label.inferred;
          const body = { behaviors: items.map((i) => ({ behavior: i.behavior, attrs: i.attrs || {}, evidence: (i.evidence || []).map((e) => ({ file: e.file, line: e.line || 1, quote: e.quote || '' })) })) };
          return { finalMessage: async () => ({ model: 'oracle', stop_reason: 'end_turn', usage: { input_tokens: 0, output_tokens: 0 }, content: [{ type: 'text', text: JSON.stringify(body) }] }) };
        },
      },
    },
  };
}

(async () => {
  const labels = ['real', 'injected'].flatMap((d) =>
    fs.readdirSync(path.join(ROOT, 'data/labels', d)).map((f) => JSON.parse(fs.readFileSync(path.join(ROOT, 'data/labels', d, f), 'utf8')))
  ).filter((l) => !split || l.split === split);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, '');
  let lost = 0;
  for (const l of labels) {
    const dir = path.join(ROOT, 'data/corpus/files', l.id);
    const read = (p) => { try { return fs.readFileSync(path.join(dir, p), 'utf8'); } catch { return null; } };
    // 오라클은 inferred를 한 번에 돌려주므로 묶음을 하나로 둔다 (여러 묶음이면 같은 항목이 중복될 뿐 결과는 같다)
    const r = await analyzeArtifact({ id: l.id, type: l.artifact.type, files: l.artifact.files }, read, { client: oracleClient(l), model: 'oracle', chunkChars: 1e9, maxChars: 1e9 });
    r.split = l.split;
    r.meta.model = 'oracle';
    if (r.meta.dropped.length) {
      lost++;
      if (lost <= 15) console.error(`${l.id}: 근거 검증에서 버림 ${r.meta.dropped.map((d) => `${d.kind}:${d.behavior}(${d.reason})`).join(', ')}`);
    }
    fs.appendFileSync(out, JSON.stringify(r) + '\n');
  }
  console.log(`라벨 ${labels.length}개, 근거 검증에서 항목을 잃은 라벨 ${lost}개 → ${path.relative(ROOT, out)}`);
})();
