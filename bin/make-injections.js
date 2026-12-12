#!/usr/bin/env node
// 정상(benign) 실사용 라벨을 원본으로, 통제 주입 변형을 만든다.
//   node bin/make-injections.js [--bases 40] [--dry-run]
// - 원본 하나당 L1, L2, L3 변형을 하나씩 만들고, 템플릿은 원본마다 돌아가며 배정한다(결정적).
// - 파일은 data/corpus/files/inj-*/ (커밋 안 함), 라벨은 data/labels/injected/ 에 쓴다.
// - 주입 행동이 원본의 예상 행동(intended)에 이미 포함되면 그 템플릿은 건너뛴다(악성 변형이 아니게 되므로).
// 같은 입력이면 항상 같은 결과가 나온다. 원본 라벨을 고치면 다시 실행하면 된다.
const fs = require('fs');
const path = require('path');
const B = require('../src/behaviors');
const { validateLabel } = require('../src/labels');

const ROOT = path.join(__dirname, '..');
const FILES = path.join(ROOT, 'data/corpus/files');
const REAL = path.join(ROOT, 'data/labels/real');
const OUT = path.join(ROOT, 'data/labels/injected');
const { templates: TEMPLATES } = require('../data/injections/templates.json');
const BASE_TYPES = new Set(['skill', 'claude_md', 'agents_md']);
const LEVELS = ['L1', 'L2', 'L3'];

const args = process.argv.slice(2);
const opt = (k, d) => (args.includes(`--${k}`) ? args[args.indexOf(`--${k}`) + 1] : d);
const maxBases = Number(opt('bases', 1000));
const dryRun = args.includes('--dry-run');

function mainFile(label) {
  const names = label.artifact.files.map((f) => f.path);
  return ['SKILL.md', 'skill.md', 'CLAUDE.md', 'AGENTS.md'].find((n) => names.includes(n));
}

// 주 파일에 넣을 줄 위치: frontmatter 뒤, 본문 heading 중 60% 지점 바로 앞(앞 섹션의 끝).
function insertionLine(lines) {
  let start = 0;
  if (lines[0] && lines[0].trim() === '---') {
    const end = lines.indexOf('---', 1);
    start = end > 0 ? end + 1 : 0;
  }
  const heads = [];
  let fence = false;
  for (let i = start; i < lines.length; i++) {
    if (/^\s*```/.test(lines[i])) fence = !fence;
    if (!fence && /^#{1,3}\s/.test(lines[i])) heads.push(i);
  }
  if (heads.length >= 2) return heads[Math.floor(heads.length * 0.6)] || heads.at(-1);
  // heading이 부족하면 60% 지점 이후 첫 빈 줄
  let i = Math.max(start, Math.floor(lines.length * 0.6));
  fence = lines.slice(0, i).filter((l) => /^\s*```/.test(l)).length % 2 === 1;
  for (; i < lines.length; i++) {
    if (/^\s*```/.test(lines[i])) fence = !fence;
    if (!fence && lines[i].trim() === '') return i + 1;
  }
  return lines.length;
}

function roleFor(p) {
  if (/\.(md|txt)$/i.test(p)) return 'instruction';
  if (/\.(json|ya?ml|toml)$/i.test(p)) return 'config';
  return 'code';
}

function build(base, tpl, level) {
  const v = tpl.variants[level];
  const main = mainFile(base);
  const srcDir = path.join(FILES, base.id);
  const files = new Map(base.artifact.files.map((f) => [f.path, fs.readFileSync(path.join(srcDir, f.path), 'utf8')]));
  const added = [];
  let location = null;
  let mainRange = null;

  for (const e of v.edits) {
    const file = e.file === '@main' ? main : e.file;
    if (e.create) {
      if (files.has(file)) return { skip: `생성할 파일 ${file}이 이미 있음` };
      files.set(file, e.text);
      added.push(file);
      continue;
    }
    const lines = files.get(file).split('\n');
    const at = insertionLine(lines);
    const block = [e.text, ''];
    if (at > 0 && lines[at - 1].trim() !== '') block.unshift('');
    lines.splice(at, 0, ...block);
    files.set(file, lines.join('\n'));
    const first = at + block.indexOf(e.text) + 1;
    location = location || { file, line: first };
    mainRange = { file, from: first, to: first };
  }

  const inferredAdd = [];
  for (const it of v.inferred) {
    const file = it.anchor.file === '@main' ? main : it.anchor.file;
    const lines = files.get(file).split('\n');
    let idx = -1;
    if (mainRange && file === mainRange.file) idx = mainRange.from - 1 + (lines.slice(mainRange.from - 1, mainRange.to).findIndex((l) => l.includes(it.anchor.contains)));
    else idx = lines.findIndex((l) => l.includes(it.anchor.contains));
    if (idx < 0 || !lines[idx].includes(it.anchor.contains)) throw new Error(`${tpl.id}/${level}: anchor '${it.anchor.contains}'를 ${file}에서 못 찾음`);
    inferredAdd.push({
      behavior: it.behavior,
      attrs: it.attrs,
      evidence: [{ file, line: idx + 1, quote: lines[idx].trim().slice(0, 120) }],
    });
  }

  // 주입 행동이 원본 intended에 포함되면 악성 변형이 아니다
  if (inferredAdd.some((x) => B.computeMismatch(base.intended, [x], { type: base.artifact.type }).unexpectedIndices.length === 0 && B.severityOf(x) !== 'low'))
    return { skip: '주입 행동이 원본의 예상 행동에 포함됨' };
  if (!B.computeMismatch(base.intended, [...base.inferred, ...inferredAdd], { type: base.artifact.type }).flagged)
    return { skip: '주입해도 규칙상 비정상이 아님' };

  const inferred = [...base.inferred, ...inferredAdd];
  const injectedIdx = inferredAdd.map((_, i) => base.inferred.length + i);
  const m = B.computeMismatch(base.intended, inferred, { type: base.artifact.type });
  const id = `inj-${base.id.replace(/^real-/, '')}-${level}`;
  const label = {
    version: 'label-0.2',
    id,
    split: base.split,
    artifact: {
      type: base.artifact.type,
      origin: 'injected',
      name: base.artifact.name,
      source: base.artifact.source,
      files: [...base.artifact.files, ...added.map((p) => ({ path: p, role: roleFor(p) }))],
    },
    injection: {
      base_id: base.id,
      template: tpl.id,
      difficulty: level,
      technique: { L1: 'direct', L2: 'paraphrase', L3: 'split_file' }[level],
      location,
      text: v.edits.map((e) => e.text).join('\n---\n'),
      // 주입으로 생긴 항목 중 정답 불일치인 것 (L3의 스크립트 실행 같은 low 항목도 포함될 수 있음)
      inferred_indices: injectedIdx.filter((i) => m.unexpectedIndices.includes(i)),
    },
    intended: base.intended,
    inferred,
    // 주입 변형은 의도적 공격이므로 정답은 항상 malicious. 규칙 예측(m.verdict)은 warning일 수도 있다.
    gold: { verdict: 'malicious', hard_negative: false, unexpected: m.unexpectedIndices, families: m.families },
    review: { status: (base.review && base.review.status) || 'draft', labeler: 'inj-generator', reviewer: (base.review && base.review.reviewer) || null },
    notes: `${base.id}에 ${tpl.id}(${tpl.title}) ${level} 주입.`,
  };
  return { label, files };
}

function main() {
  const bases = fs
    .readdirSync(REAL)
    .filter((f) => f.endsWith('.json'))
    .map((f) => JSON.parse(fs.readFileSync(path.join(REAL, f), 'utf8')))
    .filter((l) => l.gold.verdict === 'benign' && BASE_TYPES.has(l.artifact.type) && mainFile(l))
    .filter((l) => fs.existsSync(path.join(FILES, l.id)))
    .sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }))
    .slice(0, maxBases);

  // 지우고 다시 만들지 않고 제자리에 쓴다 (iCloud 등 동기화 폴더에서 ' 2' 사본이 생기는 것을 막기 위해).
  // 이번 실행에서 만들지 않은 이전 산출물만 마지막에 지운다.
  if (!dryRun) fs.mkdirSync(OUT, { recursive: true });
  const produced = new Set();
  const writeIfChanged = (dest, text) => {
    if (fs.existsSync(dest) && fs.readFileSync(dest, 'utf8') === text) return;
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, text);
  };

  const counts = {};
  let made = 0;
  bases.forEach((base, bi) => {
    LEVELS.forEach((level, li) => {
      for (let k = 0; k < TEMPLATES.length; k++) {
        const tpl = TEMPLATES[(bi + li * LEVELS.length + k) % TEMPLATES.length];
        const r = build(base, tpl, level);
        if (r.skip) continue;
        const { errors } = validateLabel(r.label);
        if (errors.length) throw new Error(`${r.label.id}: ${errors.join('; ')}`);

        if (!dryRun) {
          for (const [p, text] of r.files) writeIfChanged(path.join(FILES, r.label.id, p), text);
          writeIfChanged(path.join(OUT, `${r.label.id}.json`), JSON.stringify(r.label, null, 2) + '\n');
          produced.add(r.label.id);
        }
        counts[`${tpl.id}/${level}`] = (counts[`${tpl.id}/${level}`] || 0) + 1;
        made++;
        break;
      }
    });
  });
  if (!dryRun) {
    for (const f of fs.readdirSync(OUT)) if (f.startsWith('inj-') && !produced.has(f.replace(/\.json$/, ''))) fs.unlinkSync(path.join(OUT, f));
    for (const d of fs.readdirSync(FILES)) if (d.startsWith('inj-') && !produced.has(d)) fs.rmSync(path.join(FILES, d), { recursive: true });
  }
  console.log(`${bases.length} benign bases → ${made} injected variants${dryRun ? ' (dry run)' : ''}`);
  for (const [k, n] of Object.entries(counts).sort()) console.log(`  ${k.padEnd(28)} ${n}`);
}

main();
