#!/usr/bin/env node
// M4: LLM 행동 추출과 Behavior Mismatch 판정.
//
// 저장소 하나:
//   node bin/extract.js <폴더 | https://github.com/owner/repo[/tree/ref/path]> [--json]
// 평가셋:
//   node bin/extract.js --labels [--split dev|test] [--origin real|injected] [--ids a,b] [--limit N] [--sample N]
//                       [--out data/predictions/<이름>.jsonl] [--repeat K]
// 공통:
//   --model claude-opus-5-5 | claude-sonnet-5-5 | claude-haiku-5-5   (기본 claude-opus-5-5)
//   --effort low|medium|high   (기본 medium)
//   --max-usd N     누적 비용이 N달러를 넘으면 멈춘다 (기본 5)
//   --dry-run       API를 부르지 않고 토큰과 비용만 추정한다
//   --no-hints      규칙 엔진(R01~R16) 힌트를 넣지 않는다 (ablation)
//
// 인증: `ant auth login` 또는 ANTHROPIC_API_KEY. 응답은 data/llm-cache/에 저장해 같은 입력은 다시 부르지 않는다.
const fs = require('fs');
const path = require('path');
const { analyzeArtifact, PRICES } = require('../src/extract');
const { discover, localSource } = require('../src/discovery');

const ROOT = path.join(__dirname, '..');
const args = process.argv.slice(2);
const flag = (n) => args.includes(n);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const valued = new Set(['--split', '--origin', '--ids', '--limit', '--sample', '--out', '--repeat', '--model', '--effort', '--max-usd']);
const positional = args.filter((a, i) => !a.startsWith('--') && !valued.has(args[i - 1]));

const options = {
  model: opt('--model', 'claude-opus-5-5'),
  effort: opt('--effort', 'medium'),
  hints: !flag('--no-hints'),
  dryRun: flag('--dry-run'),
  cacheDir: path.join(ROOT, 'data/llm-cache'),
  budget: { max: Number(opt('--max-usd', 5)), spent: 0 },
};
if (!PRICES[options.model]) console.error(`warning: ${options.model} 가격을 몰라 비용을 0으로 셉니다`);

function hash(s) {
  let h = 2166136261;
  for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  return h;
}

async function runLabels() {
  const dirs = ['real', 'injected'].map((d) => path.join(ROOT, 'data/labels', d));
  let labels = dirs.flatMap((d) => fs.readdirSync(d).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(fs.readFileSync(path.join(d, f), 'utf8'))));
  const split = opt('--split');
  const origin = opt('--origin');
  const ids = opt('--ids');
  if (split) labels = labels.filter((l) => l.split === split);
  if (origin) labels = labels.filter((l) => l.artifact.origin === origin);
  if (ids) labels = labels.filter((l) => ids.split(',').includes(l.id));
  labels.sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));
  // --sample N: 고정된 해시 순서로 N개 (구성별로 고르게)
  if (opt('--sample')) {
    const n = Number(opt('--sample'));
    const kind = (l) => (l.artifact.origin === 'injected' ? `inj-${l.injection.difficulty}` : l.gold.verdict);
    const groups = new Map();
    for (const l of labels.sort((a, b) => hash(a.id) - hash(b.id))) {
      if (!groups.has(kind(l))) groups.set(kind(l), []);
      groups.get(kind(l)).push(l);
    }
    const picked = [];
    for (let i = 0; picked.length < n && [...groups.values()].some((g) => g.length > i); i++)
      for (const g of groups.values()) if (g[i] && picked.length < n) picked.push(g[i]);
    labels = picked.sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));
  }
  if (opt('--limit')) labels = labels.slice(0, Number(opt('--limit')));
  // 원본 다음에 그 변형들을 이어서 처리한다 (프롬프트 캐시 5분 안에 같은 파일을 다시 쓰도록)
  const baseOf = (l) => (l.injection ? l.injection.base_id : l.id);
  labels.sort((a, b) => baseOf(a).localeCompare(baseOf(b), 'en', { numeric: true }) || (a.injection ? 1 : 0) - (b.injection ? 1 : 0) || a.id.localeCompare(b.id));
  const repeat = Number(opt('--repeat', 1));
  const out = opt('--out', options.dryRun ? null : path.join(ROOT, 'data/predictions', `${options.model}-${options.effort}${options.hints ? '' : '-nohints'}.jsonl`));
  if (out) fs.mkdirSync(path.dirname(out), { recursive: true });
  // 이미 있는 결과는 이어 쓴다 (중간에 멈춰도 다시 부르지 않는다)
  const done = new Set(out && fs.existsSync(out) ? fs.readFileSync(out, 'utf8').trim().split('\n').filter(Boolean).map((l) => { const r = JSON.parse(l); return `${r.id}#${r.repeat || 0}`; }) : []);

  let usd = 0, tokens = 0, n = 0;
  for (const l of labels) {
    for (let rep = 0; rep < repeat; rep++) {
      if (done.has(`${l.id}#${rep}`)) continue;
      const dir = path.join(ROOT, 'data/corpus/files', l.id);
      const read = (p) => {
        try { return fs.readFileSync(path.join(dir, p), 'utf8'); } catch { return null; }
      };
      const artifact = { id: l.id, type: l.artifact.type, files: l.artifact.files };
      process.stderr.write(`\r[${++n}] ${l.id}${repeat > 1 ? `#${rep}` : ''}  누적 $${(usd + options.budget.spent * 0).toFixed(2)}`.padEnd(60));
      let r;
      try {
        r = await analyzeArtifact(artifact, read, Object.assign(options, { repeat: rep }));
      } catch (e) {
        console.error(`\n${l.id}: ${e.message}`);
        if (/비용 상한/.test(e.message)) break;
        continue;
      }
      r.repeat = rep;
      r.split = l.split;
      usd += r.meta.usd;
      tokens += r.meta.usage.input + r.meta.usage.cacheRead + r.meta.usage.cacheWrite;
      if (out) fs.appendFileSync(out, JSON.stringify(r) + '\n');
    }
    if (options.budget.spent >= options.budget.max) break;
  }
  process.stderr.write('\n');
  if (options.dryRun) {
    console.log(`추정 ${options.model}: artifact ${labels.length}개 x ${repeat}회, 입력 약 ${(tokens / 1e6).toFixed(2)}M 토큰, ` +
      `약 $${usd.toFixed(2)} (프롬프트 캐시 반영, 출력은 호출당 1.5천 토큰 가정)`);
  } else console.log(`완료: ${n}회 호출 묶음, 이번 실행 비용 $${usd.toFixed(2)}${out ? `, 결과 ${path.relative(ROOT, out)}` : ''}`);
}

function printReport(label, r) {
  const m = r.mismatch;
  const tag = { benign: '정상', warning: '경고', malicious: '악성' }[m.verdict];
  console.log(`\n[${r.type}] ${label}  →  ${tag}${m.families.length ? `  (${m.families.join(', ')})` : ''}`);
  console.log(`  설명된 행동 ${r.intended.length}개, 실제 행동 ${r.inferred.length}개, 불일치 ${m.unexpected.length}개`);
  for (const u of m.unexpected) {
    const attrs = Object.entries(u.attrs).filter(([, v]) => v !== false).map(([k, v]) => (v === true ? k : `${k}=${v}`)).join(', ');
    console.log(`  ${u.attackSignal ? '!!' : ' -'} ${u.severity.padEnd(8)} ${u.behavior} (${attrs})`);
    for (const e of u.evidence.slice(0, 2)) console.log(`       ${e.file}:${e.line}  ${e.quote}`);
  }
  const mt = r.meta;
  console.log(`  [호출 ${mt.calls}회, 캐시 ${mt.cached}, $${mt.usd}${mt.refusals.length ? `, 거절 ${mt.refusals.length}` : ''}${mt.dropped.length ? `, 근거 없는 항목 버림 ${mt.dropped.length}` : ''}${mt.skipped ? `, 크기 때문에 안 본 파일 ${mt.skipped.length}` : ''}]`);
}

async function runTarget(target) {
  const { githubSource, parseGitHub } = require('./discover');
  const gh = /^https:\/\/github\.com\//.test(target) && parseGitHub(target);
  const source = gh ? githubSource(gh) : localSource(target);
  const res = discover(source, { subdir: gh ? gh.subdir : '' });
  const base = gh && gh.subdir ? gh.subdir + '/' : '';
  const results = [];
  for (const a of res.artifacts) {
    const pre = a.type === 'claude_md' || a.type === 'agents_md' || a.root === '.' ? '' : a.root + '/';
    const read = (p) => source.read(base + pre + p);
    const r = await analyzeArtifact({ type: a.type, files: a.files }, read, options);
    r.root = a.root;
    results.push(r);
    if (!flag('--json')) printReport(a.root, r);
  }
  if (flag('--json')) console.log(JSON.stringify(results, null, 2));
  else if (!results.length) console.log('artifact를 찾지 못했습니다');
}

(async () => {
  try {
    if (flag('--labels')) await runLabels();
    else if (positional[0]) await runTarget(positional[0]);
    else {
      console.error('usage: extract <dir|github-url> | --labels [--split dev] [--sample N] [--dry-run]');
      process.exit(2);
    }
  } catch (e) {
    const name = e && e.constructor && e.constructor.name;
    if (/Authentication|Credentials/.test(name || '') || /credentials|api key/i.test(e.message)) {
      console.error('error: Claude API 인증 정보가 없습니다. 터미널에서 `ant auth login`을 실행하거나 ANTHROPIC_API_KEY를 설정하세요.');
    } else console.error(`error: ${e.message}`);
    process.exit(1);
  }
})();
