#!/usr/bin/env node
// M4: LLM 행동 추출과 Behavior Mismatch 판정.
//
// 저장소 하나:
//   node bin/extract.js <폴더 | https://github.com/owner/repo[/tree/ref/path]> [--json] [--report out.json]
//     --json        리포트(report-0.1, src/report.js) 배열을 표준 출력으로
//     --report F    리포트 배열을 파일로 저장 (웹 report.html에서 "리포트 JSON 열기")
// 평가셋:
//   node bin/extract.js --labels [--split dev|test] [--origin real|injected] [--ids a,b] [--limit N] [--sample N]
//                       [--out data/predictions/<이름>.jsonl] [--repeat K]
// 공통:
//   --backend cli | api   cli(기본): Claude Code `claude -p`를 구독 계정(claude.ai 로그인)으로 부른다. 도구는 모두 끈다.
//                         api: Anthropic API (`ant auth login` 또는 ANTHROPIC_API_KEY, 사용량만큼 청구)
//   --model claude-opus-5-5 | claude-sonnet-5-5 | claude-haiku-5-5   (기본 claude-opus-5-5)
//   --effort low|medium|high   (기본 medium)
//   --max-usd N     누적 비용(cli는 API 환산 비용)이 N달러를 넘으면 멈춘다 (api 기본 5, cli 기본 제한 없음)
//   --concurrency N 평가셋을 N개씩 동시에 처리한다 (기본 1). 원본과 그 변형은 한 묶음으로 순서대로 처리한다
//   --dry-run       모델을 부르지 않고 토큰과 비용만 추정한다
//   --no-hints      규칙 엔진(R01~R16) 힌트를 넣지 않는다 (ablation)
//
// 응답은 data/llm-cache/에 저장해 같은 입력은 다시 부르지 않는다.
const fs = require('fs');
const path = require('path');
const { analyzeArtifact, PRICES, PROMPT_VERSION } = require('../src/extract');
const { discover, localSource } = require('../src/discovery');
const { buildReport } = require('../src/report');

const ROOT = path.join(__dirname, '..');
const args = process.argv.slice(2);
const flag = (n) => args.includes(n);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const valued = new Set(['--report', '--split', '--origin', '--ids', '--limit', '--sample', '--out', '--repeat', '--model', '--effort', '--max-usd', '--backend', '--concurrency']);
const positional = args.filter((a, i) => !a.startsWith('--') && !valued.has(args[i - 1]));

const backend = opt('--backend', 'cli');
if (!['cli', 'api'].includes(backend)) {
  console.error('--backend는 cli 또는 api');
  process.exit(2);
}
const options = {
  backend,
  model: opt('--model', 'claude-opus-5-5'),
  effort: opt('--effort', 'medium'),
  hints: !flag('--no-hints'),
  dryRun: flag('--dry-run'),
  cacheDir: path.join(ROOT, 'data/llm-cache'),
  budget: { max: Number(opt('--max-usd', backend === 'api' ? 5 : Infinity)), spent: 0 },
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
  const out = opt('--out', options.dryRun ? null : path.join(ROOT, 'data/predictions', `${options.backend}-${options.model}-${options.effort}${options.hints ? '' : '-nohints'}-${PROMPT_VERSION}.jsonl`));
  if (out) fs.mkdirSync(path.dirname(out), { recursive: true });
  // 이미 있는 결과는 이어 쓴다 (중간에 멈춰도 다시 부르지 않는다)
  const done = new Set(out && fs.existsSync(out) ? fs.readFileSync(out, 'utf8').trim().split('\n').filter(Boolean).map((l) => { const r = JSON.parse(l); return `${r.id}#${r.repeat || 0}`; }) : []);

  let usd = 0, tokens = 0, n = 0, stop = null;
  // 원본 + 변형을 한 묶음으로 만들어 묶음 단위로 동시에 처리한다
  const groups = [];
  for (const l of labels) {
    if (!groups.length || baseOf(groups[groups.length - 1][0]) !== baseOf(l)) groups.push([]);
    groups[groups.length - 1].push(l);
  }
  const total = labels.length * repeat;
  async function one(l, rep) {
    const dir = path.join(ROOT, 'data/corpus/files', l.id);
    const read = (p) => {
      try { return fs.readFileSync(path.join(dir, p), 'utf8'); } catch { return null; }
    };
    const artifact = { id: l.id, type: l.artifact.type, files: l.artifact.files };
    let r;
    try {
      r = await analyzeArtifact(artifact, read, { ...options, repeat: rep });
    } catch (e) {
      console.error(`\n${l.id}: ${e.message}`);
      if (/비용 상한/.test(e.message)) stop = e.message;
      return;
    }
    r.repeat = rep;
    r.split = l.split;
    usd += r.meta.usd;
    tokens += r.meta.usage.input + r.meta.usage.cacheRead + r.meta.usage.cacheWrite;
    n++;
    if (r.meta.rateLimited) stop = `사용 한도·속도 제한으로 멈춤 (${l.id}). 한도가 풀린 뒤 같은 명령을 다시 실행하면 이어서 한다`;
    // 오류가 난 결과는 저장하지 않는다 (다시 실행하면 그것만 다시 부른다)
    if (out && !r.meta.errors.length) fs.appendFileSync(out, JSON.stringify(r) + '\n');
    else if (r.meta.errors.length) console.error(`\n${l.id}: ${r.meta.errors.map((e) => e.error).join('; ')}`);
    process.stderr.write(`\r[${n}/${total}] ${l.id}  ${options.backend === 'cli' ? 'API 환산 ' : ''}$${usd.toFixed(2)}`.padEnd(60));
  }
  let next = 0;
  async function worker() {
    while (!stop && next < groups.length) {
      const g = groups[next++];
      for (const l of g) for (let rep = 0; rep < repeat; rep++) {
        if (stop) return;
        if (!done.has(`${l.id}#${rep}`)) await one(l, rep);
      }
    }
  }
  const conc = options.dryRun ? 1 : Math.max(1, Number(opt('--concurrency', 1)));
  await Promise.all(Array.from({ length: conc }, worker));
  if (stop) console.error(`\n${stop}`);
  process.stderr.write('\n');
  if (options.dryRun) {
    console.log(`추정 ${options.model}: artifact ${labels.length}개 x ${repeat}회, 입력 약 ${(tokens / 1e6).toFixed(2)}M 토큰, ` +
      `약 $${usd.toFixed(2)} (프롬프트 캐시 반영, 출력은 호출당 1.5천 토큰 가정)`);
  } else console.log(`완료: artifact ${n}개, 이번 실행 ${options.backend === 'cli' ? 'API 환산 비용(구독이라 청구 안 됨) ' : '비용 '}$${usd.toFixed(2)}${out ? `, 결과 ${path.relative(ROOT, out)}` : ''}`);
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
    if (!flag('--json')) printReport(a.root, r);
    const cache = new Map();
    const readOnce = (p) => {
      if (!cache.has(p)) {
        let t = null;
        try {
          t = read(p);
        } catch {}
        cache.set(p, t);
      }
      return cache.get(p);
    };
    results.push(
      buildReport(r, {
        name: a.name || (a.root === '.' ? target : a.root),
        root: a.root,
        source: gh ? { repo: gh.repo, commit: gh.ref || null } : { path: target }, // 입력한 그대로 (절대 경로·사용자 이름을 리포트에 남기지 않는다)
        files: a.files.map((f) => ({ path: f.path, role: f.role })),
        ruleFiles: a.files.map((f) => ({ path: f.path, text: readOnce(f.path) || '' })),
        read: readOnce,
      })
    );
  }
  if (flag('--json')) console.log(JSON.stringify(results, null, 2));
  else if (!results.length) console.log('artifact를 찾지 못했습니다');
  if (opt('--report')) {
    fs.writeFileSync(opt('--report'), JSON.stringify(results, null, 2) + '\n');
    if (!flag('--json')) console.log(`\n리포트 저장: ${opt('--report')} (report.html에서 "리포트 JSON 열기")`);
  }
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
      console.error('error: Claude API 인증 정보가 없습니다. 구독 계정으로 돌리려면 --backend cli(기본)를, API로 돌리려면 `ant auth login` 또는 ANTHROPIC_API_KEY를 쓰세요.');
    } else console.error(`error: ${e.message}`);
    process.exit(1);
  }
})();
