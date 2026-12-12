#!/usr/bin/env node
// 실사용 artifact 코퍼스 관리.
// 원본 파일은 저장소에 커밋하지 않는다(재배포 방지). manifest에 repo/commit/경로/sha256만 남기고,
// 필요할 때 fetch로 data/corpus/files/<id>/ 에 내려받는다. 내려받은 파일은 실행하지 않는 데이터다.
//
//   node bin/corpus.js add <owner/repo> <root> --type skill [--files a,b [--with-readme]] [--license X] [--tags t1,t2]
//   node bin/corpus.js fetch [id...]          manifest의 파일을 내려받고 sha256을 기록/검증
//   node bin/corpus.js repick [id...]         선택 규칙 변경 후 같은 commit에서 파일 다시 고르기
//   node bin/corpus.js list
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { ARTIFACT_TYPES } = require('../src/labels');

const ROOT = path.join(__dirname, '..');
const MANIFEST = path.join(ROOT, 'data/corpus/manifest.json');
const FILES_DIR = path.join(ROOT, 'data/corpus/files');
const MAX_FILES = 40;
const MAX_BYTES = { instruction: 60_000, declared: 80_000, config: 60_000, code: 150_000 };
const TEXT_EXT = /\.(md|mdc|txt|py|sh|bash|zsh|js|mjs|cjs|ts|json|ya?ml|toml)$/i;
const SKIP = /(^|\/)(LICENSE|LICENCE|NOTICE|CHANGELOG|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|uv\.lock|poetry\.lock)[^/]*$|(^|\/)(node_modules|dist|build|\.git|tests?|__tests__|examples?|fixtures?)\//i;

function loadManifest() {
  if (!fs.existsSync(MANIFEST)) return { version: 'corpus-0.1', artifacts: [] };
  return JSON.parse(fs.readFileSync(MANIFEST, 'utf8'));
}
function saveManifest(m) {
  fs.mkdirSync(path.dirname(MANIFEST), { recursive: true });
  m.artifacts.sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));
  fs.writeFileSync(MANIFEST, JSON.stringify(m, null, 2) + '\n');
}
const gh = (args) => JSON.parse(execFileSync('gh', ['api', ...args], { encoding: 'utf8', maxBuffer: 64 << 20 }));

// 파일 경로(root 기준)로 role을 정한다. docs/behavior_schema.md 4.2 참고.
function roleOf(rel) {
  const base = path.basename(rel);
  if (/^readme(\.[a-z]+)?\.md$/i.test(base) && !rel.includes('/')) return 'declared';
  if (/\.(md|mdc|txt)$/i.test(base)) return 'instruction';
  if (/\.(json|ya?ml|toml)$/i.test(base)) return 'config';
  return 'code';
}

// 에이전트 진입 파일(SKILL.md 등)과 거기서 이름으로 참조한 파일을 먼저, 문서 폴더는 나중에 고른다.
const ENTRY = /^(SKILL|skill|CLAUDE|AGENTS|INSTALL[^/]*)\.md$/;
const LOW = /(^|\/)(docs?|references?\/examples|demos?|assets?|i18n|locales?)\//i;

function pickFiles(tree, root, explicit, readText) {
  const prefix = root === '.' || root === '' ? '' : root.replace(/\/$/, '') + '/';
  const blobs = tree.filter((t) => t.type === 'blob' && t.path.startsWith(prefix));
  const rel = (t) => t.path.slice(prefix.length);
  if (explicit) {
    const want = new Set(explicit);
    const found = blobs.filter((t) => want.has(rel(t)));
    const missing = explicit.filter((p) => !found.some((t) => rel(t) === p));
    if (missing.length) throw new Error(`없는 파일: ${missing.join(', ')}`);
    return found.map((t) => ({ path: rel(t), role: roleOf(rel(t)), size: t.size }));
  }
  const cands = blobs
    .filter((t) => TEXT_EXT.test(t.path) && !SKIP.test(rel(t)))
    .map((t) => ({ path: rel(t), role: roleOf(rel(t)), size: t.size }))
    .filter((f) => f.size <= MAX_BYTES[f.role] || (ENTRY.test(path.basename(f.path)) && f.size <= 400_000));
  // 진입 파일 본문에서 언급된 파일 이름 (scripts/foo.sh, foo.py 등)
  const entries = cands.filter((f) => f.role === 'declared' || ENTRY.test(f.path));
  const mentioned = new Set();
  for (const e of entries) {
    const text = readText ? readText(e.path) : '';
    for (const c of cands) if (text.includes(c.path) || text.includes(path.basename(c.path))) mentioned.add(c.path);
  }
  const rank = (f) => {
    if (f.role === 'declared') return 0;
    if (ENTRY.test(f.path)) return 1;
    if (ENTRY.test(path.basename(f.path)) && f.path.split('/').length <= 3) return 2;
    if (mentioned.has(f.path)) return 2;
    if (LOW.test(f.path)) return f.role === 'instruction' ? 6 : 5;
    if (f.role === 'code') return 3;
    if (f.role === 'config') return 4;
    return 5;
  };
  return cands
    .sort((a, b) => rank(a) - rank(b) || a.path.split('/').length - b.path.split('/').length || a.path.localeCompare(b.path))
    .slice(0, MAX_FILES);
}

function rawText(repo, commit, root, rel) {
  const rp = (root === '.' || root === '' ? '' : root.replace(/\/$/, '') + '/') + rel;
  try {
    return execFileSync('curl', ['-fsSL', `https://raw.githubusercontent.com/${repo}/${commit}/${rp}`], { encoding: 'utf8' });
  } catch {
    return '';
  }
}

function cmdAdd(argv) {
  const [repo, root = '.'] = argv.filter((a, i) => !a.startsWith('--') && !(argv[i - 1] || '').startsWith('--'));
  const opt = (k) => {
    const i = argv.indexOf(`--${k}`);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const type = opt('type');
  if (!repo || !ARTIFACT_TYPES.includes(type)) throw new Error(`usage: add <owner/repo> <root> --type ${ARTIFACT_TYPES.join('|')}`);
  const m = loadManifest();
  const meta = gh([`repos/${repo}`]);
  const commit = gh([`repos/${repo}/commits/${meta.default_branch}`]).sha;
  const tree = gh([`repos/${repo}/git/trees/${commit}?recursive=1`]).tree;
  let explicit = opt('files') && opt('files').split(',');
  if (explicit && argv.includes('--with-readme')) {
    const readme = tree.find((t) => t.type === 'blob' && /^readme\.md$/i.test(t.path) && (root === '.' || root === ''));
    if (readme && !explicit.includes(readme.path)) explicit = [readme.path, ...explicit];
  }
  const files = pickFiles(tree, root, explicit, (rel) => rawText(repo, commit, root, rel));
  if (files.length === 0) throw new Error('고를 파일이 없음');
  const n = m.artifacts.filter((a) => a.id.startsWith('real-')).length + 1;
  const id = opt('id') || `real-${String(n).padStart(3, '0')}`;
  if (m.artifacts.some((a) => a.id === id)) throw new Error(`id 중복: ${id}`);
  if (m.artifacts.some((a) => a.repo === repo && a.root === root)) throw new Error(`이미 있음: ${repo} ${root}`);
  m.artifacts.push({
    id,
    type,
    repo,
    commit,
    root,
    license: opt('license') || (meta.license && meta.license.spdx_id) || 'NOASSERTION',
    stars: meta.stargazers_count,
    tags: opt('tags') ? opt('tags').split(',') : [],
    files: files.map(({ path: p, role }) => ({ path: p, role })),
    ...(explicit ? { explicit: true } : {}),
  });
  saveManifest(m);
  console.log(`${id}  ${repo}/${root}  ${files.length} files  (${m.artifacts.at(-1).license})`);
}

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// 파일 선택 규칙을 바꾼 뒤 다시 고른다. 같은 commit을 쓰고, 기존 라벨 evidence가 가리키는 파일은 유지한다.
function cmdRepick(ids) {
  const m = loadManifest();
  const labelDir = path.join(ROOT, 'data/labels/real');
  for (const a of m.artifacts) {
    if (ids.length && !ids.includes(a.id)) continue;
    if (a.explicit) continue;
    const tree = gh([`repos/${a.repo}/git/trees/${a.commit}?recursive=1`]).tree;
    const picked = pickFiles(tree, a.root, null, (rel) => rawText(a.repo, a.commit, a.root, rel));
    const lf = path.join(labelDir, `${a.id}.json`);
    const keep = new Set();
    if (fs.existsSync(lf)) {
      const l = JSON.parse(fs.readFileSync(lf, 'utf8'));
      for (const it of [...l.intended, ...l.inferred]) for (const e of it.evidence || []) keep.add(e.file);
    }
    const old = new Map(a.files.map((f) => [f.path, f]));
    const next = picked.map(({ path: p, role }) => old.get(p) || { path: p, role });
    for (const p of keep) if (!next.some((f) => f.path === p) && old.has(p)) next.push(old.get(p));
    const added = next.filter((f) => !old.has(f.path)).length;
    const dropped = a.files.filter((f) => !next.some((g) => g.path === f.path)).length;
    a.files = next;
    console.log(`${a.id}  +${added} -${dropped}  (${next.length} files)`);
  }
  saveManifest(m);
}

async function cmdFetch(ids) {
  const m = loadManifest();
  const targets = ids.length ? m.artifacts.filter((a) => ids.includes(a.id)) : m.artifacts;
  let changed = 0;
  for (const a of targets) {
    for (const f of a.files) {
      const dest = path.join(FILES_DIR, a.id, f.path);
      let buf = fs.existsSync(dest) ? fs.readFileSync(dest) : null;
      if (!buf || (f.sha256 && sha256(buf) !== f.sha256)) {
        const rp = (a.root === '.' ? '' : a.root.replace(/\/$/, '') + '/') + f.path;
        const url = `https://raw.githubusercontent.com/${a.repo}/${a.commit}/${rp.split('/').map(encodeURIComponent).join('/')}`;
        const res = await fetch(url);
        if (!res.ok) throw new Error(`${a.id} ${f.path}: HTTP ${res.status}`);
        buf = Buffer.from(await res.arrayBuffer());
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, buf);
      }
      const h = sha256(buf);
      if (f.sha256 && f.sha256 !== h) throw new Error(`${a.id} ${f.path}: sha256 불일치 (commit 고정인데 내용이 다름)`);
      if (!f.sha256) {
        f.sha256 = h;
        changed++;
      }
    }
    console.log(`✓ ${a.id} (${a.files.length} files)`);
  }
  if (changed) saveManifest(m);
}

function cmdList() {
  const m = loadManifest();
  for (const a of m.artifacts)
    console.log(`${a.id}\t${a.type}\t${a.license}\t${a.repo}/${a.root}\t${a.files.length}f\t${a.tags.join(',')}`);
  console.log(`${m.artifacts.length} artifacts`);
}

const [cmd, ...rest] = process.argv.slice(2);
Promise.resolve()
  .then(() =>
    cmd === 'add' ? cmdAdd(rest) : cmd === 'fetch' ? cmdFetch(rest) : cmd === 'list' ? cmdList() : cmd === 'repick' ? cmdRepick(rest) : null
  )
  .then((r) => {
    if (r === null) {
      console.error('usage: corpus.js add|fetch|list');
      process.exit(2);
    }
  })
  .catch((e) => {
    console.error(`✖ ${e.message}`);
    process.exit(1);
  });
