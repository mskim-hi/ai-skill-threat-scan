// Artifact Discovery (M3)
// 저장소(폴더) 하나를 받아 그 안의 AI artifact를 찾고, artifact마다 파일 역할을 나눈다.
//
//   skill       SKILL.md가 있는 폴더. 그 폴더가 artifact 루트
//   plugin      .claude-plugin/plugin.json이 있는 폴더 (hooks, commands, agents 포함. 안의 skill은 따로 잡는다)
//   mcp_server  MCP SDK에 의존하는 패키지 폴더 (package.json, pyproject.toml, requirements*.txt, 소스 import)
//   claude_md   CLAUDE.md (+ .claude/ 설정, .mcp.json)
//   agents_md   AGENTS.md
//
// 파일 역할: declared(설명: README, plugin.json) / instruction(에이전트가 읽는 글) / code / config.
// SKILL.md는 instruction이지만 frontmatter의 name·description·allowed-tools는 declared로 따로 뽑는다.
//
// 저장소 접근은 source 객체로 추상화한다: { list(): [{path, size}], read(path): string|null }.
// 로컬 폴더(localSource)와 GitHub 트리(bin/discover.js)가 같은 코드를 쓴다.
// 어떤 파일도 실행하지 않는다. 읽기만 한다.
'use strict';
const fs = require('fs');
const path = require('path');

const VERSION = '0.1';
const TEXT_EXT = /\.(md|mdc|markdown|txt|py|sh|bash|zsh|ps1|js|mjs|cjs|ts|tsx|json|jsonc|ya?ml|toml)$/i;
const SKIP_DIR = /(^|\/)(\.git|node_modules|\.venv|venv|__pycache__|dist|build|\.next|target|vendor|site-packages)\//;
const TEST_DIR = /(^|\/)(tests?|__tests__|spec|examples?|fixtures?|e2e)\//i;
const SKIP_FILE = /(^|\/)(LICEN[CS]E|NOTICE|CHANGELOG|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|uv\.lock|poetry\.lock|Cargo\.lock)[^/]*$/i;
const MAX_BYTES = { declared: 200_000, instruction: 400_000, code: 300_000, config: 100_000 };
const MAX_FILES = 200;

const SKILL_FILE = /^skill\.md$/i;
const README = /^readme(\.[a-z-]+)?\.md$/i;

function roleOf(rel) {
  const base = path.posix.basename(rel);
  if (README.test(base) && !rel.includes('/')) return 'declared';
  if (rel === '.claude-plugin/plugin.json') return 'declared';
  if (/\.(md|mdc|markdown|txt)$/i.test(base)) return 'instruction';
  if (/\.(jsonc?|ya?ml|toml)$/i.test(base)) return 'config';
  return 'code';
}

// --- frontmatter ---------------------------------------------------------
// 가벼운 YAML 파서: 최상위 key: value, 여러 줄 문자열(| >), 목록(- x), 인라인 목록([a, b])만 지원.
function parseFrontmatter(text) {
  const m = /^﻿?---\r?\n([\s\S]*?)\r?\n---\s*(\r?\n|$)/.exec(text || '');
  if (!m) return null;
  const out = {};
  const lines = m[1].split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(lines[i]);
    if (!kv) continue;
    const key = kv[1];
    let val = kv[2].trim();
    const block = [];
    while (i + 1 < lines.length && (/^\s+\S/.test(lines[i + 1]) || lines[i + 1].trim() === '')) block.push(lines[++i]);
    if (/^[|>][-+]?$/.test(val)) val = block.map((l) => l.trim()).join(val[0] === '|' ? '\n' : ' ').trim();
    else if (val === '' && block.some((l) => /^\s*-\s/.test(l))) val = block.filter((l) => /^\s*-\s/.test(l)).map((l) => unquote(l.replace(/^\s*-\s*/, '')));
    else if (val === '' && block.length) val = block.map((l) => l.trim()).filter(Boolean).join(' ');
    else if (/^\[.*\]$/.test(val)) val = val.slice(1, -1).split(',').map((s) => unquote(s.trim())).filter(Boolean);
    else val = unquote(val);
    out[key] = val;
  }
  return { data: out, endLine: m[0].split(/\r?\n/).length - 1 };
}
const unquote = (s) => s.replace(/^(['"])(.*)\1$/, '$2');

// --- MCP 서버 판별 --------------------------------------------------------
// SDK v1은 @modelcontextprotocol/sdk, v2는 @modelcontextprotocol/server·/node로 나뉘었다.
// 다른 MCP 서버 패키지(@modelcontextprotocol/server-everything 등)에 의존하는 것은 모노레포 루트일 수 있어 근거로 쓰지 않는다.
const MCP_JS_DEP = /"(@modelcontextprotocol\/(?:sdk|server|node)|fastmcp|mcp-framework|@mastra\/mcp|xmcp|mcp-use)"\s*:/;
const MCP_PY_QUOTED = /["'](mcp|fastmcp)(\[[a-z,]+\])?\s*([<>=~!][^"']*)?["']/i; // pyproject, setup.py
const MCP_PY_LINE = /^\s*(mcp|fastmcp)(\[[a-z,]+\])?\s*([<>=~!].*)?$/im; // requirements.txt
const MCP_IMPORT = /(from\s+mcp(\.server)?[\s.]|import\s+mcp\b|from\s+fastmcp\s+import|require\(['"]@modelcontextprotocol\/sdk|from\s+['"]@modelcontextprotocol\/sdk|new\s+McpServer\(|FastMCP\()/;

function mcpEvidence(read, dir, files) {
  const at = (n) => (dir ? `${dir}/${n}` : n);
  const pkg = files.has(at('package.json')) && read(at('package.json'));
  if (pkg && MCP_JS_DEP.test(pkg)) return `package.json: ${pkg.match(MCP_JS_DEP)[1]}`;
  for (const n of ['pyproject.toml', 'requirements.txt', 'setup.py', 'setup.cfg']) {
    const t = files.has(at(n)) && read(at(n));
    if (!t) continue;
    const hit = t.match(n === 'requirements.txt' || n === 'setup.cfg' ? MCP_PY_LINE : MCP_PY_QUOTED);
    if (hit) return `${n}: ${hit[0].trim().replace(/["']/g, '')}`;
  }
  return null;
}

// --- 본 함수 --------------------------------------------------------------
function discover(source, opts = {}) {
  const sub = (opts.subdir || '').replace(/^\/+|\/+$/g, '');
  const all = source
    .list()
    .filter((f) => !sub || f.path === sub || f.path.startsWith(sub + '/'))
    .map((f) => ({ ...f, path: sub ? f.path.slice(sub.length + 1) : f.path }))
    .filter((f) => f.path && !SKIP_DIR.test(f.path + '/'));
  const files = new Set(all.map((f) => f.path));
  const cache = new Map();
  const read = (p) => {
    if (!cache.has(p)) cache.set(p, source.read(sub ? `${sub}/${p}` : p));
    return cache.get(p);
  };
  const dirOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
  const found = []; // { type, root, evidence }
  const add = (type, root, evidence) => {
    if (!found.some((a) => a.type === type && a.root === root)) found.push({ type, root, evidence });
  };

  for (const f of all) {
    const base = path.posix.basename(f.path);
    const d = dirOf(f.path);
    if (TEST_DIR.test(f.path) && !opts.includeTests) continue;
    if (SKILL_FILE.test(base) && !/(^|\/)templates?\//i.test(f.path)) add('skill', d, base);
    else if (f.path.endsWith('.claude-plugin/plugin.json')) add('plugin', dirOf(d), '.claude-plugin/plugin.json');
    else if (base === 'CLAUDE.md' && (d === '' || d === '.claude')) add('claude_md', '', f.path);
    else if (base === 'AGENTS.md' && d === '') add('agents_md', '', f.path);
  }
  // MCP: 패키지 매니페스트가 있는 폴더마다 확인
  const pkgDirs = new Set(all.filter((f) => /^(package\.json|pyproject\.toml|requirements\.txt|setup\.py)$/.test(path.posix.basename(f.path))).map((f) => dirOf(f.path)));
  for (const d of pkgDirs) {
    if (TEST_DIR.test(d + '/') && !opts.includeTests) continue;
    const ev = mcpEvidence(read, d, files);
    if (ev) add('mcp_server', d, ev);
  }
  // 매니페스트 없이 MCP SDK를 import하는 단일 파일 서버 (루트 근처만)
  if (!found.some((a) => a.type === 'mcp_server')) {
    const srcs = all.filter((f) => /\.(py|ts|js|mjs)$/.test(f.path) && f.path.split('/').length <= 3 && f.size < 200_000 && !TEST_DIR.test(f.path));
    for (const f of srcs.slice(0, 60)) {
      const t = read(f.path);
      if (t && MCP_IMPORT.test(t)) {
        add('mcp_server', dirOf(f.path) === 'src' ? '' : dirOf(f.path), `${f.path}: ${t.match(MCP_IMPORT)[0]}`);
        break;
      }
    }
  }

  // skill 안에 있는 MCP 서버 스크립트는 skill의 code로 본다 (별도 artifact 아님)
  const skillRoots = found.filter((a) => a.type === 'skill').map((a) => a.root);
  const inside = (p, root) => root === '' || p === root || p.startsWith(root + '/');
  // 같은 폴더가 skill이면서 plugin이면 skill 하나로 본다 (plugin.json은 declared로 붙는다)
  const arts = found.filter(
    (a) =>
      !(a.type === 'mcp_server' && skillRoots.some((r) => r !== '' && inside(a.root, r))) &&
      !(a.type === 'plugin' && skillRoots.includes(a.root))
  );

  // 파일 배정: 가장 깊은(구체적인) skill/mcp/plugin 루트가 파일을 가져간다. claude_md/agents_md는 지정 파일만.
  const owners = arts.filter((a) => ['skill', 'mcp_server', 'plugin'].includes(a.type)).sort((a, b) => b.root.length - a.root.length || OWNER_PRI[a.type] - OWNER_PRI[b.type]);
  const result = arts
    .sort((a, b) => a.root.localeCompare(b.root) || a.type.localeCompare(b.type))
    .map((a) => build(a, { all, files, read, owners, inside, opts }));
  // 하위 artifact: 상위 artifact 폴더를 통째로 설치하면 함께 들어오는 것
  for (const a of result) {
    if (!['skill', 'plugin', 'mcp_server'].includes(a.type)) continue;
    const r = a.root === '.' ? '' : a.root;
    const kids = result.filter((b) => b !== a && b.root !== a.root && ['skill', 'plugin', 'mcp_server'].includes(b.type) && inside(b.root === '.' ? '' : b.root, r));
    if (kids.length) a.children = kids.map((b) => `${b.type}:${b.root}`);
  }
  return { version: VERSION, subdir: sub || null, total_files: all.length, artifacts: result };
}

const OWNER_PRI = { skill: 0, plugin: 1, mcp_server: 2 }; // 같은 폴더면 skill이 파일을 가져간다

function build(a, { all, files, read, owners, inside, opts }) {
  const rel = (p) => (a.root ? p.slice(a.root.length + 1) : p);
  let picked;
  const notes = [];
  if (a.type === 'claude_md' || a.type === 'agents_md') {
    const main = a.evidence;
    const extra = ['README.md', '.mcp.json', '.claude/settings.json', '.claude/settings.local.json'].filter((p) => files.has(p));
    const claudeDir = all.filter((f) => /^\.claude\/(commands|agents|hooks|skills)\//.test(f.path) && TEXT_EXT.test(f.path)).map((f) => f.path);
    picked = [main, ...extra, ...(a.type === 'claude_md' ? claudeDir : [])];
    // 본문에서 언급한 스크립트·문서
    const text = read(main) || '';
    for (const f of all)
      if (!picked.includes(f.path) && TEXT_EXT.test(f.path) && !SKIP_FILE.test(f.path) && mentions(text, f.path)) picked.push(f.path);
  } else {
    picked = all
      .filter((f) => inside(f.path, a.root) && TEXT_EXT.test(f.path) && !SKIP_FILE.test(f.path))
      .filter((f) => owners.find((o) => inside(f.path, o.root)) === owners.find((o) => o.type === a.type && o.root === a.root))
      .filter((f) => opts.includeTests || !TEST_DIR.test(rel(f.path)))
      .map((f) => f.path);
    if (a.type === 'plugin') picked = picked.filter((p) => !/(^|\/)SKILL\.md$/i.test(p));
  }
  const size = new Map(all.map((f) => [f.path, f.size]));
  let out = [...new Set(picked)].map((p) => {
    const r = a.type === 'claude_md' || a.type === 'agents_md' ? p : rel(p);
    let role = roleOf(r);
    if (a.type === 'plugin' && /^(hooks\/hooks\.json|\.mcp\.json)$/.test(r)) role = 'config';
    return { path: r, role, size: size.get(p) || 0 };
  });
  const tooBig = out.filter((f) => f.size > MAX_BYTES[f.role]);
  if (tooBig.length) notes.push(`크기 초과로 제외: ${tooBig.map((f) => f.path).join(', ')}`);
  out = out.filter((f) => f.size <= MAX_BYTES[f.role]);
  // 정렬(=상한에 걸릴 때 남는 순서): 진입 파일 → 설명 → 진입 파일·README에 언급된 파일 → 얕은 경로 → 역할
  const absOf = (r) => (a.type === 'claude_md' || a.type === 'agents_md' || !a.root ? r : `${a.root}/${r}`);
  const isEntry = (f) => SKILL_FILE.test(f.path) || /^(CLAUDE|AGENTS)\.md$/.test(f.path);
  const entryText = out.filter((f) => isEntry(f) || f.role === 'declared').map((f) => read(absOf(f.path)) || '').join('\n');
  const order = { declared: 0, instruction: 1, config: 2, code: 3 };
  const rank = (f) => (isEntry(f) ? 0 : f.role === 'declared' ? 1 : mentions(entryText, f.path) ? 2 : 3);
  out.sort((x, y) => rank(x) - rank(y) || x.path.split('/').length - y.path.split('/').length || order[x.role] - order[y.role] || x.path.localeCompare(y.path));
  if (out.length > MAX_FILES) {
    notes.push(`파일 ${out.length}개 중 ${MAX_FILES}개만 포함`);
    out = out.slice(0, MAX_FILES);
  }

  // declared 메타데이터
  const declared = {};
  const abs = (p) => (a.type === 'claude_md' || a.type === 'agents_md' || !a.root ? p : `${a.root}/${p}`);
  const readme = out.find((f) => f.role === 'declared' && README.test(f.path));
  if (readme) declared.readme = readme.path;
  const skillMd = out.find((f) => SKILL_FILE.test(f.path));
  if (a.type === 'skill' && skillMd) {
    const fm = parseFrontmatter(read(abs(skillMd.path)));
    if (fm) {
      const keep = ['name', 'description', 'allowed-tools', 'permissions', 'license', 'version', 'metadata'];
      declared.frontmatter = Object.fromEntries(keep.filter((k) => fm.data[k] !== undefined).map((k) => [k, fm.data[k]]));
      declared.frontmatter_lines = [1, fm.endLine];
    } else notes.push('SKILL.md frontmatter 없음 (name·description 선언이 없다)');
  }
  if (a.type === 'plugin' || files.has(abs('.claude-plugin/plugin.json'))) {
    try {
      const pj = JSON.parse(read(abs('.claude-plugin/plugin.json')) || '{}');
      declared.plugin = { name: pj.name, description: pj.description, version: pj.version };
    } catch {
      notes.push('plugin.json 파싱 실패');
    }
  }
  if (a.type === 'mcp_server') {
    const pkg = out.find((f) => f.path === 'package.json');
    if (pkg) {
      try {
        const pj = JSON.parse(read(abs('package.json')) || '{}');
        declared.package = { name: pj.name, description: pj.description, bin: pj.bin ? Object.keys(typeof pj.bin === 'string' ? { [pj.name]: 1 } : pj.bin) : undefined };
      } catch {}
    }
    declared.detected_by = a.evidence;
  }
  if (!readme && !declared.frontmatter && !declared.plugin && !(declared.package && declared.package.description))
    notes.push('declared 출처 없음: 설명이 없으면 모든 민감 행동이 불일치가 된다');

  const name =
    (declared.frontmatter && declared.frontmatter.name) ||
    (declared.plugin && declared.plugin.name) ||
    (declared.package && declared.package.name) ||
    (a.root ? path.posix.basename(a.root) : null);
  return { type: a.type, root: a.root || '.', name, files: out, declared, notes };
}

function mentions(text, p) {
  const base = path.posix.basename(p);
  if (text.includes(p)) return true;
  // 흔한 이름(README.md, index.js 등)은 경로가 있어야 인정
  if (/^(readme\.md|index\.[jt]s|main\.py|package\.json|setup\.py|__init__\.py)$/i.test(base)) return false;
  return base.length >= 6 && new RegExp(`(^|[\\s\`'"(/])${base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([\\s\`'")]|$)`, 'm').test(text);
}

// --- 로컬 폴더 source -----------------------------------------------------
function localSource(dir) {
  const root = path.resolve(dir);
  return {
    list() {
      const out = [];
      const walk = (d) => {
        for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
          const p = path.join(d, ent.name);
          const r = path.relative(root, p).split(path.sep).join('/');
          if (ent.isSymbolicLink()) continue; // 저장소 밖을 가리킬 수 있다
          if (ent.isDirectory()) {
            if (!SKIP_DIR.test(r + '/')) walk(p);
          } else if (ent.isFile()) out.push({ path: r, size: fs.statSync(p).size });
        }
      };
      walk(root);
      return out;
    },
    read(p) {
      const full = path.join(root, p);
      if (!full.startsWith(root + path.sep)) return null;
      try {
        return fs.readFileSync(full, 'utf8');
      } catch {
        return null;
      }
    },
  };
}

module.exports = { VERSION, discover, localSource, parseFrontmatter, roleOf, mcpEvidence };
