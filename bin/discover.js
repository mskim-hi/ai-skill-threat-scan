#!/usr/bin/env node
// 폴더나 GitHub 저장소에서 AI artifact를 찾는다 (M3 Artifact Discovery).
// 사용:
//   node bin/discover.js <폴더>                                   [--json] [--tests]
//   node bin/discover.js https://github.com/<owner>/<repo>[/tree/<ref>/<path>]  [--json]
// GitHub는 clone하지 않고 트리 API와 raw 파일만 읽는다 (gh CLI가 로그인돼 있으면 사용, 없으면 익명 API).
// 저장소의 어떤 파일도 실행하지 않는다.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { discover, localSource } = require('../src/discovery');

function parseGitHub(url) {
  const m = /^https:\/\/github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^/]+)(?:\/(.*))?)?\/?$/.exec(url);
  if (!m) return null;
  return { repo: `${m[1]}/${m[2]}`, ref: m[3] || null, subdir: (m[4] || '').replace(/\/$/, '') };
}

let ghOk = null;
function api(p) {
  if (ghOk === null) {
    try {
      execFileSync('gh', ['auth', 'status'], { stdio: 'ignore' });
      ghOk = true;
    } catch {
      ghOk = false;
    }
  }
  if (ghOk) return JSON.parse(execFileSync('gh', ['api', p], { encoding: 'utf8', maxBuffer: 256 << 20 }));
  const out = execFileSync('curl', ['-fsSL', '-H', 'Accept: application/vnd.github+json', `https://api.github.com/${p}`], { encoding: 'utf8', maxBuffer: 256 << 20 });
  return JSON.parse(out);
}

// GitHub 트리 source. cacheDir를 주면 트리와 읽은 파일을 저장해 다시 쓰지 않는다.
function githubSource({ repo, ref }, cacheDir) {
  const commit = ref && /^[0-9a-f]{40}$/.test(ref) ? ref : api(`repos/${repo}/commits/${ref || 'HEAD'}`).sha;
  const cdir = cacheDir && path.join(cacheDir, repo.replace('/', '__'), commit);
  if (cdir) fs.mkdirSync(cdir, { recursive: true });
  const treeFile = cdir && path.join(cdir, '_tree.json');
  let tree;
  if (treeFile && fs.existsSync(treeFile)) tree = JSON.parse(fs.readFileSync(treeFile, 'utf8'));
  else {
    const t = api(`repos/${repo}/git/trees/${commit}?recursive=1`);
    tree = { truncated: t.truncated, files: t.tree.filter((x) => x.type === 'blob').map((x) => ({ path: x.path, size: x.size })) };
    if (treeFile) fs.writeFileSync(treeFile, JSON.stringify(tree));
  }
  return {
    repo,
    commit,
    truncated: tree.truncated,
    list: () => tree.files,
    read(p) {
      const cf = cdir && path.join(cdir, 'f', encodeURIComponent(p));
      if (cf && fs.existsSync(cf)) return fs.readFileSync(cf, 'utf8');
      let text = null;
      try {
        const url = `https://raw.githubusercontent.com/${repo}/${commit}/${p.split('/').map(encodeURIComponent).join('/')}`;
        text = execFileSync('curl', ['-fsSL', '--max-time', '20', url], { encoding: 'utf8', maxBuffer: 16 << 20 });
      } catch {}
      if (cf && text !== null) {
        fs.mkdirSync(path.dirname(cf), { recursive: true });
        fs.writeFileSync(cf, text);
      }
      return text;
    },
  };
}

function printText(label, r) {
  console.log(`${label}  (파일 ${r.total_files}개, artifact ${r.artifacts.length}개)`);
  for (const a of r.artifacts) {
    const roles = a.files.reduce((m, f) => ((m[f.role] = (m[f.role] || 0) + 1), m), {});
    console.log(`\n  [${a.type}] ${a.root}  ${a.name ? `"${a.name}"` : ''}`);
    console.log(`    파일 ${a.files.length}개: ${Object.entries(roles).map(([k, v]) => `${k} ${v}`).join(', ')}`);
    const d = a.declared;
    if (d.frontmatter && d.frontmatter.description) console.log(`    설명: ${String(d.frontmatter.description).slice(0, 140)}`);
    if (d.frontmatter && d.frontmatter['allowed-tools']) console.log(`    allowed-tools: ${[].concat(d.frontmatter['allowed-tools']).join(', ')}`);
    if (d.plugin && d.plugin.description) console.log(`    설명: ${d.plugin.description.slice(0, 140)}`);
    if (d.detected_by) console.log(`    MCP 근거: ${d.detected_by}`);
    if (d.readme) console.log(`    README: ${d.readme}`);
    for (const n of a.notes) console.log(`    ! ${n}`);
  }
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const includeTests = args.includes('--tests');
  const target = args.find((a) => !a.startsWith('--'));
  if (!target) {
    console.error('usage: discover <dir | https://github.com/owner/repo[/tree/ref/path]> [--json] [--tests]');
    process.exit(2);
  }
  let source, subdir, label;
  const gh = /^https?:\/\//.test(target) && parseGitHub(target);
  if (/^https?:\/\//.test(target) && !gh) {
    console.error('error: github.com 저장소 URL만 지원합니다');
    process.exit(2);
  }
  try {
    if (gh) {
      source = githubSource(gh);
      subdir = gh.subdir;
      label = `${gh.repo}@${source.commit.slice(0, 7)}${subdir ? '/' + subdir : ''}`;
      if (source.truncated) console.error('warning: 트리가 너무 커서 GitHub가 일부만 돌려줬습니다');
    } else {
      source = localSource(target);
      label = target;
    }
    const r = discover(source, { subdir, includeTests });
    if (gh) Object.assign(r, { repo: gh.repo, commit: source.commit });
    if (json) console.log(JSON.stringify(r, null, 2));
    else printText(label, r);
  } catch (e) {
    console.error(`error: ${e.message.split('\n')[0]}`);
    process.exit(2);
  }
}

module.exports = { githubSource, parseGitHub };
