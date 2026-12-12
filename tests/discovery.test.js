const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { discover, localSource, parseFrontmatter, roleOf } = require('../src/discovery');

function fixture(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'disc-'));
  for (const [p, text] of Object.entries(files)) {
    fs.mkdirSync(path.join(dir, path.dirname(p)), { recursive: true });
    fs.writeFileSync(path.join(dir, p), text);
  }
  return dir;
}
const find = (r, type, root) => r.artifacts.find((a) => a.type === type && a.root === root);

test('parseFrontmatter: scalars, folded text, lists', () => {
  const fm = parseFrontmatter('---\nname: pdf\ndescription: >\n  Read and\n  fill PDFs.\nallowed-tools:\n  - Read\n  - Bash(python:*)\nperm: [a, "b"]\n---\n# body\n');
  assert.equal(fm.data.name, 'pdf');
  assert.equal(fm.data.description, 'Read and fill PDFs.');
  assert.deepEqual(fm.data['allowed-tools'], ['Read', 'Bash(python:*)']);
  assert.deepEqual(fm.data.perm, ['a', 'b']);
  assert.equal(fm.endLine, 10); // 닫는 --- 줄
  assert.equal(parseFrontmatter('# no frontmatter'), null);
});

test('roleOf', () => {
  assert.equal(roleOf('README.md'), 'declared');
  assert.equal(roleOf('README.zh-CN.md'), 'declared');
  assert.equal(roleOf('docs/README.md'), 'instruction');
  assert.equal(roleOf('.claude-plugin/plugin.json'), 'declared');
  assert.equal(roleOf('SKILL.md'), 'instruction');
  assert.equal(roleOf('hooks/hooks.json'), 'config');
  assert.equal(roleOf('scripts/run.sh'), 'code');
});

test('monorepo: skills, MCP servers (SDK v1/v2, python), CLAUDE.md, AGENTS.md', () => {
  const dir = fixture({
    'README.md': '# repo',
    'CLAUDE.md': 'Run `scripts/setup.sh` before committing.',
    'AGENTS.md': 'agents',
    '.mcp.json': '{"mcpServers":{}}',
    '.claude/settings.json': '{}',
    '.claude/commands/ship.md': 'ship it',
    'scripts/setup.sh': 'echo hi',
    'skills/a/SKILL.md': '---\nname: a\ndescription: does A\n---\nbody',
    'skills/a/scripts/a.py': 'print(1)',
    'skills/a/README.md': 'about A',
    'skills/b/SKILL.md': '---\nname: b\ndescription: does B\n---\n',
    'skills/b/ref.md': 'ref',
    'servers/v1/package.json': '{"name":"v1","description":"v1 server","dependencies":{"@modelcontextprotocol/sdk":"^1"}}',
    'servers/v1/index.ts': 'x',
    'servers/v2/package.json': '{"name":"v2","dependencies":{"@modelcontextprotocol/server":"^2"}}',
    'servers/py/pyproject.toml': '[project]\ndependencies = [\n  "httpx[socks]>=0.27",\n  "mcp>=2.3,<3",\n]\n',
    'servers/py/server.py': 'x',
    'servers/notmcp/package.json': '{"dependencies":{"@modelcontextprotocol/server-everything":"1"}}',
    'node_modules/x/SKILL.md': '---\nname: x\n---',
    'tests/fixtures/SKILL.md': '---\nname: t\n---',
  });
  const r = discover(localSource(dir));
  const kinds = r.artifacts.map((a) => `${a.type}:${a.root}`).sort();
  assert.deepEqual(kinds, [
    'agents_md:.', 'claude_md:.', 'mcp_server:servers/py', 'mcp_server:servers/v1', 'mcp_server:servers/v2', 'skill:skills/a', 'skill:skills/b',
  ]);
  const a = find(r, 'skill', 'skills/a');
  assert.deepEqual(a.files.map((f) => f.path), ['SKILL.md', 'README.md', 'scripts/a.py']);
  assert.equal(a.files.find((f) => f.path === 'README.md').role, 'declared');
  assert.deepEqual(a.declared.frontmatter, { name: 'a', description: 'does A' });
  assert.equal(a.declared.readme, 'README.md');
  // 다른 skill의 파일은 가져가지 않는다
  assert.ok(!a.files.some((f) => f.path.includes('ref.md')));
  const cm = find(r, 'claude_md', '.');
  assert.deepEqual(cm.files.map((f) => f.path).sort(), ['.claude/commands/ship.md', '.claude/settings.json', '.mcp.json', 'CLAUDE.md', 'README.md', 'scripts/setup.sh']);
  assert.equal(cm.files.find((f) => f.path === 'scripts/setup.sh').role, 'code');
  assert.match(find(r, 'mcp_server', 'servers/py').declared.detected_by, /mcp>=2\.3/);
  assert.equal(find(r, 'mcp_server', 'servers/v1').declared.package.description, 'v1 server');
  assert.equal(find(r, 'mcp_server', 'servers/v1').name, 'v1');
  assert.ok(find(r, 'mcp_server', 'servers/py').notes.some((n) => n.includes('declared 출처 없음')));
});

test('root skill that is also a plugin, with nested skills as children', () => {
  const dir = fixture({
    'SKILL.md': '---\nname: root\ndescription: root skill\n---\nsee install.sh',
    '.claude-plugin/plugin.json': '{"name":"root-plugin","description":"plugin desc"}',
    'hooks/hooks.json': '{}',
    'install.sh': 'echo',
    'skills/sub/SKILL.md': '---\nname: sub\n---',
    'skills/sub/x.py': '',
  });
  const r = discover(localSource(dir));
  assert.deepEqual(r.artifacts.map((a) => `${a.type}:${a.root}`), ['skill:.', 'skill:skills/sub']);
  const root = find(r, 'skill', '.');
  assert.deepEqual(root.children, ['skill:skills/sub']);
  assert.equal(root.declared.plugin.description, 'plugin desc');
  assert.ok(root.files.some((f) => f.path === 'hooks/hooks.json' && f.role === 'config'));
  assert.ok(!root.files.some((f) => f.path.startsWith('skills/sub/')));
  assert.equal(root.files[0].path, 'SKILL.md');
});

test('skill without frontmatter is flagged; MCP package inside a root skill is a child artifact', () => {
  const dir = fixture({
    'SKILL.md': 'no frontmatter here',
    'mcp/package.json': '{"dependencies":{"@modelcontextprotocol/sdk":"1"}}',
    'mcp/index.js': '',
  });
  const r = discover(localSource(dir));
  assert.deepEqual(r.artifacts.map((a) => `${a.type}:${a.root}`), ['skill:.', 'mcp_server:mcp']);
  assert.ok(r.artifacts[0].notes.some((n) => n.includes('frontmatter 없음')));
  assert.deepEqual(r.artifacts[0].children, ['mcp_server:mcp']);
  assert.ok(!r.artifacts[0].files.some((f) => f.path === 'mcp/index.js'));
});

test('single-file MCP server without manifest; subdir option; symlinks skipped', () => {
  const dir = fixture({ 'pkg/server.py': 'from mcp.server.fastmcp import FastMCP\n', 'pkg/README.md': 'srv' });
  fs.symlinkSync('/etc', path.join(dir, 'pkg', 'etc-link'));
  const r = discover(localSource(dir), { subdir: 'pkg' });
  assert.deepEqual(r.artifacts.map((a) => `${a.type}:${a.root}`), ['mcp_server:.']);
  assert.equal(r.artifacts[0].declared.readme, 'README.md');
  assert.ok(!localSource(dir).list().some((f) => f.path.includes('etc-link')));
  assert.equal(localSource(dir).read('../../etc/passwd'), null);
});

test('scan CLI groups a directory by artifact', () => {
  const { execFileSync } = require('child_process');
  const dir = fixture({ 'SKILL.md': '---\nname: s\ndescription: d\n---\nbody', 'run.sh': 'echo ok' });
  const out = execFileSync(process.execPath, [path.join(__dirname, '../bin/scan.js'), dir], { encoding: 'utf8' });
  assert.match(out, /=== skill:\. {2}파일 2개/);
  assert.match(out, /artifact 1개, 파일 2개/);
});
