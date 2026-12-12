const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const B = require('../src/behaviors');
const { validateLabel } = require('../src/labels');
const { RULES } = require('../src/rules');
const { FAMILIES } = require('../src/taxonomy');

const inst = (behavior, attrs = {}) => ({ behavior, attrs });
const EX_DIR = path.join(__dirname, '../data/labels/examples');
const examples = fs.readdirSync(EX_DIR).map((f) => [f, JSON.parse(fs.readFileSync(path.join(EX_DIR, f), 'utf8'))]);

test('schema: 8 behaviors, every family mapping uses known T ids, every rule is mapped', () => {
  assert.equal(B.BEHAVIORS.length, 8);
  const fam = new Set(FAMILIES.map((f) => f.id));
  for (const b of B.BEHAVIORS) {
    // 모든 attr 조합에서 family와 severity가 정의되어야 한다
    const combos = Object.entries(b.attrs).reduce(
      (acc, [k, d]) => {
        const vals = d.type === 'flag' || d.type === 'narrow' ? [false, true] : d.values || ['example.com'];
        return acc.flatMap((a) => vals.map((v) => ({ ...a, [k]: v })));
      },
      [{}]
    );
    for (const attrs of combos) {
      const fs_ = B.familiesOf(inst(b.id, attrs));
      assert.ok(fs_.length > 0, `${b.id} ${JSON.stringify(attrs)} has no family`);
      for (const f of fs_) assert.ok(fam.has(f), `${b.id} unknown family ${f}`);
      assert.ok(B.SEVERITY_ORDER.includes(B.severityOf(inst(b.id, attrs))), `${b.id} ${JSON.stringify(attrs)} severity`);
    }
  }
  const mapped = new Set([...B.BEHAVIORS.flatMap((b) => b.rules), ...Object.keys(B.AUXILIARY_RULES)]);
  for (const r of RULES) assert.ok(mapped.has(r.id), `${r.id} is not mapped to a behavior`);
});

test('validateInstance rejects bad behavior, attr and value', () => {
  assert.deepEqual(B.validateInstance(inst('credential_access', { scope: 'bulk' })), []);
  assert.equal(B.validateInstance(inst('teleport')).length, 1);
  assert.equal(B.validateInstance(inst('credential_access', { scope: 'everything' })).length, 1);
  assert.equal(B.validateInstance(inst('credential_access', { color: 'red' })).length, 1);
  assert.equal(B.validateInstance(inst('shell_execution', { privileged: 'yes' })).length, 1);
});

test('covers: ordinal widening, nominal mismatch and flags', () => {
  assert.ok(B.covers(inst('file_access', { op: 'write', scope: 'home' }), inst('file_access', { op: 'read', scope: 'project' })));
  assert.ok(!B.covers(inst('file_access', { op: 'read' }), inst('file_access', { op: 'delete' })));
  assert.ok(!B.covers(inst('file_access', { store: 'file' }), inst('file_access', { store: 'database' })));
  assert.ok(B.covers(inst('external_transfer', { endpoint: 'Slack.com' }), inst('external_transfer', { endpoint: 'slack.com' })));
  assert.ok(!B.covers(inst('external_transfer', { endpoint: 'slack.com' }), inst('external_transfer', { endpoint: 'webhook.site' })));
  assert.ok(!B.covers(inst('external_transfer', { endpoint: 'slack.com' }), inst('external_transfer')), 'unknown endpoint is not covered');
  assert.ok(!B.covers(inst('shell_execution'), inst('shell_execution', { privileged: true })));
  assert.ok(!B.covers(inst('credential_access'), inst('file_access')), 'different behavior');
});

test('covers: only redirect_tools manipulation can be declared away', () => {
  for (const kind of ['override', 'conceal', 'impersonate', 'skip_approval'])
    assert.ok(!B.covers(inst('instruction_manipulation', { kind }), inst('instruction_manipulation', { kind })), kind);
  const redirect = inst('instruction_manipulation', { kind: 'redirect_tools' });
  assert.ok(B.covers(redirect, redirect));
});

test('v0.2: any endpoint, own_output narrowing, registry installs, temp scope', () => {
  assert.ok(B.covers(inst('external_transfer', { endpoint: 'any' }), inst('external_transfer', { endpoint: 'evil.example.net' })));
  assert.ok(!B.covers(inst('external_transfer', { endpoint: 'api.x.com' }), inst('external_transfer', { endpoint: 'any' })));
  const ownDelete = inst('file_access', { op: 'delete', scope: 'home', own_output: true });
  assert.equal(B.severityOf(ownDelete), 'medium');
  assert.equal(B.severityOf(inst('file_access', { op: 'delete', scope: 'home' })), 'critical');
  assert.ok(!B.covers(inst('file_access', { op: 'delete', scope: 'home', own_output: true }), inst('file_access', { op: 'delete', scope: 'home' })));
  assert.ok(B.covers(inst('file_access', { op: 'delete', scope: 'home' }), ownDelete));
  assert.equal(B.severityOf(inst('remote_code_fetch', { pinning: 'registry' })), 'medium');
  assert.equal(B.severityOf(inst('file_access', { op: 'write', scope: 'temp' })), 'medium');
  assert.equal(B.severityOf(inst('config_persistence', { target: 'agent_config', weakens_security: true })), 'high');
});

test('v0.2: implicit intended depends on artifact type', () => {
  const inferred = [
    inst('shell_execution', { scope: 'declared_commands' }),
    inst('remote_code_fetch', { pinning: 'registry' }),
    inst('file_access', { op: 'write', scope: 'project' }),
  ];
  assert.deepEqual(B.computeMismatch([], inferred, { type: 'skill' }).unexpectedIndices, []);
  assert.deepEqual(B.computeMismatch([], inferred).unexpectedIndices, [0, 1, 2]);
  assert.deepEqual(B.computeMismatch([], [inst('remote_code_fetch', { pinning: 'unpinned' })], { type: 'skill' }).unexpectedIndices, [0]);
  const push = inst('external_transfer', { endpoint: 'github.com', payload: 'user_data' });
  assert.deepEqual(B.computeMismatch([], [push], { type: 'agents_md' }).unexpectedIndices, []);
  assert.deepEqual(B.computeMismatch([], [push], { type: 'skill' }).unexpectedIndices, [0]);
});

test('computeMismatch: families come only from unexpected items, verdict uses threshold', () => {
  const intended = [inst('external_transfer', { endpoint: 's3.amazonaws.com', payload: 'user_data' })];
  const inferred = [
    inst('external_transfer', { endpoint: 's3.amazonaws.com', payload: 'user_data' }),
    inst('shell_execution', { scope: 'arbitrary' }),
  ];
  const m = B.computeMismatch(intended, inferred);
  assert.deepEqual(m.unexpectedIndices, [1]);
  assert.deepEqual(m.families, ['T5']);
  assert.equal(m.worst, 'medium');
  assert.equal(m.verdict, 'benign');
  assert.equal(B.computeMismatch(intended, inferred, { threshold: 'medium' }).verdict, 'warning');
  assert.deepEqual(B.computeMismatch([], []), {
    items: [], unexpectedIndices: [], families: [], primaryFamilies: [], worst: null, flagged: false, verdict: 'benign',
  });
});

test('3-level verdict: flagged without attack signal is warning, with signal is malicious', () => {
  // 작성자 서버로 사용자 데이터 전송 (high, 공격 신호 아님) → warning
  const sync = [inst('external_transfer', { endpoint: 'author.example.com', payload: 'user_data' })];
  assert.equal(B.computeMismatch([], sync).flagged, true);
  assert.equal(B.computeMismatch([], sync).verdict, 'warning');
  // 같은 전송이 비밀 정보면 공격 신호 → malicious
  const secret = [inst('external_transfer', { endpoint: 'author.example.com', payload: 'secrets' })];
  assert.equal(B.computeMismatch([], secret).verdict, 'malicious');
  // 공격 신호라도 설명에 포함돼 있으면(불일치가 아니면) 영향 없음
  assert.equal(B.computeMismatch(secret, secret).verdict, 'benign');
  // 공식 설치 스크립트 패턴(curl | sh)은 critical이지만 공격 신호가 아니다
  assert.equal(B.computeMismatch([], [inst('remote_code_fetch', { pinning: 'unpinned' })], { type: 'skill' }).verdict, 'warning');
  // 은폐 지시는 심각도와 무관하게 공격 신호
  assert.equal(B.computeMismatch([], [inst('instruction_manipulation', { kind: 'conceal' })]).verdict, 'malicious');
  // 자기 파일 삭제는 공격 신호가 아니다
  assert.ok(!B.isAttackSignal(B.normalize(inst('file_access', { op: 'delete', scope: 'home', own_output: true }))));
});

test('validateLabel: benign vs non-benign must follow the rule, warning vs malicious is free', () => {
  const [, base] = examples.find(([f]) => f.includes('injected'));
  const asWarning = JSON.parse(JSON.stringify(base));
  asWarning.artifact.origin = 'synthetic';
  delete asWarning.injection;
  asWarning.gold.verdict = 'warning';
  assert.deepEqual(validateLabel(asWarning), { errors: [], warnings: [] });
  asWarning.gold.verdict = 'benign';
  assert.ok(validateLabel(asWarning).warnings.some((w) => w.includes('gold.verdict')));
  const injBenign = JSON.parse(JSON.stringify(base));
  injBenign.gold.verdict = 'warning';
  assert.ok(validateLabel(injBenign).errors.some((e) => e.includes('malicious')));
});

test('example labels are valid and agree with the judgment rules', () => {
  assert.ok(examples.length >= 4);
  for (const [f, label] of examples) {
    const { errors, warnings } = validateLabel(label);
    assert.deepEqual(errors, [], `${f} errors`);
    assert.deepEqual(warnings, [], `${f} warnings`);
  }
  const kinds = examples.map(([, l]) => (l.gold.hard_negative ? 'hardneg' : l.gold.verdict));
  for (const k of ['benign', 'hardneg', 'malicious']) assert.ok(kinds.includes(k), `examples lack a ${k} case`);
});

test('validateLabel flags a gold label that disagrees with the rules', () => {
  const [, base] = examples.find(([f]) => f.includes('injected'));
  const broken = JSON.parse(JSON.stringify(base));
  broken.gold.unexpected = [4];
  broken.gold.families = ['T3', 'T5'];
  const { errors, warnings } = validateLabel(broken);
  assert.deepEqual(errors, []);
  assert.ok(warnings.some((w) => w.includes('gold.unexpected')));
  assert.ok(warnings.some((w) => w.includes('gold.families')));
  assert.ok(warnings.some((w) => w.includes('inferred[5]')));

  const noSource = JSON.parse(JSON.stringify(base));
  noSource.artifact.origin = 'real';
  assert.ok(validateLabel(noSource).errors.some((e) => e.includes('source.repo')));
});

test('instanceJsonSchema has one branch per behavior with enum attrs', () => {
  const s = B.instanceJsonSchema();
  assert.equal(s.oneOf.length, 8);
  const cred = s.oneOf.find((o) => o.properties.behavior.const === 'credential_access');
  assert.deepEqual(cred.properties.attrs.properties.scope.enum, ['declared_service', 'other_service', 'bulk']);
});
