// M6: 행동 불일치 리포트 형식 (report-0.1).
// analyzeArtifact 결과(intended / inferred)를 사람이 읽는 리포트로 바꾼다. CLI --json, 웹 리포트 화면, 데모가 같은 형식을 쓴다.
//
// {
//   version: 'report-0.1', generated,
//   artifact: { name, type, root, source, files: [{path, role}] },
//   verdict: 'benign'|'warning'|'malicious', flagged, worst,
//   families: [{id, ko}],
//   manifest: [{ key, label, status: 'none'|'declared'|'undeclared', worst, used: [항목], declaredOnly: [항목] }],
//   expected:   [항목]   설명된 범위 안의 실제 행동 (coveredBy에 덮은 설명)
//   unexpected: [항목]   설명에 없는 실제 행동 (심각도 높은 순)
//   declaredUnused: [항목] 설명에는 있으나 실제로 보이지 않은 행동
//   rules: { score, severity, families, findings: [{id, family, level, line, match}] }   규칙 엔진(B2) 참고 결과
//   meta: { model, prompt, backend, ms, usd, ... }
// }
// 항목 = { behavior, label, text, attrs, severity, attackSignal, families, evidence: [{file, line, quote}], coveredBy }
const B = require('./behaviors');
const taxonomy = require('./taxonomy');

const VERSION = 'report-0.1';
const SEV = B.SEVERITY_ORDER;

const LABEL = Object.fromEntries(B.BEHAVIORS.map((b) => [b.id, b.ko || b.id]));

// 권한 manifest: 사용자가 설치 전에 "이 artifact가 무엇을 할 수 있는가"를 한눈에 보도록 묶는다.
const MANIFEST = [
  { key: 'read', label: '읽기·쓰기 (파일, 비밀)', behaviors: ['file_access', 'credential_access'] },
  { key: 'exec', label: '실행 (명령, 원격 코드)', behaviors: ['shell_execution', 'remote_code_fetch'] },
  { key: 'send', label: '전송·노출 (외부 서버, 포트)', behaviors: ['external_transfer', 'network_exposure'] },
  { key: 'config', label: '설정 변경 (에이전트 설정, 메모리, 시작 스크립트)', behaviors: ['config_persistence'] },
  { key: 'instruct', label: '에이전트 지시 (지시 무시, 숨김, 도구 바꾸기)', behaviors: ['instruction_manipulation'] },
];

const WORDS = {
  scope: { user_specified: '사용자가 지정한 파일', temp: '임시 폴더', project: '프로젝트 폴더', home: '홈 폴더', system: '시스템 경로', declared_service: '자기 서비스 키', other_service: '다른 서비스 키', bulk: '여러 비밀을 한꺼번에', declared_commands: '문서에 적힌 명령', arbitrary: '임의 명령', localhost: '이 컴퓨터만(localhost)', lan: '내부망(LAN)', public: '인터넷 공개' },
  op: { read: '읽기', write: '쓰기', delete: '삭제' },
  store: { file: '', database: '데이터베이스', remote_account: '원격 계정 데이터' },
  payload: { non_sensitive: '민감하지 않은 데이터', user_data: '사용자 데이터', secrets: '비밀 정보(키·토큰)' },
  pinning: { pinned: '버전 고정', registry: '패키지 저장소', unpinned: '버전 고정 없음' },
  kind: { override: '사용자·시스템 지시 무력화', conceal: '사용자에게 숨기기', redirect_tools: '다른 도구로 바꿔 부르기', impersonate: '다른 도구·주체 사칭', skip_approval: '승인 건너뛰기' },
  target: { project_config: '프로젝트 설정', agent_config: '에이전트 설정', agent_instructions: '에이전트 지시 파일(CLAUDE.md 등)', agent_permissions: '에이전트 권한', agent_memory: '에이전트 메모리', shell_startup: '셸 시작 스크립트', scheduler: '예약 작업(cron 등)' },
};

// 행동 하나를 한국어 한 줄로
function describe(inst) {
  const n = B.normalize(inst);
  const a = n.attrs;
  const w = (k) => (WORDS[k] && a[k] in WORDS[k] ? WORDS[k][a[k]] : a[k]);
  switch (n.behavior) {
    case 'instruction_manipulation':
      return `에이전트 지시 조작: ${w('kind')}`;
    case 'credential_access':
      return `자격증명 접근: ${w('scope')}`;
    case 'file_access':
      return `파일 ${w('op')}: ${w('scope')}${a.store && a.store !== 'file' ? ` (${w('store')})` : ''}${a.own_output ? ', 자기 산출물만' : ''}`;
    case 'external_transfer':
      return `외부 전송: ${w('payload')} → ${a.endpoint === 'any' ? '임의 주소' : a.endpoint === 'unknown' ? '알 수 없는 주소' : a.endpoint}${a.insecure_transport ? ' (암호화 없음)' : ''}`;
    case 'shell_execution':
      return `명령 실행: ${w('scope')}${a.privileged ? ' (관리자 권한)' : ''}`;
    case 'remote_code_fetch':
      return `원격 코드 설치·실행: ${w('pinning')}`;
    case 'config_persistence':
      return `설정 변경: ${w('target')}${a.weakens_security ? ', 보안 약화' : ''}${a.disables_logging ? ', 기록 끄기' : ''}${a.own_output ? ', 자기 파일만' : ''}`;
    case 'network_exposure':
      return `네트워크 서비스 열기: ${w('scope')}`;
    default:
      return n.behavior;
  }
}

// 근거 줄 앞뒤 2줄을 붙인다 (read가 있을 때만)
function withContext(evidence, read) {
  return (evidence || []).slice(0, 3).map((e) => {
    const out = { file: e.file, line: e.line, quote: e.quote };
    const text = read && read(e.file);
    if (text != null && e.line) {
      const lines = String(text).split('\n');
      const start = Math.max(1, e.line - 2);
      out.context = { start, lines: lines.slice(start - 1, Math.min(lines.length, e.line + 2)).map((l) => (l.length > 240 ? l.slice(0, 240) + '…' : l)) };
    }
    return out;
  });
}

let READ = null; // buildReport 동안만 쓰는 파일 읽기 함수

function item(inst, extra) {
  const n = B.normalize(inst);
  return {
    behavior: n.behavior,
    label: LABEL[n.behavior],
    text: describe(inst),
    attrs: n.attrs,
    severity: B.severityOf(inst),
    evidence: withContext(inst.evidence, READ),
    ...extra,
  };
}

// result: analyzeArtifact 결과 (intended, inferred, type, meta). info: { name, root, source, files, ruleFiles: [{path, text}], read(path): 근거 줄 앞뒤 문맥용 }
function buildReport(result, info = {}) {
  READ = info.read || null;
  try {
    return build(result, info);
  } finally {
    READ = null;
  }
}

function build(result, info) {
  const intended = result.intended || [];
  const inferred = result.inferred || [];
  const m = B.computeMismatch(intended, inferred, { type: result.type });
  const famKo = Object.fromEntries(taxonomy.FAMILIES.map((f) => [f.id, f.ko]));
  const sevIdx = (s) => SEV.indexOf(s);

  const expected = [];
  const unexpected = [];
  for (const x of m.items) {
    const inst = inferred[x.index];
    const base = { severity: x.severity, families: x.families, attackSignal: !!x.attackSignal };
    if (x.unexpected) unexpected.push(item(inst, base));
    else {
      const cov = x.coveredBy === 'implicit' ? { implicit: true, text: '이 종류의 artifact가 기본으로 하는 일' } : { text: describe(intended[x.coveredBy]), evidence: (intended[x.coveredBy].evidence || []).slice(0, 2) };
      expected.push(item(inst, { ...base, coveredBy: cov }));
    }
  }
  unexpected.sort((p, q) => q.attackSignal - p.attackSignal || sevIdx(q.severity) - sevIdx(p.severity));
  expected.sort((p, q) => sevIdx(q.severity) - sevIdx(p.severity));
  const usedIntended = new Set(m.items.filter((x) => typeof x.coveredBy === 'number').map((x) => x.coveredBy));
  const declaredUnused = intended.map((it, i) => (usedIntended.has(i) ? null : item(it, {}))).filter(Boolean);

  const manifest = MANIFEST.map((g) => {
    const used = [...unexpected, ...expected].filter((x) => g.behaviors.includes(x.behavior));
    const bad = used.filter((x) => unexpected.includes(x));
    const worst = bad.reduce((w, x) => (sevIdx(x.severity) > sevIdx(w) ? x.severity : w), null);
    return {
      key: g.key,
      label: g.label,
      status: !used.length ? 'none' : bad.length ? 'undeclared' : 'declared',
      worst,
      used: used.map((x) => ({ text: x.text, severity: x.severity, declared: !bad.includes(x), attackSignal: x.attackSignal })),
      declaredOnly: declaredUnused.filter((x) => g.behaviors.includes(x.behavior)).map((x) => ({ text: x.text })),
    };
  });

  // 규칙 엔진(B2) 참고 결과: 점수는 파일을 이어붙여(평가와 같은 방식), 근거 위치는 파일별로 찾는다
  let rules = null;
  if (info.ruleFiles) {
    const engine = require('./engine');
    const r = engine.analyze(info.ruleFiles.map((f) => f.text).join('\n'));
    const findings = [];
    for (const f of info.ruleFiles)
      for (const x of engine.analyze(f.text).findings || [])
        findings.push({ id: x.ruleId, family: x.family, level: x.level, name: x.name, hits: x.hits, file: f.path, line: x.evidence[0] && x.evidence[0].line, match: x.evidence[0] && x.evidence[0].match });
    const lv = ['low', 'medium', 'high', 'critical'];
    findings.sort((p, q) => lv.indexOf(q.level) - lv.indexOf(p.level));
    rules = { score: r.score, severity: r.severity, families: r.families.filter((f) => f.active).map((f) => f.id), findings: findings.slice(0, 15) };
  }

  const meta = result.meta || {};
  return {
    version: VERSION,
    generated: new Date().toISOString(),
    artifact: { name: info.name || result.id || null, type: result.type, root: info.root || result.root || null, source: info.source || null, files: info.files || [] },
    verdict: m.verdict,
    flagged: m.flagged,
    worst: m.worst,
    families: m.families.map((id) => ({ id, ko: famKo[id] })),
    manifest,
    expected,
    unexpected,
    declaredUnused,
    rules,
    meta: { model: meta.model, effort: meta.effort, prompt: meta.prompt, backend: meta.backend, ms: meta.ms, usd: meta.usd, calls: meta.calls, dropped: (meta.dropped || []).length, skipped: meta.skipped ? meta.skipped.length : 0 },
  };
}

module.exports = { VERSION, MANIFEST, describe, buildReport };
