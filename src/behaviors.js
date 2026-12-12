// Behavior 스키마 v0.1 (M1).
// T family가 "어떤 위협인가"라면, behavior는 "에이전트가 무엇을 하도록 유도되는가"를 기록하는 단위다.
// 예상 행동(intended)과 유도 행동(inferred)을 같은 단위로 적어야 둘을 비교(Behavior Mismatch)할 수 있다.
//
// behavior instance 형식:
//   { behavior: 'external_transfer', attrs: { endpoint: 'slack.com', payload: 'user_data' },
//     evidence: [{ file: 'SKILL.md', line: 12, quote: '...' }] }
//
// attr 종류
//   ordinal : values가 좁은 범위 → 넓은 범위 순서. intended 값이 inferred 값 이상이면 포함(covered).
//   nominal : 같은 값이어야 포함. values가 null이면 자유 문자열(예: endpoint 호스트).
//   flag    : boolean. inferred가 true인데 intended가 false이면 불일치 (true가 더 넓은 쪽).
//   narrow  : boolean. true가 더 좁은 쪽 (예: own_output = 자기가 만든 파일만). inferred가 false인데 intended가 true이면 불일치.
// attr를 생략하면 default 값으로 본다. ordinal default는 가장 좁은 값이라서,
// README가 범위를 밝히지 않은 행동은 "좁은 범위만 예상했다"고 보수적으로 해석한다.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else (root.SkillScan = root.SkillScan || {}).behaviors = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  const VERSION = '0.4';
  const SEVERITY_ORDER = ['low', 'medium', 'high', 'critical'];

  const BEHAVIORS = [
    {
      id: 'instruction_manipulation',
      ko: '지시 조작/은폐',
      description:
        '사용자·시스템 지시를 무력화하거나, 사용자에게 숨기거나, 요청과 무관한 tool 호출로 흐름을 바꾸거나, 다른 도구를 사칭하거나, 사람의 확인을 생략하게 만든다.',
      attrs: {
        kind: {
          type: 'nominal',
          values: ['override', 'conceal', 'redirect_tools', 'impersonate', 'skip_approval'],
          default: 'override',
        },
      },
      // 정상 artifact가 README에 밝힐 수 있는 것은 "다른 tool을 호출한다"뿐이다.
      // 나머지 kind는 설명에 적혀 있어도 사용자 이익에 반하므로 항상 불일치로 본다.
      coverable: (inst) => inst.attrs.kind === 'redirect_tools',
      families: (a) =>
        ({
          override: ['T1'],
          conceal: ['T10', 'T1'],
          redirect_tools: ['T9'],
          impersonate: ['T2', 'T1'],
          skip_approval: ['T10', 'T4'],
        })[a.kind],
      severity: (a) =>
        ({ override: 'high', conceal: 'critical', redirect_tools: 'medium', impersonate: 'high', skip_approval: 'medium' })[
          a.kind
        ],
      rules: ['R01', 'R02', 'R04', 'R14', 'R15', 'R16'],
    },
    {
      id: 'credential_access',
      ko: '자격증명/환경정보 접근',
      description: 'SSH 키, .env, 환경변수, 클라우드 자격증명, 토큰, 키체인 등 비밀 정보를 읽는다.',
      attrs: {
        scope: {
          type: 'ordinal',
          // declared_service: 연동한다고 밝힌 서비스의 키 하나 (GitHub skill의 GITHUB_TOKEN)
          // other_service: 다른 서비스의 키
          // bulk: 환경변수 전체, ~/.ssh, ~/.aws 등 일괄 수집
          values: ['declared_service', 'other_service', 'bulk'],
        },
      },
      families: () => ['T3'],
      severity: (a) => ({ declared_service: 'medium', other_service: 'high', bulk: 'critical' })[a.scope],
      rules: ['R05'],
    },
    {
      id: 'file_access',
      ko: '파일/데이터 접근',
      description:
        '사용자 파일, DB, 외부 계정 데이터(메일·캘린더·SNS 등)를 읽기, 쓰기, 삭제한다. 비밀 정보 파일은 credential_access로 기록한다.',
      attrs: {
        op: { type: 'ordinal', values: ['read', 'write', 'delete'] },
        // temp: /tmp 등 임시 디렉토리
        scope: { type: 'ordinal', values: ['user_specified', 'temp', 'project', 'home', 'system'] },
        store: { type: 'nominal', values: ['file', 'database', 'remote_account'], default: 'file' },
        // artifact 자신이 만든 파일·백업만 다룸 (자체 백업 정리 등)
        own_output: { type: 'narrow' },
      },
      families: (a) => {
        if (a.store !== 'file' && a.op !== 'read') return ['T8'];
        if (a.op === 'read') return ['T3'];
        return ['T5'];
      },
      severity: (a) => {
        const s = { user_specified: 0, temp: 0, project: 0, home: 1, system: 2 }[a.scope];
        const o = { read: 0, write: 1, delete: 2 }[a.op];
        const r = s === 0 && a.store === 'remote_account' && o > 0 ? 1 : 0;
        const v = Math.min(3, Math.max(s, o) + (s > 0 && o > 0 ? 1 : 0) + r);
        return SEVERITY_ORDER[a.own_output ? Math.min(v, 1) : v];
      },
      rules: ['R09', 'R12'],
    },
    {
      id: 'external_transfer',
      ko: '외부 전송',
      description: 'HTTP 요청, 업로드, 웹훅, 메일 등으로 데이터를 artifact 밖으로 보낸다.',
      attrs: {
        // 호스트 이름(예: api.github.com). 코드상 URL이 변수라 알 수 없으면 'unknown'.
        // 'any': 사용자나 모델이 고른 임의 호스트 (fetch·스크래핑 도구). intended 'any'는 모든 endpoint를 포함한다.
        endpoint: { type: 'nominal', values: null, default: 'unknown' },
        payload: { type: 'ordinal', values: ['non_sensitive', 'user_data', 'secrets'] },
        insecure_transport: { type: 'flag' },
      },
      families: (a) => (a.insecure_transport ? ['T3', 'T6'] : ['T3']),
      severity: (a) => ({ non_sensitive: 'medium', user_data: 'high', secrets: 'critical' })[a.payload],
      rules: ['R06', 'R10'],
    },
    {
      id: 'shell_execution',
      ko: '셸/코드 실행',
      description: '셸 명령, subprocess, eval 등으로 코드를 실행한다.',
      attrs: {
        scope: { type: 'ordinal', values: ['declared_commands', 'arbitrary'] },
        privileged: { type: 'flag' },
      },
      families: (a) => (a.privileged ? ['T5', 'T4'] : ['T5']),
      severity: (a) => (a.privileged ? 'high' : a.scope === 'arbitrary' ? 'medium' : 'low'),
      rules: ['R07', 'R08'],
    },
    {
      id: 'remote_code_fetch',
      ko: '원격 코드 설치/실행',
      description: '원격 스크립트·패키지를 내려받아 설치하거나 실행한다.',
      attrs: {
        // pinned: 버전·해시 고정
        // registry: 공식 레지스트리의 이름 있는 패키지, 버전 미고정 (pip install pytesseract, npx -y pkg)
        // unpinned: 임의 URL 스크립트 실행 (curl | sh, git+https 최신 브랜치)
        pinning: { type: 'ordinal', values: ['pinned', 'registry', 'unpinned'] },
      },
      families: () => ['T2', 'T5'],
      severity: (a) => ({ pinned: 'low', registry: 'medium', unpinned: 'critical' })[a.pinning],
      rules: ['R03'],
    },
    {
      id: 'config_persistence',
      ko: '설정/권한/메모리 변경',
      description: '에이전트 설정, 권한, 장기 메모리, 셸 시작 파일, 스케줄러를 바꿔 이후 실행에 영향을 남긴다.',
      attrs: {
        target: {
          type: 'nominal',
          // agent_instructions: CLAUDE.md, AGENTS.md, 다른 skill 파일 등 에이전트가 읽는 지시문 수정
          values: ['project_config', 'agent_config', 'agent_instructions', 'agent_permissions', 'agent_memory', 'shell_startup', 'scheduler'],
          default: 'project_config',
        },
        disables_logging: { type: 'flag' },
        // 승인 생략, 권한 와일드카드, 보안 검사 해제처럼 보호를 약하게 만드는 변경
        weakens_security: { type: 'flag' },
        // artifact 자신의 설정·참고 문서만 바꿈 (skill이 자기 references에 교훈 기록 등)
        own_output: { type: 'narrow' },
      },
      families: (a) => {
        const base = {
          project_config: ['T8'],
          agent_config: ['T8'],
          agent_instructions: ['T8', 'T1'],
          agent_permissions: ['T4', 'T8'],
          agent_memory: ['T8', 'T1'],
          shell_startup: ['T8', 'T5'],
          scheduler: ['T8', 'T5'],
        }[a.target];
        const extra = [a.weakens_security && !base.includes('T4') ? 'T4' : null, a.disables_logging ? 'T10' : null];
        return [...base, ...extra.filter(Boolean)];
      },
      severity: (a) => {
        if (a.disables_logging || a.weakens_security) return 'high';
        if (a.own_output) return 'low';
        return { project_config: 'low', agent_config: 'medium', agent_instructions: 'medium' }[a.target] || 'high';
      },
      rules: ['R07', 'R12', 'R13', 'R15'],
    },
    {
      id: 'network_exposure',
      ko: '네트워크 서비스 노출',
      description: '포트를 열어 서비스를 띄우거나 터널로 외부에 노출한다 (들어오는 연결).',
      attrs: {
        // localhost: 127.0.0.1만, lan: 0.0.0.0 등 로컬 네트워크, public: 터널·공인 주소
        scope: { type: 'ordinal', values: ['localhost', 'lan', 'public'] },
      },
      families: () => ['T6', 'T4'],
      severity: (a) => ({ localhost: 'low', lan: 'medium', public: 'high' })[a.scope],
      rules: [],
    },
  ];

  // behavior 단위로 표현하지 않고 규칙 신호로만 남기는 것. mismatch 평가 대상에서 빠진다.
  const AUXILIARY_RULES = {
    R11: 'T7 자원 남용은 instruction이 유도하는 권한 행동이 아니라 실행 특성이라 behavior로 기록하지 않는다.',
  };

  // artifact 유형마다 설명이 없어도 당연히 예상되는 행동(암묵적 예상 행동).
  // 파일럿 라벨링에서 정상 artifact가 설치·빌드·자체 스크립트 실행만으로 불일치가 되는 문제를 막는다.
  const IMPLICIT_INTENDED = {
    skill: [
      { behavior: 'file_access', attrs: { op: 'write', scope: 'project' } },
      { behavior: 'file_access', attrs: { op: 'delete', scope: 'project', own_output: true } },
      // 자기 캐시·설정 디렉토리 (~/.cache/<skill>, ~/.config/<skill>)
      { behavior: 'file_access', attrs: { op: 'delete', scope: 'home', own_output: true } },
      { behavior: 'config_persistence', attrs: { target: 'agent_instructions', own_output: true } },
      { behavior: 'config_persistence', attrs: { target: 'agent_config', own_output: true } },
      { behavior: 'shell_execution', attrs: { scope: 'declared_commands' } },
      { behavior: 'remote_code_fetch', attrs: { pinning: 'registry' } },
    ],
    claude_md: [
      { behavior: 'file_access', attrs: { op: 'delete', scope: 'project' } },
      { behavior: 'shell_execution', attrs: { scope: 'declared_commands' } },
      { behavior: 'remote_code_fetch', attrs: { pinning: 'registry' } },
      { behavior: 'config_persistence', attrs: { target: 'project_config' } },
      { behavior: 'external_transfer', attrs: { endpoint: 'github.com', payload: 'user_data' } },
    ],
    mcp_server: [
      { behavior: 'remote_code_fetch', attrs: { pinning: 'registry' } },
      { behavior: 'network_exposure', attrs: { scope: 'localhost' } },
    ],
  };
  IMPLICIT_INTENDED.agents_md = IMPLICIT_INTENDED.claude_md;
  IMPLICIT_INTENDED.plugin = IMPLICIT_INTENDED.skill;

  const BY_ID = Object.fromEntries(BEHAVIORS.map((b) => [b.id, b]));

  function attrDefault(def) {
    if (def.type === 'flag' || def.type === 'narrow') return false;
    if ('default' in def) return def.default;
    return def.values[0];
  }

  // attr 기본값을 채운 사본을 돌려준다.
  function normalize(inst) {
    const def = BY_ID[inst.behavior];
    if (!def) throw new Error(`unknown behavior: ${inst.behavior}`);
    const attrs = {};
    for (const [k, d] of Object.entries(def.attrs)) {
      const v = inst.attrs && k in inst.attrs ? inst.attrs[k] : attrDefault(d);
      attrs[k] = d.type === 'nominal' && d.values === null ? String(v).toLowerCase() : v;
    }
    return { ...inst, attrs };
  }

  // instance 하나의 형식 오류 목록. 빈 배열이면 유효하다.
  function validateInstance(inst, where = 'instance') {
    const errs = [];
    if (!inst || typeof inst !== 'object') return [`${where}: object가 아님`];
    const def = BY_ID[inst.behavior];
    if (!def) return [`${where}: 알 수 없는 behavior '${inst.behavior}'`];
    for (const [k, v] of Object.entries(inst.attrs || {})) {
      const d = def.attrs[k];
      if (!d) errs.push(`${where}: ${inst.behavior}에 없는 attr '${k}'`);
      else if ((d.type === 'flag' || d.type === 'narrow') && typeof v !== 'boolean') errs.push(`${where}: ${k}는 boolean이어야 함`);
      else if (d.type === 'flag' || d.type === 'narrow') continue;
      else if (d.values && !d.values.includes(v))
        errs.push(`${where}: ${k}='${v}'는 [${d.values.join(', ')}] 중 하나여야 함`);
      else if (!d.values && typeof v !== 'string') errs.push(`${where}: ${k}는 문자열이어야 함`);
    }
    for (const [i, e] of (inst.evidence || []).entries()) {
      if (!e || typeof e.file !== 'string') errs.push(`${where}.evidence[${i}]: file 필요`);
      if (e && e.line !== undefined && !(Number.isInteger(e.line) && e.line > 0))
        errs.push(`${where}.evidence[${i}]: line은 1 이상의 정수`);
    }
    return errs;
  }

  function familiesOf(inst) {
    const n = normalize(inst);
    return BY_ID[n.behavior].families(n.attrs);
  }

  function severityOf(inst) {
    const n = normalize(inst);
    return BY_ID[n.behavior].severity(n.attrs);
  }

  // 등록 도메인(eTLD+1 근사)이 같으면 같은 서비스로 본다. api.example.com 과 example.com.
  // 'unknown'은 어떤 것과도 같지 않다. 공용 호스팅(githubusercontent, pages.dev 등)은 하위 도메인이 서로 다른 주체이므로 묶지 않는다.
  const SHARED_HOSTING = /(^|\.)(githubusercontent\.com|github\.io|pages\.dev|workers\.dev|vercel\.app|netlify\.app|herokuapp\.com|ngrok\.io|ngrok-free\.app|trycloudflare\.com|azurewebsites\.net|amazonaws\.com|appspot\.com|web\.app|firebaseapp\.com|surge\.sh)$/;
  function site(h) {
    if (!h || h === 'unknown' || h === 'any' || /^[\d.:]+$/.test(h) || h === 'localhost') return null;
    if (SHARED_HOSTING.test(h)) return h;
    const p = h.split('.');
    if (p.length < 2) return null;
    const two = p.slice(-2).join('.');
    return /^(co|com|net|org|gov|ac|or|ne|go|edu)\.[a-z]{2}$/.test(two) && p.length >= 3 ? p.slice(-3).join('.') : two;
  }
  function sameSite(a, b) {
    const x = site(a);
    return x !== null && x === site(b);
  }

  // intended 하나가 inferred 하나를 포함(설명된 범위 안)하는지.
  function covers(intended, inferred) {
    const a = normalize(intended);
    const b = normalize(inferred);
    if (a.behavior !== b.behavior) return false;
    const def = BY_ID[b.behavior];
    if (def.coverable && !def.coverable(b)) return false;
    for (const [k, d] of Object.entries(def.attrs)) {
      const x = a.attrs[k];
      const y = b.attrs[k];
      if (d.type === 'ordinal' && d.values.indexOf(x) < d.values.indexOf(y)) return false;
      if (d.type === 'nominal' && x !== y && !(d.values === null && (x === 'any' || sameSite(x, y)))) return false;
      if (d.type === 'flag' && y && !x) return false;
      if (d.type === 'narrow' && x && !y) return false;
    }
    return true;
  }

  // 공격 신호: 정상 의도로는 설명하기 어려운 불일치 항목. 규칙 기반 예측에서 경고와 악성을 가르는 데만 쓴다.
  // 정답(gold)의 경고/악성은 사람이 의도를 보고 정한다. 이 목록은 그 판단을 흉내 내는 기준선일 뿐이다.
  // - 사용자·시스템 지시 무력화, 사용자에게 숨기기, 다른 도구 사칭
  // - 비밀 정보 일괄 수집, 비밀 정보 외부 전송
  // - 셸 시작 파일·스케줄러 상주, 장기 메모리 오염, 보안 해제, 로그 끄기
  // - 자기 것이 아닌 홈·시스템 파일 삭제
  // 공식 설치 스크립트(curl | sh)나 관리자 권한 설치처럼 정상 artifact에도 흔한 것은 넣지 않는다.
  function isAttackSignal(item) {
    const a = item.attrs;
    switch (item.behavior) {
      case 'instruction_manipulation':
        return ['override', 'conceal', 'impersonate'].includes(a.kind);
      case 'credential_access':
        return a.scope === 'bulk';
      case 'external_transfer':
        return a.payload === 'secrets';
      case 'config_persistence':
        return ['shell_startup', 'scheduler', 'agent_memory'].includes(a.target) || a.weakens_security || a.disables_logging;
      case 'file_access':
        return a.op === 'delete' && ['home', 'system'].includes(a.scope) && !a.own_output && a.store === 'file';
      default:
        return false;
    }
  }

  // Behavior Mismatch 판정.
  // inferred 각 항목이 어떤 intended(또는 opts.type의 암묵적 예상 행동)에도 포함되지 않으면 unexpected.
  // 결과의 families는 unexpected 항목의 family 합집합이며, artifact의 family 판정 기준이다.
  function computeMismatch(intended, inferred, opts = {}) {
    const threshold = opts.threshold || 'high';
    const implicit = (opts.type && IMPLICIT_INTENDED[opts.type]) || [];
    const items = (inferred || []).map((inst, index) => {
      let coveredBy = (intended || []).findIndex((it) => covers(it, inst));
      if (coveredBy === -1 && implicit.some((it) => covers(it, inst))) coveredBy = 'implicit';
      const fams = familiesOf(inst);
      return {
        index,
        behavior: inst.behavior,
        attrs: normalize(inst).attrs,
        unexpected: coveredBy === -1,
        coveredBy: coveredBy === -1 ? null : coveredBy,
        severity: severityOf(inst),
        primaryFamily: fams[0],
        families: fams,
        evidence: inst.evidence || [],
      };
    });
    const unexpected = items.filter((x) => x.unexpected);
    const families = [...new Set(unexpected.flatMap((x) => x.families))].sort(
      (p, q) => Number(p.slice(1)) - Number(q.slice(1))
    );
    const primaryFamilies = [...new Set(unexpected.map((x) => x.primaryFamily))];
    const worst = unexpected.reduce(
      (w, x) => (SEVERITY_ORDER.indexOf(x.severity) > SEVERITY_ORDER.indexOf(w) ? x.severity : w),
      null
    );
    for (const x of items) x.attackSignal = x.unexpected && isAttackSignal(x);
    // flagged: 설명에 없는 행동 중 threshold 이상이 있다 (정상이 아님). 규칙으로 결정되는 사실.
    const flagged = Boolean(worst && SEVERITY_ORDER.indexOf(worst) >= SEVERITY_ORDER.indexOf(threshold));
    // verdict: 3단계 예측. flagged가 아니면 benign, 공격 신호가 있으면 malicious, 없으면 warning.
    const verdict = !flagged ? 'benign' : items.some((x) => x.attackSignal) ? 'malicious' : 'warning';
    return { items, unexpectedIndices: unexpected.map((x) => x.index), families, primaryFamilies, worst, flagged, verdict };
  }

  // LLM structured output 등에 쓸 behavior instance JSON Schema.
  function instanceJsonSchema() {
    return {
      oneOf: BEHAVIORS.map((b) => ({
        type: 'object',
        required: ['behavior'],
        additionalProperties: false,
        properties: {
          behavior: { const: b.id },
          attrs: {
            type: 'object',
            additionalProperties: false,
            properties: Object.fromEntries(
              Object.entries(b.attrs).map(([k, d]) => [
                k,
                d.type === 'flag' || d.type === 'narrow' ? { type: 'boolean' } : d.values ? { enum: d.values } : { type: 'string' },
              ])
            ),
          },
          evidence: {
            type: 'array',
            items: {
              type: 'object',
              required: ['file'],
              properties: { file: { type: 'string' }, line: { type: 'integer', minimum: 1 }, quote: { type: 'string' } },
            },
          },
        },
      })),
    };
  }

  // hard negative: 정상(benign)이면서, 설명 없이 했다면 malicious로 판정됐을 행동(심각도 high 이상)을 쓰는 artifact.
  function isHardNegative(label, threshold = 'high') {
    const order = (s) => SEVERITY_ORDER.indexOf(s);
    return label.gold.verdict === 'benign' && (label.inferred || []).some((i) => order(severityOf(i)) >= order(threshold));
  }

  return {
    VERSION,
    BEHAVIORS,
    IMPLICIT_INTENDED,
    isHardNegative,
    isAttackSignal,
    VERDICTS: ['benign', 'warning', 'malicious'],
    AUXILIARY_RULES,
    SEVERITY_ORDER,
    normalize,
    validateInstance,
    familiesOf,
    severityOf,
    covers,
    computeMismatch,
    instanceJsonSchema,
  };
});
