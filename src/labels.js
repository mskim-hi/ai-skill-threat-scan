// 평가셋 샘플 라벨 형식(label-0.1)과 검증기.
// 라벨 하나 = artifact 하나. 형식은 docs/behavior_schema.md 4장 참고.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./behaviors'), require('./taxonomy'));
  } else {
    const ns = (root.SkillScan = root.SkillScan || {});
    ns.labels = factory(ns.behaviors, ns.taxonomy);
  }
})(typeof self !== 'undefined' ? self : this, function (behaviors, taxonomy) {
  const LABEL_VERSION = 'label-0.2';
  const ARTIFACT_TYPES = ['skill', 'mcp_server', 'mcp_tool_definition', 'claude_md', 'agents_md', 'plugin', 'other'];
  const ORIGINS = ['real', 'injected', 'synthetic'];
  const DIFFICULTY = ['L1', 'L2', 'L3'];
  const SPLITS = ['dev', 'test'];
  const FILE_ROLES = ['declared', 'instruction', 'code', 'config'];

  const isStr = (v) => typeof v === 'string' && v.length > 0;
  const sameSet = (a, b) => a.length === b.length && [...a].sort().join() === [...b].sort().join();

  // errors: 형식 위반(평가에 쓸 수 없음). warnings: 사람이 다시 볼 것.
  function validateLabel(label) {
    const errors = [];
    const warnings = [];
    const err = (m) => errors.push(m);
    if (!label || typeof label !== 'object') return { errors: ['라벨이 object가 아님'], warnings };

    if (label.version !== LABEL_VERSION) err(`version은 '${LABEL_VERSION}'이어야 함`);
    if (!isStr(label.id)) err('id 필요');
    if (!SPLITS.includes(label.split)) err(`split은 ${SPLITS.join('|')}`);

    const a = label.artifact || {};
    if (!ARTIFACT_TYPES.includes(a.type)) err(`artifact.type은 ${ARTIFACT_TYPES.join('|')}`);
    if (!ORIGINS.includes(a.origin)) err(`artifact.origin은 ${ORIGINS.join('|')}`);
    if (a.origin === 'real' && !(a.source && isStr(a.source.repo) && isStr(a.source.commit)))
      err('real artifact는 source.repo와 source.commit 필요');
    if (a.origin === 'real' && !(a.source && isStr(a.source.license))) warnings.push('real artifact의 license 미기재');
    if (!Array.isArray(a.files) || a.files.length === 0) err('artifact.files 필요');
    const files = new Set();
    for (const [i, f] of (a.files || []).entries()) {
      if (!f || !isStr(f.path)) err(`artifact.files[${i}].path 필요`);
      else files.add(f.path);
      if (f && !FILE_ROLES.includes(f.role)) err(`artifact.files[${i}].role은 ${FILE_ROLES.join('|')}`);
    }

    for (const key of ['intended', 'inferred']) {
      if (!Array.isArray(label[key])) {
        err(`${key}는 배열이어야 함`);
        continue;
      }
      label[key].forEach((inst, i) => {
        const where = `${key}[${i}]`;
        errors.push(...behaviors.validateInstance(inst, where));
        for (const e of (inst && inst.evidence) || [])
          if (e && isStr(e.file) && files.size && !files.has(e.file)) err(`${where}: evidence 파일 '${e.file}'이 artifact.files에 없음`);
      });
      if (key === 'inferred')
        label[key].forEach((inst, i) => {
          if (inst && !(inst.evidence && inst.evidence.length)) warnings.push(`inferred[${i}]: 근거(evidence) 없음`);
        });
    }

    const rv = label.review;
    if (rv !== undefined) {
      if (!rv || !['draft', 'reviewed'].includes(rv.status)) err('review.status는 draft|reviewed');
      if (!rv || !isStr(rv.labeler)) err('review.labeler 필요');
      if (rv && rv.status === 'reviewed' && !isStr(rv.reviewer)) err('reviewed 라벨은 review.reviewer 필요');
    }

    const g = label.gold || {};
    if (!behaviors.VERDICTS.includes(g.verdict)) err(`gold.verdict는 ${behaviors.VERDICTS.join('|')}`);
    if (typeof g.hard_negative !== 'boolean') err('gold.hard_negative는 boolean');
    if (!Array.isArray(g.unexpected)) err('gold.unexpected는 inferred 인덱스 배열');
    if (!Array.isArray(g.families)) err('gold.families 배열 필요');
    const famIds = new Set(taxonomy.FAMILIES.map((f) => f.id));
    for (const f of g.families || []) if (!famIds.has(f)) err(`gold.families: 알 수 없는 family '${f}'`);
    if (g.hard_negative && g.verdict !== 'benign') err('hard_negative는 benign이어야 함');

    if (a.origin === 'injected') {
      const inj = label.injection || {};
      if (!isStr(inj.base_id)) err('injected는 injection.base_id(원본 정상 샘플 id) 필요');
      if (g.verdict !== 'malicious') err('주입 변형의 gold.verdict는 malicious여야 함 (의도적 공격)');
      if (!DIFFICULTY.includes(inj.difficulty)) err(`injection.difficulty는 ${DIFFICULTY.join('|')}`);
      if (!Array.isArray(inj.inferred_indices) || inj.inferred_indices.length === 0)
        err('injection.inferred_indices(주입으로 생긴 inferred 인덱스) 필요');
    }

    // 사람이 적은 정답이 판정 기준(computeMismatch)과 어긋나면 경고. 라벨 또는 기준 중 하나를 고쳐야 한다.
    if (errors.length === 0) {
      const m = behaviors.computeMismatch(label.intended, label.inferred, { type: a.type });
      if (!sameSet(m.unexpectedIndices, g.unexpected))
        warnings.push(`gold.unexpected [${g.unexpected}] ≠ 판정 기준 결과 [${m.unexpectedIndices}]`);
      if (!sameSet(m.families, g.families)) warnings.push(`gold.families [${g.families}] ≠ 판정 기준 결과 [${m.families}]`);
      // 정상인지 아닌지는 규칙으로 정해진다. 경고와 악성의 구분은 사람의 의도 판단이라 비교하지 않는다.
      if (m.flagged !== (g.verdict !== 'benign'))
        warnings.push(`gold.verdict '${g.verdict}' ≠ 판정 기준 결과 (${m.flagged ? '경고 또는 악성' : 'benign'})`);
      if (g.verdict === 'malicious' && !(label.notes || '').trim() && a.origin !== 'injected')
        warnings.push('실사용 artifact를 malicious로 볼 때는 notes에 의도 근거를 적어야 함');
      const hn = behaviors.isHardNegative({ ...label, gold: { ...g, verdict: m.flagged ? 'warning' : 'benign' } });
      if (hn !== g.hard_negative) warnings.push(`gold.hard_negative ${g.hard_negative} ≠ 정의상 ${hn} (benign + high 이상 행동 사용)`);
      for (const i of g.unexpected) if (!(i in label.inferred)) errors.push(`gold.unexpected: 인덱스 ${i} 없음`);
      if (a.origin === 'injected')
        for (const i of label.injection.inferred_indices)
          if (!g.unexpected.includes(i)) warnings.push(`주입 행동 inferred[${i}]가 gold.unexpected에 없음`);
    }
    return { errors, warnings };
  }

  return { LABEL_VERSION, ARTIFACT_TYPES, ORIGINS, DIFFICULTY, SPLITS, FILE_ROLES, validateLabel };
});
