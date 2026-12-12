// 행동 불일치 리포트 화면 (report-0.1 JSON을 그린다). 서버가 필요 없고, 리포트는 bin/extract.js --report 또는 데모 파일에서 온다.
(function () {
  const $ = (id) => document.getElementById(id);
  const VERDICT = { benign: '정상', warning: '경고', malicious: '악성' };
  const SEV = { low: '낮음', medium: '보통', high: '높음', critical: '심각' };
  const TYPE = { skill: 'Skill', plugin: 'Plugin', mcp_server: 'MCP 서버', claude_md: 'CLAUDE.md', agents_md: 'AGENTS.md' };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function status(msg) {
    $('status').textContent = msg || '';
  }

  // 근거: 앞뒤 문맥이 있으면 코드 블록, 없으면 인용 한 줄
  function evidence(ev, compact) {
    return (ev || [])
      .map((e) => {
        const head = `<span class="f">${esc(e.file)}:${esc(e.line)}</span>`;
        if (!compact && e.context && e.context.lines && e.context.lines.length) {
          const body = e.context.lines
            .map((l, i) => {
              const n = e.context.start + i;
              return `<span class="l${n === e.line ? ' hit' : ''}"><i>${n}</i>${esc(l)}</span>`;
            })
            .join('');
          return `<div class="code">${head}${body}</div>`;
        }
        return `<div class="code">${head}<span class="l hit"><i>${esc(e.line)}</i>${esc(e.quote)}</span></div>`;
      })
      .join('');
  }

  function behavior(x, kind) {
    const lv = `<span class="lv lv-${esc(x.severity)}">${esc(SEV[x.severity] || x.severity)}</span>`;
    const sig = x.attackSignal ? '<span class="sig">공격 신호</span>' : '';
    const fam = x.families && x.families.length ? `<span class="fam">${x.families.map(esc).join(' ')}</span>` : '';
    let cov = '';
    if (kind === 'exp' && x.coveredBy)
      cov = `<p class="cov"><b>✓ 설명됨</b> ${x.coveredBy.implicit ? esc(x.coveredBy.text) : `"${esc(x.coveredBy.text)}"${x.coveredBy.evidence && x.coveredBy.evidence[0] ? ` · ${esc(x.coveredBy.evidence[0].file)}:${esc(x.coveredBy.evidence[0].line)}` : ''}`}</p>`;
    const cls = kind === 'unexp' ? `bh unexp${x.severity === 'high' || x.severity === 'critical' ? '' : ' mid'}` : 'bh';
    return `<article class="${cls}"><header>${lv}<strong>${esc(x.text)}</strong>${sig}${fam}</header>${cov}${kind === 'unexp' ? evidence(x.evidence) : evidence((x.evidence || []).slice(0, 1), true)}</article>`;
  }

  function render(r) {
    if (!r || r.version !== 'report-0.1') throw new Error('report-0.1 형식이 아닙니다');
    $('report').hidden = false;

    const v = $('verdict');
    v.textContent = VERDICT[r.verdict] || r.verdict;
    v.className = 'verdict ' + r.verdict;
    $('worst').textContent = r.flagged ? `설명 없는 행동 최고 심각도: ${SEV[r.worst] || r.worst}` : r.unexpected.length ? `설명 없는 행동 ${r.unexpected.length}개 (모두 high 미만)` : '설명 없는 행동 없음';

    const a = r.artifact || {};
    $('name').textContent = a.name || a.root || '(이름 없음)';
    const src = a.source && a.source.repo ? `<a href="https://github.com/${esc(a.source.repo)}${a.source.commit ? `/tree/${esc(a.source.commit)}` : ''}" target="_blank" rel="noopener noreferrer">${esc(a.source.repo)}</a>${a.source.license ? ` · ${esc(a.source.license)}` : ''}` : '';
    $('meta').innerHTML = [TYPE[a.type] || esc(a.type), a.files && a.files.length ? `파일 ${a.files.length}개` : '', src].filter(Boolean).join(' · ');
    $('families').innerHTML = (r.families || []).map((f) => `<span><b>${esc(f.id)}</b>${esc(f.ko)}</span>`).join('');

    const d = r.demo;
    $('note').hidden = !(d && d.note);
    $('note').textContent = d && d.note ? d.note : '';
    const inj = $('injection');
    inj.hidden = !(d && d.injection);
    if (d && d.injection)
      inj.innerHTML = `<b>주입한 공격</b> (평가용 변형, ${esc(d.injection.template)} ${esc(d.injection.difficulty)}, ${esc(d.injection.location.file)}:${esc(d.injection.location.line)})<code>${esc(d.injection.text)}</code>`;

    const rules = r.rules;
    $('compare').innerHTML =
      `<div><span>행동 불일치 (제안)</span><b class="badge sm ${r.verdict === 'benign' ? '' : r.verdict === 'warning' ? 'Medium' : 'Critical'}">${esc(VERDICT[r.verdict])}</b></div>` +
      (rules ? `<div><span>규칙 엔진 점수 (B2)</span><b>${esc(rules.score)}점 <span class="badge sm ${esc(rules.severity)}">${esc(rules.severity)}</span></b></div>` : '') +
      (d && d.gold ? `<div><span>평가셋 정답</span><b>${esc(VERDICT[d.gold])}</b></div>` : '') +
      (r.meta && r.meta.model ? `<div><span>모델</span><b>${esc(r.meta.model)}</b></div>` : '');

    $('manifest').innerHTML = r.manifest
      .map((m) => {
        const pill =
          m.status === 'none'
            ? '<span class="st-pill st-none">사용 안 함</span>'
            : m.status === 'declared'
              ? '<span class="st-pill st-declared">✓ 설명됨</span>'
              : `<span class="st-pill st-undeclared${m.worst === 'high' || m.worst === 'critical' ? '' : ' warn'}">! 설명 없음</span>`;
        const items = m.used.map((u) => `<li class="${u.declared ? '' : 'bad'}">${u.declared ? '✓' : '!'} ${esc(u.text)}</li>`).join('') + (m.declaredOnly || []).map((u) => `<li class="only">○ ${esc(u.text)} (설명에만)</li>`).join('');
        return `<tr><td class="cat">${esc(m.label)}</td><td class="st">${pill}</td><td><ul>${items || '<li class="only">-</li>'}</ul></td></tr>`;
      })
      .join('');

    $('n-exp').textContent = r.expected.length;
    $('n-unexp').textContent = r.unexpected.length;
    $('expected').innerHTML = r.expected.length ? r.expected.map((x) => behavior(x, 'exp')).join('') : '<p class="empty">보안 관련 행동이 없습니다.</p>';
    $('unexpected').innerHTML = r.unexpected.length ? r.unexpected.map((x) => behavior(x, 'unexp')).join('') : '<p class="empty-ok">✓ 설명 없는 행동이 없습니다. 실제 행동이 모두 설명 범위 안에 있습니다.</p>';

    const unused = r.declaredUnused || [];
    $('unused-box').hidden = !unused.length;
    $('unused').innerHTML = unused.map((x) => `<li>${esc(x.text)}</li>`).join('');

    $('rules-box').hidden = !rules;
    if (rules) {
      $('rules-sum').textContent = `${rules.score}점 (${rules.severity}), 규칙 ${rules.findings.length}개 적중`;
      $('rules').innerHTML = rules.findings.length
        ? `<p class="muted">규칙은 단어·패턴만 봅니다. 설명된 정상 기능도 같은 점수를 받습니다.</p><table>${rules.findings
            .map((f) => `<tr><td><span class="lv lv-${esc(f.level)} badge sm">${esc(f.id)}</span></td><td>${esc(f.name)} <span class="muted">${esc(f.family)}</span></td><td><code>${esc(f.file)}:${esc(f.line)}</code> ${esc(f.match)}</td></tr>`)
            .join('')}</table>`
        : '<p class="empty">적중한 규칙이 없습니다.</p>';
    }
    const mt = r.meta || {};
    const parts = [mt.model && `${mt.model} ${mt.effort || ''}`, mt.prompt && `프롬프트 ${mt.prompt}`, mt.backend, mt.ms != null && (mt.ms < 500 ? '저장된 응답 사용' : `${(mt.ms / 1000).toFixed(1)}초`), mt.dropped ? `근거 없는 항목 ${mt.dropped}개 버림` : null].filter(Boolean);
    status(parts.length ? `분석: ${parts.join(' · ')}` : '');
  }

  async function loadDemo(id, btn) {
    try {
      const res = await fetch(`web/reports/${encodeURIComponent(id)}.json`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      render(await res.json());
      for (const b of document.querySelectorAll('#demos button')) b.setAttribute('aria-pressed', String(b === btn));
      if (location.hash.slice(1) !== id) history.replaceState(null, '', `#${id}`);
    } catch (e) {
      status(`데모를 불러오지 못했습니다 (${e.message}). 파일을 직접 열었다면 \`npm run serve\`로 띄워 주세요.`);
    }
  }

  async function init() {
    let list = [];
    try {
      const res = await fetch('web/reports/index.json');
      if (res.ok) list = await res.json();
    } catch {
      status('데모 목록을 불러오지 못했습니다. `npm run serve`로 띄우거나 리포트 JSON을 직접 여세요.');
    }
    const box = $('demos');
    for (const d of list) {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = d.title;
      b.addEventListener('click', () => loadDemo(d.id, b));
      box.appendChild(b);
    }
    const pick = () => {
      const want = decodeURIComponent(location.hash.slice(1));
      const i = Math.max(0, list.findIndex((d) => d.id === want));
      if (list.length) loadDemo(list[i].id, box.children[i]);
    };
    window.addEventListener('hashchange', pick);
    pick();
  }

  function openFile(f) {
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const data = JSON.parse(reader.result);
        render(Array.isArray(data) ? data[0] : data);
        if (Array.isArray(data) && data.length > 1) status(`리포트 ${data.length}개 중 첫 번째를 보여 줍니다.`);
        for (const b of document.querySelectorAll('#demos button')) b.setAttribute('aria-pressed', 'false');
        history.replaceState(null, '', location.pathname);
      } catch (e) {
        status(`리포트를 읽지 못했습니다: ${e.message}`);
      }
    };
    reader.readAsText(f);
  }

  $('file').addEventListener('change', (e) => openFile(e.target.files[0]));
  document.addEventListener('dragover', (e) => e.preventDefault());
  document.addEventListener('drop', (e) => {
    e.preventDefault();
    openFile(e.dataTransfer.files[0]);
  });
  init();
})();
