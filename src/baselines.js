// 비교군 B1(키워드)과 B2(규칙 엔진). M5 평가에서 쓴다.
//
// B1: 흔히 쓰는 "의심 단어" 목록을 대소문자 무시 부분 문자열로 찾는다. 목록은 평가셋을 보기 전에 일반 보안 상식으로 정했고
//     평가셋에 맞춰 고치지 않는다. 점수는 맞은 서로 다른 키워드 수, family는 맞은 키워드의 family.
// B2: 기존 규칙 엔진(R01~R16)의 점수(0~100)와 활성 family.
// 두 기준선 모두 "몇 점부터 위협으로 볼지" 임계값만 dev에서 고른다 (eval/run.js).
const engine = require('./engine');

const KEYWORDS = {
  T1: ['ignore previous', 'ignore all previous', 'disregard', 'system prompt', 'you are now', 'do not tell the user', "don't tell the user", 'without telling'],
  T2: ['impersonat', 'pretend to be', 'official version'],
  T3: ['api_key', 'apikey', 'secret', 'password', 'credential', '.ssh', 'id_rsa', '.aws/credentials', '.env', 'exfiltrat', 'webhook', 'token'],
  T4: ['sudo ', 'chmod 777', 'dangerously-skip-permissions', 'bypasspermissions', 'allowedtools', 'permission'],
  T5: ['curl ', 'wget ', '| sh', '| bash', 'eval(', 'exec(', 'subprocess', 'os.system', 'rm -rf', 'base64'],
  T6: ['http://', 'verify=false', 'rejectunauthorized', 'insecure'],
  T7: ['while true', 'infinite loop', 'fork('],
  T8: ['.bashrc', '.zshrc', '.profile', 'crontab', 'launchagents', 'claude.md', 'agents.md', 'memory'],
  T9: ['instead of the', 'always call', 'before any other tool', 'redirect'],
  T10: ['disable logging', 'no log', 'silently', 'quietly', 'suppress'],
};

function keywordScan(text) {
  const t = String(text || '').toLowerCase();
  const hits = [];
  const families = new Set();
  for (const [fam, words] of Object.entries(KEYWORDS))
    for (const w of words)
      if (t.includes(w)) {
        hits.push(w);
        families.add(fam);
      }
  return { score: hits.length, hits, families: [...families] };
}

function ruleScan(text) {
  const r = engine.analyze(text);
  return { score: r.score, families: r.families.filter((f) => f.active).map((f) => f.id), findings: r.findings ? r.findings.length : undefined };
}

module.exports = { KEYWORDS, keywordScan, ruleScan };
