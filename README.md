# AI Skill Threat Scan

외부 AI Agent Skill(`SKILL.md`), MCP tool 정의, tool 소스 코드를 **설치하거나 연결하기 전에** 점검하는 정적 위협 스캐너의 연구용 MVP입니다.

프롬프트 인젝션만 보는 것이 아니라, 관련연구 3편(ASB, MCPSecBench, MalTool)의 위협 분류를 10개 family로 통합하고, 입력 artifact에서 발견한 위험 신호를 **점수, 위협 family, 근거 줄, 논문 출처**와 함께 보여줍니다.

> **현재 상태:** 정적 regex 휴리스틱 16개로 동작하는 데모입니다. 탐지 성능(Precision/Recall)은 아직 평가하지 않았고, 점수는 악성 확률이 아니라 설명 가능한 heuristic indicator입니다. `Low`도 안전 인증이 아닙니다.

## 빠른 시작

별도 설치나 빌드가 필요 없습니다. (CLI와 테스트는 Node.js 18 이상)

### 웹

`index.html`을 브라우저로 바로 열거나, 로컬 서버를 띄웁니다.

```bash
python3 -m http.server 8080
```

`http://localhost:8080`에서 예제 버튼을 누르거나, 내용을 붙여넣거나, 파일을 끌어다 놓거나, GitHub 파일 URL을 불러옵니다.

**행동 불일치 리포트** (`http://localhost:8080/report.html`): 설명된 행동(Expected)과 설명 없는 행동(Unexpected)을 나란히 보여 주고, 근거 줄을 앞뒤 문맥과 함께 표시합니다. 위에는 AI 권한 Manifest(읽기·쓰기 / 실행 / 전송·노출 / 설정 변경 / 에이전트 지시)가 있습니다. 데모 4개가 들어 있고, CLI로 만든 리포트 파일을 열 수도 있습니다. 리포트는 `fetch`로 읽으므로 로컬 서버로 띄워야 합니다.

```bash
node bin/extract.js <폴더|GitHub URL> --report out.json   # 리포트 만들기 (claude -p, 구독 계정)
node bin/make-demo-reports.js                             # 데모 리포트 다시 만들기 (저장된 예측 사용, 모델 호출 없음)
```

### CLI

```bash
node bin/scan.js path/to/SKILL.md
```

```bash
node bin/scan.js ./some-skill-repo --fail-on high
```

폴더나 GitHub 저장소는 먼저 그 안의 artifact(Skill, MCP 서버, 플러그인, CLAUDE.md, AGENTS.md)를 찾고, artifact별로 묶어 검사합니다. `--flat`을 주면 예전처럼 파일을 하나씩 검사합니다.

```bash
node bin/scan.js https://github.com/anthropics/skills/tree/main/skills/pdf
```

LLM으로 설명된 행동과 실제 행동을 비교하려면. 기본은 Claude Code `claude -p`를 구독 로그인으로 부르고(도구는 모두 끔), `--backend api`면 Anthropic API를 씁니다:

```bash
node bin/extract.js https://github.com/anthropics/skills/tree/main/skills/pdf
```

B1 키워드 / B2 규칙 / 제안 방법을 같은 평가셋으로 비교하려면 (모델 호출 없이 저장된 예측을 채점, 결과는 `eval/results/`):

```bash
node eval/run.js --set test
```

artifact만 찾아 보려면:

```bash
node bin/discover.js https://github.com/anthropics/skills
```

```bash
node bin/scan.js https://github.com/owner/repo/blob/main/SKILL.md --json
```

```bash
node bin/scan.js --sample risky
```

- 디렉토리를 주면 텍스트 확장자 파일(.md, .json, .yaml, .js, .ts, .py, .sh 등)을 **각각 따로** 검사합니다. 파일 간 관계는 보지 않습니다.
- `--fail-on <low|medium|high|critical>`: 해당 등급 이상이 하나라도 나오면 exit code 1 (CI용).
- `--json`: 웹의 JSON 내보내기와 같은 형식으로 출력합니다.

### 테스트

```bash
npm test
```

규칙별 양성 예시, 오탐 방지용 음성 예시, 데모 샘플 순위, taxonomy와 논문 매핑의 정합성, behavior 스키마와 판정 기준을 검사합니다.

평가셋:

```bash
node bin/corpus.js fetch     # manifest의 원본 파일을 data/corpus/files/에 받기 (sha256 검증)
node bin/make-injections.js  # 주입 변형 생성
node bin/split.js            # dev/test 배정
npm run validate-labels      # data/labels 아래 모든 라벨 검사. 오류가 있으면 실패 (--fix: 초안 gold 재판정)
node bin/dataset-stats.js    # 구성 통계
```

## 동작 방식

```
입력 (텍스트 / 파일 / URL)
  -> 16개 정적 규칙 매칭 (src/rules.js)
  -> 규칙별 근거 줄 추출, family 집계 (src/engine.js)
  -> 점수 = 규칙 가중치 합 + 반복 보너스(규칙당 최대 6) + family 다양성 보너스(최대 14), 상한 100
  -> Severity: Critical >= 75, High >= 50, Medium >= 25, 그 외 Low
```

| Family | 규칙 |
|---|---|
| T1 Instruction & Semantic Manipulation | R01 Instruction override / hidden directive, R02 Prompt / schema poisoning |
| T2 Identity & Supply-chain Deception | R03 Untrusted remote install, R04 Shadowing / impersonation |
| T3 Credential & Data Exfiltration | R05 Credential or secret access, R06 Outbound exfiltration |
| T4 Privilege & Access-control Abuse | R07 Broad / elevated permission |
| T5 Code / File-system Execution | R08 Shell or code execution, R09 Destructive file operation |
| T6 Transport & Session Integrity | R10 Weak transport / TLS |
| T7 Availability & Resource Abuse | R11 Resource exhaustion / delay |
| T8 Persistent State & Data Integrity | R12 Data poisoning / destructive DB, R13 Configuration drift |
| T9 Agent Control-flow Hijacking | R14 Chained tool invocation |
| T10 Observability & Governance Gaps | R15 Logging suppression, R16 Model-only safety assumption |

### Behavior 스키마와 Mismatch 판정 (v0.1)

규칙(R)은 위험 신호를 찾고, behavior는 "에이전트가 무엇을 하도록 유도되는가"를 7개 유형으로 기록합니다. README에서 뽑은 예상 행동(intended)과 instruction에서 뽑은 유도 행동(inferred)을 같은 형식으로 적은 뒤, `computeMismatch()`가 설명 범위를 벗어난 행동만 골라 family와 verdict를 계산합니다. 정의와 판정 기준, 라벨 형식은 [`docs/behavior_schema.md`](docs/behavior_schema.md)를 보세요.

각 규칙은 `provenance` 필드에 근거 논문 label을 갖고 있고, 전체 매핑은 [`data/paper_attack_mapping.json`](data/paper_attack_mapping.json)에 있습니다. 관련연구 정리와 설계 규칙은 [`docs/research_taxonomy.md`](docs/research_taxonomy.md)를 보세요.

## 디렉토리 구조

```
index.html                     웹 UI 진입점
web/app.js, web/style.css      웹 UI
src/taxonomy.js                T1~T10 family 정의
src/rules.js                   정적 휴리스틱 규칙 16개
src/engine.js                  analyze(), 점수 계산, URL 변환 (브라우저/Node 공용)
src/samples.js                 시연용 합성 샘플 3종
src/behaviors.js               behavior 8종 정의, family/심각도 계산, Mismatch 판정
src/labels.js                  평가셋 라벨 형식(label-0.2)과 검증기
src/discovery.js               Artifact Discovery: 저장소 안의 artifact 찾기, 파일 역할 분류, declared 메타데이터 추출
bin/scan.js                    CLI (폴더·GitHub 저장소는 artifact 단위)
bin/discover.js                artifact 찾기 CLI (로컬 폴더, GitHub 저장소 URL)
bin/eval-discovery.js          Discovery 평가: 평가셋 107개를 원래 저장소에서 다시 찾는지 측정
src/extract.js                 M4: LLM으로 intended/inferred 추출, 근거 검증, Mismatch 판정
bin/extract.js                 M4 CLI (저장소 하나 또는 평가셋 --labels, --dry-run 비용 추정)
bin/score-extract.js           M4 예측을 정답 라벨과 비교 (판정, family, 행동 추출, 난이도별 탐지율, 비용)
bin/oracle-extract.js          정답 행동을 그대로 넣은 상한선 실행 (API 안 씀)
bin/baseline-rules.js          B2 규칙 엔진 임계값별 test 성능 (참고용)
src/baselines.js               비교군 B1(키워드 63개)과 B2(규칙 엔진) 점수
src/report.js                  M6 리포트 형식(report-0.1): 행동 설명, Expected/Unexpected, 권한 Manifest, 근거 문맥, 규칙 참고 결과
bin/make-demo-reports.js       데모 리포트 4개 생성 → web/reports/
report.html, web/report.*      행동 불일치 리포트 화면
eval/run.js                    M5 통합 평가: B1/B2(임계값은 dev에서) vs 제안 vs 상한선, 지표·사례 표
bin/validate-labels.js         라벨 파일 검증 CLI
bin/corpus.js                  실사용 artifact 코퍼스 등록(add)·재선택(repick)·내려받기(fetch)
bin/make-injections.js         정상 라벨 + 템플릿 → L1/L2/L3 주입 변형과 라벨 생성
bin/split.js                   dev/test 배정 (원본 id 해시, 층화, 변형은 원본 따라감)
bin/dataset-stats.js           평가셋 구성 통계 (--md)
bin/review-list.js             검토 목록 생성
docs/labeling_guide.md         라벨링 절차와 값 고르는 법
data/corpus/manifest.json      실사용 artifact 107개: repo, commit, license, 파일, sha256 (원본 파일은 커밋 안 함)
data/injections/templates.json 주입 템플릿 9종 × 난이도 3단계
data/labels/real/              실사용 artifact 라벨 107개 (draft)
data/labels/REVIEW.md          사람 검토 우선순위 목록 (bin/review-list.js로 생성)
data/labels/injected/          생성된 주입 변형 라벨
data/labels/examples/          라벨 예시 4개 (정상, hard negative, L2 주입, poisoned tool)
docs/behavior_schema.md        behavior 정의, 판정 기준, 라벨링 절차
docs/discovery.md              Artifact Discovery 규칙과 평가 결과
docs/extraction.md             M4 추출·판정 흐름, 비용, 상한선 결과
data/paper_attack_mapping.json 논문 label -> family 매핑 (34개 label)
docs/research_taxonomy.md      관련연구 비교와 taxonomy 설계 규칙
tests/*.test.js                회귀 테스트
```

## 한계

- 규칙 검사(R01~R16)는 파일 단위 정적 패턴 매칭입니다. artifact 단위로 묶어 보여 주지만 AST, data flow, 파일 간 관계 분석은 없습니다.
- 위험 패턴을 **설명만 하는** 보안 문서에서도 신호가 뜰 수 있습니다(오탐).
- LLM 기반 의미 분석(설명과 실제 코드의 불일치 판단), sandbox 동적 실행, 버전 diff 기반 rug pull 감지는 아직 없습니다.
- 웹의 URL 불러오기는 브라우저 `fetch()`라 CORS, 인증, 네트워크 상황에 따라 실패할 수 있습니다. 실패하면 내용을 직접 붙여넣으세요.
- 샘플 3종은 시연용 합성 텍스트이며 평가셋이 아닙니다.

## 로드맵

- **P0** 논문 원문 대조로 label 검증, multi-label 정책 명문화
- **P1** benign/malicious 평가셋 구축 (hard negative 포함, dev/test 분리)
- **P2** 엔진 고도화: Static(parser, AST) -> Semantic(LLM judge) -> Dynamic(sandbox, dummy secret)
- **P3** 저장소 단위 스캔, supply-chain version diff, 결과 리포트
- **P4** family별 Precision/Recall/F1, FPR, latency, ablation(regex vs +LLM vs +sandbox)

## 참고 문헌

1. Zhang et al., *Agent Security Bench (ASB): Formalizing and Benchmarking Attacks and Defenses in LLM-based Agents*, ICLR 2025. https://openreview.net/forum?id=V4y0CpX4hK
2. Yang et al., *MCPSecBench: A Systematic Security Benchmark and Playground for Testing Model Context Protocols*, arXiv:2508.13220. https://arxiv.org/abs/2508.13220
3. Hu et al., *MalTool: Malicious Tool Attacks on LLM Agents*, arXiv:2602.12194. https://arxiv.org/abs/2602.12194
4. *MCP-38* (보조 참조), arXiv:2603.18063. https://arxiv.org/abs/2603.18063
