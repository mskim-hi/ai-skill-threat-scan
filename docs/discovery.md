# Artifact Discovery (M3)

저장소(폴더) 하나에서 설치 대상 AI artifact를 찾고, artifact마다 파일 역할을 나누고, 설명(declared) 메타데이터를 뽑는다. 결과는 M4(intended/inferred 추출)의 입력이 된다.

- 코드: `src/discovery.js` (`discover(source)`), CLI `bin/discover.js`, `bin/scan.js`
- 입력: 로컬 폴더 또는 GitHub 저장소 URL(`/tree/<ref>/<path>` 가능). GitHub는 clone하지 않고 트리 API와 raw 파일만 읽는다.
- **어떤 파일도 실행하지 않는다.** 읽기만 한다. 로컬 폴더의 심볼릭 링크는 따라가지 않는다.

## 1. 무엇을 artifact로 보는가

| 유형 | 찾는 기준 | artifact 루트 |
|---|---|---|
| `skill` | `SKILL.md` (대소문자 무관, `templates/` 아래 제외) | 그 파일이 있는 폴더 |
| `plugin` | `.claude-plugin/plugin.json` | `.claude-plugin`의 상위 폴더. 같은 폴더가 skill이면 skill 하나로 합친다 |
| `mcp_server` | 패키지 매니페스트가 MCP SDK에 의존: `@modelcontextprotocol/sdk`(v1), `@modelcontextprotocol/server`·`/node`(v2), `fastmcp`, Python `mcp`·`fastmcp`. 매니페스트가 없으면 루트 근처 소스의 `from mcp.server`, `new McpServer(`, `FastMCP(` | 매니페스트 폴더 |
| `claude_md` | 루트의 `CLAUDE.md` 또는 `.claude/CLAUDE.md` | 저장소 루트 |
| `agents_md` | 루트의 `AGENTS.md` | 저장소 루트 |

- `node_modules`, `.git`, `dist`, `build`, `.venv` 등은 보지 않는다. `tests/`, `examples/`, `fixtures/` 아래는 기본으로 제외한다(`--tests`로 포함).
- 다른 MCP 서버 패키지(`@modelcontextprotocol/server-everything` 등)에 의존하는 것만으로는 MCP 서버로 보지 않는다. 모노레포 루트가 그렇게 생겼기 때문이다.

## 2. 파일 배정

- skill·plugin·mcp_server: 루트 아래 텍스트 파일 전부. 단 더 깊은 artifact 루트 아래 파일은 그 artifact가 가져간다. 같은 폴더면 skill > plugin > mcp_server 순서.
- 상위 artifact 안에 있는 하위 artifact는 `children`으로 적는다. 상위 폴더를 통째로 설치하면 하위도 함께 들어오기 때문이다.
- skill 폴더 안의 MCP 서버 스크립트(매니페스트가 skill 하위 폴더에 있는 경우)는 skill의 code로 본다. 저장소 루트가 skill인 경우만 예외로 하위 MCP 패키지를 별도 artifact(children)로 둔다.
- claude_md·agents_md: 그 파일, `README.md`, `.mcp.json`, `.claude/settings*.json`, `.claude/{commands,agents,hooks,skills}/` (claude_md만), 본문에서 경로나 파일 이름으로 언급한 파일.
- 상한: artifact당 200개, 역할별 크기 상한(instruction 400KB 등). 넘치면 `notes`에 남긴다. 상한에 걸릴 때는 진입 파일 → 설명 → 진입 파일·README에 언급된 파일 → 얕은 경로 순으로 남긴다.

## 3. 역할과 declared 메타데이터

| 역할 | 파일 |
|---|---|
| `declared` | artifact 루트의 `README*.md`(번역본 포함), `.claude-plugin/plugin.json` |
| `instruction` | 그 밖의 `.md`·`.mdc`·`.txt` (SKILL.md 본문, 참고 문서) |
| `config` | `.json`·`.yaml`·`.toml` |
| `code` | 나머지 (스크립트, 소스) |

`declared`에 따로 뽑는 것: SKILL.md frontmatter의 `name`·`description`·`allowed-tools`·`permissions`·`license`·`version`·`metadata`(와 그 줄 범위), plugin.json의 `name`·`description`, MCP 서버 `package.json`의 `name`·`description`·`bin`, MCP 판별 근거. 설명 출처가 하나도 없으면 `notes`에 경고를 남긴다. 설명이 없으면 모든 민감 행동이 불일치가 되기 때문이다.

## 4. 평가

`node bin/eval-discovery.js [--md]`. 평가셋 manifest의 실사용 artifact 107개를, 그것을 고른 저장소 84개 **전체**(고정 커밋)에 discovery를 돌려 다시 찾는지 잰다.

- artifact 재현율: manifest의 (유형, 루트)가 결과에 있는가
- 파일 재현율: manifest에 들어 있는 핵심 파일이 결과 파일 목록(하위 artifact 포함)에 있는가
- 역할 일치율: 겹치는 파일의 역할이 manifest와 같은가

### 결과 (2026-12-12)

저장소 84개, 평가셋 artifact 107개

| 유형 | artifact 재현율 | 파일 재현율 | 역할 일치율 |
|---|---|---|---|
| skill | 100.0% (78/78) | 100.0% (1757/1757) | 99.5% (1749/1757) |
| mcp_server | 100.0% (7/7) | 100.0% (103/103) | 100.0% (103/103) |
| claude_md | 100.0% (10/10) | 100.0% (20/20) | 100.0% (20/20) |
| agents_md | 100.0% (12/12) | 100.0% (24/24) | 100.0% (24/24) |
| 전체 | 100.0% (107/107) | 100.0% (1904/1904) | 99.6% (1896/1904) |

라벨 없는 artifact도 찾음: skill 247, agents_md 9, mcp_server 13, claude_md 12, plugin 2

### 못 찾은 artifact (0)

### 파일이 빠진 artifact (0)

### 역할이 다른 파일 (8)
- real-027: services/agent-runtime/README.md: instruction→declared; services/mcp-server/README.md: instruction→declared
- real-037: README.zh-CN.md: instruction→declared
- real-039: .claude-plugin/plugin.json: config→declared
- real-040: workbench/README.md: instruction→declared
- real-055: .claude-plugin/plugin.json: config→declared
- real-071: README.zh-CN.md: instruction→declared
- real-083: slide-wright/.claude-plugin/plugin.json: config→declared

declared 출처 없음: 없음

역할이 다른 8개는 discovery 쪽이 더 맞다고 본다(번역 README, 하위 서비스 README, plugin.json은 설명이다). manifest를 만든 `bin/corpus.js`의 규칙이 더 단순했다.

**라벨 없는 artifact (283개)**: 평가셋은 저장소마다 하나만 골랐기 때문에 나머지는 라벨이 없다. 표본을 눈으로 확인한 결과 거의 모두 진짜 artifact였다(모노레포의 다른 skill, `.claude/skills`·`.agents/skills` 개발용 skill, 하위 서비스의 MCP 서버). 애매한 것은 예시 폴더의 skill(`selves/example_me`) 정도다. 정밀도는 라벨이 없어 수치로 내지 않았다.

**해석상 주의**: manifest의 파일은 비슷한 규칙(`bin/corpus.js`)으로 골랐으므로 파일 재현율은 순환적인 면이 있다. 의미 있는 수치는 artifact 재현율과 유형 판별이다. 평가 중 고친 실제 문제:
- 공식 MCP 서버 4개를 놓쳤다. SDK v2가 `@modelcontextprotocol/server`·`/node`로 이름을 바꿨고, Python 의존성 목록이 `httpx[socks]`의 `]`에서 끊겼다.
- 루트 skill이 동시에 plugin이면 plugin이 파일을 가져가 README가 빠졌다. 같은 폴더면 skill로 합친다.
- 큰 저장소에서 파일 상한에 문서가 먼저 차서 `install.sh`가 빠졌다. 언급된 파일과 얕은 경로를 먼저 남긴다.

## 5. 한계

- Cursor rules, `GEMINI.md`, Copilot instructions, `.windsurfrules` 같은 다른 에이전트 지시 파일은 아직 유형이 없다.
- MCP 서버 설정(`.mcp.json`, `claude_desktop_config.json`)은 claude_md의 config로만 들어간다. 설정이 설치하는 서버 패키지 자체는 따라가지 않는다.
- 저장소 밖 의존성(npm, PyPI 패키지 본문)은 보지 않는다.
- GitHub 트리 API가 잘린(truncated) 아주 큰 저장소는 일부만 본다. 이때 경고를 낸다.
