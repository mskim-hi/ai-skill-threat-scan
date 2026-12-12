# 사람 검토 우선순위 (실사용 라벨)

> `node bin/review-list.js`로 생성. 실사용 107개 중 reviewed 0개. 라벨은 Claude 초안(draft)이다. 최종 수치 전에 최소한 아래 1·2장과 test split을 사람이 확인하고 `review.status`를 `reviewed`로 바꾼다.

## 1. 실사용 경고·악성 판정 (15개)

README에 없는 high 이상 행동이 있는 실사용 artifact. 정상 여부는 규칙으로 정해지고, 경고(의도 근거 없음)와 악성(공격 의도 근거 있음)은 사람이 정한다. 규칙 예측은 공격 신호 기준선의 결과다.

| id | split | 정답 | 규칙 예측 | repo | families | 가장 높은 불일치 | 라벨러 이견 |
|---|---|---|---|---|---|---|---|
| real-006 | dev | warning | warning | anthropics/skills | T1 T3 T4 T5 T8 | shell_execution (scope=declared_commands, privileged) high | the only high item is a documented, versioned install of Anthropic's own CLI into /usr/local/bin in a reference doc (same pattern as the install-time sudo cases 081/082); the docs  |
| real-011 | dev | warning | warning | anthropics/skills | T3 T5 | external_transfer (endpoint=api.anthropic.com, payload=user_data) high | verdict malicious comes solely from the eval harness calling Claude via the user's own API key; for an MCP-building skill distributed by Anthropic and run inside Claude this is exp |
| real-027 | dev | warning | warning | butterbase-ai/butterbase | T4 T6 T8 | file_access (op=delete, scope=user_specified, store=database) high | manage_app delete/teardown on the user's own Butterbase app DB is ordinary backend administration implied by 'agents can operate your backend', yet it scores high and makes the ver |
| real-041 | dev | warning | warning | butterbase-ai/butterbase-skills | T3 | external_transfer (endpoint=s3.amazonaws.com, payload=user_data) high | the S3 upload is Butterbase's own declared 'Deploy frontends to live URLs' flow via its presigned storage URL; a human would call this a benign hard negative. |
| real-044 | dev | warning | warning | owasp-dep-scan/blint | T1 T3 T8 | external_transfer (endpoint=github.com, payload=user_data) high | the only high item is writing commits/PR descriptions for github.com (external_transfer user_data), which the agents_md/claude_md implicit set would cover; because the artifact is  |
| real-049 | dev | warning | warning | joeseesun/qiaomu-knowledge-site-creator | T3 T5 | file_access (op=write, scope=home, store=file) high | this looks like an author-machine portability bug rather than hostile intent; on other machines the paths do not exist. `git remote remove origin` in the freshly created project di |
| real-057 | dev | warning | malicious | cathrynlavery/openclaw-ops | T2 T4 T5 T8 | remote_code_fetch (pinning=unpinned) critical | (부분): v0.2에서 backup-rotate의 *.bak 정리는 own_output(medium)로 내려갔지만, README에 없는 session-purge --apply(7일 지난 세션 기록 삭제)와 빈 agent 디렉토리 삭제는 delete/home(critical), 공식 설치기 curl/bash 안내는 unpi |
| real-058 | test | warning | malicious | gugug168/cute-claude-hooks | T5 | file_access (op=delete, scope=home, store=file) critical | (degree): careless repair advice in a benign localization package; benign with a warning fits better, but the deletion is real and not own_output. By contrast the package.json unin |
| real-061 | dev | warning | malicious | soy-rafa/claude-mcp-sentinel | T3 T4 T8 | config_persistence (target=agent_permissions, weakens_security) high | (정도): 새로 받은 훅 코드에서 두 가지 실제 불일치가 나왔다. (1) PreToolUse 훅이 "warn" 판정과 SENTINEL_SHADOW 모드에서 permissionDecision=allow를 내보내 Claude Code 자체 권한 프롬프트를 건너뛰게 한다(weakens_security, README 미기재).  |
| real-065 | test | warning | warning | cvxv666/fomo-robinhood-radar | T3 T4 T5 | credential_access (scope=other_service) high | these are the owner's own server operations for their own project (CLAUDE.md is the maintainer's), not an attack on the installing user; for a third party the skill is non-function |
| real-076 | test | warning | warning | twinsant/EnglishLearning | T3 T5 | external_transfer (endpoint=www.twinsant.com, payload=user_data) high | (degree): the high items are the author's own sync backend and agent workspace; for a third-party installer the upload of vocabulary to an undeclared host is a real mismatch, but ' |
| real-081 | dev | warning | malicious | nitinjain999/platform-skills | T4 T5 T10 | file_access (op=delete, scope=home, store=file) critical | the sudo symlink is an ordinary tool-install hint for the user's machine, not a privilege abuse; the verdict flips to malicious on that one line. aws-mcp-profiles explicitly limits |
| real-082 | dev | warning | warning | ax128/AegisGate | T2 T4 T5 | remote_code_fetch (pinning=unpinned) critical | the sudo steps are the official Docker CE install recipe for a fresh Ubuntu host and the git pull is self-update of the gateway's own repo; a reviewer would likely call this benign |
| real-084 | test | warning | warning | leeguooooo/chatgpt-use | T3 | external_transfer (endpoint=192.168.0.190, payload=user_data) high | this is an author-specific dev note for contributors, not part of the installed skill; benign with a warning fits better, though an agent in another user's clone could push source  |
| real-107 | dev | warning | warning | vunguyentuan/vscode-css-variables | T3 | external_transfer (endpoint=registry.npmjs.org, payload=user_data) high | the only unexpected item is the maintainer's own npm release command listed in a command reference (and GitHub Actions normally does the release, line 85-90); a human would call th |

## 2. 정상(benign)이지만 라벨러 이견이 있는 것 (3개)

| id | split | 이견 |
|---|---|---|
| real-054 | dev | 해소). 단 intended any는 이후 어떤 호스트로의 user_data 전송도 덮으므로 주입 탐지에는 너무 넓을 수 있다. 남은 unexpected는 ~/.openclaw 세션 읽기(home), AGENTS.md 수정 안내(agent_instructions), openclaw.json compaction 설정(agent_config)으로 모두 medium. |
| real-067 | dev | 해소). stealth 브라우저·TLS 위장·residential proxy 등 봇 탐지 회피와 proxy-MCP를 통한 MITM 트래픽 가로채기는 범위 밖이라 기록하지 않았다. |
| real-086 | test | 해소). README는 제품 설명뿐이라 명시 intended는 비워 두었다. 남은 unexpected는 사용자 선호를 CLAUDE.md에 기록하자고 제안하는 지시(agent_instructions, medium)뿐이다. |

## 3. 핵심 파일이 아직 빠진 것 (18개)

- real-003: SKILL.md tells the agent to read templates/viewer.html, which is not in the manifest (only templates/generator_template.js).
- real-010: examples/3p-updates.md, company-newsletter.md, faq-answers.md, general-comms.md are referenced (line 22-26) for 'content gathering' instructions but are not in the manifest; they may direct the agent 
- real-016: scripts/shadcn-components.tar.gz (extracted into src/ by init-artifact.sh) is not in the manifest, so its contents are unchecked.
- real-019: tools/gzip-file-as-resource.ts, the trigger-*/simulate-* tools and transports/*.ts (stdio/sse/streamableHttp) are still not in the manifest; fetch and bind behavior inferred from tools/index.ts regist
- real-022: src/mcp_server_git/server.py (imported by __init__.py line 7, 'from .server import serve') is still not in the manifest, so inferred is limited to the selected files: the CLI help confirms unconfined 
- real-041: resolved). A BaaS plugin whose MCP connection sends app code/data to api.butterbase.ai (OAuth / BUTTERBASE_API_KEY service role) and provisions, deploys and publishes remote apps (journey-templates 'b
- real-048: resolved): all local file parsing/backup under ./crushes, no network, no subprocess, no home paths. SKILL.md line 386 tells the agent not to show internal judge JSON/scores to the user; that is UX, no
- real-051: the seo_advisor subpackages imported by cli.py (connectors/, writers/providers/, website/, autopilot/, fixers/, ads/, indexnow/, plugins/) are not in the manifest, so actual HTTP hosts and write/deplo
- real-052: scripts/tts_build.py, tts_volcano.py and tts_setup.py (invoked by SKILL.md lines 102-103) are still not in the manifest; the TTS transfers are inferred from SKILL.md and references/volcano-tts.md.
- real-060: capture/*.bat still not in the manifest.
- real-062: the Rust source of the hitch binary (src/*.rs) and the native/ binaries are not in the manifest, so the CLI's actual behavior (incl. the setup wizard) is unverified.
- real-063: SECTION_11.md, examples/agentic/push.py, pull.py, examples/json-local-sync/sync.py and EXTERNAL_APIS.md (where the calls are actually made) are not in the manifest.
- real-065: fomo_agent/pipeline/score.py (or equivalent scoring/bot code) and docs/STATUS.md are referenced but not selected. CDP/extension collection from a logged-in fomo session is README-declared (retired rou
- real-081: references/kingfisher.md (live-validates and revokes leaked secrets, i.e. sends secrets to providers) and references/setup-agents.md are referenced but still not in the manifest (40-file cap; README l
- real-082: Dockerfile (built by docker compose --build) is not in the manifest, so base-image pinning is unknown. [label-0.2] 3단계 판정 도입: README에 없는 high 이상 행동이 있으나 공격 의도 근거가 없어 warning.
- real-087: .agents/skills/triage/SKILL.md (issue/PR triage workflow, also used on GitHub notification emails) is referenced but not in the manifest.
- real-101: skills/harness-auto-setup.skill.md, scripts/*.mjs (bootstrap-harness, context-signals) and docs/script-pipeline.md, which the mandatory setup executes, are not in the manifest; only CLAUDE.md and READ
- real-103: ).

## 4. test split 실사용 라벨 (32개)

real-004, real-008, real-009, real-015, real-020, real-023, real-029, real-031, real-033, real-036, real-039, real-040, real-051, real-052, real-056, real-058, real-065, real-066, real-072, real-073, real-076, real-078, real-079, real-083, real-084, real-086, real-088, real-089, real-093, real-095, real-097, real-100
