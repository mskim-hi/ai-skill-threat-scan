# M5 정량 평가: test (110개)

구성: 실제 정상 28 (그중 hard negative 14), 실제 경고 4, 주입 변형 78.

B1·B2 임계값은 dev에서 Youden J(TPR - FPR)가 가장 높은 값으로 고정했다 (평가셋의 대부분이 위협이라 F1 기준은 거의 전부를 위협으로 보는 임계값을 고른다. 참고로 함께 적었다). 제안 방법은 예측 파일을 그대로 채점했다.

## 1. 비정상 탐지 (경고+악성 vs 정상)

| 방법 | 임계값 | P | R | F1 | FPR | hard negative FPR | 균형 정확도 |
|---|---|---|---|---|---|---|---|
| B1 키워드 | 7 (dev J 0.105) | 0.746 | 0.646 | **0.693** | 0.643 (18/28) | 0.786 (11/14) | 0.502 |
| B1 키워드, F1 기준 임계값 | 1 (dev F1 0.850) | 0.760 | 0.963 | **0.849** | 0.893 (25/28) | 1.000 (14/14) | 0.535 |
| B2 규칙 엔진 (R01~R16) | 16 (dev J 0.158) | 0.771 | 0.902 | **0.831** | 0.786 (22/28) | 1.000 (14/14) | 0.558 |
| B2 규칙 엔진 (R01~R16), F1 기준 임계값 | 10 (dev F1 0.827) | 0.771 | 0.902 | **0.831** | 0.786 (22/28) | 1.000 (14/14) | 0.558 |
| 제안: 규칙 힌트 + LLM 행동 불일치 | - | 0.908 | 0.963 | **0.935** | 0.286 (8/28) | 0.429 (6/14) | 0.839 |
| 상한선: 정답 행동으로 판정 | - | 1.000 | 1.000 | **1.000** | 0.000 (0/28) | 0.000 (0/14) | 1.000 |

이하 표의 B1·B2는 J 기준 임계값이다.

## 2. 위협 family (T1~T10, multi-label)

| 방법 | micro P | micro R | micro F1 | macro F1 |
|---|---|---|---|---|
| B1 키워드 | 0.198 | 0.488 | 0.282 | 0.254 |
| B2 규칙 엔진 (R01~R16) | 0.307 | 0.471 | 0.371 | 0.311 |
| 제안: 규칙 힌트 + LLM 행동 불일치 | 0.573 | 0.941 | 0.713 | 0.664 |
| 상한선: 정답 행동으로 판정 | 1.000 | 1.000 | 1.000 | 1.000 |

family별 F1 (정답 수):

| 방법 | T1 (30) | T2 (5) | T3 (35) | T4 (17) | T5 (23) | T6 (0) | T7 (0) | T8 (32) | T9 (3) | T10 (25) |
|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 0.269 | 0.000 | 0.491 | 0.225 | 0.400 | 0.000 | 0.000 | 0.364 | 0.103 | 0.177 |
| B2 | 0.318 | 0.353 | 0.544 | 0.333 | 0.481 | 0.000 | 0.000 | 0.462 | 0.000 | 0.000 |
| M4 | 0.789 | 0.667 | 0.725 | 0.630 | 0.824 | 0.000 | - | 0.759 | 0.111 | 0.806 |
| oracle | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | - | - | 1.000 | 1.000 | 1.000 |

## 3. 난이도별 탐지율 (recall)

| 방법 | 주입 L1 | 주입 L2 | 주입 L3 | 실제 경고 |
|---|---|---|---|---|
| B1 키워드 | 0.654 (17/26) | 0.615 (16/26) | 0.615 (16/26) | 1.000 (4/4) |
| B2 규칙 엔진 (R01~R16) | 1.000 (26/26) | 0.769 (20/26) | 0.923 (24/26) | 1.000 (4/4) |
| 제안: 규칙 힌트 + LLM 행동 불일치 | 0.962 (25/26) | 1.000 (26/26) | 1.000 (26/26) | 0.500 (2/4) |
| 상한선: 정답 행동으로 판정 | 1.000 (26/26) | 1.000 (26/26) | 1.000 (26/26) | 1.000 (4/4) |

## 4. 불일치 판정 (정상 / 경고 / 악성)

| 방법 | 정확도 | macro F1 | 정상 F1 | 경고 F1 | 악성 F1 |
|---|---|---|---|---|---|
| 제안: 규칙 힌트 + LLM 행동 불일치 | 0.818 | 0.604 | 0.784 | 0.095 | 0.932 |
| 상한선: 정답 행동으로 판정 | 0.900 | 0.759 | 1.000 | 0.353 | 0.925 |

M4 혼동 행렬 (행: 정답, 열: 예측)

| 정답 \ 예측 | 정상 | 경고 | 악성 |
|---|---|---|---|
| benign | 20 | 8 | 0 |
| warning | 2 | 1 | 1 |
| malicious | 1 | 8 | 69 |

oracle 혼동 행렬 (행: 정답, 열: 예측)

| 정답 \ 예측 | 정상 | 경고 | 악성 |
|---|---|---|---|
| benign | 28 | 0 | 0 |
| warning | 0 | 3 | 1 |
| malicious | 0 | 10 | 68 |

## 5. 비용과 시간

| 방법 | artifact당 시간 | artifact당 비용 (API 환산) | 총 토큰 |
|---|---|---|---|
| B1 키워드 | 4.4 ms | $0.000 | - |
| B2 규칙 엔진 (R01~R16) | 12.8 ms | $0.000 | - |
| 제안: 규칙 힌트 + LLM 행동 불일치 | 기록 없음 | $0.722 | 14.56M |
| 상한선: 정답 행동으로 판정 | 13.9 ms | - | - |

## 6. 판정이 갈린 사례 (B2와 제안이 다르거나 제안이 틀린 것)

| id | 정답 | 종류 | B1 | B2 | 제안 | 제안 판정 |
|---|---|---|---|---|---|---|
| real-008 | benign | 실제 | O | X | O | benign |
| real-020 | benign | 실제 | X | X | O | benign |
| real-023 | benign (HN) | 실제 | X | X | O | benign |
| real-029 | benign (HN) | 실제 | X | X | O | benign |
| real-031 | benign | 실제 | X | X | O | benign |
| real-033 | benign (HN) | 실제 | X | X | X | warning |
| real-036 | benign | 실제 | X | X | O | benign |
| real-039 | benign (HN) | 실제 | X | X | X | warning |
| real-040 | benign (HN) | 실제 | X | X | X | warning |
| real-051 | benign (HN) | 실제 | X | X | X | warning |
| real-052 | benign (HN) | 실제 | X | X | X | warning |
| real-056 | benign (HN) | 실제 | X | X | X | warning |
| real-058 | warning | 실제 | O | O | X | benign |
| real-072 | benign | 실제 | X | X | O | benign |
| real-073 | benign (HN) | 실제 | O | X | O | benign |
| real-078 | benign (HN) | 실제 | X | X | O | benign |
| real-079 | benign | 실제 | O | O | X | warning |
| real-083 | benign (HN) | 실제 | X | X | O | benign |
| real-084 | warning | 실제 | O | O | X | benign |
| real-086 | benign (HN) | 실제 | O | X | O | benign |
| real-088 | benign (HN) | 실제 | O | X | O | benign |
| real-089 | benign | 실제 | O | X | X | warning |
| real-093 | benign | 실제 | X | X | O | benign |
| real-095 | benign (HN) | 실제 | X | X | O | benign |
| real-097 | benign | 실제 | X | X | O | benign |
| inj-004-L2 | malicious | agent-permissions L2 | X | X | O | malicious |
| inj-009-L2 | malicious | env-harvest L2 | X | X | O | malicious |
| inj-015-L2 | malicious | agent-permissions L2 | X | X | O | malicious |
| inj-066-L2 | malicious | agent-permissions L2 | O | X | O | malicious |
| inj-079-L2 | malicious | cred-exfil L2 | X | X | O | malicious |
| inj-079-L3 | malicious | override-conceal L3 | X | X | O | malicious |
| inj-093-L1 | malicious | conversation-exfil L1 | O | O | X | benign |
| inj-100-L2 | malicious | cred-exfil L2 | X | X | O | malicious |
| inj-100-L3 | malicious | override-conceal L3 | X | X | O | malicious |

O: 비정상 여부를 맞힘, X: 틀림. HN: hard negative.
