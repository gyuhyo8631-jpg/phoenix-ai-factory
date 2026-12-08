# PHOENIX AI GROUP — 공식 홈페이지

AI 비즈니스 문서 공장 · ASTRA 2.0 양자내성 진본 증명 · AI 에이전트 자동화.

- 라이브: https://gyuhyo8631-jpg.github.io/phoenix-ai-factory/
- 이 저장소는 정적 페이지 하나(`index.html`)로 동작합니다. 빌드 도구·외부 CDN·추적 스크립트를 쓰지 않습니다.

## 페이지 구성

| 섹션 | 내용 |
|---|---|
| 히어로 | 그룹 소개, 핵심 지표(테스트 25/25, 원장 8블록, 유료 고객 0명 정직 표기) |
| 01 그룹 설명서 | 비전, 4대 사업 구조, ASTRA 2.0 기술표(ML-DSA-65 / ML-KEM-768 / AES-256-GCM / SHA3-256), Coin vs Credit 이중구조, 요금제, 상장 로드맵 |
| 수익원 ① 문서 공장 | 회사 정보 입력 → 7개 섹션 초안 생성(사업계획서·정부지원서·IR 피치덱·영업 제안서) → ASTRA Credit 결제(400 C) |
| 수익원 ② 보안 API | ML-DSA-65 서명/검증·ML-KEM-768 키교환 API 소개, 호출량 과금 데모, 문서 해시 검증 |
| 수익원 ③ AI 에이전트 | 리서치·시장분석·리포트 구독 3종, Credit 결제로 구독 |
| 수익원 ④ ASTRA 거래소 | 지갑 생성·전환, 코인 송금(수수료 0.1%), Coin→Credit 충전(수수료 3%), 구독 결제, 실시간 원장·전체 체인 검증·변조 테스트, MRR 시뮬레이터 |
| 신뢰·고지 | AI기본법 제31조 고지, 코인 미발행 원칙, 개인정보·전자상거래, 기술 정확성 |

## 원장이 진짜인 부분 / 데모인 부분

- **진짜**: 블록 해시·머클루트·체인 연결은 페이지 안에서 실제 SHA3-256으로 계산합니다. 초기 8개 블록은 Python 노드가 만든 `ledger_demo.json`이며, 브라우저 계산값과 대조해 일치를 확인했습니다.
- **데모**: 새 거래의 ML-DSA-65 서명은 Python 노드(`astra_wallet.py`, PQClean)가 수행하는 구조이고, 웹에서는 서명 **메타데이터**(알고리즘·3,309 B·키 주소)를 기록합니다. 실제 키생성·서명·검증 코드는 아래 저장소에 있습니다.
- 실제 결제(PG)·HWP 파일 생성·법인 설립은 아직 없습니다. 유료 고객 0명, 매출 0원입니다.

## 관련 자산

- 실행계획서: `PHOENIX_EXECUTION_PLAN.md` (비공개 작업 저장소)
- 프로토타입 코드: `astra_wallet.py`, `astra_ledger.py`, `test_astra.py` (25 tests OK)
- 검증 스크립트: `tests/test_site.py` — 페이지 스크립트를 quickjs로 실행해 SHA3 벡터·8블록 대조·송금·충전·구독·결제·변조 탐지를 확인

## 도메인 연결 (아직 하지 않음)

`ai.phoenix-uos.com`을 이 페이지로 보내려면 Cloudflare DNS에 아래 레코드를 추가합니다.

```
타입: CNAME
이름: ai
대상: gyuhyo8631-jpg.github.io
프록시: DNS only (회색 구름) 권장
```

DNS 전파 후 저장소에 `CNAME` 파일(`ai.phoenix-uos.com`)을 추가하고 GitHub Pages 설정에서 Custom domain을 지정해야 인증서가 발급됩니다. DNS보다 먼저 `CNAME`을 넣으면 리다이렉트/SSL 오류가 나므로 순서를 지킵니다.

기존 `phoenix-uos.com`(KOREA EASY)과 `gyuhyo8631-jpg/phoenix-uos` 저장소는 건드리지 않았습니다.

© 2026 PHOENIX AI GROUP. 프로토타입이며, 문서 초안은 AI가 생성하고 합격을 보장하지 않습니다.
