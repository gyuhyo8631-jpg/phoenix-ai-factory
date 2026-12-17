# PHOENIX AI GROUP — 공식 홈페이지

AI 비즈니스 문서 공장 · ASTRA 2.0 양자내성 진본 증명 · AI 에이전트 자동화.

- 라이브: https://gyuhyo8631-jpg.github.io/phoenix-ai-factory/
- 이 저장소는 정적 페이지 하나(`index.html`)로 동작합니다. 빌드 도구·외부 CDN·추적 스크립트를 쓰지 않습니다.

## 페이지 구성

| 섹션 | 내용 |
|---|---|
| 히어로 | 그룹 소개, 핵심 지표(테스트 25/25, 원장 8블록, 유료 고객 0명 정직 표기) |
| 01 그룹 설명서 | 비전, 4대 사업 구조, ASTRA 2.0 기술표(ML-DSA-65 / ML-KEM-768 / AES-256-GCM / SHA3-256), Coin vs Credit 이중구조, 요금제, 상장 로드맵 |
| 수익원 ① 문서 공장 | 회사 정보 입력 → 7종 템플릿 초안 생성(**정부정책자금 PSST·기업보고서**·정부지원사업·IR 피치덱·영업 제안서·정부지원서·사업계획서) → **즉시 저장 5종**(.doc / PDF·인쇄 / .md / 텍스트 / 진본 증명 .json) → 정식 발급 결제(400 C). **7차 산업 R&D 확장 비전**을 체크하면 IR·정책자금 문서에 부록 A로 붙습니다. |
| 상업화 · 도입 문의 | 사내 서식(HWPX) 변환·Enterprise·Quantum API·진본 증명 파일럿 4종 안내, 문의 요청서 복사/메일 초안(수신자 미지정) |
| 수익원 ② 보안 API | ML-DSA-65 서명/검증·ML-KEM-768 키교환 API 소개, 호출량 과금 데모, 문서 해시 검증 |
| 수익원 ③ AI 에이전트 | 리서치·시장분석·리포트 구독 3종, Credit 결제로 구독 |
| 수익원 ④ ASTRA 거래소 | 지갑 생성·전환, 코인 송금(수수료 0.1%), Coin→Credit 충전(수수료 3%), 구독 결제, 실시간 원장·전체 체인 검증·변조 테스트, MRR 시뮬레이터 |
| **7차 산업 R&D 비전** | 축 ① 전파 에너지 하베스팅(렉테나) 초저전력 노드의 무(無)데이터센터 P2P ASTRA 패킷 중계 — 전력 한계(µW급) 정직 표기 · 축 ② 전 세계 명의 집도 영상·MRI/CT·로봇 궤적의 연합학습 + ASTRA 양자보안 → 범용 응급 수술 AI · MRI 내 비자성 로봇(5~10년: 판독 보조 → 원격 보조 → 응급 부분 자율화, 식약처/FDA 인허가) · 현실적 3단계(현금창출 → 양자보안·특허 → R&D) |
| 신뢰·고지 | AI기본법 제31조 고지, 코인 미발행 원칙, 개인정보·전자상거래, 기술 정확성 |

## 원장이 진짜인 부분 / 데모인 부분

- **진짜**: 블록 해시·머클루트·체인 연결은 페이지 안에서 실제 SHA3-256으로 계산합니다. 초기 8개 블록은 Python 노드가 만든 `ledger_demo.json`이며, 브라우저 계산값과 대조해 일치를 확인했습니다.
- **데모**: 새 거래의 ML-DSA-65 서명은 Python 노드(`astra_wallet.py`, PQClean)가 수행하는 구조이고, 웹에서는 서명 **메타데이터**(알고리즘·3,309 B·키 주소)를 기록합니다. 실제 키생성·서명·검증 코드는 아래 저장소에 있습니다.
- **진짜**: 문서 지문(SHA3-256)은 내려받은 `.md` 파일의 UTF-8 바이트로 실제 계산되며, `python3 -c "import hashlib,pathlib;print(hashlib.sha3_256(pathlib.Path('파일.md').read_bytes()).hexdigest())"`로 제3자가 대조할 수 있습니다. 진본 증명서(.json)를 저장하면 문서 지문이 테스트넷 원장에 `document.attest` 트랜잭션으로 등록됩니다.
- 실제 PG 결제·HWPX 원본 파일 생성·법인 설립은 아직 없습니다. 유료 고객 0명, 매출 0원입니다.

## 문서 저장 형식

| 형식 | 동작 | 비고 |
|---|---|---|
| `.doc` | UTF-8 HTML + BOM, A4 서식·표 포함 | MS Word에서 바로 열림, 한글은 [파일 → MS 워드 문서 열기] |
| PDF | `@media print` A4 스타일 + `window.print()` | 인쇄 창에서 "PDF로 저장" |
| `.md` | 마크다운(표·체크리스트) | 진본 증명서의 `doc_hash` 기준 파일 |
| 텍스트 | 문서 전체 클립보드 복사 | `.md` 저장이 차단될 때 대체 |
| `.json` | ASTRA 진본 증명서 | SHA3-256·블록·txid·ML-DSA-65 메타데이터 |

## 산양삼 메타버스 — `/farm/` (고려산삼영농조합)

- 라이브: https://ai.phoenix-uos.com/farm/
- **고려산삼영농조합** · 강원 원주 신림면 싸리치길 122 · 12개 두둑 3D 재배지. 두둑별 물·잡초·차광·연근 관리, 두둑별 **재배 인증서**(SHA-256 검증 해시)와 인증서 파일 저장(`고려산삼영농조합-재배인증서-SSRC-….html`).
- 원본은 `sanyangsam-metaverse/index.html`(Pickle 미니앱). 웹 배포본 `farm/index.html`은 `python3 phoenix-astra/tools/build-farm.py` 로 만들며, 차이는 `data-web-install="1"` 과 manifest/아이콘 메타뿐입니다. 손으로 고치지 말고 원본을 고친 뒤 다시 빌드합니다.
- 크롬 설치: `farm/manifest.webmanifest`(standalone, `/farm/` scope, 아이콘 192·512·maskable) + 페이지 안 **📲 홈 화면에 추가** 버튼. 크롬·엣지·안드로이드는 "앱 설치", 아이폰은 Safari 공유 → 홈 화면에 추가.
- **⬇️ 파일로 받기**: 같은 자리의 버튼을 누르면 지금 페이지에서 `data-web-only` 요소(매니페스트·설치/다운로드 버튼)를 걷어낸 **`고려산삼영농조합_산양삼_메타버스.html`**(약 90KB)을 Blob으로 내려줍니다. 내려받은 파일은 외부 요청 없이 더블클릭으로 열리는 단독 실행본입니다. 웹 배포본에만 보이고(Pickle 미니앱·내려받은 파일에서는 숨김) `tests/test_site.py [17]`이 검증합니다.
- 외부 CDN·폰트·추적 없이 페이지 하나로 동작합니다.

## AI 툴 제휴 허브 — `/tools/` (PHOENIX TOOLS)

- 라이브: https://ai.phoenix-uos.com/tools/
- 2026-12-16에 확인한 AI 툴 5개(ElevenLabs · Make · Submagic · Systeme.io · n8n)의 소개·무료 시작 방법·제휴 조건·주의사항을 한 장에 정리한 큐레이션 페이지. 쇼츠·블로그 유입은 모두 이 페이지 하나로 모읍니다.
- **생성 파일입니다.** 손으로 고치지 말고 `affiliate-tools/links.json`(링크·수수료) 을 고친 뒤 `python3 phoenix-astra/tools/build-tools.py` 로 다시 만듭니다. 템플릿은 `phoenix-astra/build-parts/tools.tpl.html`.
- 제휴 링크는 **1/5 등록**(2026-12-16 Systeme.io 실제 추적 링크 반영) 상태입니다. Systeme.io 카드는 `지금 시작하기` + `rel="sponsored nofollow noopener"` 로 추적 링크에 연결되고, 나머지 4개 버튼은 각 툴의 공식 사이트로 연결되며 페이지에 `제휴 링크 미등록 · 공식 링크 연결 중` 이 표시됩니다.
- 콘텐츠 주제 10개(쇼츠 대본 5편 · 블로그 초안 5편)는 `affiliate-tools/topics.json` 에 있고, 모든 CTA 는 이 페이지 주소로 통일되어 있습니다.
- 검사: `python3 phoenix-astra/tests/test_site.py` [25]·[26] (정적·생성기 재현성), `python3 phoenix-astra/tests/check_tools.py` (실제 크롬 렌더·콘솔 오류·스크린샷).

## AI 해킹 방어 — `/security/` (PHOENIX AI SHIELD)

- 라이브: https://ai.phoenix-uos.com/security/ · 프로그램 내려받기: https://ai.phoenix-uos.com/security/phoenix_ai_shield.py
- 브라우저 안에서 도는 검사기: 문장·프롬프트·코드·로그를 넣으면 위험도(0~100) · 공격 유형 · 차단 여부 · 정제된 안전 출력 · 권장 조치를 바로 보여줍니다. 프리셋 4종(프롬프트 인젝션 / API 키 탈취 / SQL·명령 인젝션 / 정상 요청). 입력은 서버로 전송·저장되지 않습니다.
- 함께 배포하는 `phoenix_ai_shield.py`는 같은 규칙표를 쓰는 실제 방어 프로그램입니다(표준 라이브러리만, Python 3.8+). `scan` · `serve`(HTTP 방어 서버) · `hash`/`verify`(SHA3-256 파일 봉인) · `selftest`. 페이지에 적힌 SHA3-256 지문은 배포 파일에서 직접 계산한 값입니다.
- **생성 파일입니다.** `python3 phoenix-astra/tools/build-security.py` (또는 `build.py`) 로 다시 만들고, 템플릿은 `phoenix-astra/build-parts/security.tpl.html`, 원본 프로그램은 `phoenix-astra/code/phoenix_ai_shield.py` 입니다.
- 의뢰 연결: `/pay/?pick=automation-build&opt=shield` — 주문서가 「AI 프롬프트 인젝션·자동화 공격 방어(PHOENIX AI Shield) 구축」 옵션으로 미리 채워집니다.
- 검사: `python3 phoenix-astra/tests/test_site.py` [29] (페이지·다운로드 지문·브라우저 엔진과 Python 판정 일치·생성기 재현성), `python3 phoenix-astra/code/test_ai_shield.py` (64개).
- 정직 고지: 자체 규칙 기반 1차 방어이며 상용 백신·WAF·정보보호 인증을 대체하지 않습니다. 100% 방어를 보장하지 않고 오탐 가능성도 페이지에 적었습니다.

## 관련 자산

- 실행계획서: `PHOENIX_EXECUTION_PLAN.md` (비공개 작업 저장소)
- 프로토타입 코드: `astra_wallet.py`, `astra_ledger.py`, `test_astra.py` (25 tests OK)
- 검증 스크립트: `tests/test_site.py` — 페이지 스크립트를 quickjs로 실행해 SHA3 벡터·8블록 대조·송금·충전·구독·결제·변조 탐지를 확인

## 도메인 연결 (완료)

`ai.phoenix-uos.com`을 이 페이지로 보내려면 Cloudflare DNS에 아래 레코드를 추가합니다.

```
타입: CNAME
이름: ai
대상: gyuhyo8631-jpg.github.io
프록시: DNS only (회색 구름) 권장
```

2026-12-09 기준 `ai.phoenix-uos.com`은 이 저장소의 GitHub Pages로 연결되어 HTTP 200으로 서비스 중입니다(`CNAME` 파일 유지). 아래 레코드는 최초 설정 참고용입니다. DNS보다 먼저 `CNAME`을 넣으면 리다이렉트/SSL 오류가 나므로 순서를 지킵니다.

기존 `phoenix-uos.com`(KOREA EASY)과 `gyuhyo8631-jpg/phoenix-uos` 저장소는 건드리지 않았습니다.

© 2026 PHOENIX AI GROUP. 프로토타입이며, 문서 초안은 AI가 생성하고 합격을 보장하지 않습니다.
