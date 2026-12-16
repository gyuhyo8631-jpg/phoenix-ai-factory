#!/usr/bin/env python3
"""빌드 전에 웹 배포본 tools/index.html 을 앱 assets 로 복사한다.

앱은 인터넷이 없을 때 이 저장본을 연다. 웹 전용 버튼(APK 받기·아이폰 설치 안내)은
앱 안에서 [data-web-only] 를 MainActivity 가 숨겨 준다.
"""
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parents[2]      # 저장소 루트
src = root / "tools" / "index.html"
dst = root / "android-tools" / "app" / "src" / "main" / "assets" / "index.html"

if not src.exists():
    sys.exit("tools/index.html 이 없습니다 — python3 phoenix-astra/tools/build-tools.py 를 먼저 실행하세요")
html = src.read_text(encoding="utf-8")
for marker in ['id="calc-goal"', 'id="checklist-list"', 'id="ios-sheet"', "data-web-only"]:
    if marker not in html:
        sys.exit("tools/index.html 에 필요 표시가 없습니다: " + marker)

dst.parent.mkdir(parents=True, exist_ok=True)
dst.write_text(html, encoding="utf-8")
print("assets/index.html:", len(html), "bytes")
