#!/usr/bin/env python3
"""빌드 전에 웹 배포본 farm/index.html 을 앱 assets 로 복사한다.

앱은 인터넷이 없을 때 이 저장본을 연다. 웹 배포 플래그(data-web-install)를 빼서
'홈 화면 추가 · 파일 받기 · APK 받기' 같은 웹 전용 버튼이 앱 저장본에는 남지 않게 한다.
"""
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parents[2]      # 저장소 루트
src = root / "farm" / "index.html"
dst = root / "android-app" / "app" / "src" / "main" / "assets" / "index.html"

html = src.read_text(encoding="utf-8")
html = html.replace(' data-web-install="1"', "", 1)
if 'data-web-install="1"' in html:
    sys.exit("data-web-install 플래그를 빼지 못했습니다")
if 'id="scene"' not in html:
    sys.exit("farm/index.html 이 비어 있습니다")

dst.parent.mkdir(parents=True, exist_ok=True)
dst.write_text(html, encoding="utf-8")
print("assets/index.html:", len(html), "bytes")
