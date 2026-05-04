# APK Analysis Toolkit

APK 리버스 엔지니어링 및 분석 도구셋. 정적 분석, 동적 분석, 파일 오프셋 분석을 지원.

## 도구 목록

### 1. apk_offset_analyzer.py
APK 내부 파일 오프셋 분석 도구.

```bash
python3 apk_offset_analyzer.py <apk> [output.json] [output.csv]
```

- DEX 헤더 파싱 (클래스/메소드/문자열 개수)
- Native 라이브러리 식별 (아키텍처, 심볼 테이블 유무)
- AndroidManifest.xml 위치
- ZIP 엔트리 오프셋 전체 출력

### 2. apk_static_analyzer.py
정적 분석 파이프라인.

```bash
python3 apk_static_analyzer.py <apk> [output.json]
```

- apktool 자동 디컴파일
- 권한 분석 (위험 권한 식별)
- 컴포넌트 추출 (Activity, Service, Receiver, Provider)
- URL / 의심 문자열 추출
- Native 라이브러리 목록

### 3. apk_dynamic_analyzer.py
동적 분석 도구.

```bash
# Frida 환경 설정
python3 apk_dynamic_analyzer.py org.telegram.messenger.web --setup

# Hook 스크립트 생성
python3 apk_dynamic_analyzer.py org.telegram.messenger.web --generate ssl_pinning_bypass

# 동적 분석 실행
python3 apk_dynamic_analyzer.py org.telegram.messenger.web --run ./frida_ssl_pinning_bypass.js

# APK 설치 + 앱 실행 + 메모리 덤프
python3 apk_dynamic_analyzer.py org.telegram.messenger.web --install app.apk --launch --dump
```

## 요구사항

- Python 3.8+
- apktool
- adb (동적 분석 시)
- frida-tools (동적 분석 시)

## 설치

```bash
pip install frida-tools
# apktool 설치: https://apktool.org/
```

## Telegram Star Overlay APK

모딩된 텔레그램 APK (플로팅 별 버튼 포함):
https://github.com/mangogold912-droid/telegram-apk-mod/releases/tag/v1.0-star-overlay

---
by Mango Hacker
