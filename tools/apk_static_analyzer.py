#!/usr/bin/env python3
"""
APK Static Analyzer Pipeline
- apktool decompile
- smali class analysis
- string extraction
- permission mapping
- native lib analysis with r2
"""

import subprocess
import json
import re
import os
from pathlib import Path
from typing import List, Dict, Set
from dataclasses import dataclass, asdict


@dataclass
class StaticAnalysisResult:
    package_name: str
    version_code: int
    version_name: str
    min_sdk: int
    target_sdk: int
    permissions: List[str]
    dangerous_permissions: List[str]
    activities: List[str]
    services: List[str]
    receivers: List[str]
    providers: List[str]
    native_libs: List[str]
    urls_found: Set[str]
    suspicious_strings: List[str]
    api_calls: Dict[str, List[str]]


class ApkStaticAnalyzer:
    DANGEROUS_PERMISSIONS = {
        'android.permission.READ_CONTACTS',
        'android.permission.WRITE_CONTACTS',
        'android.permission.READ_CALENDAR',
        'android.permission.WRITE_CALENDAR',
        'android.permission.READ_SMS',
        'android.permission.SEND_SMS',
        'android.permission.RECEIVE_SMS',
        'android.permission.READ_PHONE_STATE',
        'android.permission.CALL_PHONE',
        'android.permission.ACCESS_FINE_LOCATION',
        'android.permission.ACCESS_COARSE_LOCATION',
        'android.permission.RECORD_AUDIO',
        'android.permission.CAMERA',
        'android.permission.WRITE_EXTERNAL_STORAGE',
        'android.permission.READ_EXTERNAL_STORAGE',
        'android.permission.SYSTEM_ALERT_WINDOW',
        'android.permission.REQUEST_INSTALL_PACKAGES',
    }

    SUSPICIOUS_PATTERNS = [
        r'https?://[\w.-]+/[^\s"\'<>]+',
        r'api[_-]?key\s*[=:]\s*["\'][^"\']+',
        r'password\s*[=:]\s*["\'][^"\']+',
        r'secret\s*[=:]\s*["\'][^"\']+',
        r'token\s*[=:]\s*["\'][^"\']+',
        r'BEGIN\s+(RSA|DSA|EC)\s+PRIVATE\s+KEY',
        r'access_key',
        r'private_key',
        r'aws_access_key_id',
        r'firebase_url',
        r'database_url',
    ]

    def __init__(self, apk_path: str, work_dir: str = './analysis_work'):
        self.apk_path = Path(apk_path)
        self.work_dir = Path(work_dir)
        self.decompiled_dir = self.work_dir / 'decompiled'
        self.result = None

    def run(self) -> StaticAnalysisResult:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._decompile()
        self._analyze_manifest()
        self._analyze_smali()
        self._analyze_native_libs()
        return self.result

    def _decompile(self):
        if not self.decompiled_dir.exists():
            print(f"[*] Decompiling {self.apk_path.name} with apktool...")
            subprocess.run([
                'apktool', 'd', '-f', '-o', str(self.decompiled_dir),
                str(self.apk_path)
            ], check=True, capture_output=True)
        else:
            print(f"[*] Using existing decompiled dir: {self.decompiled_dir}")

    def _analyze_manifest(self):
        manifest_path = self.decompiled_dir / 'AndroidManifest.xml'
        with open(manifest_path, 'r', encoding='utf-8', errors='ignore') as f:
            manifest = f.read()

        package = re.search(r'package="([^"]+)"', manifest)
        version_code = re.search(r'android:versionCode="(\d+)"', manifest)
        version_name = re.search(r'android:versionName="([^"]+)"', manifest)
        min_sdk = re.search(r'android:minSdkVersion="(\d+)"', manifest)
        target_sdk = re.search(r'android:targetSdkVersion="(\d+)"', manifest)

        permissions = re.findall(r'\u003cuses-permission[^/]*android:name="([^"]+)"', manifest)
        activities = re.findall(r'\u003cactivity[^/]*android:name="([^"]+)"', manifest)
        services = re.findall(r'\u003cservice[^/]*android:name="([^"]+)"', manifest)
        receivers = re.findall(r'\u003creceiver[^/]*android:name="([^"]+)"', manifest)
        providers = re.findall(r'\u003cprovider[^/]*android:name="([^"]+)"', manifest)

        dangerous = [p for p in permissions if p in self.DANGEROUS_PERMISSIONS]

        self.result = StaticAnalysisResult(
            package_name=package.group(1) if package else 'unknown',
            version_code=int(version_code.group(1)) if version_code else 0,
            version_name=version_name.group(1) if version_name else 'unknown',
            min_sdk=int(min_sdk.group(1)) if min_sdk else 0,
            target_sdk=int(target_sdk.group(1)) if target_sdk else 0,
            permissions=list(set(permissions)),
            dangerous_permissions=dangerous,
            activities=list(set(activities)),
            services=list(set(services)),
            receivers=list(set(receivers)),
            providers=list(set(providers)),
            native_libs=[],
            urls_found=set(),
            suspicious_strings=[],
            api_calls={}
        )

    def _analyze_smali(self):
        smali_dirs = list(self.decompiled_dir.glob('smali*'))
        all_urls = set()
        suspicious = []
        api_calls: Dict[str, List[str]] = {}

        for smali_dir in smali_dirs:
            for smali_file in smali_dir.rglob('*.smali'):
                try:
                    with open(smali_file, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()

                    # URL extraction
                    urls = re.findall(r'https?://[\w.-]+[/\w.-]*', content)
                    all_urls.update(urls)

                    # Suspicious strings
                    for pattern in self.SUSPICIOUS_PATTERNS:
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        for m in matches:
                            if len(m) > 10 and m not in suspicious:
                                suspicious.append(m)

                    # API calls mapping
                    class_name = smali_file.stem
                    methods = re.findall(r'\.method\s+.*\s+([\w\$]+)\(', content)
                    if methods:
                        api_calls[class_name] = methods[:20]  # limit

                except Exception:
                    continue

        self.result.urls_found = all_urls
        self.result.suspicious_strings = suspicious[:50]  # limit
        self.result.api_calls = dict(list(api_calls.items())[:100])

    def _analyze_native_libs(self):
        lib_dir = self.decompiled_dir / 'lib'
        if not lib_dir.exists():
            return

        libs = []
        for so_file in lib_dir.rglob('*.so'):
            libs.append(str(so_file.relative_to(self.decompiled_dir)))

        self.result.native_libs = libs

    def save_report(self, output_path: str):
        data = asdict(self.result)
        data['urls_found'] = list(data['urls_found'])
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print(f"[+] Report saved: {output_path}")

    def print_summary(self):
        r = self.result
        print(f"\n{'='*70}")
        print(f"  Static Analysis Report: {r.package_name}")
        print(f"{'='*70}")
        print(f"  Version: {r.version_name} (code: {r.version_code})")
        print(f"  SDK: min={r.min_sdk}, target={r.target_sdk}")
        print(f"\n  [Permissions]")
        print(f"    Total: {len(r.permissions)}")
        print(f"    Dangerous: {len(r.dangerous_permissions)}")
        for p in r.dangerous_permissions:
            print(f"      ! {p}")
        print(f"\n  [Components]")
        print(f"    Activities: {len(r.activities)}")
        print(f"    Services: {len(r.services)}")
        print(f"    Receivers: {len(r.receivers)}")
        print(f"    Providers: {len(r.providers)}")
        print(f"\n  [Native Libraries]")
        for lib in r.native_libs:
            print(f"    {lib}")
        print(f"\n  [URLs Found] ({len(r.urls_found)})")
        for url in list(r.urls_found)[:10]:
            print(f"    {url}")
        print(f"\n  [Suspicious Strings] ({len(r.suspicious_strings)})")
        for s in r.suspicious_strings[:10]:
            print(f"    ! {s}")
        print(f"{'='*70}\n")


def main():
    import sys
    if len(sys.argv) < 2:
        print("Usage: python apk_static_analyzer.py <apk_path> [output.json]")
        sys.exit(1)

    apk = sys.argv[1]
    analyzer = ApkStaticAnalyzer(apk)
    analyzer.run()
    analyzer.print_summary()

    if len(sys.argv) > 2:
        analyzer.save_report(sys.argv[2])


if __name__ == '__main__':
    main()
