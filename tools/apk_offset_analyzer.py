#!/usr/bin/env python3
"""
APK Offset Analyzer
- DEX, Manifest, Resources, Native Libraries 파일 오프셋 분석
- APK 내부 구조를 JSON/CSV로 출력
"""

import sys
import struct
import zipfile
import json
import csv
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import List, Optional


@dataclass
class ApkEntry:
    name: str
    offset: int
    size: int
    compress_size: int
    compress_type: str
    crc: int
    is_dex: bool = False
    is_manifest: bool = False
    is_lib: bool = False
    is_asset: bool = False
    is_resource: bool = False


@dataclass
class DexHeader:
    magic: str
    checksum: int
    sha1: str
    file_size: int
    header_size: int
    endian_tag: str
    link_size: int
    link_off: int
    map_off: int
    string_ids_size: int
    string_ids_off: int
    type_ids_size: int
    type_ids_off: int
    proto_ids_size: int
    proto_ids_off: int
    field_ids_size: int
    field_ids_off: int
    method_ids_size: int
    method_ids_off: int
    class_defs_size: int
    class_defs_off: int
    data_size: int
    data_off: int


@dataclass
class NativeLibInfo:
    name: str
    offset: int
    size: int
    arch: str
    has_symbols: bool
    stripped: bool


class ApkAnalyzer:
    def __init__(self, apk_path: str):
        self.apk_path = Path(apk_path)
        self.entries: List[ApkEntry] = []
        self.dex_headers: List[DexHeader] = []
        self.native_libs: List[NativeLibInfo] = []
        self.manifest_offset: Optional[int] = None
        self.manifest_size: Optional[int] = None

    def analyze(self):
        with zipfile.ZipFile(self.apk_path, 'r') as zf:
            for info in zf.infolist():
                entry = ApkEntry(
                    name=info.filename,
                    offset=info.header_offset,
                    size=info.file_size,
                    compress_size=info.compress_size,
                    compress_type=self._compress_type(info.compress_type),
                    crc=info.CRC,
                    is_dex=info.filename.endswith('.dex'),
                    is_manifest=info.filename == 'AndroidManifest.xml',
                    is_lib=info.filename.startswith('lib/'),
                    is_asset=info.filename.startswith('assets/'),
                    is_resource=info.filename.startswith('res/')
                )
                self.entries.append(entry)

                if entry.is_manifest:
                    self.manifest_offset = entry.offset
                    self.manifest_size = entry.size

                if entry.is_dex:
                    self._parse_dex_header(zf, info)

                if entry.is_lib and entry.name.endswith('.so'):
                    self._parse_native_lib(zf, info)

    def _compress_type(self, t: int) -> str:
        types = {0: 'stored', 8: 'deflated', 12: 'bzip2', 14: 'lzma'}
        return types.get(t, f'unknown({t})')

    def _parse_dex_header(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo):
        data = zf.read(info.filename)
        if len(data) < 112:
            return
        magic = data[:8].decode('ascii', errors='replace')
        checksum = struct.unpack('<I', data[8:12])[0]
        sha1 = data[12:32].hex()
        file_size = struct.unpack('<I', data[32:36])[0]
        header_size = struct.unpack('<I', data[36:40])[0]
        endian = struct.unpack('<I', data[40:44])[0]
        endian_tag = 'little' if endian == 0x12345678 else 'big'
        link_size, link_off = struct.unpack('<II', data[44:52])
        map_off = struct.unpack('<I', data[52:56])[0]
        string_ids_size, string_ids_off = struct.unpack('<II', data[56:64])
        type_ids_size, type_ids_off = struct.unpack('<II', data[64:72])
        proto_ids_size, proto_ids_off = struct.unpack('<II', data[72:80])
        field_ids_size, field_ids_off = struct.unpack('<II', data[80:88])
        method_ids_size, method_ids_off = struct.unpack('<II', data[88:96])
        class_defs_size, class_defs_off = struct.unpack('<II', data[96:104])
        data_size, data_off = struct.unpack('<II', data[104:112])

        dex_header = DexHeader(
            magic=magic, checksum=checksum, sha1=sha1, file_size=file_size,
            header_size=header_size, endian_tag=endian_tag,
            link_size=link_size, link_off=link_off, map_off=map_off,
            string_ids_size=string_ids_size, string_ids_off=string_ids_off,
            type_ids_size=type_ids_size, type_ids_off=type_ids_off,
            proto_ids_size=proto_ids_size, proto_ids_off=proto_ids_off,
            field_ids_size=field_ids_size, field_ids_off=field_ids_off,
            method_ids_size=method_ids_size, method_ids_off=method_ids_off,
            class_defs_size=class_defs_size, class_defs_off=class_defs_off,
            data_size=data_size, data_off=data_off
        )
        self.dex_headers.append(dex_header)

    def _parse_native_lib(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo):
        data = zf.read(info.filename)
        arch = 'unknown'
        if 'arm64-v8a' in info.filename:
            arch = 'arm64'
        elif 'armeabi' in info.filename:
            arch = 'arm'
        elif 'x86_64' in info.filename:
            arch = 'x86_64'
        elif 'x86' in info.filename:
            arch = 'x86'

        has_symbols = b'.symtab' in data or b'.dynsym' in data
        stripped = b'.symtab' not in data

        lib_info = NativeLibInfo(
            name=info.filename,
            offset=info.header_offset,
            size=info.file_size,
            arch=arch,
            has_symbols=has_symbols,
            stripped=stripped
        )
        self.native_libs.append(lib_info)

    def to_json(self) -> str:
        result = {
            'apk_path': str(self.apk_path),
            'total_entries': len(self.entries),
            'total_size': self.apk_path.stat().st_size,
            'entries': [asdict(e) for e in self.entries],
            'dex_headers': [asdict(d) for d in self.dex_headers],
            'native_libs': [asdict(n) for n in self.native_libs],
            'manifest': {
                'offset': self.manifest_offset,
                'size': self.manifest_size
            }
        }
        return json.dumps(result, indent=2, ensure_ascii=False)

    def to_csv(self, csv_path: str):
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Name', 'Offset', 'Size', 'Compressed', 'Type', 'CRC', 'Category'])
            for e in self.entries:
                cat = 'other'
                if e.is_dex:
                    cat = 'dex'
                elif e.is_manifest:
                    cat = 'manifest'
                elif e.is_lib:
                    cat = 'native_lib'
                elif e.is_asset:
                    cat = 'asset'
                elif e.is_resource:
                    cat = 'resource'
                writer.writerow([e.name, e.offset, e.size, e.compress_size, e.compress_type, hex(e.crc), cat])

    def print_summary(self):
        print(f"\n{'='*60}")
        print(f"APK Offset Analysis: {self.apk_path.name}")
        print(f"{'='*60}")
        print(f"Total file size: {self.apk_path.stat().st_size:,} bytes")
        print(f"Total entries: {len(self.entries)}")
        print(f"DEX files: {sum(1 for e in self.entries if e.is_dex)}")
        print(f"Native libs: {sum(1 for e in self.entries if e.is_lib)}")
        print(f"Resources: {sum(1 for e in self.entries if e.is_resource)}")
        print(f"Assets: {sum(1 for e in self.entries if e.is_asset)}")
        print(f"\nAndroidManifest.xml: offset={self.manifest_offset}, size={self.manifest_size}")
        print(f"\n{'-'*60}")
        print("DEX Headers:")
        for i, d in enumerate(self.dex_headers):
            print(f"  [{i}] {d.magic.strip()} | classes={d.class_defs_size} | methods={d.method_ids_size} | strings={d.string_ids_size}")
        print(f"\n{'-'*60}")
        print("Native Libraries:")
        for lib in self.native_libs:
            print(f"  [{lib.arch}] {lib.name} | offset={lib.offset} | size={lib.size:,} | stripped={lib.stripped}")
        print(f"{'='*60}\n")


def main():
    if len(sys.argv) < 2:
        print("Usage: python apk_offset_analyzer.py <apk_path> [output.json] [output.csv]")
        sys.exit(1)

    apk_path = sys.argv[1]
    analyzer = ApkAnalyzer(apk_path)
    analyzer.analyze()
    analyzer.print_summary()

    if len(sys.argv) > 2:
        json_path = sys.argv[2]
        with open(json_path, 'w', encoding='utf-8') as f:
            f.write(analyzer.to_json())
        print(f"JSON saved: {json_path}")

    if len(sys.argv) > 3:
        csv_path = sys.argv[3]
        analyzer.to_csv(csv_path)
        print(f"CSV saved: {csv_path}")


if __name__ == '__main__':
    main()
