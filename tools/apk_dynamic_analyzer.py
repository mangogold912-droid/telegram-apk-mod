#!/usr/bin/env python3
"""
APK Dynamic Analysis Launcher
- Frida server setup
- ADB connection
- Runtime hooking templates
- Memory dump automation
"""

import subprocess
import sys
import time
import json
from pathlib import Path
from dataclasses import dataclass
from typing import Optional, List


@dataclass
class DynamicConfig:
    package_name: str
    frida_server_path: str = '/data/local/tmp/frida-server'
    frida_port: int = 27042
    timeout: int = 30


class ApkDynamicAnalyzer:
    FRIDA_HOOK_TEMPLATES = {
        'ssl_pinning_bypass': '''
Java.perform(function() {
    var array_list = Java.use("java.util.ArrayList");
    var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TrustManagerImpl.checkTrustedRecursive.implementation = function() {
        return array_list.$new();
    };
    console.log("[+] SSL Pinning bypassed");
});
''',
        'crypto_hook': '''
Interceptor.attach(Module.findExportByName("libcrypto.so", "EVP_CipherInit_ex"), {
    onEnter: function(args) {
        console.log("[+] EVP_CipherInit_ex called");
    }
});
''',
        'file_access': '''
Java.perform(function() {
    var File = Java.use("java.io.File");
    File.$init.overload('java.lang.String').implementation = function(path) {
        console.log("[File] " + path);
        return this.$init(path);
    };
});
''',
        'network_monitor': '''
Java.perform(function() {
    var URL = Java.use("java.net.URL");
    URL.openConnection.implementation = function() {
        console.log("[Network] " + this.toString());
        return this.openConnection();
    };
});
''',
    }

    def __init__(self, config: DynamicConfig):
        self.config = config
        self.device_connected = False

    def check_adb(self) -> bool:
        try:
            result = subprocess.run(['adb', 'devices'], capture_output=True, text=True, timeout=10)
            lines = [l for l in result.stdout.strip().split('\n') if l and not l.startswith('List')]
            if lines:
                self.device_connected = True
                print(f"[+] ADB device found: {lines[0]}")
                return True
            else:
                print("[-] No ADB device connected")
                return False
        except Exception as e:
            print(f"[-] ADB error: {e}")
            return False

    def setup_frida(self) -> bool:
        if not self.device_connected:
            print("[-] Connect device first")
            return False
        
        print("[*] Setting up Frida server...")
        try:
            # Check if frida-server exists
            result = subprocess.run(
                ['adb', 'shell', f'ls {self.config.frida_server_path}'],
                capture_output=True, text=True
            )
            if 'No such file' in result.stderr:
                print(f"[-] frida-server not found at {self.config.frida_server_path}")
                print("[*] Download from: https://github.com/frida/frida/releases")
                return False
            
            # Start frida-server
            subprocess.run(
                ['adb', 'shell', f'{self.config.frida_server_path} &'],
                capture_output=True
            )
            time.sleep(2)
            
            # Port forward
            subprocess.run(
                ['adb', 'forward', f'tcp:{self.config.frida_port}', f'tcp:{self.config.frida_port}'],
                capture_output=True
            )
            print("[+] Frida server ready")
            return True
            
        except Exception as e:
            print(f"[-] Frida setup failed: {e}")
            return False

    def generate_hook_script(self, hook_type: str, output_path: str):
        if hook_type not in self.FRIDA_HOOK_TEMPLATES:
            print(f"[-] Unknown hook type: {hook_type}")
            print(f"[*] Available: {list(self.FRIDA_HOOK_TEMPLATES.keys())}")
            return
        
        script = self.FRIDA_HOOK_TEMPLATES[hook_type]
        with open(output_path, 'w') as f:
            f.write(script)
        print(f"[+] Hook script saved: {output_path}")

    def run_frida(self, script_path: str):
        if not self.device_connected:
            print("[-] Connect device first")
            return
        
        print(f"[*] Attaching Frida to {self.config.package_name}...")
        cmd = [
            'frida', '-U', '-f', self.config.package_name,
            '-l', script_path, '--no-pause'
        ]
        try:
            subprocess.run(cmd)
        except KeyboardInterrupt:
            print("\n[*] Frida session ended")

    def dump_memory(self, pid: int, output_dir: str = './dumps'):
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        dump_path = f"{output_dir}/mem_{pid}.dump"
        
        print(f"[*] Dumping memory of PID {pid}...")
        try:
            subprocess.run(
                ['adb', 'shell', f'cat /proc/{pid}/maps | grep rw-p | awk "{{print \\$1}}" | sed "s/-/ /" | while read start end; do dd if=/proc/{pid}/mem of={dump_path} bs=1 skip=$((0x$start)) count=$((0x$end - 0x$start)) 2>/dev/null; done'],
                capture_output=True, shell=False
            )
            print(f"[+] Memory dump saved: {dump_path}")
        except Exception as e:
            print(f"[-] Memory dump failed: {e}")

    def install_apk(self, apk_path: str):
        print(f"[*] Installing {apk_path}...")
        try:
            result = subprocess.run(
                ['adb', 'install', '-r', apk_path],
                capture_output=True, text=True, timeout=60
            )
            if 'Success' in result.stdout:
                print("[+] APK installed")
                return True
            else:
                print(f"[-] Install failed: {result.stderr}")
                return False
        except Exception as e:
            print(f"[-] Install error: {e}")
            return False

    def launch_app(self) -> Optional[int]:
        print(f"[*] Launching {self.config.package_name}...")
        try:
            subprocess.run(
                ['adb', 'shell', f'monkey -p {self.config.package_name} -c android.intent.category.LAUNCHER 1'],
                capture_output=True, timeout=10
            )
            time.sleep(3)
            
            # Get PID
            result = subprocess.run(
                ['adb', 'shell', f'pidof {self.config.package_name}'],
                capture_output=True, text=True
            )
            pid = result.stdout.strip()
            if pid:
                print(f"[+] App running, PID: {pid}")
                return int(pid)
            else:
                print("[-] App not running")
                return None
        except Exception as e:
            print(f"[-] Launch error: {e}")
            return None


def main():
    import argparse
    parser = argparse.ArgumentParser(description='APK Dynamic Analysis Tool')
    parser.add_argument('package', help='Target package name')
    parser.add_argument('--setup', action='store_true', help='Setup Frida environment')
    parser.add_argument('--generate', choices=['ssl_pinning_bypass', 'crypto_hook', 'file_access', 'network_monitor'],
                        help='Generate Frida hook script')
    parser.add_argument('--run', metavar='SCRIPT', help='Run Frida with script')
    parser.add_argument('--install', metavar='APK', help='Install APK')
    parser.add_argument('--launch', action='store_true', help='Launch app')
    parser.add_argument('--dump', action='store_true', help='Dump memory')
    
    args = parser.parse_args()
    
    config = DynamicConfig(package_name=args.package)
    analyzer = ApkDynamicAnalyzer(config)
    
    if not analyzer.check_adb():
        sys.exit(1)
    
    if args.setup:
        analyzer.setup_frida()
    
    if args.generate:
        script_path = f"./frida_{args.generate}.js"
        analyzer.generate_hook_script(args.generate, script_path)
    
    if args.install:
        analyzer.install_apk(args.install)
    
    if args.launch:
        pid = analyzer.launch_app()
        if args.dump and pid:
            analyzer.dump_memory(pid)
    
    if args.run:
        analyzer.run_frida(args.run)


if __name__ == '__main__':
    main()
