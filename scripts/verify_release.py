"""Validate the offline app's APK splits, bundle, native libraries and manifest."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import ZipFile, ZIP_STORED

ROOT = Path(__file__).resolve().parents[1]
ABI = ('arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86')
PACKAGE = 'app.wholan.android'
VERSION = '0.1.0'
TOOLS = Path(os.environ['ANDROID_HOME']) / 'build-tools/36.0.0'
HOST = {'win32': 'windows', 'linux': 'linux', 'darwin': 'darwin'}[sys.platform]
EXE = '.exe' if HOST == 'windows' else ''
OBJDUMP = Path(os.environ['ANDROID_HOME']) / 'ndk/29.0.14206865/toolchains/llvm/prebuilt' / (HOST + '-x86_64') / ('bin/llvm-objdump' + EXE)
PERMISSIONS = {'android.permission.ACCESS_NETWORK_STATE', PACKAGE + '.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION'}
REGISTRY = '472bb81c9a180587b9d91320b35ce79eca8e2be4bb0afcda0f61f269dbb5b291'


def require(ok, label):
    if not ok:
        raise ValueError(label)


def run(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, encoding='utf-8', errors='replace', check=True)
    return result.stdout


def check_content(path, abis):
    bundle = path.suffix == '.aab'
    prefix = 'base/' if bundle else ''
    with ZipFile(path) as z, tempfile.TemporaryDirectory() as tmp:
        require(z.testzip() is None, path)
        require(hashlib.sha256(z.read(prefix + 'assets/oui.db')).hexdigest() == REGISTRY, 'registry')
        require(any(f.endswith('/baseline.prof') and z.getinfo(f).file_size for f in z.namelist()), 'profile')
        names = [f for f in z.namelist() if f.endswith('.so')]
        expected = {f'{prefix}lib/{abi}/{lib}.so' for abi in abis for lib in
                    ['libwholan_core', 'libjnidispatch', 'libandroidx.graphics.path']}
        require(set(names) == expected and len(names) == len(expected), f'Wrong library set in {path}')
        for name in names:
            if not bundle:
                require(z.getinfo(name).compress_type == ZIP_STORED, name)
            library = Path(tmp) / 'test.so'
            library.write_bytes(z.read(name))
            loads = [line for line in run(OBJDUMP, '-p', library).splitlines() if line.strip().startswith('LOAD ')]
            require(loads and all(int(line.split('align 2**')[1]) >= 14 for line in loads), f'{name}: {loads}')
        print(f'{path.name}  {path.stat().st_size:,} bytes, {len(names)} aligned native libraries')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--signed', type=Path, help='Directory of locally signed releases')
    parser.add_argument('--bundletool', type=Path, required=True)
    args = parser.parse_args()
    require(hashlib.sha256(args.bundletool.read_bytes()).hexdigest() ==
            'a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29', 'Unexpected bundletool JAR')
    outputs = ROOT / 'offline/android/app/build/outputs'
    bundle = args.signed / f'WhoLan-{VERSION}.aab' if args.signed else outputs / 'bundle/release/app-release.aab'
    tools = ['java', '-jar', args.bundletool]
    run(*tools, 'validate', '--bundle=' + str(bundle))
    config = run(*tools, 'dump', 'config', '--bundle=' + str(bundle))
    require('PAGE_ALIGNMENT_16K' in config, 'Bundle alignment')
    manifest = run(*tools, 'dump', 'manifest', '--bundle=' + str(bundle))
    for field in [f'package="{PACKAGE}"', 'android:allowBackup="false"', 'android:usesCleartextTraffic="false"',
                  'android:targetSdkVersion="36"', 'android:minSdkVersion="26"', f'android:versionName="{VERSION}"']:
        require(field in manifest, field)
    require(set(re.findall(r'<uses-permission[^>]*android:name="([^"]+)"', manifest)) == PERMISSIONS, 'Bundle permissions')
    check_content(bundle, ABI)
    if args.signed:
        verified = run('jarsigner', '-J-Duser.language=en', '-verify', bundle)
        require('jar verified.' in verified and 'unsigned entries' not in verified, 'Unsigned bundle content')
        certificate = run('keytool', '-J-Duser.language=en', '-printcert', '-jarfile', bundle)
        fingerprint = re.search(r'SHA256:\s*([0-9A-F:]{95})', certificate).group(1).replace(':', '').lower()
    for abi in ABI:
        apk = (args.signed / f'WhoLan-{VERSION}-{abi}.apk' if args.signed else
               outputs / 'apk/release' / f'app-{abi}-release-unsigned.apk')
        require(apk.stat().st_size < 5_000_000, f'{apk} exceeds 5 MB')
        run(TOOLS / ('zipalign' + EXE), '-c', '-P', '16', '4', apk)
        info = run(TOOLS / ('aapt2' + EXE), 'dump', 'badging', apk)
        require(f"name='{PACKAGE}' versionCode='1' versionName='{VERSION}'" in info, 'Version or package')
        require("targetSdkVersion:'36'" in info and "minSdkVersion:'26'" in info, 'SDK version')
        require(set(re.findall(r"uses-permission[^:]*: name='([^']+)'", info)) == PERMISSIONS, 'APK permissions')
        require('application-debuggable' not in info, 'Debug APK')
        check_content(apk, [abi])
        if args.signed:
            signature = run('java', '-jar', TOOLS / 'lib/apksigner.jar', 'verify', '--print-certs', apk)
            require('certificate SHA-256 digest: ' + fingerprint in signature, 'Inconsistent signer')
    if args.signed:
        print('Verified APK and AAB signer SHA-256', fingerprint)


if __name__ == '__main__':
    main()
