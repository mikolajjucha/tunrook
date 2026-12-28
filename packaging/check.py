"""Offline smoke tests. No privileges, tunnel or user configuration."""
from pathlib import Path
import subprocess as sp
import sys
import plistlib
import tempfile

root = Path(sys.argv[1]).resolve()/'Contents'
info = plistlib.loads((root/'Info.plist').read_bytes())
if info['CFBundleShortVersionString'] in ('0.4.0', '0.5.0', '0.6.0', '0.7.0'):
    types = info['CFBundleDocumentTypes']
    expected = {'conf', 'ovpn'}
    if info['CFBundleShortVersionString'] in ('0.6.0', '0.7.0'):
        expected.add('tunrook')
    if {ext for entry in types for ext in entry['CFBundleTypeExtensions']} != expected:
        raise RuntimeError('Missing VPN profile file associations')
    if any(entry['LSHandlerRank'] != 'Alternate' for entry in types):
        raise RuntimeError('Tunrook must not claim unrelated configuration files')
mac = root/'MacOS'
lib = root/'Frameworks'
sp.run(['codesign','--verify','--deep','--strict',root.parent],check=True)
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    (work/'plugins').symlink_to(lib)
    conf = work/'strongswan.conf'
    conf.touch()
    env = dict(PATH='/usr/bin:/bin:/usr/sbin:/sbin', STRONGSWAN_CONF=str(conf),
               OPENSSL_CONF='/dev/null',OPENSSL_MODULES=str(lib), DYLD_PRINT_LIBRARIES='1')
    if (mac/'TunrookBroker').exists():
        sp.run([mac/'Tunrook','--check-runtime'],env={'PATH':env['PATH']},check=True,timeout=10)
        sp.run(['plutil','-lint',root/'Library/LaunchDaemons/io.github.mikolajjucha.tunrook.broker.plist'],check=True)
    for exe in ('openvpn','openconnect','wg','wireguard-go','bash','swanctl'):
        proc = sp.run([mac/exe,'--version'],cwd=tmp,env=env,capture_output=True,text=True,timeout=10)
        trace = proc.stderr
        if proc.returncode or any(prefix in trace for prefix in ('/opt/homebrew/', '/usr/local/')):
            raise RuntimeError(f'{exe} failed or loaded non-bundled code: {trace[-800:]}')
        if exe=='swanctl' and not all(s in trace for s in ('libstrongswan-openssl.so','legacy.dylib')):
            raise RuntimeError('strongSwan did not load the bundled OpenSSL plugins')
        print(exe, 'OK')
    for name in ('wg-quick','vpnc-script'):
        sp.run([mac/'bash','-n',root/'Resources'/name],env={'PATH':env['PATH']},check=True)
