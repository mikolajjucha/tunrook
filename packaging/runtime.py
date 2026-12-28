"""Copy only runtime components, relocate their Mach-O dependency graphs and sign inside-out."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys

app = Path(sys.argv[1]).resolve()
mac = app / 'Contents/MacOS'
lib = app / 'Contents/Frameworks'
res = app / 'Contents/Resources'
lib.mkdir()
brew = Path(sp.check_output(['brew', '--prefix'], text=True).strip())
opt = brew / 'opt'
sources = {}
notices = res / 'ThirdParty'
notices.mkdir()
packages = set()


def copy(src, dest):
    src = src.resolve(strict=True)
    if dest in sources:
        if sources[dest] != src:
            raise RuntimeError(f'Conflicting libraries for {dest.name}')
        return
    sources[dest] = src
    if 'Cellar' in src.parts:
        packages.add(Path(*src.parts[:src.parts.index('Cellar') + 3]))
    shutil.copyfile(src, dest)
    dest.chmod(0o755)


for pkg, path in [
    ('openvpn','sbin/openvpn'), ('openconnect','bin/openconnect'),
    ('wireguard-tools','bin/wg'), ('wireguard-go','bin/wireguard-go'),
    ('bash','bin/bash'), ('strongswan','bin/swanctl'), ('strongswan','libexec/ipsec/charon')
]:
    copy(opt / pkg / path, mac / Path(path).name)
crypto = next(Path(d).resolve() for d in sp.check_output(['otool','-L',opt/'strongswan/lib/ipsec/plugins/libstrongswan-openssl.so'],text=True).split() if '/libcrypto.' in d)
copy(crypto.parent/'ossl-modules/legacy.dylib',lib/'legacy.dylib')
for plugin in (opt / 'strongswan/lib/ipsec/plugins').glob('*.so'):
    copy(plugin, lib / plugin.name)
script = opt / 'openconnect/.bottle/etc/vpnc/vpnc-script'
if hashlib.sha256(script.read_bytes()).hexdigest() != 'dee08feb571dc788018b5d599e4a79177e6acc144d196a776a521ff5496fddb8':
    raise RuntimeError('Review the updated vpnc-script before bundling')
shutil.copyfile(script,res/'vpnc-script')
(res/'vpnc-script').chmod(0o755)

def deps(path):
    lines = sp.check_output(['otool','-L',path],text=True).splitlines()[1:]
    return [l.strip().split(' (compatibility')[0] for l in lines if l.startswith('\t')]

def system(dep):
    return dep.startswith(('/usr/lib/', '/System/Library/'))

queue = list(mac.iterdir()) + list(lib.iterdir())
for path in queue:
    changes = []
    if path.name.startswith('libstrongswan.') and path.suffix=='.dylib':
        # The Homebrew build calls dlopen on a compiled-in directory. Both
        # IPsec processes run in a private directory with a plugins link.
        old = os.fsencode((opt/'strongswan/lib/ipsec/plugins').resolve()) + b'\0'
        data = path.read_bytes()
        if data.count(old) != 1:
            raise RuntimeError('Unexpected strongSwan plugin loader layout')
        path.write_bytes(data.replace(old,b'./plugins'.ljust(len(old),b'\0')))
    if path.suffix == '.dylib':
        changes += ['-id','@loader_path/'+path.name]
    for dep in deps(path):
        if system(dep):
            continue
        if not dep.startswith(str(brew)+'/'):
            raise RuntimeError(f'Unexpected dependency: {path.name} -> {dep}')
        src = Path(dep)
        if src.resolve()==sources.get(path):
            continue
        dest = lib / src.name
        if dest not in sources:
            queue.append(dest)
        copy(src,dest)
        changes += ['-change',dep,'@loader_path/'+os.path.relpath(dest,path.parent)]
    if changes:
        sp.run(['install_name_tool',*changes,path],check=True)
    for dep in deps(path):
        if not system(dep) and not (dep.startswith('@loader_path/') and
            (path.parent/dep[len('@loader_path/'):]).resolve() in sources):
            raise RuntimeError(f'Unresolved dependency: {path} -> {dep}')
    sp.run(['codesign','--force','--sign','-',path],check=True)
shutil.copyfile(opt/'wireguard-tools/bin/wg-quick',res/'wg-quick')
(res/'wg-quick').chmod(0o755)
for package in sorted(packages):
    dst = notices / (package.parent.name+'-'+package.name)
    dst.mkdir()
    for file in package.iterdir():
        if file.is_file() and file.name.upper().startswith(('LICENSE','COPYING','NOTICE','COPYRIGHT')):
            shutil.copyfile(file,dst/file.name)
    for recipe in (package/'.brew').glob('*.rb'):
        (dst/'formula.txt').write_text(recipe.read_text())
print(f'Checked {len(queue)} Mach-O files from {len(packages)} dependencies')
