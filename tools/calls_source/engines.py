"""Unpack the two exact SDKs and cross-check every Go artifact before packaging."""
import shutil
import subprocess as sp

from inputs import ROOT, require, sha


def patch(tree, name, *, root=ROOT):
    # Preserve the upstream archives. Only the files edited by the historical
    # Windows builders were converted to LF, which also affects Go build IDs.
    for row in (root / 'patches/normalize.txt').read_text('ascii').splitlines():
        target, relative = row.split()
        if target == name:
            path = tree / relative
            require(path.resolve().is_relative_to(tree) and path.is_file(), "Invalid patch input")
            path.write_bytes(path.read_bytes().replace(b'\r\n', b'\n'))
    patches = ('xray', 'xray-vless') if name == 'xray' else (name,)
    for item in patches:
        sp.run(['patch', '--batch', '--forward', '--binary', '--fuzz=0', '-s', '-p1',
                '-i', root / 'patches' / (item + '.patch')], cwd=tree, check=True)


def check_binary(path, pins):
    digest = sha(path)
    name = path.relative_to(path.parents[1]).as_posix() if path.parent.name == 'udp21' else path.name
    require(digest == pins[name], f"Unexpected SHA256 for {name}: {digest} != {pins[name]}")
    print('OK', name, digest, flush=True)


def build(deps, work, dest, pins):
    compilers = {}
    for sdk in deps:
        if sdk.name.endswith('.tar.gz'):
            version = sdk.name.split('.linux-')[0]
            target = work / version
            target.mkdir()
            sp.run(['tar', '--no-same-owner', '-xzf', sdk, '-C', target], check=True)
            compilers[version] = target / 'go/bin/go'

    # Resolve exclusively from the source bundle, with go.sum checks and no prior cache.
    env = dict(PATH='/usr/bin:/bin', HOME=str(work), TMPDIR=str(work), LANG='C', TZ='UTC',
               GOARCH='amd64', GOAMD64='v1', GOOS='linux', CGO_ENABLED='0', GOENV='off',
               GOTOOLCHAIN='local', GOWORK='off', GOPROXY=(ROOT / 'modules').as_uri(),
               GOSUMDB='off', GOFLAGS='', GOTELEMETRY='off', GOMODCACHE=str(work / 'mod'),
               GOCACHE=str(work / 'gocache'), GOPATH=str(work / 'gopath'))
    for name in ('wg', 'wg-vpn', 'awg', 'xray'):
        tool = compilers['go1.27.3' if name == 'xray' else 'go1.26.5']
        tree = work / name
        shutil.copytree(ROOT / 'upstream' / ('wg' if name == 'wg-vpn' else name), tree)
        patch(tree, name)
        out = dest / ('amneziawg-go' if name == 'awg' else name)
        pkg = './main' if name == 'xray' else '.' if name == 'awg' else 'server.go'
        sp.run([tool, 'build', '-p', '6', '-mod=readonly', '-trimpath', '-buildvcs=false',
                '-ldflags=-s -w', '-o', out, pkg], check=True, env=env, cwd=tree)
        check_binary(out, pins)
