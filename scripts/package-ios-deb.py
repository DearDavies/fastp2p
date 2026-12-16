#!/usr/bin/env python3
"""Build an authentic Rootless iOS .deb (Architecture: iphoneos-arm64) in pure Python."""
import argparse
import io
import os
from pathlib import Path
import tarfile
import time


def ar_entry(name: str, payload: bytes, mtime: int) -> bytes:
    header = (
        f'{name:<16}'
        f'{mtime:<12d}'
        f'{"0":<6}'
        f'{"0":<6}'
        f'{"100644":<8}'
        f'{len(payload):<10d}'
        '`\n'
    ).encode('ascii')
    if len(header) != 60:
        raise RuntimeError(f'Invalid ar header size for {name}: {len(header)}')
    pad = b'\n' if (len(payload) % 2) else b''
    return header + payload + pad


def make_tar_gz(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', format=tarfile.GNU_FORMAT) as tar:
        for arcname, mode, mtime, content_or_path in entries:
            if isinstance(content_or_path, bytes):
                info = tarfile.TarInfo(name=arcname)
                info.size = len(content_or_path)
                info.mode = mode
                info.uid = 0
                info.gid = 0
                info.uname = 'root'
                info.gname = 'wheel'
                info.mtime = mtime
                tar.addfile(info, io.BytesIO(content_or_path))
            elif content_or_path is None:
                info = tarfile.TarInfo(name=arcname)
                info.type = tarfile.DIRTYPE
                info.mode = mode
                info.uid = 0
                info.gid = 0
                info.uname = 'root'
                info.gname = 'wheel'
                info.mtime = mtime
                tar.addfile(info)
            else:
                path = Path(content_or_path)
                st = path.lstat()
                info = tarfile.TarInfo(name=arcname)
                info.uid = 0
                info.gid = 0
                info.uname = 'root'
                info.gname = 'wheel'
                info.mtime = mtime
                if path.is_symlink():
                    info.type = tarfile.SYMTYPE
                    info.linkname = os.readlink(path)
                    info.mode = 0o777
                    tar.addfile(info)
                elif path.is_dir():
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    tar.addfile(info)
                else:
                    info.size = st.st_size
                    info.mode = mode
                    with path.open('rb') as stream:
                        tar.addfile(info, stream)
    return buf.getvalue()


def add_tree(entries, root: Path, prefix: str, mtime: int, exec_names=None):
    exec_names = set(exec_names or ())
    entries.append((prefix, 0o755, mtime, None))
    for item in sorted(root.rglob('*')):
        rel = item.relative_to(root).as_posix()
        arcname = f'{prefix}/{rel}'
        if item.is_dir() and not item.is_symlink():
            entries.append((arcname, 0o755, mtime, None))
        elif item.is_symlink():
            entries.append((arcname, 0o777, mtime, item))
        else:
            st = item.stat()
            non_exec_ext = {'.plist', '.json', '.txt', '.md', '.png', '.nib', '.car', '.strings', '.mobileprovision', '.entitlements'}
            is_exec = (item.name in exec_names) or (item.suffix.lower() not in non_exec_ext and bool(st.st_mode & 0o111))
            entries.append((arcname, 0o755 if is_exec else 0o644, mtime, item))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True)
    parser.add_argument('--daemon', type=Path, required=True)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--plist', type=Path, required=True)
    parser.add_argument('--license', type=Path, required=True)
    parser.add_argument('--agpl', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()

    for label, path in (
        ('daemon', args.daemon),
        ('app', args.app),
        ('plist', args.plist),
        ('license', args.license),
        ('agpl', args.agpl),
    ):
        if not path.exists():
            raise SystemExit(f'Missing {label} input: {path}')

    mtime = int(time.time())
    data_entries = [
        ('./var', 0o755, mtime, None),
        ('./var/jb', 0o755, mtime, None),
        ('./var/jb/usr', 0o755, mtime, None),
        ('./var/jb/usr/bin', 0o755, mtime, None),
        ('./var/jb/usr/bin/fastp2p-daemon', 0o755, mtime, args.daemon),
        ('./var/jb/usr/share', 0o755, mtime, None),
        ('./var/jb/usr/share/doc', 0o755, mtime, None),
        ('./var/jb/usr/share/doc/fastp2p', 0o755, mtime, None),
        ('./var/jb/usr/share/doc/fastp2p/LICENSE', 0o644, mtime, args.license),
        ('./var/jb/usr/share/doc/fastp2p/LICENSE-AGPL-3.0', 0o644, mtime, args.agpl),
        ('./var/jb/Library', 0o755, mtime, None),
        ('./var/jb/Library/LaunchDaemons', 0o755, mtime, None),
        ('./var/jb/Library/LaunchDaemons/top.fastp2p.daemon.plist', 0o644, mtime, args.plist),
        ('./var/jb/Applications', 0o755, mtime, None),
    ]
    add_tree(
        data_entries,
        args.app,
        './var/jb/Applications/FastP2P.app',
        mtime,
        exec_names={'FastP2P', 'FastP2PPacketTunnel'},
    )

    installed_bytes = 0
    for _, _, _, src in data_entries:
        if isinstance(src, Path) and src.is_file() and not src.is_symlink():
            installed_bytes += src.stat().st_size
    installed_kb = max(1, (installed_bytes + 1023) // 1024)

    control_txt = (
        'Package: top.fastp2p.ios\n'
        f'Version: {args.version}\n'
        'Architecture: iphoneos-arm64\n'
        'Maintainer: windows0041 <a16673997618@gmail.com>\n'
        'Section: Networking\n'
        'Priority: optional\n'
        'Depends: firmware (>= 15.0)\n'
        f'Installed-Size: {installed_kb}\n'
        'Name: FastP2P\n'
        'Description: FastP2P P2P/SD-WAN client and native utun LaunchDaemon for Rootless iOS\n'
        ' Includes the native arm64 background daemon (/var/jb/usr/bin/fastp2p-daemon)\n'
        ' and the headless fastp2p://install?token=... URL activator supporting both\n'
        ' jailbreak root utun and non-jailbreak NetworkExtension VPN modes.\n'
    ).encode('utf-8')

    postinst = (
        '#!/bin/sh\n'
        'set -e\n'
        'chmod 755 /var/jb/usr/bin/fastp2p-daemon\n'
        'chown root:wheel /var/jb/usr/bin/fastp2p-daemon\n'
        'chmod 644 /var/jb/Library/LaunchDaemons/top.fastp2p.daemon.plist\n'
        'chown root:wheel /var/jb/Library/LaunchDaemons/top.fastp2p.daemon.plist\n'
        'mkdir -p /var/jb/etc/fastp2p /var/jb/var/run /var/jb/var/log\n'
        'if [ -x /var/jb/usr/bin/uicache ]; then\n'
        '  /var/jb/usr/bin/uicache -p /var/jb/Applications/FastP2P.app >/dev/null 2>&1 || true\n'
        'elif command -v uicache >/dev/null 2>&1; then\n'
        '  uicache -p /var/jb/Applications/FastP2P.app >/dev/null 2>&1 || true\n'
        'fi\n'
        'launchctl bootout system/top.fastp2p.daemon >/dev/null 2>&1 || true\n'
        'launchctl bootstrap system /var/jb/Library/LaunchDaemons/top.fastp2p.daemon.plist >/dev/null 2>&1 || '
        'launchctl load -w /var/jb/Library/LaunchDaemons/top.fastp2p.daemon.plist >/dev/null 2>&1 || true\n'
        'exit 0\n'
    ).encode('utf-8')

    prerm = (
        '#!/bin/sh\n'
        'set -e\n'
        'launchctl bootout system/top.fastp2p.daemon >/dev/null 2>&1 || '
        'launchctl unload /var/jb/Library/LaunchDaemons/top.fastp2p.daemon.plist >/dev/null 2>&1 || true\n'
        'exit 0\n'
    ).encode('utf-8')

    postrm = (
        '#!/bin/sh\n'
        'set -e\n'
        'if [ -x /var/jb/usr/bin/uicache ]; then\n'
        '  /var/jb/usr/bin/uicache -u /var/jb/Applications/FastP2P.app >/dev/null 2>&1 || true\n'
        'elif command -v uicache >/dev/null 2>&1; then\n'
        '  uicache -u /var/jb/Applications/FastP2P.app >/dev/null 2>&1 || true\n'
        'fi\n'
        'case "${1:-}" in\n'
        '  remove|purge)\n'
        '    rm -f /var/jb/etc/fastp2p/token /var/jb/etc/fastp2p/config.json /var/jb/etc/fastp2p/managed.json /var/jb/etc/fastp2p/state.json /var/jb/var/run/fastp2p.sock\n'
        '    rmdir /var/jb/etc/fastp2p >/dev/null 2>&1 || true\n'
        '    ;;\n'
        'esac\n'
        'exit 0\n'
    ).encode('utf-8')

    control_tar = make_tar_gz([
        ('./control', 0o644, mtime, control_txt),
        ('./postinst', 0o755, mtime, postinst),
        ('./prerm', 0o755, mtime, prerm),
        ('./postrm', 0o755, mtime, postrm),
    ])
    data_tar = make_tar_gz(data_entries)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    deb_bytes = (
        b'!<arch>\n'
        + ar_entry('debian-binary', b'2.0\n', mtime)
        + ar_entry('control.tar.gz', control_tar, mtime)
        + ar_entry('data.tar.gz', data_tar, mtime)
    )
    args.output.write_bytes(deb_bytes)
    print(f'Built rootless iOS .deb: {args.output} ({len(deb_bytes)} bytes, Installed-Size={installed_kb} KB)')


if __name__ == '__main__':
    main()
