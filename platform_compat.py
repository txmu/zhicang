"""Cross-platform OS compatibility layer for Linux, Windows, macOS, and BSD (FreeBSD/OpenBSD/NetBSD)."""
import os
import platform
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
from pathlib import Path

SYSTEM = platform.system()  # 'Linux', 'Windows', 'Darwin', 'FreeBSD', 'OpenBSD', 'NetBSD'
IS_WINDOWS = SYSTEM == 'Windows' or os.name == 'nt'
IS_MACOS = SYSTEM == 'Darwin'
IS_BSD = SYSTEM.endswith('BSD') or 'bsd' in SYSTEM.lower()
IS_LINUX = SYSTEM == 'Linux'

_WIN_RESERVED = {
    'CON', 'PRN', 'AUX', 'NUL',
    *{f'COM{i}' for i in range(1, 10)},
    *{f'LPT{i}' for i in range(1, 10)},
}


def set_private_umask():
    if hasattr(os, 'umask') and not IS_WINDOWS:
        try:
            os.umask(0o077)
        except OSError:
            pass


def safe_chmod(path, mode):
    if IS_WINDOWS:
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def default_data_dir():
    """Return platform-appropriate default persistent data directory."""
    env = os.getenv('ZC_DATA')
    if env:
        return Path(env)
    if IS_WINDOWS:
        base = os.getenv('LOCALAPPDATA') or os.getenv('APPDATA')
        return (Path(base) / 'Zhicang' / 'data') if base else (Path.home() / 'AppData' / 'Local' / 'Zhicang' / 'data')
    if IS_MACOS:
        return Path.home() / 'Library' / 'Application Support' / 'Zhicang' / 'data'
    if IS_BSD:
        xdg = os.getenv('XDG_DATA_HOME')
        return (Path(xdg) / 'zhicang' / 'data') if xdg else (Path.home() / '.local' / 'share' / 'zhicang' / 'data')
    # Linux: preserve system service default when accessible or running as root
    sys_dir = Path('/var/lib/zhicang')
    try:
        if (hasattr(os, 'geteuid') and os.geteuid() == 0) or sys_dir.exists():
            return sys_dir
    except OSError:
        pass
    xdg = os.getenv('XDG_DATA_HOME')
    return (Path(xdg) / 'zhicang' / 'data') if xdg else (Path.home() / '.local' / 'share' / 'zhicang' / 'data')


def preallocate_file(path, size_bytes):
    """Best-effort disk space reservation portable across Linux, Windows, macOS, and BSD."""
    p = Path(path)
    n = int(size_bytes)
    if n < 0:
        raise ValueError('negative allocation size')
    with p.open('ab') as f:
        f.truncate(n)
        if n > 0 and hasattr(os, 'posix_fallocate'):
            try:
                os.posix_fallocate(f.fileno(), 0, n)
            except OSError:
                pass


def allocated_bytes(path):
    """Return on-disk allocated bytes safely on POSIX (st_blocks) and Windows (st_size)."""
    st = Path(path).stat()
    blocks = getattr(st, 'st_blocks', None)
    return int(blocks) * 512 if blocks is not None else int(st.st_size)


def sync_dir_fd(files_obj):
    """Best-effort directory fsync for POSIX ConfinedFiles; safe no-op on Windows/APFS."""
    fd = getattr(files_obj, 'fd', None)
    if fd is None or IS_WINDOWS:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass


def popen_detached_kwargs():
    """Return platform-appropriate subprocess.Popen kwargs for an isolated child process group."""
    if IS_WINDOWS:
        flags = getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
        return {'creationflags': flags} if flags else {}
    return {'start_new_session': True}


def terminate_process(proc):
    """Cleanly terminate a subprocess (and its POSIX process group when available)."""
    if proc.poll() is not None:
        return
    if not IS_WINDOWS and hasattr(os, 'killpg'):
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.terminate()
    except OSError:
        pass


def binary_matches_host(path):
    """Check whether a native executable binary header matches the current host OS."""
    p = Path(path)
    if not p.is_file():
        return False
    try:
        magic = p.read_bytes()[:4]
    except OSError:
        return False
    if IS_WINDOWS:
        return magic[:2] == b'MZ'
    if IS_MACOS:
        return magic in (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca')
    # Linux and BSD use ELF
    return magic == b'\x7fELF'


def find_etp_binary(here):
    """Locate a host-compatible native ETP executable if bundled."""
    base = Path(here) / 'native'
    os_tag = SYSTEM.lower()
    arch = platform.machine().lower()
    candidates = [
        base / f'etp-{os_tag}-{arch}' / ('etp.exe' if IS_WINDOWS else 'etp'),
        base / (f'etp-{os_tag}-{arch}.exe' if IS_WINDOWS else f'etp-{os_tag}-{arch}'),
        base / ('etp.exe' if IS_WINDOWS else 'etp'),
    ]
    for cand in candidates:
        if binary_matches_host(cand):
            # On BSD, Linux ELF binaries require Linuxulator; check ELF OS/ABI or restrict to Linux unless tagged
            if IS_BSD and cand.name == 'etp':
                continue
            return cand
    return None


def _is_reparse_or_link(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, 'st_file_attributes', 0)
    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)
    return bool(attrs & reparse)


class PortableConfinedFiles:
    """Hardened fallback ConfinedFiles for platforms lacking dir_fd/O_NOFOLLOW (e.g. Windows).

    Validates every path segment, blocks traversal, reserved Windows device names,
    symlinks/reparse points along the entire path, and uses atomic temp-replace writes.
    """
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        safe_chmod(self.root, 0o700)
        self.fd = None
        self.lock = threading.RLock()

    def close(self):
        return

    def _checked(self, parts):
        if (not isinstance(parts, list) or len(parts) > 32 or
                any(not isinstance(p, str) or not p or p.startswith('.') or len(p.encode()) > 255 or
                    any(c in p for c in ('/', '\\', ':', '\x00')) or
                    p.split('.')[0].upper() in _WIN_RESERVED
                    for p in parts)):
            raise ValueError('UFS_UNSAFE_COMPONENT')

    def _resolve(self, parts, create_parents=False):
        self._checked(parts)
        cur = self.root
        if _is_reparse_or_link(cur):
            raise PermissionError('UFS_UNSAFE_ROOT')
        for idx, part in enumerate(parts):
            cur = cur / part
            is_last = idx == len(parts) - 1
            if create_parents and not is_last:
                cur.mkdir(exist_ok=True)
                safe_chmod(cur, 0o700)
            if cur.exists() and _is_reparse_or_link(cur):
                raise PermissionError('UFS_SYMLINK_REJECTED')
        resolved = cur.resolve(strict=False)
        if not resolved.is_relative_to(self.root):
            raise ValueError('UFS_ESCAPE_REJECTED')
        return cur

    def open(self, parts):
        if not parts:
            raise IsADirectoryError()
        target = self._resolve(parts)
        if _is_reparse_or_link(target):
            raise PermissionError('UFS_SYMLINK_REJECTED')
        st = os.lstat(target)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError('UFS_REGULAR_FILE_REQUIRED')
        return target.open('rb')

    def put(self, parts, reader, size, progress=lambda _: None):
        if not parts:
            raise IsADirectoryError()
        if type(size) is not int or size < 0:
            raise ValueError('UFS_UPLOAD_LIMIT')
        with self.lock:
            target = self._resolve(parts, create_parents=True)
            existed = False
            if target.exists():
                st = os.lstat(target)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError('UFS_REGULAR_FILE_REQUIRED')
                existed = True
            tmp = target.parent / ('.ufs-upload-' + secrets.token_hex(16))
            try:
                with tmp.open('wb') as out:
                    remaining = size
                    while remaining:
                        data = reader.read(min(65536, remaining))
                        if not isinstance(data, bytes) or not data or len(data) > remaining:
                            raise ValueError('UFS_TRUNCATED_UPLOAD')
                        out.write(data)
                        remaining -= len(data)
                        progress(len(data))
                    out.flush()
                    os.fsync(out.fileno())
                safe_chmod(tmp, 0o600)
                os.replace(tmp, target)
            finally:
                tmp.unlink(missing_ok=True)
            return existed

    def delete(self, parts):
        if not parts:
            raise PermissionError('UFS_ROOT_IMMUTABLE')
        with self.lock:
            target = self._resolve(parts)
            st = os.lstat(target)
            if stat.S_ISREG(st.st_mode):
                target.unlink()
            elif stat.S_ISDIR(st.st_mode):
                target.rmdir()
            else:
                raise PermissionError('UFS_REGULAR_FILE_REQUIRED')

    def mkdir(self, parts):
        with self.lock:
            target = self._resolve(parts, create_parents=True)
            target.mkdir(exist_ok=False)
            safe_chmod(target, 0o700)


def open_confined_files(root):
    """Return native dir_fd ConfinedFiles on POSIX, or PortableConfinedFiles on Windows."""
    if os.open in os.supports_dir_fd and hasattr(os, 'O_NOFOLLOW') and not IS_WINDOWS:
        from ufs_http_security import ConfinedFiles
        return ConfinedFiles(root)
    return PortableConfinedFiles(root)


def capabilities(here=None):
    """Report supported platform features across Linux, Windows, macOS, and BSD."""
    base = Path(here) if here is not None else Path(__file__).resolve().parent
    has_libtorrent = False
    try:
        import libtorrent  # noqa: F401
        has_libtorrent = True
    except Exception:
        pass
    has_bash = shutil.which('bash') is not None
    etp = find_etp_binary(base)
    return {
        'system': SYSTEM,
        'machine': platform.machine(),
        'python': platform.python_version(),
        'supported_os': ['Linux', 'Windows', 'macOS (Darwin)', 'FreeBSD', 'OpenBSD', 'NetBSD'],
        'confined_io_mode': 'posix-dir-fd' if (os.open in os.supports_dir_fd and hasattr(os, 'O_NOFOLLOW') and not IS_WINDOWS) else 'portable-confined',
        'features': {
            'core_archive': True,
            'ziokt_full_instance': True,
            'ziokt_library_reader': True,
            'ziokt_netnews_nntp': True,
            'rss_atom_opml_feeds': True,
            'i18n_multilingual': True,
            'python_native_chain': True,
            'multi_validator_consensus_reorg': True,
            'chain_explorer': True,
            'federated_governance': True,
            'ziokt_community_multihop_proxy': True,
            'ziokt_reciprocal_multihop_relay': True,
            'mobile_responsive_web_ui': True,
            'privacy_tor_i2p_socks5': True,
            'bagit_rfc8493': True,
            'bitrot_scrub': True,
            'opds_1_2': True,
            'openmetrics': True,
            'swarmholler_fts5': True,
            'elephant_shards': True,
            'elephant_erasure_rs': True,
            'elephant_cross_fault_domain': True,
            'netnews_cross_node_sync': True,
            'universal_migrator': True,
            'portable_tns_discovery': True,
            'cbb_signed_bulletin': True,
            'attestation_challenge': True,
            'mcp_stdio': True,
            'volunteer_client': True,
            'libtorrent_bt': has_libtorrent,
            'corium_shell_node': (not IS_WINDOWS) and has_bash and (base / 'native/Corium/corix_v108.sh').is_file(),
            'native_etp_tns': etp is not None,
        },
    }
