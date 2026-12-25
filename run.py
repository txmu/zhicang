#!/usr/bin/env python3
"""Universal cross-platform launcher for Zhicang (Linux, Windows, macOS, FreeBSD/OpenBSD/NetBSD)."""
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import platform_compat


def main():
    platform_compat.set_private_umask()
    os.chdir(HERE)
    data = os.getenv('ZC_DATA')
    if not data:
        data = str(platform_compat.default_data_dir())
        os.environ['ZC_DATA'] = data
    os.environ.setdefault('ZC_AUTO_SYNC', '1')
    port = os.getenv('ZC_PORT', '8791')
    key_path = Path(data) / 'private' / 'admin.key'
    print(f'知藏 ({platform_compat.SYSTEM}/{platform_compat.platform.machine()}) http://127.0.0.1:{port}/  密钥路径 {key_path}', flush=True)
    import server
    server.main()


if __name__ == '__main__':
    main()
