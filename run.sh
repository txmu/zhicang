#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
export ZC_DATA="${ZC_DATA:-$PWD/data}" ZC_AUTO_SYNC="${ZC_AUTO_SYNC:-1}"
echo "知藏 http://127.0.0.1:${ZC_PORT:-8791}/  密钥路径 $ZC_DATA/private/admin.key"
exec python3 -B server.py
