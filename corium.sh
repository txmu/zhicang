#!/bin/bash
umask 077
export CORIUM_GATEWAY_PORT="${ZC_GATEWAY_PORT:-21734}"
export CORIUM_ROOT="$ZC_DATA/corium" CORIUM_NETWORK_ID_OVERRIDE="${ZC_CHAIN:-SaveAnna}" PYTHON_CMD="$(command -v python3)"
# Respect anti-tracing privacy proxy when ZC_TOR_PROXY or ZC_PRIVACY_MODE=tor_strict is set
if [[ -n "${ZC_TOR_PROXY:-}" ]]; then
  export ALL_PROXY="$ZC_TOR_PROXY"
  export CORIUM_BIND_HOST="${CORIUM_BIND_HOST:-127.0.0.1}"
fi
op="$1"; shift
source "$(dirname "$0")/native/Corium/corix_v108.sh" || exit 1
case "$op" in
 init) corix_init --state-only;;
 id) load_config; get_our_node_id;;
 serve) load_config || exit 1; dht_server_daemon; wait;;
 consensus) load_config || exit 1; _consensus_daemon_loop;;
 publish) load_config || exit 1; _internal_consensus_safety_check && blockchain_create_transaction ziokt_content "$1";;
 post) load_config || exit 1; _cbb_post_and_broadcast "Zhicang/1 $1";;
 relay) load_config || exit 1; _cbb_sync_messages;;
 sync) load_config || exit 1; dht_add_node "$1" ipv4 "$2" "$3" && corix_sync <<<Y;;
esac
