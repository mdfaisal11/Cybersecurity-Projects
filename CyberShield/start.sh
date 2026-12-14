#!/bin/bash
# CyberShield Launcher & Linux Gateway Setup Script
# Usage:
#   sudo bash start.sh          -> Prepare NICs/NAT and launch web console
#   sudo bash start.sh --reset  -> Flush stale iptables, reset logs, run pytest, and launch

set -e
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "============================================================"
echo " Starting CyberShield Console...                            "
echo "============================================================"

if [ "$EUID" -ne 0 ]; then
  echo "[!] Packet capture on eth0/eth1 requires root permissions."
  echo "[*] Elevating with sudo..."
  exec sudo bash "$0" "$@"
fi

if [ "${1:-}" = "--reset" ]; then
  echo "[*] Stopping previous processes and flushing stale iptables..."
  pkill -f "streamlit" 2>/dev/null || true
  pkill -f "main.py" 2>/dev/null || true
  iptables -F INPUT 2>/dev/null || true
  iptables -F FORWARD 2>/dev/null || true
  iptables -F NETMON_IPS 2>/dev/null || true
  iptables -F NETMON_IPS_SITE 2>/dev/null || true
  iptables -t raw -F PREROUTING 2>/dev/null || true
  find "${BASE_DIR}" -type d \( -name "__pycache__" -o -name ".pytest_cache" \) -exec rm -rf {} + 2>/dev/null || true
  mkdir -p "${BASE_DIR}/data"
  : > "${BASE_DIR}/data/eve.json"
  : > "${BASE_DIR}/data/fast.log"
  if [ -d "${BASE_DIR}/tests" ]; then
    python3 -B -m pytest "${BASE_DIR}/tests" -q -p no:cacheprovider || true
  fi
fi

# Enable promiscuous mode and disable hardware offloading on bridge interfaces
if ip link show eth0 >/dev/null 2>&1; then
    ip link set eth0 promisc on up
    ethtool -K eth0 gro off lro off tso off gso off 2>/dev/null || true
fi
if ip link show eth1 >/dev/null 2>&1; then
    ip link set eth1 promisc on up
    ethtool -K eth1 gro off lro off tso off gso off 2>/dev/null || true
    if ! ip -4 -o addr show dev eth1 | grep -q "inet " && ! ip link show type bridge | grep -q "UP"; then
        ip addr add 192.168.20.1/24 dev eth1 2>/dev/null || true
    fi
fi

# Ensure L3 NAT forwarding so Protected LAN (192.168.20.0/24) always keeps Internet access
if ip -4 -o addr show dev eth1 2>/dev/null | grep -q "192.168.20."; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    iptables -P FORWARD ACCEPT 2>/dev/null || true
    iptables -t nat -C POSTROUTING -s 192.168.20.0/24 -o eth0 -j MASQUERADE 2>/dev/null || \
        iptables -t nat -A POSTROUTING -s 192.168.20.0/24 -o eth0 -j MASQUERADE 2>/dev/null || true
fi

cd "${BASE_DIR}"
streamlit run app.py \
  --server.port 8501 \
  --server.address 127.0.0.1 \
  --server.headless true \
  --browser.gatherUsageStats false \
  --client.toolbarMode minimal \
  --theme.base dark \
  --theme.primaryColor "#2563eb" \
  --theme.backgroundColor "#0d1117" \
  --theme.secondaryBackgroundColor "#161b22" \
  --theme.textColor "#e6edf3" \
  --theme.font "sans serif"
