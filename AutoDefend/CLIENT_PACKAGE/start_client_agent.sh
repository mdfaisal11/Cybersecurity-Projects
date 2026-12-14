#!/bin/bash
# =============================================================================
#  🛡️  AutoDefend Enterprise EDR & Endpoint Agent Manager (Linux / Kali / Ubuntu)
# =============================================================================
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/autodefend"

# Root privileges check
if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] AutoDefend Agent setup must be run as root (or with sudo)."
    echo "Usage: sudo ./start_client_agent.sh"
    exit 1
fi

# Ensure python3 is installed
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] python3 could not be found. Please install Python 3 (e.g. sudo apt install python3 python3-pip)"
    exit 1
fi

# Ensure psutil is installed (supports modern Debian 12 / Ubuntu 24.04 PEP 668)
if ! python3 -c "import psutil" &> /dev/null; then
    echo "[INFO] Installing psutil dependency..."
    python3 -m pip install psutil --break-system-packages 2>/dev/null || \
    python3 -m pip install -r "${SCRIPT_DIR}/requirements.txt" 2>/dev/null || \
    pip3 install psutil --break-system-packages 2>/dev/null || \
    apt-get install -y -qq python3-psutil 2>/dev/null || \
    yum install -y -q python3-psutil 2>/dev/null
fi

# -----------------------------------------------------------------------------
# Interactive Enrollment & Configuration Function
# -----------------------------------------------------------------------------
configure_endpoint() {
    CONFIG_FILE="${SCRIPT_DIR}/agent_config.json"
    DEF_SERVER="127.0.0.1"
    DEF_CLIENT="HEAD-OFFICE"
    DEF_HOST="$(hostname 2>/dev/null || echo 'kali')"
    DEF_DEPT="IT-Operations"
    DEF_USER="${SUDO_USER:-$USER}"
    [ -z "$DEF_USER" ] && DEF_USER="analyst"

    if [ -f "$CONFIG_FILE" ]; then
        SAVED_SERVER=$(python3 -c "import json; d=json.load(open('$CONFIG_FILE')); print(d.get('server_ip',''))" 2>/dev/null)
        SAVED_CLIENT=$(python3 -c "import json; d=json.load(open('$CONFIG_FILE')); print(d.get('client_id',''))" 2>/dev/null)
        SAVED_HOST=$(python3 -c "import json; d=json.load(open('$CONFIG_FILE')); print(d.get('hostname',''))" 2>/dev/null)
        SAVED_DEPT=$(python3 -c "import json; d=json.load(open('$CONFIG_FILE')); print(d.get('department',''))" 2>/dev/null)
        SAVED_USER=$(python3 -c "import json; d=json.load(open('$CONFIG_FILE')); print(d.get('username',''))" 2>/dev/null)
        [ -n "$SAVED_SERVER" ] && DEF_SERVER="$SAVED_SERVER"
        [ -n "$SAVED_CLIENT" ] && DEF_CLIENT="$SAVED_CLIENT"
        [ -n "$SAVED_HOST" ] && DEF_HOST="$SAVED_HOST"
        [ -n "$SAVED_DEPT" ] && DEF_DEPT="$SAVED_DEPT"
        [ -n "$SAVED_USER" ] && DEF_USER="$SAVED_USER"
    fi

    echo "================================================================="
    echo "  🛡️  AutoDefend Enterprise Endpoint Configuration"
    echo "================================================================="
    echo ""
    read -p "[1] Enter SIEM Server IP [Default: ${DEF_SERVER}]: " INPUT_SERVER
    TARGET_SERVER="${INPUT_SERVER:-$DEF_SERVER}"
    TARGET_SERVER=$(echo "$TARGET_SERVER" | tr -d ' ')

    read -p "[2] Enter Organization / HeadOffice Scope [Default: ${DEF_CLIENT}]: " INPUT_CLIENT
    TARGET_CLIENT="${INPUT_CLIENT:-$DEF_CLIENT}"
    TARGET_CLIENT=$(echo "$TARGET_CLIENT" | tr ' ' '-' | tr '[:lower:]' '[:upper:]')

    read -p "[3] Enter Workstation Hostname [Default: ${DEF_HOST}]: " INPUT_HOST
    TARGET_HOST="${INPUT_HOST:-$DEF_HOST}"
    TARGET_HOST=$(echo "$TARGET_HOST" | tr ' ' '-')

    read -p "[4] Enter Department [Default: ${DEF_DEPT}]: " INPUT_DEPT
    TARGET_DEPT="${INPUT_DEPT:-$DEF_DEPT}"

    echo ""
    echo "[*] Checking if Organization '${TARGET_CLIENT}' exists in SIEM database..."
    python3 "${SCRIPT_DIR}/agent.py" --server "$TARGET_SERVER" --client "$TARGET_CLIENT" --check-tenant > /dev/null 2>&1
    TENANT_CHECK_RESULT=$?

    TARGET_USER="$DEF_USER"
    TARGET_PWD=""

    if [ $TENANT_CHECK_RESULT -eq 0 ]; then
        echo "[✓] Organization '${TARGET_CLIENT}' verified in database."
        echo "    -> Skipping username and password prompt."
    else
        echo "[*] Organization '${TARGET_CLIENT}' does NOT exist in database."
        echo "    Administrative credentials required to enroll this organization:"
        read -p "    Enter Enrollment Username [Default: admin]: " INPUT_USER
        TARGET_USER="${INPUT_USER:-admin}"
        read -s -p "    Enter Enrollment Password: " INPUT_PWD
        echo ""
        TARGET_PWD="${INPUT_PWD:-admin123}"

        echo "[*] Enrolling organization '${TARGET_CLIENT}' on SIEM Server (${TARGET_SERVER})..."
        python3 "${SCRIPT_DIR}/agent.py" --server "$TARGET_SERVER" --client "$TARGET_CLIENT" --hostname "$TARGET_HOST" --department "$TARGET_DEPT" --username "$TARGET_USER" --password "$TARGET_PWD" --enroll
    fi

    # Save verified parameters to agent_config.json
    python3 -c "
import json
cfg = {
    'server_ip': '$TARGET_SERVER',
    'client_id': '$TARGET_CLIENT',
    'hostname': '$TARGET_HOST',
    'department': '$TARGET_DEPT',
    'username': '$TARGET_USER'
}
with open('$CONFIG_FILE', 'w') as f:
    json.dump(cfg, f, indent=2)
" 2>/dev/null
}

# Function: Install systemd service
do_install_service() {
    configure_endpoint
    echo "================================================================="
    echo "  🛡️  Installing AutoDefend EDR Agent Systemd Service..."
    echo "================================================================="
    mkdir -p "${INSTALL_DIR}"
    cp -r "${SCRIPT_DIR}/"* "${INSTALL_DIR}/"
    chmod +x "${INSTALL_DIR}/agent.py" "${INSTALL_DIR}/start_client_agent.sh" 2>/dev/null || true
    cp "${CONFIG_FILE}" "${INSTALL_DIR}/agent_config.json" 2>/dev/null || true

    # Write explicit systemd service unit
    cat <<EOF > /etc/systemd/system/autodefend-agent.service
[Unit]
Description=AutoDefend Enterprise EDR & SIEM Endpoint Agent
Documentation=https://github.com/autodefend/edr
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/agent.py --server "${TARGET_SERVER}" --client "${TARGET_CLIENT}" --hostname "${TARGET_HOST}" --department "${TARGET_DEPT}" --username "${TARGET_USER}"
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable autodefend-agent.service
    systemctl restart autodefend-agent.service
    echo "[✓] SUCCESS: AutoDefend EDR Agent is running as a permanent background service!"
    echo "    Status: sudo systemctl status autodefend-agent"
    echo "    Logs:   sudo journalctl -u autodefend-agent -f"
    exit 0
}

# Function: Uninstall systemd service
do_uninstall_service() {
    echo "================================================================="
    echo "  🛡️  Uninstalling AutoDefend EDR Agent Service..."
    echo "================================================================="
    systemctl stop autodefend-agent.service 2>/dev/null || true
    systemctl disable autodefend-agent.service 2>/dev/null || true
    rm -f /etc/systemd/system/autodefend-agent.service
    systemctl daemon-reload
    
    # Clean iptables rules
    iptables -D INPUT -j AUTODEFEND_ISOLATION 2>/dev/null || true
    iptables -D OUTPUT -j AUTODEFEND_ISOLATION 2>/dev/null || true
    iptables -F AUTODEFEND_ISOLATION 2>/dev/null || true
    iptables -X AUTODEFEND_ISOLATION 2>/dev/null || true
    echo "[✓] AutoDefend Agent service successfully uninstalled."
    exit 0
}

# Function: Reset Network
do_restore_network() {
    echo "================================================================="
    echo "  🛡️  Resetting Network Isolation and Flushing DNS..."
    echo "================================================================="
    iptables -D INPUT -j AUTODEFEND_ISOLATION 2>/dev/null || true
    iptables -D OUTPUT -j AUTODEFEND_ISOLATION 2>/dev/null || true
    iptables -F AUTODEFEND_ISOLATION 2>/dev/null || true
    iptables -X AUTODEFEND_ISOLATION 2>/dev/null || true
    if command -v resolvectl &> /dev/null; then
        resolvectl flush-caches 2>/dev/null || true
    elif command -v systemd-resolve &> /dev/null; then
        systemd-resolve --flush-caches 2>/dev/null || true
    fi
    echo "[✓] Network isolation rules cleared and DNS cache flushed."
    exit 0
}

# Check CLI arguments
if [ "$1" == "--install-service" ]; then do_install_service; fi
if [ "$1" == "--uninstall-service" ]; then do_uninstall_service; fi
if [ "$1" == "--restore-network" ]; then do_restore_network; fi

# Interactive Menu if no arguments passed
if [ -t 0 ] && [ "$#" -eq 0 ]; then
    echo "================================================================="
    echo "  🛡️  AutoDefend Enterprise EDR - Linux Client Manager"
    echo "================================================================="
    echo "Select Action:"
    echo "  [1] Start EDR Agent Live (Interactive Terminal - Default)"
    echo "  [2] Install as 24/7 Systemd Background Service"
    echo "  [3] Uninstall Systemd Service"
    echo "  [4] Emergency Network Reset (Clear Isolation Rules)"
    echo "  [5] Exit"
    echo ""
    read -p "Enter choice [1]: " CHOICE
    case "$CHOICE" in
        2) do_install_service ;;
        3) do_uninstall_service ;;
        4) do_restore_network ;;
        5) exit 0 ;;
        *) ;;
    esac
fi

# If arguments were provided (e.g. --server 1.2.3.4), forward them directly
if [ "$#" -gt 0 ]; then
    exec python3 "${SCRIPT_DIR}/agent.py" "$@"
else
    configure_endpoint
    echo ""
    echo "================================================================="
    echo "  🛡️  AutoDefend Enterprise EDR Agent Starting..."
    echo "  Server:   ${TARGET_SERVER}"
    echo "  Tenant:   ${TARGET_CLIENT}"
    echo "  Host:     ${TARGET_HOST}"
    echo "  Dept:     ${TARGET_DEPT}"
    echo "  User:     ${TARGET_USER}"
    echo "================================================================="
    echo ""
    exec python3 "${SCRIPT_DIR}/agent.py" --server "$TARGET_SERVER" --client "$TARGET_CLIENT" --hostname "$TARGET_HOST" --department "$TARGET_DEPT" --username "$TARGET_USER"
fi
