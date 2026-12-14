#!/usr/bin/env bash
# ==============================================================================
# AutoDefend Enterprise SIEM - Server Master Launcher & Manager (Linux Edition)
# ==============================================================================

# Ensure script directory is working directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

export PYTHONIOENCODING=utf-8
export PYTHONUTF8=1
INSTALL_DIR="/opt/autodefend-server"

# 1. Privileged check
if [ "$EUID" -ne 0 ]; then
    echo "[WARNING] Running without root/sudo privileges."
    echo "          Syslog UDP port 514 (< 1024) and iptables configuration require root."
    echo "          Fallback UDP port 5514 will still be available."
    echo "          Recommended:  sudo ./start_server.sh"
    echo ""
fi

# 2. Check Python 3
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python 3 was not detected on this system."
    echo "[*] Please install Python 3:"
    echo "    Ubuntu/Debian:  sudo apt update && sudo apt install -y python3 python3-pip python3-venv"
    echo "    RHEL/CentOS:    sudo yum install -y python3 python3-pip"
    exit 1
fi

PY_CMD="python3"

# 3. Check and install dependencies (supports Ubuntu 24.04, Debian 12 PEP 668 & clean distros)
if ! $PY_CMD -c "import streamlit, pandas, plotly, psutil" &> /dev/null; then
    echo "[*] Installing server packages from requirements.txt..."
    $PY_CMD -m pip install -r requirements.txt --break-system-packages 2>/dev/null || \
    $PY_CMD -m pip install -r requirements.txt 2>/dev/null || \
    pip3 install -r requirements.txt --break-system-packages 2>/dev/null || \
    pip3 install -r requirements.txt 2>/dev/null || \
    (apt-get update -qq && apt-get install -y -qq python3-streamlit python3-pandas python3-plotly python3-psutil 2>/dev/null)

    # If still missing, automatically configure a local virtualenv
    if ! $PY_CMD -c "import streamlit, pandas, plotly, psutil" &> /dev/null; then
        echo "[!] Setting up local Python environment in .venv..."
        if [ ! -d "${SCRIPT_DIR}/.venv" ]; then
            $PY_CMD -m venv "${SCRIPT_DIR}/.venv" 2>/dev/null || virtualenv "${SCRIPT_DIR}/.venv" 2>/dev/null
        fi
        if [ -f "${SCRIPT_DIR}/.venv/bin/pip" ]; then
            "${SCRIPT_DIR}/.venv/bin/pip" install -r requirements.txt --quiet
            PY_CMD="${SCRIPT_DIR}/.venv/bin/python3"
        fi
    fi
fi

# Function: Clean Database
do_clean_db() {
    echo "================================================================="
    echo "  🛡️  AutoDefend SIEM - Database Reset Utility"
    echo "================================================================="
    $PY_CMD database.py --reset
    exit 0
}

# Function: Reset Network
do_restore_network() {
    echo "================================================================="
    echo "  🛡️  Flushing Firewall Isolation and DNS Cache..."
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
    echo "[✓] Complete: Network restored."
    exit 0
}

# Function: Install systemd services
do_install_service() {
    echo "================================================================="
    echo "  🛡️  Installing 24/7 Systemd Background Services..."
    echo "================================================================="
    mkdir -p "${INSTALL_DIR}"
    cp -r "${SCRIPT_DIR}/"* "${INSTALL_DIR}/"
    chmod +x "${INSTALL_DIR}/start_server.sh" 2>/dev/null || true
    
    $PY_CMD -c "import sys; sys.path.append('${INSTALL_DIR}'); import database; database.init_db(); database.backup_database()"
    
    # Configure Firewall
    if command -v ufw &> /dev/null && ufw status | grep -q "Status: active"; then
        ufw allow 8501/tcp comment "AutoDefend Web Console" >/dev/null 2>&1
        ufw allow 514/udp comment "AutoDefend Syslog" >/dev/null 2>&1
        ufw allow 5514/udp comment "AutoDefend Syslog Fallback" >/dev/null 2>&1
        ufw allow 5550/udp comment "AutoDefend EDR Defense" >/dev/null 2>&1
        ufw allow 8088/tcp comment "AutoDefend HTTP HEC" >/dev/null 2>&1
        ufw allow 8550/tcp comment "AutoDefend HTTP Fallback" >/dev/null 2>&1
    elif command -v iptables &> /dev/null; then
        for p in 8501 8088 8550; do
            iptables -C INPUT -p tcp --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport $p -j ACCEPT
        done
        for p in 514 5514 5550; do
            iptables -C INPUT -p udp --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport $p -j ACCEPT
        done
    fi
    
    STREAMLIT_BIN="$(command -v streamlit || echo "/usr/local/bin/streamlit")"
    if [ -f "${INSTALL_DIR}/.venv/bin/streamlit" ]; then
        STREAMLIT_BIN="${INSTALL_DIR}/.venv/bin/streamlit"
    fi
    
    REC_SRV="${SCRIPT_DIR}/systemd/autodefend-receiver.service"
    if [ ! -f "$REC_SRV" ]; then REC_SRV="${SCRIPT_DIR}/autodefend-receiver.service"; fi
    
    WEB_SRV="${SCRIPT_DIR}/systemd/autodefend-web.service"
    if [ ! -f "$WEB_SRV" ]; then WEB_SRV="${SCRIPT_DIR}/autodefend-web.service"; fi
    
    cp "$REC_SRV" /etc/systemd/system/autodefend-receiver.service
    sed "s|/usr/local/bin/streamlit|${STREAMLIT_BIN}|g" "$WEB_SRV" > /etc/systemd/system/autodefend-web.service
    
    systemctl daemon-reload
    systemctl enable autodefend-receiver.service autodefend-web.service
    systemctl restart autodefend-receiver.service autodefend-web.service
    
    echo "[✓] SUCCESS: AutoDefend SIEM Services are now running 24/7!"
    echo "    Web Console Status: sudo systemctl status autodefend-web"
    echo "    Receiver Status:    sudo systemctl status autodefend-receiver"
    echo "    View Web Logs:      sudo journalctl -u autodefend-web -f"
    echo "    View Receiver Logs: sudo journalctl -u autodefend-receiver -f"
    exit 0
}

# Function: Uninstall systemd services
do_uninstall_service() {
    echo "================================================================="
    echo "  🛡️  Uninstalling AutoDefend SIEM Services..."
    echo "================================================================="
    systemctl stop autodefend-web.service autodefend-receiver.service 2>/dev/null || true
    systemctl disable autodefend-web.service autodefend-receiver.service 2>/dev/null || true
    rm -f /etc/systemd/system/autodefend-web.service /etc/systemd/system/autodefend-receiver.service
    systemctl daemon-reload
    echo "[✓] Complete: AutoDefend SIEM services uninstalled."
    exit 0
}

# Check CLI flags
if [ "$1" == "--install-service" ]; then do_install_service; fi
if [ "$1" == "--uninstall-service" ]; then do_uninstall_service; fi
if [ "$1" == "--clean-db" ]; then do_clean_db; fi
if [ "$1" == "--restore-network" ]; then do_restore_network; fi

# Interactive Menu if no arguments passed
if [ -t 0 ] && [ "$#" -eq 0 ]; then
    echo "================================================================="
    echo "  🛡️  AUTODEFEND ENTERPRISE SIEM - SERVER MASTER MANAGER"
    echo "================================================================="
    echo "Select Action:"
    echo "  [1] Start SIEM Platform Live (Web Console + Receiver - Default)"
    echo "  [2] Install 24/7 Systemd Background Services (Production)"
    echo "  [3] Uninstall Systemd Services"
    echo "  [4] Clean & Reset Database"
    echo "  [5] Emergency Network Reset"
    echo "  [6] Exit"
    echo ""
    read -p "Enter selection [1]: " CHOICE
    case "$CHOICE" in
        2) do_install_service ;;
        3) do_uninstall_service ;;
        4) do_clean_db ;;
        5) do_restore_network ;;
        6) exit 0 ;;
        *) ;;
    esac
fi

# =============================================================================
# LIVE EXECUTION MODE (Option 1)
# =============================================================================
echo "================================================================="
echo "  🛡️  Starting AutoDefend Enterprise SIEM Server (Live)"
echo "================================================================="
echo ""

# Initialize Database
echo "[1/3] Initializing Central Security Database..."
$PY_CMD -c "import database; database.init_db(); database.backup_database()"

# Configure Firewall
if [ "$EUID" -eq 0 ]; then
    echo "[*] Configuring firewall rules for SIEM ports..."
    if command -v ufw &> /dev/null && ufw status | grep -q "Status: active"; then
        ufw allow 8501/tcp comment "AutoDefend Web Console" >/dev/null 2>&1
        ufw allow 514/udp comment "AutoDefend Syslog" >/dev/null 2>&1
        ufw allow 5514/udp comment "AutoDefend Syslog Fallback" >/dev/null 2>&1
        ufw allow 5550/udp comment "AutoDefend EDR Defense" >/dev/null 2>&1
        ufw allow 8088/tcp comment "AutoDefend HTTP HEC" >/dev/null 2>&1
        ufw allow 8550/tcp comment "AutoDefend HTTP Fallback" >/dev/null 2>&1
    elif command -v iptables &> /dev/null; then
        for p in 8501 8088 8550; do
            iptables -C INPUT -p tcp --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport $p -j ACCEPT
        done
        for p in 514 5514 5550; do
            iptables -C INPUT -p udp --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport $p -j ACCEPT
        done
    fi
fi

# Launch Receiver Pipeline
echo "[2/3] Starting Standalone EDR and Syslog Ingestion Pipeline on UDP 514 and 5514..."
$PY_CMD receiver.py &
RECEIVER_PID=$!
sleep 2

if ! kill -0 "$RECEIVER_PID" 2>/dev/null; then
    echo "[ERROR] Receiver failed to start! Check Python errors above."
fi

# Launch Web Console
echo "[3/3] Starting SOC Analyst Web Console on 0.0.0.0:8501..."
$PY_CMD -m streamlit run app.py --server.port 8501 --server.address 0.0.0.0 --server.headless true --server.enableCORS false --server.enableXsrfProtection false --browser.gatherUsageStats false &
STREAMLIT_PID=$!
sleep 2

if ! kill -0 "$STREAMLIT_PID" 2>/dev/null; then
    echo "[ERROR] Web Console failed to start! Check Python errors above."
fi

cleanup() {
    echo ""
    echo "[*] Shutting down AutoDefend Server processes..."
    kill "$RECEIVER_PID" 2>/dev/null || true
    kill "$STREAMLIT_PID" 2>/dev/null || true
    wait "$RECEIVER_PID" 2>/dev/null || true
    wait "$STREAMLIT_PID" 2>/dev/null || true
    echo "[✓] AutoDefend Server stopped cleanly."
    exit 0
}
trap cleanup SIGINT SIGTERM

echo "==============================================================================="
echo "[SUCCESS] AutoDefend Enterprise SIEM and XDR Platform is Live!"
echo ""
echo "- Local Web Console:       http://localhost:8501"
echo "- Ingestion Ports:         UDP 514 (Primary) and UDP 5514 (Secondary)"
echo "- HTTP Event Ingestion:    TCP 8088 (HEC and Agent Registration API)"
echo "- Active Defense / EDR:    UDP 5550 (Containment and Process Termination)"
echo ""
echo "*******************************************************************************"
echo "  DETECTED SERVER IP ADDRESSES FOR CLIENT COMPUTERS:"
if command -v hostname &> /dev/null && hostname -I &> /dev/null; then
    for ip in $(hostname -I); do
        echo "    -> http://$ip:8501  [Enter $ip on Client Endpoints]"
    done
elif command -v ip &> /dev/null; then
    for ip in $(ip -4 addr show | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | grep -v '127.0.0.1'); do
        echo "    -> http://$ip:8501  [Enter $ip on Client Endpoints]"
    done
else
    echo "    -> http://$(hostname):8501"
fi
echo "*******************************************************************************"
echo "==============================================================================="
echo ""
echo "Press Ctrl+C to stop the AutoDefend Server."

wait "$STREAMLIT_PID"
