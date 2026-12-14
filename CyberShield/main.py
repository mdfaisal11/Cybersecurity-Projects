"""
CyberShield Command Line Interface (CLI)
Provides command-line orchestration for live capture, inline IPS bridging,
rule validation, and web console launching.
"""

import sys
import os
import warnings
warnings.filterwarnings("ignore")

try:
    from scapy.supersocket import SuperSocket
    _orig_close = SuperSocket.close
    def _safe_close(self):
        if not hasattr(self, "send_socks") or self.send_socks is None:
            self.send_socks = {}
        try:
            _orig_close(self)
        except Exception:
            pass
    SuperSocket.close = _safe_close
except Exception:
    pass

import argparse
import subprocess
import time
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from core.engine import SuricataEngine

console = Console()

def print_banner():
    banner = """
[bold cyan]╔═══════════════════════════════════════════════════════════════════════╗
║   CYBERSHIELD NETWORK INTRUSION DETECTION & PREVENTION SYSTEM         ║
║   Inline Packet Inspection & Gateway Defense Engine (IDS/IPS)         ║
╚═══════════════════════════════════════════════════════════════════════╝[/bold cyan]
"""
    console.print(banner)

def cmd_rules(args):
    """Inspects and validates rule syntax."""
    print_banner()
    engine = SuricataEngine(config_path="./config/suricata.yaml")
    rules = engine.rule_engine.rules
    
    table = Table(title=f"Loaded Suricata Rules ({len(rules)} total)", show_header=True, header_style="bold cyan")
    table.add_column("SID", style="dim", width=10)
    table.add_column("Action", style="bold yellow", width=8)
    table.add_column("Proto", width=8)
    table.add_column("Message", style="bold white")
    table.add_column("Classtype", style="dim")
    table.add_column("Sev", width=5)
    
    for r in rules[:30]:
        sev_color = "red" if r.priority == 1 else ("yellow" if r.priority == 2 else "green")
        table.add_row(
            str(r.sid),
            r.action.upper(),
            r.proto.upper(),
            r.msg[:50],
            r.classtype,
            f"[{sev_color}]{r.priority}[/{sev_color}]"
        )
    console.print(table)

def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    """Checks if a TCP port is currently open and bound."""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0

def find_available_port(start_port: int = 8501, host: str = "127.0.0.1") -> int:
    """Finds the next available TCP port starting from start_port."""
    p = start_port
    while is_port_in_use(p, host):
        p += 1
    return p

def cmd_ui(args):
    """Launches the CyberShield Dashboard locally without third-party promotional banners."""
    print_banner()
    requested_port = getattr(args, "port", None) or 8501
    port = requested_port
    
    if is_port_in_use(port):
        console.print(f"[yellow]Port {port} is currently in use.[/yellow]")
        port = find_available_port(requested_port + 1)
        console.print(f"[bold cyan]Automatically switching to available port {port}...[/bold cyan]")

    console.print(f"[bold green]CyberShield Console is online at http://127.0.0.1:{port}[/bold green]")
    console.print("[dim]Press Ctrl+C to terminate session.[/dim]\n")

    cmd = [
        sys.executable, "-W", "ignore", "-m", "streamlit", "run", "app.py",
        "--server.port", str(port),
        "--server.address", "127.0.0.1",
        "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
        "--client.toolbarMode", "minimal",
        "--theme.base", "dark",
        "--theme.primaryColor", "#2563eb",
        "--theme.backgroundColor", "#0d1117",
        "--theme.secondaryBackgroundColor", "#161b22",
        "--theme.textColor", "#e6edf3",
        "--theme.font", "sans serif",
        "--logger.level", "error"
    ]
    
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        for line in proc.stdout:
            lower = line.lower()
            if any(term in lower for term in ["streamlit", "view your", "help agents", "install the official"]):
                continue
            if line.strip():
                print(line, end="")
        proc.wait()
    except KeyboardInterrupt:
        console.print("\n[yellow]CyberShield Console stopped.[/yellow]")

def cmd_bridge(args):
    """Runs live Inbound -> Outbound IPS bridge via CLI."""
    print_banner()
    mode = "ips" if args.ips else "ids"
    console.print(f"[bold yellow]Starting CyberShield Inline Bridge in [bold green]{mode.upper()}[/bold green] mode...[/bold yellow]")
    
    engine = SuricataEngine(config_path="./config/suricata.yaml")
    engine.set_mode(mode)
    
    inbound = args.inbound
    outbound = args.outbound
    
    console.print(f"[cyan]📥 Inbound Interface (WAN):  [bold]{inbound}[/bold][/cyan]")
    console.print(f"[cyan]📤 Outbound Interface (LAN): [bold]{outbound}[/bold][/cyan]")
    console.print("[green]Bridge active! Forwarding clean traffic & dropping threats... Press Ctrl+C to stop.[/green]\n")
    
    engine.start_sniffing(inbound_iface=inbound, outbound_iface=outbound, forward_clean=True, bidirectional=True)
    
    try:
        while True:
            time.sleep(5)
            console.print(
                f"[dim]Stats: {engine.stats['packets_processed']} inspected | "
                f"{engine.stats.get('packets_forwarded', 0)} forwarded | "
                f"{engine.stats['alerts_generated']} alerts | "
                f"{engine.stats['drops_enforced']} dropped[/dim]"
            )
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopping bridge...[/yellow]")
        engine.stop_sniffing()
        console.print("[green]Bridge stopped safely.[/green]")

def main():
    parser = argparse.ArgumentParser(description="CyberShield Network Infrastructure Tool")
    subparsers = parser.add_subparsers(dest="command")

    # rules command
    subparsers.add_parser("rules", help="List and validate loaded Suricata rules")

    # bridge command
    bridge_parser = subparsers.add_parser("bridge", help="Run live Inbound -> Outbound IPS bridge")
    bridge_parser.add_argument("--inbound", type=str, default="VMware Network Adapter VMnet1", help="Inbound network interface (WAN)")
    bridge_parser.add_argument("--outbound", type=str, default="VMware Network Adapter VMnet2", help="Outbound network interface (LAN)")
    bridge_parser.add_argument("--ips", action="store_true", default=True, help="Run in IPS mode (drop malicious packets)")

    # ui command
    ui_parser = subparsers.add_parser("ui", help="Launch Streamlit Console")
    ui_parser.add_argument("--port", type=int, default=8501, help="Port for web dashboard")

    args = parser.parse_args()
    if args.command == "rules":
        cmd_rules(args)
    elif args.command == "bridge":
        cmd_bridge(args)
    elif args.command == "ui":
        cmd_ui(args)
    else:
        # Default behavior for 'python main.py': Launch Console UI locally
        args.port = 8501
        cmd_ui(args)

if __name__ == "__main__":
    if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("\n[!] Root privileges required for raw packet capture on Linux.")
        print("[*] Re-executing CyberShield with sudo...\n")
        try:
            os.execvp("sudo", ["sudo", sys.executable] + sys.argv)
        except Exception:
            pass
    main()
