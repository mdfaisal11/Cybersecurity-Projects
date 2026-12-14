"""
NetworkSecOps Command Line Interface.
Provides rich terminal reporting, multi-vendor scanning, playbook synthesis,
AST linting, NCM configuration drift tracking, Titania Nipper compliance reports,
and Ansible dual-mode auditing execution.
"""

import sys
import os
import argparse
from pathlib import Path

# Ensure UTF-8 output encoding on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax

from secops.config import settings, Vendor
from secops.engine.collector import CredentialedCollector, AnsibleVaultHandler
from secops.engine.scanner import RemotePerimeterScanner
from secops.engine.parser import AgnosticParsingEngine
from secops.engine.rag import SecurityKnowledgeRAGEngine
from secops.engine.ai_synthesizer import PlaybookSynthesisEngine
from secops.engine.ast_linter import DeterministicAnsibleASTLinter
from secops.engine.injection_guard import ContextFreeValidator
from secops.engine.approval_gate import HumanInTheLoopApprovalGate
from secops.engine.drift_engine import ConfigurationDriftEngine
from secops.engine.compliance_reporter import ComplianceReportGenerator
from secops.engine.ansible_runner import AnsibleDualModeRunner
from secops.engine.inventory import CentralInventoryManager, NetworkDeviceEntry
from secops.engine.fleet_orchestrator import CentralFleetOrchestrator
from secops.engine.role_generator import AnsibleRoleGenerator
from secops.engine.templating import GoldenTemplateEngine, GoldenBaselineParameters
from secops.engine.scheduler import ContinuousAuditScheduler

console = Console(force_terminal=True, legacy_windows=False)


def audit_config_cmd(args):
    filepath = Path(args.file)
    if not filepath.exists():
        console.print(f"[bold red]Error:[/bold red] File '{filepath}' not found.")
        sys.exit(1)

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    console.print(Panel(
        f"[bold cyan]Auditing Device Configuration:[/bold cyan] {filepath.name}\n"
        f"[dim]File Size: {len(content)} bytes | Target Host: {args.host or 'auto-detect'}[/dim]",
        title="InfraSecOps Audit Pipeline",
        border_style="cyan"
    ))

    # 1. Sanitize against prompt injections
    sanitization = ContextFreeValidator.sanitize(content)
    if not sanitization.is_safe:
        console.print(f"[bold red][!] WARNING: Prompt Injection Attack Detected in Config Streams![/bold red]")
        for flag in sanitization.flags:
            console.print(f"  [red]* {flag}[/red]")
    else:
        console.print("[bold green][OK] Ingestion Sanity Check Passed:[/bold green] Zero prompt injection markers detected.")

    # 2. Parse Vendor
    vendor = None
    if args.vendor and args.vendor != "auto":
        try:
            vendor = Vendor(args.vendor)
        except ValueError:
            pass

    normalized = AgnosticParsingEngine.parse_configuration(content, vendor=vendor)
    if args.host:
        normalized.metadata.hostname = args.host

    console.print(f"[cyan]Identified Vendor:[/cyan] [bold]{normalized.metadata.vendor.value}[/bold] | "
                  f"[cyan]Hostname:[/cyan] [bold]{normalized.metadata.hostname}[/bold]")

    # 3. RAG Evaluation
    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(normalized)

    # 4. Compliance Scoring (Nipper/SEM style)
    comp_report = ComplianceReportGenerator.generate_report(normalized, findings)
    score = comp_report.scorecard
    grade_color = "green" if score.grade in ["A", "B"] else "yellow" if score.grade == "C" else "red"

    console.print(Panel(
        f"[bold]Overall Compliance Rating:[/bold] [{grade_color} bold]{score.overall_compliance_percentage}% (Grade {score.grade})[/{grade_color} bold]\n"
        f"Passed Checks: [green]{score.passed_checks_count}[/green] | Violations: [red]{score.failed_checks_count}[/red] "
        f"(Critical: [bold red]{score.critical_violations}[/bold red], High: [yellow]{score.high_violations}[/yellow])\n"
        f"[dim]{comp_report.executive_summary}[/dim]",
        title="Titania Nipper / SEM Compliance Scorecard",
        border_style="blue"
    ))

    # Display Findings Table
    table = Table(title="Security Weaknesses & Compliance Gaps", show_lines=True)
    table.add_column("Severity", style="bold", width=12)
    table.add_column("ID", width=16)
    table.add_column("Vulnerability Title & Reference", width=38)
    table.add_column("Evidence in Config", width=25)
    table.add_column("Actionable Remediation Summary", width=35)

    for f in findings:
        sev_color = "red" if f.severity.value in ["CRITICAL", "HIGH"] else "yellow"
        table.add_row(
            f"[{sev_color}]{f.severity.value}[/{sev_color}]",
            f.id,
            f"[bold]{f.title}[/bold]\n[dim]CIS: {f.cis_benchmark_ref or 'N/A'} | NIST: {f.nist_control_ref or 'N/A'}[/dim]",
            f"[dim]{f.evidence}[/dim]",
            f"[green]{f.remediation_rationale}[/green]"
        )

    console.print(table)

    # 5. Synthesize Playbook
    synth = PlaybookSynthesisEngine(rag_engine=rag)
    plan = synth.synthesize_remediation_plan(
        state=normalized,
        findings=findings,
        original_raw_config=content,
        target_inventory_host=args.host
    )

    # 6. Blast Radius Report
    br = plan.blast_radius
    br_color = "red" if br.score in ["CRITICAL", "HIGH"] else "green"
    console.print(Panel(
        f"[bold]Blast Radius Score:[/bold] [{br_color}]{br.score} ({br.numerical_risk}/100)[/{br_color}]\n"
        f"[bold]Safe to Execute:[/bold] {br.safe_to_execute}\n"
        f"[bold]Identified Operational Hazards:[/bold]\n" + "\n".join(f"  * {r}" for r in br.risks) + "\n\n"
        f"[bold cyan]Required Pre-Flight Mitigations:[/bold cyan]\n" + "\n".join(f"  [OK] {m}" for m in br.mitigation_recommendations),
        title="Predictive Blast-Radius Assessment",
        border_style="yellow"
    ))

    # 7. Save or Output Playbook
    if args.output:
        out_path = Path(args.output)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(plan.full_remediation_playbook)
        console.print(f"[bold green][OK] Synthesized Remediation Playbook written to:[/bold green] {out_path.resolve()}")
    else:
        console.print("\n[bold cyan]Synthesized Ansible Remediation Playbook Preview:[/bold cyan]")
        syntax = Syntax(plan.full_remediation_playbook[:1200] + "\n# ... (truncated preview, use --output to save full playbook)", "yaml", theme="monokai", line_numbers=True)
        console.print(syntax)


def drift_cmd(args):
    """ManageEngine NCM: Analyze configuration drift against baseline."""
    base_file = Path(args.baseline)
    curr_file = Path(args.current)

    if not base_file.exists() or not curr_file.exists():
        console.print("[bold red]Error:[/bold red] Baseline or current configuration file not found.")
        sys.exit(1)

    base_text = base_file.read_text(encoding="utf-8", errors="replace")
    curr_text = curr_file.read_text(encoding="utf-8", errors="replace")

    rep = ConfigurationDriftEngine.analyze_drift(
        baseline_config=base_text,
        current_config=curr_text,
        baseline_id=base_file.stem,
        device_id=curr_file.stem
    )

    score_color = "green" if rep.drift_score == "NO_DRIFT" else "yellow" if rep.drift_score == "LOW_DRIFT" else "red"
    console.print(Panel(
        f"[bold]Drift Status:[/bold] [{score_color} bold]{rep.drift_score}[/{score_color} bold] | "
        f"[bold]Drift Percentage:[/bold] {rep.drift_percentage}%\n"
        f"Total Differences: {rep.total_drift_lines} | Critical Security Changes: [bold red]{rep.critical_drift_count}[/bold red]",
        title="ManageEngine NCM: Configuration Drift Report",
        border_style="yellow"
    ))

    if rep.items:
        table = Table(title="Detected Configuration Drift Deltas", show_lines=True)
        table.add_column("Type", width=22)
        table.add_column("Line Content", width=40)
        table.add_column("Security Risk Explanation", width=40)

        for item in rep.items:
            color = "red" if item.is_security_critical else "yellow"
            table.add_row(
                f"[{color}]{item.change_type}[/{color}]",
                f"`{item.content}`",
                item.explanation
            )
        console.print(table)


def run_audit_cmd(args):
    """Ansible Dual-Mode: Non-destructive compliance assertion audit."""
    filepath = Path(args.file)
    if not filepath.exists():
        console.print(f"[bold red]Error:[/bold red] File '{filepath}' not found.")
        sys.exit(1)

    content = filepath.read_text(encoding="utf-8", errors="replace")
    normalized = AgnosticParsingEngine.parse_configuration(content)
    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(normalized)

    synth = PlaybookSynthesisEngine(rag_engine=rag)
    plan = synth.synthesize_remediation_plan(normalized, findings, content)

    console.print(Panel(
        f"[bold cyan]Target Host:[/bold cyan] {normalized.metadata.hostname}\n"
        f"[dim]Executing Ansible Non-Destructive Check Mode (Assert & Verify)...[/dim]",
        title="Ansible Auditing Engine: Check Mode",
        border_style="blue"
    ))

    report = AnsibleDualModeRunner.run_audit_check(plan.full_audit_playbook, normalized, findings)

    table = Table(title=f"Ansible Assertion Check Results: {report.target_host}", show_lines=True)
    table.add_column("Task Name", width=40)
    table.add_column("Module", width=20)
    table.add_column("Assertion Status", width=15)
    table.add_column("Execution Output / Message", width=40)

    for res in report.task_results:
        color = "green" if res.status == "PASS" else "red"
        table.add_row(
            res.task_name,
            res.module_used,
            f"[{color} bold]{res.status}[/{color} bold]",
            res.message
        )

    console.print(table)
    summary_color = "green" if report.is_overall_success else "red"
    console.print(f"Overall Audit Result: [{summary_color} bold]{'ALL PASS' if report.is_overall_success else 'COMPLIANCE VIOLATIONS DETECTED'}[/{summary_color} bold] "
                  f"(Passed: {report.passed_tasks}/{report.total_tasks})")


def compliance_report_cmd(args):
    """Titania Nipper: Generate standalone executive compliance report."""
    filepath = Path(args.file)
    if not filepath.exists():
        console.print(f"[bold red]Error:[/bold red] File '{filepath}' not found.")
        sys.exit(1)

    content = filepath.read_text(encoding="utf-8", errors="replace")
    normalized = AgnosticParsingEngine.parse_configuration(content)
    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(normalized)

    rep = ComplianceReportGenerator.generate_report(normalized, findings)

    out_file = Path(args.output or f"{normalized.metadata.hostname}_security_audit.html")
    out_file.write_text(rep.html_report, encoding="utf-8")
    console.print(f"[bold green][OK] Titania Nipper-style Executive HTML Report saved to:[/bold green] {out_file.resolve()}")


def inventory_cmd(args):
    """Central Device Inventory Management."""
    inv = CentralInventoryManager()

    if args.inv_action == "list":
        devs = inv.get_devices(group=args.group)
        table = Table(title="Central Network Inventory (Multi-Vendor)", show_lines=True)
        table.add_column("Device Name", width=22)
        table.add_column("IP / Host", width=16)
        table.add_column("Vendor OS", width=18)
        table.add_column("Group", width=12)
        table.add_column("Environment", width=14)
        table.add_column("Last Audit Score", width=16)

        for d in devs:
            score_str = f"{d.last_audit_score}% ({d.last_audit_grade})" if d.last_audit_score is not None else "Not Audited"
            color = "green" if d.is_compliant else "yellow" if d.last_audit_score is not None else "dim"
            table.add_row(
                f"[bold]{d.name}[/bold]",
                d.host,
                d.vendor.value,
                d.group,
                d.environment,
                f"[{color}]{score_str}[/{color}]"
            )
        console.print(table)

    elif args.inv_action == "add":
        v_enum = Vendor(args.vendor) if args.vendor else Vendor.CISCO_IOS
        new_dev = NetworkDeviceEntry(
            name=args.name,
            host=args.host,
            vendor=v_enum,
            port=args.port,
            group=args.group or "routers",
            environment=args.env or "production",
            username=args.username
        )
        inv.add_device(new_dev)
        console.print(f"[bold green][OK] Added '{args.name}' ({args.host}) to inventory under group '{new_dev.group}'![/bold green]")

    elif args.inv_action == "export-ini":
        ini_content = inv.export_ansible_inventory_ini()
        if args.output:
            Path(args.output).write_text(ini_content, encoding="utf-8")
            console.print(f"[bold green][OK] Exported Ansible Inventory to:[/bold green] {Path(args.output).resolve()}")
        else:
            console.print(Panel(ini_content, title="Generated Ansible INI Inventory", border_style="cyan"))


def fleet_audit_cmd(args):
    """Executes parallel compliance auditing across the entire enterprise fleet."""
    console.print(Panel(
        f"[bold cyan]Launching Central Fleet Security Audit[/bold cyan]\n"
        f"Target Group: [bold]{args.group or 'All Enterprise Tiers'}[/bold] | Parallel Workers: {args.workers}",
        title="Fleet-Wide Compliance Orchestrator",
        border_style="cyan"
    ))

    orch = CentralFleetOrchestrator()
    report = orch.audit_fleet(group=args.group, max_workers=args.workers)

    grade_color = "green" if report.fleet_grade in ["A", "B"] else "yellow" if report.fleet_grade == "C" else "red"
    console.print(Panel(
        f"[bold]Fleet Posture Rating:[/bold] [{grade_color} bold]{report.fleet_compliance_percentage}% (Grade {report.fleet_grade})[/{grade_color} bold]\n"
        f"Total Devices: {report.total_devices} | Compliant: [green]{report.compliant_devices}[/green] | Vulnerable: [red]{report.vulnerable_devices}[/red]\n"
        f"Total Critical Gaps: [bold red]{report.total_critical_violations}[/bold red] | Total High Gaps: [yellow]{report.total_high_violations}[/yellow]",
        title="Fleet Compliance Posture Scorecard",
        border_style="blue"
    ))

    table = Table(title="Device-by-Device Fleet Audit Breakdown", show_lines=True)
    table.add_column("Device Name", width=22)
    table.add_column("IP Host", width=16)
    table.add_column("Vendor", width=18)
    table.add_column("Compliance %", width=14)
    table.add_column("Grade", width=10)
    table.add_column("Violations", width=12)
    table.add_column("Status", width=14)

    for d in report.device_summaries:
        status_color = "green" if d.is_compliant else "red"
        table.add_row(
            f"[bold]{d.device_name}[/bold]",
            d.host,
            d.vendor,
            f"{d.compliance_percentage}%",
            d.grade,
            f"[red]{d.violations_count}[/red] (Crit: {d.critical_count})",
            f"[{status_color} bold]{'COMPLIANT' if d.is_compliant else 'NON-COMPLIANT'}[/{status_color} bold]"
        )

    console.print(table)


def export_role_cmd(args):
    """Generates standard Ansible Role & AWX project bundle."""
    out_dir = Path(args.output or "./ansible_network_project")
    AnsibleRoleGenerator.generate_project(out_dir)

    console.print(Panel(
        f"[bold green][OK] Enterprise Ansible Role Project Generated Successfully![/bold green]\n\n"
        f"Project Root: [bold cyan]{out_dir.resolve()}[/bold cyan]\n"
        f"Structure:\n"
        f"  ├── ansible.cfg\n"
        f"  ├── inventory.ini\n"
        f"  ├── site.yml (Master Orchestration Playbook)\n"
        f"  └── roles/network_hardening/\n"
        f"      ├── tasks/ (cisco_ios.yml, juniper_junos.yml, fortinet_fortios.yml)\n"
        f"      ├── defaults/\n"
        f"      ├── vars/\n"
        f"      ├── handlers/\n"
        f"      └── meta/\n\n"
        f"Ready to import directly into Red Hat Ansible Automation Platform / AWX / Tower!",
        title="Ansible Role Generator",
        border_style="green"
    ))


def scan_remote_cmd(args):
    console.print(Panel(
        f"[bold cyan]Target Host:[/bold cyan] {args.target}\n"
        f"[dim]Scanning Zero-Trust Management Plane Protocols...[/dim]",
        title="Remote Perimeter Vulnerability Scanner",
        border_style="blue"
    ))

    scanner = RemotePerimeterScanner(timeout=args.timeout)
    ports = [int(p) for p in args.ports.split(",")] if args.ports else None

    result = scanner.scan_host(args.target, ports=ports)

    table = Table(title=f"Perimeter Scan Report: {result.target} ({result.target_ip})", show_lines=True)
    table.add_column("Port", width=10)
    table.add_column("Service Guess", width=15)
    table.add_column("State", width=10)
    table.add_column("Banner / TLS Information", width=40)
    table.add_column("Security Risk Flag", width=30)

    for p in result.open_ports:
        table.add_row(
            f"{p.port}/{p.protocol.upper()}",
            p.service_guess,
            "[bold green]OPEN[/bold green]",
            f"[dim]{p.banner or 'No banner'}[/dim]",
            f"[bold red]{p.security_flag}[/bold red]" if p.security_flag else "[green]Normal[/green]"
        )

    console.print(table)
    risk_color = "red" if result.perimeter_risk_score in ["CRITICAL", "HIGH"] else "green"
    console.print(f"Overall Perimeter Risk: [{risk_color} bold]{result.perimeter_risk_score}[/{risk_color} bold]")


def validate_playbook_cmd(args):
    filepath = Path(args.file)
    if not filepath.exists():
        console.print(f"[bold red]Error:[/bold red] File '{filepath}' not found.")
        sys.exit(1)

    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()

    res = DeterministicAnsibleASTLinter.lint_playbook(content, expected_target_host=args.host)
    if res.is_valid:
        console.print(Panel(
            f"[bold green][OK] Playbook AST Certified Clean![/bold green]\n"
            f"Tasks Analyzed: {res.tasks_analyzed}\n"
            f"Modules Detected: {', '.join(res.modules_detected)}\n"
            f"Zero shell injection tasks. Target host scope verified.",
            title="AST Validation Gate: PASSED",
            border_style="green"
        ))
    else:
        console.print(Panel(
            f"[bold red][X] AST VALIDATION FAILED - EXECUTION BLOCKED[/bold red]\n\n"
            f"Violations:\n" + "\n".join(f"  * {e}" for e in res.errors),
            title="AST Validation Gate: REJECTED",
            border_style="red"
        ))
        sys.exit(1)


def server_cmd(args):
    import uvicorn
    console.print(Panel(
        f"[bold green]Launching InfraSecOps Enterprise Web Console & REST API[/bold green]\n"
        f"Server URL: [bold cyan]http://{args.host}:{args.port}[/bold cyan]\n"
        f"Interactive API Docs: [bold cyan]http://{args.host}:{args.port}/docs[/bold cyan]",
        title="InfraSecOps Enterprise Console",
        border_style="cyan"
    ))
    uvicorn.run("secops.server.api:app", host=args.host, port=args.port, reload=False)


def pull_cmd(args):
    """Pulls running-config live from router, switch, or firewall over SSH."""
    collector = CredentialedCollector()
    v_enum = Vendor(args.vendor) if args.vendor and args.vendor != "auto" else None

    console.print(Panel(
        f"[bold cyan]Connecting to Live Device:[/bold cyan] {args.host}:{args.port}\n"
        f"Username: {args.username} | Vendor: {args.vendor}",
        title="Live Configuration Pull Engine",
        border_style="cyan"
    ))

    result = collector.pull_live_config(
        host=args.host,
        username=args.username,
        password=args.password,
        port=args.port,
        vendor=v_enum
    )

    if result.get("status") == "success":
        out_file = Path(args.output or f"{args.host}_running.cfg")
        out_file.write_text(result["running_config"], encoding="utf-8")
        console.print(Panel(
            f"[bold green][OK] Successfully pulled running-config from {args.host}![/bold green]\n"
            f"Config Size: {len(result['running_config'])} bytes | SHA-256: {result['hash_sha256'][:16]}...\n"
            f"Saved to: [bold cyan]{out_file.resolve()}[/bold cyan]",
            title="Pull Success",
            border_style="green"
        ))
    else:
        console.print(Panel(
            f"[bold red][X] Failed to pull config from {args.host}[/bold red]\n"
            f"Error: {result.get('error')}",
            title="Pull Error",
            border_style="red"
        ))
        sys.exit(1)


def push_cmd(args):
    """Pushes configuration commands directly to live router, switch, or firewall."""
    collector = CredentialedCollector()
    v_enum = Vendor(args.vendor) if args.vendor and args.vendor != "auto" else None

    commands = []
    if args.file:
        f_path = Path(args.file)
        if not f_path.exists():
            console.print(f"[bold red]Error:[/bold red] Commands file '{f_path}' not found.")
            sys.exit(1)
        commands = [l.strip() for l in f_path.read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("!")]
    elif args.commands:
        commands = [c.strip() for c in args.commands.split(",") if c.strip()]
    else:
        console.print("[bold red]Error:[/bold red] Specify either --commands \"cmd1, cmd2\" or --file <commands_file>.")
        sys.exit(1)

    console.print(Panel(
        f"[bold cyan]Pushing Configuration to:[/bold cyan] {args.host}:{args.port}\n"
        f"Commands to apply ({len(commands)}):\n" + "\n".join(f"  > {c}" for c in commands),
        title="Live Configuration Push Engine",
        border_style="yellow"
    ))

    result = collector.push_live_configuration(
        host=args.host,
        username=args.username,
        commands=commands,
        password=args.password,
        port=args.port,
        vendor=v_enum
    )

    if result.get("status") == "success":
        table = Table(title=f"Configuration Push Execution Log: {args.host}", show_lines=True)
        table.add_column("Command Executed", width=40)
        table.add_column("Device CLI Response", width=50)

        for item in result.get("execution_log", []):
            table.add_row(item["command"], item["response"] or "[green][OK] Applied successfully[/green]")

        console.print(table)
        console.print(f"[bold green][OK] Configuration successfully committed to {args.host} NVRAM![/bold green]")
    else:
        console.print(Panel(
            f"[bold red][X] Push Failed on {args.host}[/bold red]\n"
            f"Error: {result.get('error')}",
            title="Push Error",
            border_style="red"
        ))
        sys.exit(1)


def audit_remote_cmd(args):
    """Pulls running config from remote device and runs full audit pipeline."""
    collector = CredentialedCollector()
    v_enum = Vendor(args.vendor) if args.vendor and args.vendor != "auto" else None

    console.print(Panel(
        f"[bold cyan]Connecting to Remote Device for Live Audit:[/bold cyan] {args.host}:{args.port}",
        title="Remote Live Audit",
        border_style="cyan"
    ))

    result = collector.pull_live_config(
        host=args.host,
        username=args.username,
        password=args.password,
        port=args.port,
        vendor=v_enum
    )

    if result.get("status") != "success":
        console.print(f"[bold red]Error connecting to {args.host}:[/bold red] {result.get('error')}")
        sys.exit(1)

    content = result["running_config"]
    normalized = AgnosticParsingEngine.parse_configuration(content, vendor=v_enum)
    normalized.metadata.hostname = args.host

    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(normalized)

    comp_report = ComplianceReportGenerator.generate_report(normalized, findings)
    score = comp_report.scorecard

    console.print(Panel(
        f"[bold]Remote Host:[/bold] {args.host} ({normalized.metadata.vendor.value})\n"
        f"[bold]Compliance Rating:[/bold] {score.overall_compliance_percentage}% (Grade {score.grade})\n"
        f"Violations Found: [red bold]{len(findings)}[/red bold]",
        title="Live Audit Results",
        border_style="green"
    ))

    # Synthesize remediation
    synth = PlaybookSynthesisEngine(rag_engine=rag)
    plan = synth.synthesize_remediation_plan(normalized, findings, content, target_inventory_host=args.host)

    if args.output:
        out_path = Path(args.output)
        out_path.write_text(plan.full_remediation_playbook, encoding="utf-8")
        console.print(f"[bold green][OK] Synthesized Remediation Playbook written to:[/bold green] {out_path.resolve()}")
    else:
        console.print("\n[bold cyan]Synthesized Ansible Remediation Playbook Preview:[/bold cyan]")
        syntax = Syntax(plan.full_remediation_playbook[:1000] + "\n# ... (use --output to save)", "yaml", theme="monokai", line_numbers=True)
        console.print(syntax)


def template_cmd(args):
    if args.tmpl_action == "render":
        try:
            vendor = Vendor(args.vendor)
        except ValueError:
            vendor = Vendor.CISCO_IOS
        params = GoldenBaselineParameters(
            hostname=args.hostname or "CORE-SEC-01",
            domain_name=args.domain or "enterprise.corp",
            syslog_servers=[s.strip() for s in args.syslog.split(",")] if args.syslog else ["10.10.10.50"],
            ntp_servers=[s.strip() for s in args.ntp.split(",")] if args.ntp else ["10.10.10.10"],
        )
        rendered = GoldenTemplateEngine.render_template(vendor=vendor, params=params)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
            console.print(f"[bold green][OK] Rendered golden configuration written to:[/bold green] {args.output}")
        else:
            console.print(Syntax(rendered, "yaml" if "paloalto" in vendor.value else "text", theme="monokai", line_numbers=True))

    elif args.tmpl_action == "check":
        cfg_path = Path(args.config)
        if not cfg_path.exists():
            console.print(f"[bold red]Error:[/bold red] Config file '{cfg_path}' not found.")
            sys.exit(1)
        raw_config = cfg_path.read_text(encoding="utf-8", errors="replace")
        vendor = None
        if args.vendor and args.vendor != "auto":
            try:
                vendor = Vendor(args.vendor)
            except ValueError:
                pass
        state = AgnosticParsingEngine.parse_configuration(raw_config, vendor=vendor)
        params = GoldenBaselineParameters(
            syslog_servers=[s.strip() for s in args.syslog.split(",")] if args.syslog else ["10.10.10.50"],
            ntp_servers=[s.strip() for s in args.ntp.split(",")] if args.ntp else ["10.10.10.10"],
        )
        result = GoldenTemplateEngine.audit_against_golden_baseline(state, raw_config, params)
        color = "green" if result.compliant else "red"
        console.print(Panel(
            f"Baseline Compliance Score: [{color} bold]{result.compliance_score}%[/{color} bold] "
            f"({result.passed_checks}/{result.total_checks} Checks Passed)\n"
            f"Status: [{'bold green' if result.compliant else 'bold red'}]{'COMPLIANT' if result.compliant else 'NON-COMPLIANT'}[/]",
            title="Golden Baseline Policy Audit",
            border_style=color
        ))
        if result.violations:
            table = Table(title="Golden Baseline Deviations", border_style="red")
            table.add_column("Security Deviation", style="bold red")
            table.add_column("Required Baseline Remediation", style="green")
            for v, r in zip(result.violations, result.remediations):
                table.add_row(v, r)
            console.print(table)


def scheduler_cmd(args):
    scheduler = ContinuousAuditScheduler()
    if args.sched_action == "status":
        st = scheduler.get_status()
        cfg = st["config"]
        status_text = "[bold green]ONLINE[/bold green]" if cfg["is_running"] else "[dim]STOPPED[/dim]"
        console.print(Panel(
            f"Scheduler Status: {status_text}\n"
            f"Interval: [cyan]{cfg['interval_minutes']} minutes[/cyan] | Alert Threshold: [yellow]{cfg['alert_threshold']}%[/yellow]\n"
            f"Last Run: [dim]{cfg.get('last_run_timestamp') or 'None'}[/dim] | Total Completed: [bold]{cfg.get('total_runs_completed', 0)}[/bold]\n"
            f"Alert Webhook: [dim]{cfg.get('webhook_url') or 'None configured'}[/dim]",
            title="Continuous Compliance Audit Scheduler",
            border_style="cyan"
        ))
    elif args.sched_action == "run-now":
        console.print("[cyan][*] Executing immediate fleet compliance audit cycle...[/cyan]")
        record = scheduler.execute_scheduled_audit()
        grade_color = "green" if record.fleet_grade in ["A", "B"] else "yellow" if record.fleet_grade == "C" else "red"
        console.print(Panel(
            f"Run ID: [bold]{record.run_id}[/bold] | Devices Audited: [bold]{record.total_devices}[/bold]\n"
            f"Fleet Compliance: [{grade_color} bold]{record.fleet_compliance_percentage:.1f}% (Grade {record.fleet_grade})[/{grade_color} bold]\n"
            f"Compliant: [green]{record.compliant_devices}[/green] | Vulnerable: [red]{record.vulnerable_devices}[/red]\n"
            f"Critical Violations: [bold red]{record.total_critical_violations}[/bold red]\n"
            f"Alert Triggered: [{'bold red' if record.alert_triggered else 'bold green'}]{record.alert_triggered}[/]",
            title="Scheduled Fleet Audit Result",
            border_style=grade_color
        ))
    elif args.sched_action == "history":
        history = scheduler.history
        if not history:
            console.print("[yellow]No historical audit execution records found.[/yellow]")
            return
        table = Table(title="Continuous Audit Execution History", border_style="cyan")
        table.add_column("Run ID", style="bold")
        table.add_column("Timestamp")
        table.add_column("Devices")
        table.add_column("Compliance %")
        table.add_column("Grade")
        table.add_column("Criticals")
        table.add_column("Alert")
        for h in history[-15:]:
            g_col = "green" if h.fleet_compliance_percentage >= 80 else "red"
            a_col = "bold red" if h.alert_triggered else "green"
            table.add_row(
                h.run_id,
                h.timestamp[:19].replace("T", " "),
                str(h.total_devices),
                f"[{g_col}]{h.fleet_compliance_percentage:.1f}%[/{g_col}]",
                f"[{g_col}]{h.fleet_grade}[/{g_col}]",
                str(h.total_critical_violations),
                f"[{a_col}]{'YES' if h.alert_triggered else 'CLEAN'}[/{a_col}]"
            )
        console.print(table)


def vault_cmd(args):
    if args.vault_action == "encrypt":
        encrypted = AnsibleVaultHandler.encrypt(args.text, args.password)
        console.print(Panel(encrypted, title="Ansible Vault 1.1 AES-256 Encrypted Payload", border_style="green"))
    elif args.vault_action == "decrypt":
        filepath = Path(args.file)
        if not filepath.exists():
            console.print(f"[bold red]Error:[/bold red] Vault file '{filepath}' not found.")
            sys.exit(1)
        vault_text = filepath.read_text(encoding="utf-8")
        decrypted = AnsibleVaultHandler.decrypt(vault_text, args.password)
        console.print(Panel(decrypted, title="Decrypted Secret Payload", border_style="cyan"))


def main():
    parser = argparse.ArgumentParser(
        prog="secops-net",
        description="Unified Enterprise SecOps: Ansible Automation + Nipper Auditing + NCM Drift + Nmap Discovery"
    )
    subparsers = parser.add_subparsers(dest="command", help="SecOps subcommands")

    # pull (Live SSH Pull)
    pull_parser = subparsers.add_parser("pull", help="Pull running-config from live router/switch/firewall over SSH")
    pull_parser.add_argument("host", help="Device IP address or hostname")
    pull_parser.add_argument("--username", "-u", required=True, help="SSH username")
    pull_parser.add_argument("--password", "-p", default=None, help="SSH password")
    pull_parser.add_argument("--port", type=int, default=22, help="SSH port")
    pull_parser.add_argument("--vendor", default="auto", help="Vendor OS (cisco_ios, juniper_junos, fortinet_fortios, paloalto_panos)")
    pull_parser.add_argument("--output", "-o", default=None, help="Output file path to save pulled config")

    # push (Live Configuration Push)
    push_parser = subparsers.add_parser("push", help="Push configuration commands directly to live network device")
    push_parser.add_argument("host", help="Device IP address or hostname")
    push_parser.add_argument("--username", "-u", required=True, help="SSH username")
    push_parser.add_argument("--password", "-p", default=None, help="SSH password")
    push_parser.add_argument("--port", type=int, default=22, help="SSH port")
    push_parser.add_argument("--vendor", default="auto", help="Vendor OS")
    push_parser.add_argument("--commands", "-c", default=None, help="Comma-separated commands, e.g. 'no ip http server, transport input ssh'")
    push_parser.add_argument("--file", "-f", default=None, help="Path to text file containing CLI commands")

    # audit-remote (Pull + Audit in 1 command)
    rem_audit_parser = subparsers.add_parser("audit-remote", help="Pull config live over SSH and audit immediately")
    rem_audit_parser.add_argument("host", help="Device IP address or hostname")
    rem_audit_parser.add_argument("--username", "-u", required=True, help="SSH username")
    rem_audit_parser.add_argument("--password", "-p", default=None, help="SSH password")
    rem_audit_parser.add_argument("--port", type=int, default=22, help="SSH port")
    rem_audit_parser.add_argument("--vendor", default="auto", help="Vendor OS")
    rem_audit_parser.add_argument("--output", "-o", default=None, help="Output path for remediation Ansible playbook")

    # audit-config
    audit_parser = subparsers.add_parser("audit-config", help="Audit local or offline config file")
    audit_parser.add_argument("file", help="Path to configuration file")
    audit_parser.add_argument("--vendor", default="auto", help="Vendor OS")
    audit_parser.add_argument("--host", default=None, help="Target inventory hostname")
    audit_parser.add_argument("--output", "-o", default=None, help="Output path for remediation Ansible playbook")

    # drift (ManageEngine NCM)
    drift_parser = subparsers.add_parser("drift", help="ManageEngine NCM: Analyze configuration drift against baseline")
    drift_parser.add_argument("baseline", help="Path to baseline gold standard config")
    drift_parser.add_argument("current", help="Path to current running config")

    # run-audit (Ansible Check Mode)
    run_audit_parser = subparsers.add_parser("run-audit", help="Ansible Auditing: Execute non-destructive check mode assertions")
    run_audit_parser.add_argument("file", help="Path to configuration file to audit")

    # compliance-report (Titania Nipper)
    comp_parser = subparsers.add_parser("compliance-report", help="Titania Nipper: Generate executive compliance HTML report")
    comp_parser.add_argument("file", help="Path to configuration file")
    comp_parser.add_argument("--output", "-o", default=None, help="Output HTML file path")

    # scan-remote (Nmap discovery)
    scan_parser = subparsers.add_parser("scan-remote", help="Run uncredentialed perimeter scanner")
    scan_parser.add_argument("target", help="IP address or hostname to probe")
    scan_parser.add_argument("--ports", default=None, help="Comma-separated port list")
    scan_parser.add_argument("--timeout", type=float, default=2.0, help="Socket timeout seconds")

    # validate-playbook (AST linter)
    val_parser = subparsers.add_parser("validate-playbook", help="Run deterministic AST linter on a playbook")
    val_parser.add_argument("file", help="Path to playbook YAML file")
    val_parser.add_argument("--host", default=None, help="Expected target host scope")

    # inventory
    inv_parser = subparsers.add_parser("inventory", help="Central multi-vendor device inventory manager")
    inv_sub = inv_parser.add_subparsers(dest="inv_action", required=True)
    inv_list = inv_sub.add_parser("list", help="List registered network devices")
    inv_list.add_argument("--group", default=None, help="Filter by group")
    inv_add = inv_sub.add_parser("add", help="Add new device to inventory")
    inv_add.add_argument("name", help="Device name/hostname")
    inv_add.add_argument("host", help="IP address or FQDN")
    inv_add.add_argument("--vendor", default="cisco_ios", help="Vendor OS")
    inv_add.add_argument("--group", default="routers", help="Group name")
    inv_add.add_argument("--port", type=int, default=22, help="Port")
    inv_add.add_argument("--env", default="production", help="Environment")
    inv_add.add_argument("--username", default=None, help="Default username")
    inv_exp = inv_sub.add_parser("export-ini", help="Export inventory to Ansible INI")
    inv_exp.add_argument("--output", "-o", default=None, help="Output file path")

    # fleet-audit
    fleet_parser = subparsers.add_parser("fleet-audit", help="Run parallel security audit across entire enterprise fleet")
    fleet_parser.add_argument("--group", default=None, help="Target device group")
    fleet_parser.add_argument("--workers", type=int, default=10, help="Concurrent worker threads")

    # export-role (Ansible Role & AWX Bundle)
    role_parser = subparsers.add_parser("export-role", help="Export standard Ansible Role & AWX/Tower project bundle")
    role_parser.add_argument("--output", "-o", default="./ansible_network_project", help="Output directory")

    # template (Golden Baselines)
    tmpl_parser = subparsers.add_parser("template", help="Golden configuration baseline generator & auditor")
    tmpl_sub = tmpl_parser.add_subparsers(dest="tmpl_action", required=True)
    tmpl_rend = tmpl_sub.add_parser("render", help="Render parameterized golden hardening baseline")
    tmpl_rend.add_argument("--vendor", default="cisco_ios", help="Vendor OS (cisco_ios, juniper_junos, fortinet_fortios, paloalto_panos, arista_eos)")
    tmpl_rend.add_argument("--hostname", default="CORE-SEC-01", help="Target hostname")
    tmpl_rend.add_argument("--domain", default="enterprise.corp", help="Corporate domain")
    tmpl_rend.add_argument("--syslog", default="10.10.10.50,10.10.10.51", help="Comma-separated syslog IPs")
    tmpl_rend.add_argument("--ntp", default="10.10.10.10,10.10.10.11", help="Comma-separated NTP IPs")
    tmpl_rend.add_argument("--output", "-o", default=None, help="Output file path")

    tmpl_chk = tmpl_sub.add_parser("check", help="Audit device config against golden baseline")
    tmpl_chk.add_argument("config", help="Path to raw running configuration file")
    tmpl_chk.add_argument("--vendor", default="auto", help="Vendor OS")
    tmpl_chk.add_argument("--syslog", default="10.10.10.50", help="Required corporate syslog server")
    tmpl_chk.add_argument("--ntp", default="10.10.10.10", help="Required corporate NTP server")

    # scheduler (Continuous Compliance Monitoring)
    sched_parser = subparsers.add_parser("scheduler", help="Continuous automated fleet audit scheduler")
    sched_sub = sched_parser.add_subparsers(dest="sched_action", required=True)
    sched_sub.add_parser("status", help="Show continuous scheduler status and settings")
    sched_sub.add_parser("run-now", help="Execute immediate continuous audit cycle and record history")
    sched_sub.add_parser("history", help="Show historical fleet audit execution log")

    # vault (Ansible Vault Encryption/Decryption)
    vault_parser = subparsers.add_parser("vault", help="Ansible Vault 1.1 AES-256 credential utility")
    vault_sub = vault_parser.add_subparsers(dest="vault_action", required=True)
    vault_enc = vault_sub.add_parser("encrypt", help="Encrypt plaintext into Ansible Vault format")
    vault_enc.add_argument("text", help="Plaintext password or token to encrypt")
    vault_enc.add_argument("--password", "-p", required=True, help="Vault encryption password")

    vault_dec = vault_sub.add_parser("decrypt", help="Decrypt Ansible Vault file")
    vault_dec.add_argument("file", help="Path to file containing $ANSIBLE_VAULT payload")
    vault_dec.add_argument("--password", "-p", required=True, help="Vault decryption password")

    # server
    srv_parser = subparsers.add_parser("server", help="Launch FastAPI and Web Dashboard")
    srv_parser.add_argument("--host", default="0.0.0.0", help="Bind address")
    srv_parser.add_argument("--port", type=int, default=8000, help="Port number")

    args = parser.parse_args()

    if args.command == "audit-config":
        audit_config_cmd(args)
    elif args.command == "pull":
        pull_cmd(args)
    elif args.command == "push":
        push_cmd(args)
    elif args.command == "audit-remote":
        audit_remote_cmd(args)
    elif args.command == "drift":
        drift_cmd(args)
    elif args.command == "run-audit":
        run_audit_cmd(args)
    elif args.command == "compliance-report":
        compliance_report_cmd(args)
    elif args.command == "scan-remote":
        scan_remote_cmd(args)
    elif args.command == "validate-playbook":
        validate_playbook_cmd(args)
    elif args.command == "inventory":
        inventory_cmd(args)
    elif args.command == "fleet-audit":
        fleet_audit_cmd(args)
    elif args.command == "export-role":
        export_role_cmd(args)
    elif args.command == "template":
        template_cmd(args)
    elif args.command == "scheduler":
        scheduler_cmd(args)
    elif args.command == "vault":
        vault_cmd(args)
    elif args.command == "server" or not args.command:
        if not hasattr(args, "host") or args.host is None:
            args.host = "0.0.0.0"
        if not hasattr(args, "port") or args.port is None:
            args.port = 8000
        server_cmd(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
