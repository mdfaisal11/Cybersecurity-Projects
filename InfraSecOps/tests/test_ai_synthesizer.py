"""
Tests for Module 4: Tripartite Playbook Synthesizer & Blast Radius Analyzer.
"""

from pathlib import Path
from secops.config import SAMPLES_DIR
from secops.engine.parser import AgnosticParsingEngine
from secops.engine.rag import SecurityKnowledgeRAGEngine
from secops.engine.ai_synthesizer import PlaybookSynthesisEngine
from secops.engine.blast_radius import PredictiveBlastRadiusParser


def test_tripartite_playbook_generation():
    cisco_cfg = (SAMPLES_DIR / "cisco_ios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(cisco_cfg)

    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(state)

    synth = PlaybookSynthesisEngine(rag_engine=rag)
    plan = synth.synthesize_remediation_plan(
        state=state,
        findings=findings,
        original_raw_config=cisco_cfg
    )

    # Verify 3 distinct components are synthesized for each finding
    for comp in plan.playbook_components:
        assert comp.audit_task_yaml
        assert comp.remediation_task_yaml
        assert comp.rollback_task_yaml

    # Verify full playbooks
    assert "cisco.ios.ios_config" in plan.full_remediation_playbook
    assert "transport input ssh" in plan.full_remediation_playbook
    assert "cisco.ios.ios_command" in plan.full_audit_playbook
    assert "hosts: CORE-ROUTER-EDGE01" in plan.full_remediation_playbook


def test_blast_radius_parser():
    cisco_cfg = (SAMPLES_DIR / "cisco_ios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(cisco_cfg)

    dangerous_playbook = """
- name: Risky Play
  hosts: CORE-ROUTER-EDGE01
  tasks:
    - name: Change Default Route
      cisco.ios.ios_config:
        lines:
          - no ip route 0.0.0.0 0.0.0.0
    - name: Modify VTY
      cisco.ios.ios_config:
        lines:
          - transport input none
        parents: line vty 0 15
"""
    report = PredictiveBlastRadiusParser.evaluate(state, dangerous_playbook)
    assert report.score in ["HIGH", "CRITICAL"]
    assert report.numerical_risk >= 50
    assert any("Routing Disruption Hazard" in r for r in report.risks)
    assert any("Management Plane Modification" in r for r in report.risks)
