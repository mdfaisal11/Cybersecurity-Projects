"""
Tests for Module 3: Security Knowledge RAG Engine & Vector Search.
"""

from pathlib import Path
from secops.config import SAMPLES_DIR
from secops.engine.parser import AgnosticParsingEngine
from secops.engine.rag import SecurityKnowledgeRAGEngine, LightweightVectorStore, RAGDocument
from secops.config import Severity


def test_vector_store_semantic_search():
    store = LightweightVectorStore()
    docs = [
        RAGDocument(
            doc_id="DOC-1",
            doc_type="cis",
            vendor="cisco_ios",
            title="Disable Telnet Management Protocol",
            content="Telnet transmits cleartext passwords over the wire. Use SSHv2 instead.",
            severity=Severity.CRITICAL,
            metadata={}
        ),
        RAGDocument(
            doc_id="DOC-2",
            doc_type="cis",
            vendor="cisco_ios",
            title="Configure NTP Authenticated Time Synchronization",
            content="NTP synchronization ensures accurate forensics and logging timestamps.",
            severity=Severity.MEDIUM,
            metadata={}
        )
    ]
    store.build_index(docs)

    results = store.search("plaintext telnet credentials", top_k=1)
    assert len(results) > 0
    top_doc, score = results[0]
    assert top_doc.doc_id == "DOC-1"
    assert score > 0.1


def test_rag_evaluation_on_cisco():
    cisco_cfg = (SAMPLES_DIR / "cisco_ios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(cisco_cfg)

    rag = SecurityKnowledgeRAGEngine()
    findings = rag.evaluate_normalized_state(state)

    finding_ids = [f.id for f in findings]
    assert "CIS-CISCO-1.1" in finding_ids  # Telnet check
    assert "CIS-CISCO-1.4" in finding_ids  # HTTP server check
    assert "CIS-CISCO-1.5" in finding_ids  # SNMP check
    assert "CIS-CISCO-4.1" in finding_ids  # Any-any ACL check
