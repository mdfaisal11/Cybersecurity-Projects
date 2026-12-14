"""
Tests for Module 1: Ansible Vault Encryption & Remote Perimeter Scanner.
"""

import pytest
from secops.engine.collector import AnsibleVaultHandler
from secops.engine.scanner import RemotePerimeterScanner


def test_ansible_vault_roundtrip():
    secret_data = "cisco_enable_secret_99881122"
    password = "MasterVaultSecretKey@2026"

    encrypted_vault_text = AnsibleVaultHandler.encrypt(secret_data, password)
    assert "$ANSIBLE_VAULT;1.1;AES256" in encrypted_vault_text

    decrypted = AnsibleVaultHandler.decrypt(encrypted_vault_text, password)
    assert decrypted == secret_data


def test_ansible_vault_invalid_password():
    secret_data = "sensitive_data"
    encrypted = AnsibleVaultHandler.encrypt(secret_data, "correct_pass")

    with pytest.raises(ValueError, match="Vault authentication failed"):
        AnsibleVaultHandler.decrypt(encrypted, "wrong_password")


def test_perimeter_scanner_probing():
    scanner = RemotePerimeterScanner(timeout=0.2)
    # Probing localhost closed port
    result = scanner.scan_host("127.0.0.1", ports=[23, 69])
    assert result.target == "127.0.0.1"
    assert result.total_ports_probed == 2
    assert isinstance(result.open_ports, list)
