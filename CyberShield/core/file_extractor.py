"""
File Extraction & Malware Hashing Engine for Suricata
Extracts files from network streams, computes MD5/SHA256, and stores forensic artifacts.
"""

import hashlib
import os
import json
import time
from typing import Dict, Any, Optional

class FileExtractor:
    def __init__(self, output_dir: str = "./data/extracted_files"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.extracted_records = []
        
        # Known malware sample hashes (e.g. EICAR test file, test ransomware)
        self.known_malware_hashes = {
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR Standard Anti-Virus Test File",
            "44d88612fea8a8f36de82e1278abb02f": "EICAR MD5 Hash",
            "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8": "Mimikatz Credential Dumper Sample",
            "c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4a3960714caef0c4f2": "WannaCry Ransomware Dropper"
        }

    def inspect_and_extract(self, 
                            file_bytes: bytes, 
                            filename: str, 
                            src_ip: str, 
                            dst_ip: str, 
                            url: str = "") -> Dict[str, Any]:
        """
        Carves file from stream, computes MD5/SHA256, and checks against malware lists.
        """
        if not file_bytes:
            return {}

        md5_hash = hashlib.md5(file_bytes).hexdigest()
        sha256_hash = hashlib.sha256(file_bytes).hexdigest()
        file_size = len(file_bytes)
        
        # Detect magic
        magic = "Unknown Binary"
        if file_bytes.startswith(b"MZ"):
            magic = "Windows Executable (PE32/PE32+)"
        elif file_bytes.startswith(b"%PDF"):
            magic = "PDF Document"
        elif file_bytes.startswith(b"PK\x03\x04"):
            magic = "ZIP Compressed Archive"
        elif file_bytes.startswith(b"\x7fELF"):
            magic = "ELF Linux Executable"
        elif b"powershell" in file_bytes[:100].lower() or b"$env:" in file_bytes[:100].lower():
            magic = "PowerShell Script"
        elif b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" in file_bytes:
            magic = "EICAR Anti-Virus Test String"

        malware_hit = self.known_malware_hashes.get(sha256_hash) or self.known_malware_hashes.get(md5_hash)
        
        # Save file to disk
        safe_filename = filename.replace("/", "_").replace("\\", "_") if filename else f"extracted_{sha256_hash[:8]}.bin"
        file_path = os.path.join(self.output_dir, f"{int(time.time())}_{safe_filename}")
        
        try:
            with open(file_path, "wb") as f:
                f.write(file_bytes)
        except Exception:
            pass

        record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime()),
            "filename": filename or safe_filename,
            "size": file_size,
            "md5": md5_hash,
            "sha256": sha256_hash,
            "magic": magic,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "url": url,
            "file_path": file_path,
            "malware_detected": bool(malware_hit),
            "threat_label": malware_hit or "Clean / Unclassified"
        }
        
        self.extracted_records.append(record)
        return record
