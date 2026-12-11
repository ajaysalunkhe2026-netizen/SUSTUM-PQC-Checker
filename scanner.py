#!/usr/bin/env python3
import os
import re
import ast
import json

class CryptoASTVisitor(ast.NodeVisitor):
    def __init__(self, filename):
        self.filename = filename
        self.findings = []

    def visit_Call(self, node):
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        if any(term in func_name.lower() for term in ["rsa", "dsa", "ec", "aes", "sha1", "cipher", "generate_private_key"]):
            self.findings.append({
                "location": f"{self.filename}:{node.lineno}",
                "asset_type": "Algorithm",
                "algorithm": "RSA-2048" if "rsa" in func_name.lower() else "Cryptographic Function",
                "key_size": "2048" if "rsa" in func_name.lower() else "Unknown",
                "purpose": "Signature" if "sign" in func_name.lower() or "rsa" in func_name.lower() else "Encryption",
                "protocol": "-",
                "library": "cryptography/PyCrypto",
                "vulnerable": True,
                "confidence": "Confirmed via AST",
                "notes": f"Strict AST match on function call: {func_name}"
            })
        self.generic_visit(node)

PATTERNS = [
    {
        "regex": re.compile(r"(RSA[-_]?\d{3,4}|AES[-_]?[12560]{2,3}|ECDSA|ECDH|SHA-1|TLS[-_]?[1023\.]{1,3})", re.IGNORECASE),
        "asset_type": "Algorithm",
        "purpose": "Signature"
    }
]

def scan_file(filepath):
    findings = []
    ext = os.path.splitext(filepath)[1].lower()
    rel_path = os.path.basename(filepath)

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
            lines = content.splitlines()
    except Exception:
        return findings

    if ext == ".py":
        try:
            tree = ast.parse(content, filename=filepath)
            visitor = CryptoASTVisitor(rel_path)
            visitor.visit(tree)
            if visitor.findings:
                return visitor.findings
        except SyntaxError:
            pass

    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        
        if ext in [".js", ".ts", ".java", ".go", ".c", ".cpp"] and (stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")):
            continue
        if ext == ".py" and stripped.startswith("#"):
            continue
        if ext in [".env", ".yaml", ".yml"] and stripped.startswith("#"):
            continue

        for p in PATTERNS:
            match = p["regex"].search(line)
            if match:
                algo = match.group(1).upper()
                is_vulnerable = True
                confidence = "Confirmed" if ext == ".py" else "Suspected (Runtime Config / Context Match)"
                if "AES-256" in algo or "SHA-256" in algo or "TLS-1.3" in algo:
                    is_vulnerable = False
                    confidence = "Already Safe"

                findings.append({
                    "location": f"{rel_path}:{idx}",
                    "asset_type": p["asset_type"],
                    "algorithm": algo,
                    "key_size": "2048" if "RSA" in algo else ("256" if "AES" in algo else "Unknown"),
                    "purpose": "Signature" if "RSA" in algo or "ECDSA" in algo else ("Encryption" if "AES" in algo else "Key Exchange"),
                    "protocol": "TLS 1.2" if "TLS" in algo else "-",
                    "library": "Config / Environment Variable" if ext in [".env", ".json", ".yaml"] else "-",
                    "vulnerable": is_vulnerable,
                    "confidence": confidence,
                    "notes": f"Detected in {ext.upper()} file (Static & Runtime Config check)."
                })

    return findings

# SBOM Parsing for Node.js
def parse_package_json(filepath, rel_path):
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            for pkg, ver in deps.items():
                findings.append({
                    "location": f"{rel_path}",
                    "asset_type": "Dependency",
                    "algorithm": pkg, 
                    "key_size": ver,  
                    "purpose": "Library",
                    "protocol": "-",
                    "library": pkg,
                    "vulnerable": False, 
                    "confidence": "Confirmed via Manifest",
                    "notes": "Extracted for SBOM generation."
                })
    except Exception:
        pass
    return findings

# SBOM Parsing for Python
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9,._-]+\])?)\s*(.*)$")
_SPEC_START_RE = re.compile(r"(==|===|!=|<=|>=|~=|<|>)")

def _strip_req_comment(line):
    # PEP 508: URLs may contain '#'. Only treat ' #' (space+hash) as comment.
    # Also handle tabs.
    for i, ch in enumerate(line):
        if ch == '#' and (i == 0 or line[i-1].isspace()):
            return line[:i].rstrip()
    return line.strip()

def _parse_requirement_line(raw_line):
    """Return (finding_fields, diagnostic) or (None, diagnostic) when skipped."""
    line = _strip_req_comment(raw_line).strip()
    if not line:
        return None, None
    if line.startswith('#'):
        return None, None

    lower = line.lower()
    # Include / constraint / option directives
    if lower.startswith('-r ') or lower.startswith('--requirement') or lower.startswith('-c ') or lower.startswith('--constraint'):
        return None, f"Skipped include/constraint directive: {line}"
    if line.startswith('--'):
        return None, f"Skipped requirements option: {line}"
    # Editable installs
    if lower.startswith('-e ') or lower.startswith('--editable'):
        value = line[3:].strip() if lower.startswith('-e ') else line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ''
        # Try to extract egg name
        egg_match = re.search(r'(?:#|&)egg=([A-Za-z0-9._-]+)', value)
        if egg_match:
            name = egg_match.group(1)
            return {
                "algorithm": name,
                "key_size": "editable (declared)",
                "library": name,
                "notes": f"Editable install; dependency name extracted from egg fragment. Declared source not resolved. ({value})",
                "confidence": "Confirmed via Manifest",
            }, f"Partially interpreted editable install: {line}"
        return None, f"Skipped editable install (package name not declared): {line}"

    # PEP 508 direct URL/reference: name @ url
    if ' @ ' in line:
        name_part, url_part = line.split(' @ ', 1)
        name = name_part.strip()
        url_part = url_part.strip()
        # strip marker from url_part
        marker = ''
        if ';' in url_part:
            url_part, marker = url_part.split(';', 1)
            url_part = url_part.strip()
            marker = marker.strip()
        m = _REQ_NAME_RE.match(name)
        pkg_name = m.group(1) if m else name
        notes = "Direct URL/VCS reference; declared reference preserved, not resolved."
        if marker:
            notes += f" Marker: {marker}."
        return {
            "algorithm": pkg_name,
            "key_size": f"@ {url_part}" if url_part else "URL (declared)",
            "library": pkg_name,
            "notes": notes,
            "confidence": "Confirmed via Manifest",
        }, f"Partially interpreted direct reference: {line}"

    # Bare URL / VCS line without name
    if re.match(r'^(https?://|git\+|hg\+|svn\+|bzr\+|file:)', line):
        return None, f"Skipped URL/VCS reference without package name: {line}"

    # Normal requirement: name[extras] specifier ; marker
    marker = ''
    spec_part = line
    if ';' in line:
        spec_part, marker = line.split(';', 1)
        spec_part = spec_part.strip()
        marker = marker.strip()

    m = _REQ_NAME_RE.match(spec_part)
    if not m:
        return None, f"Skipped malformed requirement entry: {line}"
    pkg_name = m.group(1).strip()
    rest = m.group(2).strip()

    # Validate name token (no spaces, not empty)
    if not pkg_name or ' ' in pkg_name:
        return None, f"Skipped malformed requirement entry: {line}"

    # Extract version specifier/constraints
    specifier = ''
    if rest:
        # rest may start with specifier or be malformed
        if _SPEC_START_RE.search(rest):
            specifier = rest
        elif rest.startswith('(') or rest.startswith('@'):
            return None, f"Skipped malformed requirement specifier: {line}"
        else:
            # Unknown trailing content
            return None, f"Skipped malformed requirement entry: {line}"

    # Detect obviously malformed specifiers like === with no version, duplicate operators garbage
    if specifier:
        # must contain a version token after operators
        if re.search(r'(==|===|!=|<=|>=|~=|<|>)\s*$', specifier):
            return None, f"Skipped malformed requirement specifier: {line}"
        # reject spaces inside specifier segments in a way that indicates malformed (e.g. "== 1.0" is ok but "1.0 2.0" odd)
        # allow comma-separated specifiers and whitespace
        if not re.match(r'^(\s*(==|===|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9*._+\-!]+(\s*,\s*(==|===|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9*._+\-!]+)*)\s*$', specifier):
            return None, f"Skipped malformed requirement specifier: {line}"

    constraint_display = specifier if specifier else "unspecified"
    notes = "Extracted for SBOM generation."
    diag = None
    if not specifier:
        notes = "Extracted for SBOM generation. No version constraint declared."
        diag = f"No version constraint declared for: {pkg_name}"
    if marker:
        notes += f" Environment marker: {marker}."
    if specifier:
        notes = f"Extracted for SBOM generation. Declared constraint preserved."
        if marker:
            notes += f" Environment marker: {marker}."

    return {
        "algorithm": pkg_name,
        "key_size": constraint_display,
        "library": pkg_name,
        "notes": notes,
        "confidence": "Confirmed via Manifest",
    }, diag

def parse_requirements_txt(filepath, rel_path):
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for idx, raw_line in enumerate(f, 1):
                parsed, diagnostic = _parse_requirement_line(raw_line)
                if diagnostic:
                    # Emit explicit diagnostic finding
                    findings.append({
                        "location": f"{rel_path}:{idx}",
                        "asset_type": "DependencyDiagnostic",
                        "algorithm": (parsed.get("algorithm") if parsed else "unparsed"),
                        "key_size": (parsed.get("key_size") if parsed else "-"),
                        "purpose": "Library",
                        "protocol": "-",
                        "library": (parsed.get("library") if parsed else "-"),
                        "vulnerable": False,
                        "confidence": "Diagnostic",
                        "notes": diagnostic,
                    })
                if parsed:
                    findings.append({
                        "location": f"{rel_path}:{idx}",
                        "asset_type": "Dependency",
                        "algorithm": parsed["algorithm"],
                        "key_size": parsed["key_size"],
                        "purpose": "Library",
                        "protocol": "-",
                        "library": parsed["library"],
                        "vulnerable": False,
                        "confidence": parsed.get("confidence", "Confirmed via Manifest"),
                        "notes": parsed["notes"],
                    })
    except Exception:
        pass
    return findings

def scan_directory(target_dir):
    all_findings = []
    for root, _, files in os.walk(target_dir):
        if any(p in root for p in [".git", "__pycache__", "node_modules", "venv"]):
            continue
        for file in files:
            fullpath = os.path.join(root, file)
            rel_path = os.path.basename(fullpath)
            
            if file.lower() == "package.json":
                all_findings.extend(parse_package_json(fullpath, file))
            elif file.lower() == "requirements.txt":
                all_findings.extend(parse_requirements_txt(fullpath, file))
            elif file.lower().endswith((".py", ".js", ".ts", ".go", ".java", ".json", ".yaml", ".yml", ".env")):
                if file.lower() != "package.json":
                    all_findings.extend(scan_file(fullpath))
    return all_findings