#!/usr/bin/env python3
"""Nginx-to-PQC migration library (Part 2 of the PQC Toolkit spec).

Python orchestrates; OpenSSL 3.5+ does the cryptography; Nginx built
against OpenSSL 3.5+ does the serving.

Defaults (per ~/workspace/proactivity/pqc-research-2026-12-05.md,
updated 8 Dec 2026 — the migration kit now defaults to ML-DSA-44,
the algorithm Cloudflare documents for origin pull):
  - Certificate signing: ML-DSA-44  (FIPS 204, category 2)
  - TLS key establishment: ML-KEM-768, as hybrid X25519MLKEM768 (FIPS 203)
  - TLS: TLSv1.3 only (ML-KEM key exchange exists only in TLS 1.3)
ML-DSA-65 (category 3) is still available with --sig mldsa65, using the
test-certs/ certificates. ML-DSA-65 cannot be converted to ML-DSA-44 —
generate fresh keys (see cloudflare-origin/README.md).

This REPLACES the earlier pqc_toolkit/nginx_migrate.py, which was written
against system OpenSSL 3.0 and an OQS provider that does not exist here:
it reported hybrid key exchange as unsupported even though OpenSSL 3.5.10
has ML-DSA/ML-KEM natively, it set TLSv1.2+TLSv1.3, and it was never run.
That file is now a thin re-export of this script.

SAFETY:
  * Dry-run by default. Nothing is written unless --apply is passed, and
    then the original config is backed up first (config.bak).
  * Never touches /etc/nginx or a live server. All test work happens in
    a sandbox directory you pass with --sandbox (default:
    ~/workspace/pqc-toolkit/nginx-test/).
  * The test ML-DSA-44 certificates are a PRIVATE test CA — NOT
    browser-trusted. ML-KEM is NOT a certificate algorithm; it is only
    the TLS key exchange (X25519MLKEM768).

What it does:
  1. Detection: nginx binary/version + the OpenSSL it was built with,
     OS, OpenSSL 3.5+ binary, native ML-DSA-44 / ML-DSA-65 / ML-KEM-768 /
     X25519MLKEM768 support, existing TLS config parsed from a config file.
  2. Compatibility assessment: OpenSSL >= 3.5, nginx built with >= 3.5,
     gaps listed honestly.
  3. Automated migration: classical config -> migrated config using the
     test ML-DSA-44 certs, TLSv1.3 only, TLS 1.3 ciphersuites, Groups
     X25519MLKEM768:X25519, SignatureAlgorithms ML-DSA-44 first.
  4. Testing & validation: `nginx -t` with the OpenSSL-3.5 nginx build,
     then a real test server on a local port, verified with the toolkit's
     OpenSSL 3.5 s_client (negotiated group, cipher, cert signature alg,
     verify return code).
  5. Migration report: Markdown + JSON with original config, changes,
     PQC capabilities, remaining limitations, verification results.

Usage:
  python3 nginx_migrate.py --config nginx-test/original.conf --domain replanzo.com
  python3 nginx_migrate.py --config ... --apply --serve-test
  python3 nginx_migrate.py --detect-only
  Environment: PQC_OPENSSL=/path/to/openssl-3.5, PQC_NGINX=/path/to/nginx

Exit codes: 0 ok, 1 detection/validation/handshake failure, 2 usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_OPENSSL = HERE / "openssl-3.5-install" / "bin" / "openssl-3.5"
DEFAULT_NGINX = HERE / "nginx-test" / "install" / "sbin" / "nginx"
# 8 Dec 2026: migration kit default is ML-DSA-44 (cloudflare-origin/).
# The ML-DSA-65 test certs in test-certs/ are still available with
# --sig mldsa65 --cert test-certs/leaf.crt --key test-certs/leaf.key
# --ca test-certs/ca.crt.
DEFAULT_CERTS = HERE / "cloudflare-origin"
DEFAULT_SANDBOX = HERE / "nginx-test"
TEST_PORT = 18444

TLS13_CIPHERSUITES = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
GROUPS = "X25519MLKEM768:X25519:secp384r1"
SIG_ALGS = "ML-DSA-44:ECDSA+SHA384:RSA-PSS+SHA384:RSA+SHA384"
# 6 Dec 2026: ML-DSA-44 added for the Cloudflare compatibility test.
# ML-DSA-65 cannot be converted to ML-DSA-44 — generate fresh keys.
SIG_ALGS_BY_SIG = {
    "mldsa65": "ML-DSA-65:ECDSA+SHA384:RSA-PSS+SHA384:RSA+SHA384",
    "mldsa44": "ML-DSA-44:ECDSA+SHA384:RSA-PSS+SHA384:RSA+SHA384",
}
SIG_LABEL_BY_SIG = {"mldsa65": "ML-DSA-65", "mldsa44": "ML-DSA-44"}


# ---------------------------------------------------------------- helpers
def run(cmd, timeout=30, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def openssl_path() -> Path:
    env = os.environ.get("PQC_OPENSSL")
    return Path(env) if env else DEFAULT_OPENSSL


def nginx_path() -> Path | None:
    env = os.environ.get("PQC_NGINX")
    if env and Path(env).exists():
        return Path(env)
    if DEFAULT_NGINX.exists():
        return DEFAULT_NGINX
    found = shutil.which("nginx")
    return Path(found) if found else None


def parse_openssl_version(text: str) -> tuple[int, int, int]:
    # nginx -V reports "built with OpenSSL 3.5.10 1 Dec 2026" (no "OpenSSL"
    # prefix on the captured group); the openssl binary reports
    # "OpenSSL 3.5.10 1 Dec 2026". Accept both.
    m = re.search(r"(?:OpenSSL )?(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


# ---------------------------------------------------------------- detection
@dataclass
class Detection:
    nginx_found: bool = False
    nginx_path: str = ""
    nginx_version: str = ""
    nginx_built_with_openssl: str = ""
    os_name: str = ""
    openssl_path: str = ""
    openssl_version: str = ""
    mldsa44: bool = False
    mldsa65: bool = False
    mlkem768: bool = False
    x25519mlkem768: bool = False
    config_paths_found: list[str] = field(default_factory=list)

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items()}


def detect(search_config_paths: list[str] | None = None) -> Detection:
    d = Detection(os_name=f"{platform.system()} {platform.release()} ({platform.machine()})")
    # OpenSSL 3.5+ (native PQC, no OQS provider needed)
    ossl = openssl_path()
    d.openssl_path = str(ossl)
    if ossl.exists():
        proc = run([str(ossl), "version"])
        d.openssl_version = (proc.stdout or proc.stderr).strip()
        proc = run([str(ossl), "list", "-public-key-algorithms"])
        out = proc.stdout or ""
        d.mldsa44 = "ML-DSA-44" in out
        d.mldsa65 = "ML-DSA-65" in out
        d.mlkem768 = "ML-KEM-768" in out
        d.x25519mlkem768 = "X25519MLKEM768" in out
    # Nginx binary + the OpenSSL it was built/linked with
    ngx = nginx_path()
    if ngx:
        d.nginx_found = True
        d.nginx_path = str(ngx)
        proc = run([str(ngx), "-V"])
        # nginx -V writes to stderr
        text = (proc.stderr or "") + (proc.stdout or "")
        d.nginx_version = (re.search(r"nginx version: ([^\n]+)", text) or [None, ""])[1].strip()
        d.nginx_built_with_openssl = (re.search(r"built with OpenSSL ([^\n]+)", text) or [None, ""])[1].strip()
    for p in (search_config_paths or []):
        if Path(p).exists():
            d.config_paths_found.append(p)
    return d


def parse_tls_config(config_text: str) -> dict:
    def find(name: str):
        m = re.search(rf"{name}\s+([^;]+);", config_text)
        return m.group(1).strip() if m else None

    return {
        "server_name": find("server_name"),
        "listen": find("listen"),
        "ssl_certificate": find("ssl_certificate"),
        "ssl_certificate_key": find("ssl_certificate_key"),
        "ssl_protocols": find("ssl_protocols"),
        "ssl_ciphers": find("ssl_ciphers"),
        "ssl_conf_command": re.findall(r"ssl_conf_command\s+([^;]+);", config_text),
        "ssl_session_cache": find("ssl_session_cache"),
        "root": find("root"),
        "listen_ssl": bool(re.search(r"listen\s+[^;]*ssl", config_text)),
        "has_ssl": "ssl_certificate" in config_text,
    }


def assess_compatibility(det: Detection, tls: dict, sig: str = "mldsa44") -> dict:
    ossl_ver = parse_openssl_version(det.openssl_version)
    ngx_ossl_ver = parse_openssl_version(det.nginx_built_with_openssl)
    sig_label = SIG_LABEL_BY_SIG.get(sig, "ML-DSA-44")
    sig_native = det.mldsa44 if sig == "mldsa44" else det.mldsa65
    gaps = []
    if ossl_ver < (3, 5, 0):
        gaps.append(f"OpenSSL is {det.openssl_version or 'missing'} — need 3.5+ for native ML-DSA/ML-KEM.")
    if not sig_native:
        gaps.append(f"{sig_label} not listed by this OpenSSL build.")
    if not det.mlkem768 or not det.x25519mlkem768:
        gaps.append("ML-KEM-768 / X25519MLKEM768 not listed by this OpenSSL build.")
    if not det.nginx_found:
        gaps.append("No nginx binary found (toolkit build or system).")
    elif ngx_ossl_ver < (3, 5, 0):
        gaps.append(f"nginx was built with OpenSSL {det.nginx_built_with_openssl or 'unknown'} — "
                    "need a build against OpenSSL 3.5+ to serve ML-DSA certificates.")
    if tls.get("ssl_protocols") and "TLSv1.3" not in tls["ssl_protocols"]:
        gaps.append("Existing config does not enable TLSv1.3 — required for ML-KEM key exchange.")
    pqc_possible = (ossl_ver >= (3, 5, 0) and sig_native and det.mlkem768
                    and det.x25519mlkem768 and det.nginx_found and ngx_ossl_ver >= (3, 5, 0))
    return {
        "openssl_version": det.openssl_version,
        "openssl_3_5_or_newer": ossl_ver >= (3, 5, 0),
        "sig": sig,
        "sig_label": sig_label,
        "mldsa44_native": det.mldsa44,
        "mldsa65_native": det.mldsa65,
        "mlkem768_native": det.mlkem768,
        "x25519mlkem768_native": det.x25519mlkem768,
        "nginx_found": det.nginx_found,
        "nginx_version": det.nginx_version,
        "nginx_built_with_openssl": det.nginx_built_with_openssl,
        "nginx_openssl_3_5_or_newer": ngx_ossl_ver >= (3, 5, 0),
        "oqs_provider_needed": False,
        "oqs_note": "No OQS provider is needed: OpenSSL 3.5+ has ML-DSA/ML-KEM natively. "
                    "The earlier library wrongly required an OQS provider.",
        "migration_possible": pqc_possible,
        "gaps": gaps,
    }


# ---------------------------------------------------------------- migration
def generate_migrated_config(original_text: str, cert_path: str, key_path: str,
                            ca_path: str | None = None,
                            sig: str = "mldsa44") -> tuple[str, list[str]]:
    """Return (migrated config text, list of changes made). Does not write."""
    sig_label = SIG_LABEL_BY_SIG.get(sig, "ML-DSA-44")
    sig_algs = SIG_ALGS_BY_SIG.get(sig, SIG_ALGS)
    changes: list[str] = []
    text = original_text

    def replace_or_insert(pattern, replacement, after_pattern, label):
        nonlocal text
        if re.search(pattern, text):
            text = re.sub(pattern, replacement, text, count=1)
            changes.append(f"Replaced {label}")
        elif after_pattern and re.search(after_pattern, text):
            text = re.sub(after_pattern, lambda m: m.group(0) + "\n    " + replacement, text, count=1)
            changes.append(f"Added {label}")
        else:
            changes.append(f"Could not place {label} — no anchor found (manual edit needed)")

    header = (
        "# Migrated to post-quantum TLS by pqc-toolkit nginx_migrate.py\n"
        f"#   Cert auth: {sig_label} (FIPS 204) — private TEST CA, NOT browser-trusted\n"
        "#   Key exchange: X25519MLKEM768 (hybrid ML-KEM-768, FIPS 203) over TLS 1.3\n"
        "#   ML-KEM is the key exchange only — it is NOT a certificate algorithm.\n"
    )
    if not text.startswith("# Migrated to post-quantum"):
        text = header + text

    replace_or_insert(r"ssl_certificate\s+[^;]+;",
                      f"ssl_certificate {cert_path};",
                      r"listen\s+[^;]*ssl[^;]*;", f"ssl_certificate -> {sig_label} leaf")
    replace_or_insert(r"ssl_certificate_key\s+[^;]+;",
                      f"ssl_certificate_key {key_path};",
                      r"ssl_certificate\s+[^;]+;", f"ssl_certificate_key -> {sig_label} leaf key")
    # TLS 1.3 only — ML-KEM key exchange exists only in TLS 1.3.
    replace_or_insert(r"ssl_protocols\s+[^;]+;",
                      "ssl_protocols TLSv1.3;",
                      r"ssl_certificate_key\s+[^;]+;", "ssl_protocols -> TLSv1.3 only")
    # Remove any old TLS 1.2 cipher list (it does not apply to TLS 1.3);
    # TLS 1.3 ciphersuites go through ssl_conf_command.
    if re.search(r"ssl_ciphers\s+", text):
        text = re.sub(r"\s*ssl_ciphers\s+[^;]+;\n?", "\n", text, count=1)
        changes.append("Removed ssl_ciphers (TLS 1.2 list — does not apply to TLS 1.3)")
    # Remove old ssl_conf_command Groups/SignatureAlgorithms lines, then add ours.
    old_groups = re.findall(r"ssl_conf_command\s+Groups\s+[^;]+;", text)
    old_sigs = re.findall(r"ssl_conf_command\s+SignatureAlgorithms\s+[^;]+;", text)
    if old_groups or old_sigs:
        text = re.sub(r"\s*ssl_conf_command\s+(Groups|SignatureAlgorithms|Ciphersuites)\s+[^;]+;\n?", "\n", text)
        changes.append("Removed old ssl_conf_command Groups/SignatureAlgorithms/Ciphersuites")
    # ssl_prefer_server_ciphers is a single-value directive: if the original
    # already sets it, replace its value instead of adding a duplicate
    # (a duplicate makes `nginx -t` fail — found by testing, 5 Dec 2026).
    if re.search(r"ssl_prefer_server_ciphers\s+", text):
        text = re.sub(r"ssl_prefer_server_ciphers\s+[^;]+;",
                      "ssl_prefer_server_ciphers off;", text, count=1)
        changes.append("Set ssl_prefer_server_ciphers off (was on — TLS 1.3 ignores it, "
                       "and a duplicate directive fails nginx -t)")

    def _add_pqc_block(m):
        indent = m.group(1)
        block = (
            f"{indent}ssl_conf_command Ciphersuites {TLS13_CIPHERSUITES};\n"
            f"{indent}ssl_conf_command Groups {GROUPS};\n"
            f"{indent}ssl_conf_command SignatureAlgorithms {sig_algs};"
        )
        return m.group(0) + "\n" + block

    text = re.sub(r"^(\s*)ssl_protocols TLSv1\.3;", _add_pqc_block, text, count=1, flags=re.M)
    changes.append("Added ssl_conf_command Ciphersuites (TLS 1.3) / Groups X25519MLKEM768:X25519:secp384r1 / "
                   f"SignatureAlgorithms {sig_label} first")
    if ca_path:
        changes.append(f"CA for client verification only (not served by nginx): {ca_path} — "
                       "nginx serves the leaf certificate only; in production serve the full "
                       "chain (leaf + intermediates) as ssl_certificate. Browsers will still "
                       "reject this test cert (private CA).")
    return text, changes


def validate_config(config_path: Path, nginx_bin: Path, prefix: Path) -> dict:
    """Run `nginx -t -c <config> -p <prefix>`. Returns real output."""
    if not nginx_bin.exists():
        return {"checked": False, "ok": False, "output": "nginx binary not found."}
    proc = run([str(nginx_bin), "-t", "-c", str(config_path), "-p", str(prefix)], timeout=30)
    output = ((proc.stderr or "") + (proc.stdout or "")).strip()
    return {"checked": True, "ok": proc.returncode == 0, "returncode": proc.returncode, "output": output}


def handshake_test(host: str, port: int, servername: str, ca_path: Path | None,
                   groups: str | None = None) -> dict:
    """Real TLS handshake against a local test server via OpenSSL 3.5 s_client."""
    ossl = openssl_path()
    cmd = [str(ossl), "s_client", "-connect", f"{host}:{port}", "-servername", servername,
           "-showcerts"]
    if ca_path:
        cmd += ["-CAfile", str(ca_path)]
    if groups:
        cmd += ["-groups", groups]
    try:
        proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=20)
    except Exception as e:
        return {"reachable": False, "error": str(e)}
    out = proc.stdout + proc.stderr
    tls = re.search(r"New, (TLSv[\d.]+)", out)
    cipher = re.search(r"Cipher\s+is\s+(\S+)", out)
    group = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    verify = re.search(r"Verify return code:\s*(.+)", out)
    subject = re.search(r"subject=([^\n]+)", out)
    # s_client -showcerts prints PEM, not parsed cert text, so there is no
    # "Signature Algorithm:" line in its output — inspect the first PEM
    # with `openssl x509 -text` instead (same approach as verify_site.py).
    sig_alg, pub_alg = "unknown", "unknown"
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if pems:
        try:
            p = subprocess.run([str(ossl), "x509", "-noout", "-text"], input=pems[0],
                               capture_output=True, text=True, timeout=15)
            sig_m = re.search(r"Signature Algorithm:\s*(.+)", p.stdout)
            pub_m = re.search(r"Public Key Algorithm:\s*(.+)", p.stdout)
            sig_alg = sig_m.group(1).strip() if sig_m else "unknown"
            pub_alg = pub_m.group(1).strip() if pub_m else "unknown"
        except Exception:
            pass
    return {
        "reachable": "CONNECTED" in out,
        "tls_version": tls.group(1) if tls else "unknown",
        "cipher": cipher.group(1) if cipher else "unknown",
        "negotiated_group": group.group(1) if group else "unknown",
        "verify_return_code": verify.group(1).strip() if verify else "unknown",
        "certificate_signature_algorithm": sig_alg,
        "certificate_public_key_algorithm": pub_alg,
        "certificate_subject": subject.group(1).strip() if subject else "",
        "groups_offered": groups or "default",
        "raw_tail": out[-800:],
    }


def _port_free(host: str, port: int) -> bool:
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        return s.connect_ex((host, port)) != 0


def serve_and_verify(config_path: Path, nginx_bin: Path, prefix: Path, port: int,
                     servername: str, ca_path: Path, timeout_s: int = 15) -> dict:
    """Start nginx with the migrated config on a local port, handshake-test it, stop it."""
    log = prefix / "logs" / "error.log"
    # A previous test run's nginx can linger on the port for a moment after
    # SIGTERM (found by testing, 5 Dec 2026: "bind() Address already in
    # use"). Fail honestly instead of testing against a stale server.
    if not _port_free("127.0.0.1", port):
        return {"server_started": False,
                "error": f"test port {port} is already in use — a previous test nginx "
                         "may still be running; wait a few seconds and retry",
                "error_log_tail": log.read_text()[-1500:] if log.exists() else "(no error log)"}
    proc = subprocess.Popen([str(nginx_bin), "-c", str(config_path), "-p", str(prefix),
                             "-g", "daemon off;"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + timeout_s
        up = False
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                r = handshake_test("127.0.0.1", port, servername, ca_path)
                if r.get("reachable"):
                    up = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not up:
            return {"server_started": False,
                    "error": "nginx did not answer on the test port (see error log)",
                    "error_log_tail": log.read_text()[-1500:] if log.exists() else "(no error log)"}
        default = handshake_test("127.0.0.1", port, servername, ca_path)
        hybrid = handshake_test("127.0.0.1", port, servername, ca_path, groups="X25519MLKEM768")
        return {"server_started": True, "default_handshake": default, "hybrid_only_handshake": hybrid}
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        # Wait until the port is actually free again, so a back-to-back
        # run does not hit "Address already in use" from this server.
        for _ in range(20):
            if _port_free("127.0.0.1", port):
                break
            time.sleep(0.25)


# ---------------------------------------------------------------- report
def build_report(domain: str, original: str, migrated: str, changes: list[str],
                 det: Detection, compat: dict, validation: dict,
                 handshake: dict | None, applied: bool, paths: dict) -> dict:
    return {
        "toolkit": "pqc-toolkit nginx_migrate.py",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "domain": domain,
        "applied": applied,
        "dry_run": not applied,
        "detection": det.to_dict(),
        "compatibility": compat,
        "changes": changes,
        "validation_nginx_t": validation,
        "handshake_test": handshake,
        "original_config": original,
        "migrated_config": migrated,
        "paths": paths,
        "remaining_limitations": [
            "Test certificates are signed by a PRIVATE test CA — NOT browser-trusted. "
            "Installing them on a live site will produce a certificate error for every visitor.",
            "A public CA must sign the live certificate. Public post-quantum certificates are not "
            "generally available yet (Cloudflare / Let's Encrypt plan them free in early 2027).",
            "Cloudflare's documented ML-DSA origin-pull example uses ML-DSA-44 — this kit "
            "defaults to ML-DSA-44 for that reason. Do not assume ML-DSA-65 is accepted by "
            "Cloudflare until tested (use --sig mldsa65 only with the test-certs/ certificates).",
            "ML-KEM is the TLS key exchange only (X25519MLKEM768). It is NOT a certificate algorithm.",
            "TLS 1.3 only: older clients that cannot do TLS 1.3 will not connect after migration.",
            "ML-DSA-44 certificates are smaller than ML-DSA-65 (leaf 5,644 bytes PEM here vs "
            "7,716 bytes for ML-DSA-65 in test-certs/) — the ML-DSA-44 server flight measured "
            "≈7.9 KB, vs ≈15.9 KB for the ML-DSA-65 chain and ~1.3 KB classical "
            "(see cloudflare-origin/README.md and VERIFICATION.md).",
            "nginx must be built against OpenSSL 3.5+ (this toolkit's build is 1.28.0 + OpenSSL 3.5.10). "
            "A distro nginx linked to OpenSSL 3.0 cannot load an ML-DSA certificate.",
        ],
    }


def report_to_markdown(r: dict) -> str:
    c = r["compatibility"]
    v = r["validation_nginx_t"]
    h = r.get("handshake_test") or {}
    lines = [
        f"# Nginx PQC Migration Report — {r['domain']}",
        "",
        f"Generated: {r['generated_at_utc']}  |  Applied: {r['applied']} (dry-run: {r['dry_run']})",
        "",
        "## Detection",
        "",
        f"- Nginx: {r['detection']['nginx_version'] or 'not found'} "
        f"({r['detection']['nginx_path']})",
        f"- Nginx built with OpenSSL: {r['detection']['nginx_built_with_openssl'] or 'unknown'}",
        f"- OS: {r['detection']['os_name']}",
        f"- OpenSSL (toolkit): {r['detection']['openssl_version']}",
        f"- ML-DSA-44 native: {r['detection']['mldsa44']}  |  ML-DSA-65 native: {r['detection']['mldsa65']}  |  "
        f"ML-KEM-768 native: "
        f"{r['detection']['mlkem768']}  |  X25519MLKEM768 native: {r['detection']['x25519mlkem768']}",
        "",
        "## Compatibility assessment",
        "",
        f"- Migration possible: {c['migration_possible']}",
        f"- OQS provider needed: {c['oqs_provider_needed']} — {c['oqs_note']}",
        "- Gaps:" + (" none" if not c["gaps"] else ""),
    ]
    lines += [f"  - {g}" for g in c["gaps"]]
    lines += [
        "",
        "## Changes made",
        "",
    ]
    lines += [f"- {ch}" for ch in r["changes"]]
    lines += [
        "",
        "## Validation (`nginx -t`)",
        "",
        f"- Checked: {v.get('checked')}  |  OK: {v.get('ok')}",
        "```",
        v.get("output", ""),
        "```",
        "",
        "## Handshake test (local test server)",
        "",
    ]
    if h.get("server_started"):
        for label in ("default_handshake", "hybrid_only_handshake"):
            hs = h.get(label) or {}
            lines += [
                f"- {label}: reachable={hs.get('reachable')} TLS={hs.get('tls_version')} "
                f"cipher={hs.get('cipher')} group={hs.get('negotiated_group')} "
                f"cert sig={hs.get('certificate_signature_algorithm')} "
                f"verify={hs.get('verify_return_code')}",
            ]
    else:
        lines.append(f"- Server did not start / not tested: {h.get('error', 'no handshake test run')}")
    lines += [
        "",
        "## Remaining limitations",
        "",
    ]
    lines += [f"- {x}" for x in r["remaining_limitations"]]
    lines += [
        "",
        "## Original config",
        "",
        "```nginx",
        r["original_config"].rstrip(),
        "```",
        "",
        "## Migrated config",
        "",
        "```nginx",
        r["migrated_config"].rstrip(),
        "```",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", help="Nginx config file to migrate (sandbox copy, never /etc/nginx)")
    ap.add_argument("--domain", default="replanzo.com")
    ap.add_argument("--sig", default="mldsa44", choices=["mldsa65", "mldsa44"],
                    help="Certificate signing algorithm for the migrated config (default mldsa44 — "
                         "the Cloudflare-compatible choice, fresh keys in cloudflare-origin/; "
                         "use mldsa65 with the test-certs/ certificates — fresh keys only, "
                         "ML-DSA-65 cannot be converted to ML-DSA-44)")
    ap.add_argument("--cert", default=str(DEFAULT_CERTS / "leaf.crt"))
    ap.add_argument("--key", default=str(DEFAULT_CERTS / "leaf.key"))
    ap.add_argument("--ca", default=str(DEFAULT_CERTS / "ca.crt"))
    ap.add_argument("--sandbox", default=str(DEFAULT_SANDBOX),
                    help="Sandbox dir for test server, logs, reports")
    ap.add_argument("--port", type=int, default=TEST_PORT)
    ap.add_argument("--apply", action="store_true",
                    help="Write the migrated config (with .bak backup). Default is dry-run.")
    ap.add_argument("--serve-test", action="store_true",
                    help="Start a local test nginx with the migrated config and handshake-test it.")
    ap.add_argument("--detect-only", action="store_true")
    ap.add_argument("--report-dir", default=None, help="Where to write migration-report.md/.json")
    args = ap.parse_args()

    det = detect()
    if args.detect_only:
        print(json.dumps({"detection": det.to_dict(),
                          "compatibility": assess_compatibility(det, {}, sig=args.sig)}, indent=2))
        return 0

    if not args.config:
        print("ERROR: --config is required (a sandbox copy, never /etc/nginx).", file=sys.stderr)
        return 2
    config_path = Path(args.config)
    if str(config_path).startswith("/etc/nginx"):
        print("ERROR: refusing to touch /etc/nginx — use a sandbox copy.", file=sys.stderr)
        return 2
    if not config_path.exists():
        print(f"ERROR: config not found: {config_path}", file=sys.stderr)
        return 2

    original = config_path.read_text()
    tls = parse_tls_config(original)
    compat = assess_compatibility(det, tls, sig=args.sig)
    migrated, changes = generate_migrated_config(original, args.cert, args.key, args.ca,
                                                sig=args.sig)

    sandbox = Path(args.sandbox)
    (sandbox / "logs").mkdir(parents=True, exist_ok=True)
    for sub in ("client_body_temp", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"):
        (sandbox / sub).mkdir(parents=True, exist_ok=True)
    report_dir = Path(args.report_dir) if args.report_dir else sandbox
    report_dir.mkdir(parents=True, exist_ok=True)

    # Validate the migrated config in a temp file under the sandbox (never the original).
    migrated_path = sandbox / "migrated.conf"
    migrated_path.write_text(migrated)
    ngx = nginx_path()
    validation = {"checked": False, "ok": False, "output": "nginx not found — cannot validate."}
    if ngx:
        validation = validate_config(migrated_path, ngx, sandbox)

    handshake = None
    if args.serve_test:
        if not validation.get("ok"):
            print("WARNING: nginx -t failed — skipping serve test.", file=sys.stderr)
        elif not ngx:
            print("WARNING: no nginx binary — skipping serve test.", file=sys.stderr)
        else:
            handshake = serve_and_verify(migrated_path, ngx, sandbox, args.port,
                                         args.domain, Path(args.ca))

    applied = False
    if args.apply:
        backup = config_path.with_suffix(config_path.suffix + ".bak")
        if backup.exists():
            backup = config_path.with_suffix(config_path.suffix + ".bak.1")
        backup.write_text(original)
        config_path.write_text(migrated)
        applied = True
        print(f"Applied: {config_path} (backup: {backup})")

    paths = {"config": str(config_path), "migrated_config": str(migrated_path),
             "sandbox": str(sandbox), "cert": args.cert, "key": args.key, "ca": args.ca,
             "sig": args.sig}
    report = build_report(args.domain, original, migrated, changes, det, compat,
                          validation, handshake, applied, paths)
    (report_dir / "migration-report.md").write_text(report_to_markdown(report))
    (report_dir / "migration-report.json").write_text(json.dumps(report, indent=2))

    print(f"Nginx: {det.nginx_version or 'not found'} (built with {det.nginx_built_with_openssl or '?'})")
    print(f"OpenSSL: {det.openssl_version} — ML-DSA-44={det.mldsa44} ML-DSA-65={det.mldsa65} "
          f"ML-KEM-768={det.mlkem768} "
          f"X25519MLKEM768={det.x25519mlkem768}")
    print(f"Migration possible: {compat['migration_possible']}  gaps: {compat['gaps'] or 'none'}")
    print(f"nginx -t: {'OK' if validation.get('ok') else 'FAILED'}")
    if handshake:
        hs = handshake.get("default_handshake") or {}
        print(f"Test server: started={handshake.get('server_started')} "
              f"TLS={hs.get('tls_version')} group={hs.get('negotiated_group')} "
              f"cert={hs.get('certificate_signature_algorithm')} verify={hs.get('verify_return_code')}")
    print(f"Report: {report_dir / 'migration-report.md'}")
    print("Dry-run — nothing applied." if not applied else "Applied (see backup above).")
    if not compat["migration_possible"] or not validation.get("ok"):
        return 1
    if args.serve_test and handshake and not handshake.get("server_started"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
