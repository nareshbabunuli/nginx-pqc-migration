#!/usr/bin/env python3
"""Unit tests for nginx_migrate.py — no server, no network, no live config.

Run: python3 -m pytest tests/test_nginx_migrate.py -v
  or: python3 tests/test_nginx_migrate.py
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import nginx_migrate as nm

CLASSICAL = """server {
    listen 18444 ssl;
    server_name replanzo.com;
    ssl_certificate /etc/ssl/leaf.crt;
    ssl_certificate_key /etc/ssl/leaf.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers on;
}
"""


class TestParse(unittest.TestCase):
    def test_parse_tls_config(self):
        tls = nm.parse_tls_config(CLASSICAL)
        self.assertEqual(tls["ssl_certificate"], "/etc/ssl/leaf.crt")
        self.assertEqual(tls["ssl_protocols"], "TLSv1.2 TLSv1.3")
        self.assertTrue(tls["listen_ssl"])


class TestGenerate(unittest.TestCase):
    def test_migrated_config(self):
        # Kit default is ML-DSA-44 (cloudflare-origin certs).
        migrated, changes = nm.generate_migrated_config(
            CLASSICAL, "/test/leaf.crt", "/test/leaf.key")
        self.assertIn("ssl_certificate /test/leaf.crt;", migrated)
        self.assertIn("ssl_certificate_key /test/leaf.key;", migrated)
        self.assertIn("ssl_protocols TLSv1.3;", migrated)
        self.assertNotIn("TLSv1.2", migrated)
        self.assertNotIn("ssl_ciphers ECDHE", migrated)
        self.assertIn("ssl_conf_command Groups X25519MLKEM768:X25519:secp384r1;", migrated)
        self.assertIn("ssl_conf_command SignatureAlgorithms ML-DSA-44:", migrated)
        self.assertIn("ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384", migrated)
        # No duplicate ssl_prefer_server_ciphers (this failed nginx -t, 5 Dec 2026)
        self.assertEqual(migrated.count("ssl_prefer_server_ciphers"), 1)
        self.assertIn("ssl_prefer_server_ciphers off;", migrated)
        # Original text is not mutated by the function (it returns a new string)
        self.assertIn("TLSv1.2 TLSv1.3", CLASSICAL)

    def test_migrated_config_mldsa65_option(self):
        # ML-DSA-65 is still available explicitly (test-certs/ certificates).
        migrated, _ = nm.generate_migrated_config(
            CLASSICAL, "/test/leaf.crt", "/test/leaf.key", sig="mldsa65")
        self.assertIn("ssl_conf_command SignatureAlgorithms ML-DSA-65:", migrated)
        self.assertIn("Cert auth: ML-DSA-65 (FIPS 204)", migrated)

    def test_idempotent(self):
        migrated, _ = nm.generate_migrated_config(CLASSICAL, "/test/leaf.crt", "/test/leaf.key")
        migrated2, _ = nm.generate_migrated_config(migrated, "/test/leaf.crt", "/test/leaf.key")
        self.assertEqual(migrated2.count("ssl_conf_command Groups"), 1)
        self.assertEqual(migrated2.count("ssl_protocols TLSv1.3;"), 1)


class TestVersionParse(unittest.TestCase):
    def test_both_formats(self):
        # nginx -V: "3.5.10 1 Dec 2026"; openssl binary: "OpenSSL 3.5.10 ..."
        self.assertEqual(nm.parse_openssl_version("3.5.10 1 Dec 2026"), (3, 5, 10))
        self.assertEqual(nm.parse_openssl_version("OpenSSL 3.5.10 1 Dec 2026"), (3, 5, 10))
        self.assertEqual(nm.parse_openssl_version("OpenSSL 3.0.13 30 Jan 2024"), (3, 0, 13))
        self.assertEqual(nm.parse_openssl_version(""), (0, 0, 0))


class TestAssess(unittest.TestCase):
    def test_old_openssl_is_a_gap(self):
        det = nm.Detection(openssl_version="OpenSSL 3.0.13 30 Jan 2024",
                           nginx_found=False)
        compat = nm.assess_compatibility(det, {})
        self.assertFalse(compat["migration_possible"])
        self.assertTrue(any("3.5" in g for g in compat["gaps"]))
        self.assertFalse(compat["oqs_provider_needed"])

    def test_sig_algorithm_is_checked(self):
        # OpenSSL with ML-DSA-65 but no ML-DSA-44 cannot do the ML-DSA-44
        # migration (the kit default), but can still do ML-DSA-65.
        det = nm.Detection(openssl_version="OpenSSL 3.5.10 1 Dec 2026",
                           nginx_found=True,
                           nginx_built_with_openssl="3.5.10 1 Dec 2026",
                           mldsa65=True, mldsa44=False,
                           mlkem768=True, x25519mlkem768=True)
        compat44 = nm.assess_compatibility(det, {}, sig="mldsa44")
        self.assertFalse(compat44["migration_possible"])
        self.assertTrue(any("ML-DSA-44" in g for g in compat44["gaps"]))
        compat65 = nm.assess_compatibility(det, {}, sig="mldsa65")
        self.assertTrue(compat65["migration_possible"])
        det.mldsa44 = True
        self.assertTrue(nm.assess_compatibility(det, {}, sig="mldsa44")["migration_possible"])


if __name__ == "__main__":
    unittest.main()
