#!/usr/bin/env python3
"""Automated test suite for OrionAudit.

Copyright (c) 2026 Epsilon-Orionis — MIT License.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCANNER = ROOT / "scanner.py"
FIXTURES = ROOT / "tests" / "fixtures"
VULN_NODE = FIXTURES / "vuln-node"
VULN_PHP = FIXTURES / "vuln-php"
VULN_PY = FIXTURES / "vuln-python"
CLEAN_APP = FIXTURES / "clean-app"

# Built dynamically so static test files never trigger GitHub Push Protection
SYNTHETIC_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
SYNTHETIC_STRIPE = "sk_" + "live_" + "FakeStripeKey1234567890abcd"
SYNTHETIC_OPENAI = "sk-" + "proj-" + "FakeOpenAIKey9876543210abcdef"
SYNTHETIC_GH = "ghp_" + "FakeGitHubToken1234567890abcdef"

PLANTED_SECRETS = [
    SYNTHETIC_AWS,
    SYNTHETIC_STRIPE,
    SYNTHETIC_OPENAI,
    SYNTHETIC_GH,
    "SuperSecretJwtPassphrase2026!",
    "DbPass998877Secret",
    "SupaFakeServiceRole987654321",
    "HardcodedPgPass2026!",
    "RssiFakeDbPass2026!",
]


def _with_synthetic_secrets(fixture: Path, tmp_dir: str) -> Path:
    dest = Path(tmp_dir) / fixture.name
    shutil.copytree(fixture, dest)
    if fixture.name == "vuln-node":
        env_file = dest / ".env"
        env_file.write_text(
            f"AWS_ACCESS_KEY_ID={SYNTHETIC_AWS}\n"
            f"STRIPE_SECRET_KEY={SYNTHETIC_STRIPE}\n"
            f"OPENAI_API_KEY={SYNTHETIC_OPENAI}\n"
            + env_file.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    elif fixture.name == "vuln-php":
        idx = dest / "index.php"
        idx.write_text(
            idx.read_text(encoding="utf-8").replace(
                "<?php\n",
                f'<?php\n$ghToken = "{SYNTHETIC_GH}";\n',
                1,
            ),
            encoding="utf-8",
        )
    return dest


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCANNER), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class OrionAuditTests(unittest.TestCase):
    def test_vuln_node_detections_and_stacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(str(_with_synthetic_secrets(VULN_NODE, tmp)), "--json", "--lang", "fr")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        data = json.loads(proc.stdout)

        stacks = set(data["project"]["stacks"])
        self.assertIn("Node.js", stacks)
        self.assertIn("Next.js", stacks)
        self.assertIn("Express", stacks)
        self.assertIn("Docker", stacks)

        found_ids = {f["rule_id"] for f in data["findings"]}
        expected = {
            "SEC-001", "SEC-002", "SEC-003", "SEC-006", "SEC-007", "SEC-008", "SEC-009", "SEC-010",
            "SQLI-001", "XSS-001", "XSS-002",
            "RCE-001", "RCE-002",
            "PATH-001", "SSRF-001",
            "COOKIE-001", "CORS-001",
            "AUTH-001", "AUTH-002", "AUTH-003", "CRYPTO-002",
            "MASS-001", "UPLOAD-001", "HOOK-001",
            "AI-001", "AI-002",
            "DBG-002", "DBG-003", "DBG-004",
            "DOCK-001", "DOCK-002", "DOCK-003", "DOCK-004", "DOCK-005", "DOCK-006",
            "HDR-001",
            "API-001", "API-002", "AUTH-004", "AUTH-005", "SSTI-001", "XXE-001", "WS-001", "NEXT-001", "NEXT-002",
            "PAY-001", "NOSQL-001", "TLS-001", "CRYPTO-003", "SEC-011", "PROTO-001", "CI-001", "SUPPLY-001", "LOG-001", "DOCK-007",
        }
        missing = expected - found_ids
        self.assertFalse(missing, f"Missing expected Node/Docker rules: {sorted(missing)}")

    def test_vuln_php_detections_and_stacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(str(_with_synthetic_secrets(VULN_PHP, tmp)), "--json", "--lang", "fr")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        data = json.loads(proc.stdout)

        stacks = set(data["project"]["stacks"])
        self.assertIn("PHP", stacks)
        self.assertIn("Laravel", stacks)

        found_ids = {f["rule_id"] for f in data["findings"]}
        expected = {
            "SEC-004", "SQLI-002", "XSS-003", "XSS-004",
            "RCE-003", "RCE-004", "PATH-002", "SSRF-002",
            "CSRF-001", "AUTH-002", "CRYPTO-001",
            "MASS-002", "UPLOAD-002", "HOOK-001",
            "DBG-001", "DBG-002", "DBG-003", "HDR-002", "WP-001", "WP-002", "AUTH-003", "SSTI-001", "XXE-001",
        }
        missing = expected - found_ids
        self.assertFalse(missing, f"Missing expected PHP rules: {sorted(missing)}")

    def test_clean_app_zero_false_positives_including_regressions(self) -> None:
        for lang in ("fr", "en"):
            for mode in ("ai", "dev", "both"):
                proc = run_cli(str(CLEAN_APP), "--json", "--lang", lang, "--mode", mode)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"clean-app failed for lang={lang} mode={mode}: {proc.stdout}",
                )
                data = json.loads(proc.stdout)
                self.assertEqual(
                    data["findings"],
                    [],
                    f"False positives detected on clean-app: {data['findings']}",
                )

    def test_include_tests_flag(self) -> None:
        # Default skips auth.spec.ts -> 0 findings
        default_proc = run_cli(str(CLEAN_APP), "--json")
        self.assertEqual(default_proc.returncode, 0)
        self.assertEqual(json.loads(default_proc.stdout)["findings"], [])

        # --include-tests scans auth.spec.ts and flags jwt.decode (AUTH-001),
        # while HOOK-001 still ignores test files
        inc_proc = run_cli(str(CLEAN_APP), "--json", "--include-tests")
        self.assertEqual(inc_proc.returncode, 1)
        findings = json.loads(inc_proc.stdout)["findings"]
        found_pairs = {(f["rule_id"], f["file"]) for f in findings}
        self.assertIn(("AUTH-001", "auth.spec.ts"), found_pairs)
        self.assertNotIn(("HOOK-001", "auth.spec.ts"), found_pairs)

    def test_exclude_flag(self) -> None:
        # Excluding public/ removes DBG-004 from vuln-node; excluding Docker files removes DOCK-*
        proc = run_cli(
            str(VULN_NODE),
            "--json",
            "--exclude", "public",
            "--exclude", "Dockerfile",
            "--exclude", "docker-compose.yml",
        )
        self.assertEqual(proc.returncode, 1)
        findings = json.loads(proc.stdout)["findings"]
        found_ids = {f["rule_id"] for f in findings}
        self.assertNotIn("DBG-004", found_ids)
        self.assertFalse(any(rid.startswith("DOCK-") for rid in found_ids))
        # Real app findings in server.js remain detected
        self.assertIn("SQLI-001", found_ids)

    def test_strict_secret_redaction_across_all_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prompt_file = Path(tmp) / "prompt.md"
            targets = [_with_synthetic_secrets(VULN_NODE, tmp), _with_synthetic_secrets(VULN_PHP, tmp)]
            for target in targets:
                for lang in ("fr", "en"):
                    for mode in ("ai", "dev", "both"):
                        text_proc = run_cli(
                            str(target), "--lang", lang, "--mode", mode, "--prompt-out", str(prompt_file)
                        )
                        json_proc = run_cli(
                            str(target), "--lang", lang, "--mode", mode, "--json"
                        )
                        prompt_text = prompt_file.read_text(encoding="utf-8")

                        for secret in PLANTED_SECRETS:
                            self.assertNotIn(
                                secret,
                                text_proc.stdout,
                                f"Raw secret leaked in text report ({target.name}, {lang}, {mode})",
                            )
                            self.assertNotIn(
                                secret,
                                json_proc.stdout,
                                f"Raw secret leaked in JSON report ({target.name}, {lang}, {mode})",
                            )
                            self.assertNotIn(
                                secret,
                                prompt_text,
                                f"Raw secret leaked in --prompt-out ({target.name}, {lang}, {mode})",
                            )

    def test_modes_ai_dev_both_fr_and_en(self) -> None:
        dev_fr = run_cli(str(VULN_NODE), "--lang", "fr", "--mode", "dev")
        self.assertEqual(dev_fr.returncode, 1)
        self.assertIn("Pourquoi  :", dev_fr.stdout)
        self.assertIn("Correction:", dev_fr.stdout)
        self.assertNotIn("PROMPT IA PRÊT À COPIER-COLLER", dev_fr.stdout)

        ai_fr = run_cli(str(VULN_NODE), "--lang", "fr", "--mode", "ai")
        self.assertEqual(ai_fr.returncode, 1)
        self.assertIn("PROMPT IA PRÊT À COPIER-COLLER", ai_fr.stdout)
        self.assertIn("Résumé des alertes détectées", ai_fr.stdout)
        self.assertNotIn("Pourquoi  :", ai_fr.stdout)

        both_fr = run_cli(str(VULN_NODE), "--lang", "fr", "--mode", "both")
        self.assertEqual(both_fr.returncode, 1)
        self.assertIn("Pourquoi  :", both_fr.stdout)
        self.assertIn("Correction:", both_fr.stdout)
        self.assertIn("PROMPT IA PRÊT À COPIER-COLLER", both_fr.stdout)

        dev_en = run_cli(str(VULN_PHP), "--lang", "en", "--mode", "dev")
        self.assertEqual(dev_en.returncode, 1)
        self.assertIn("Why       :", dev_en.stdout)
        self.assertIn("Manual fix:", dev_en.stdout)
        self.assertNotIn("READY-TO-COPY AI FIX PROMPT", dev_en.stdout)

        ai_en = run_cli(str(VULN_PHP), "--lang", "en", "--mode", "ai")
        self.assertEqual(ai_en.returncode, 1)
        self.assertIn("READY-TO-COPY AI FIX PROMPT", ai_en.stdout)
        self.assertNotIn("Why       :", ai_en.stdout)

        both_en = run_cli(str(VULN_PHP), "--lang", "en", "--mode", "both")
        self.assertEqual(both_en.returncode, 1)
        self.assertIn("Why       :", both_en.stdout)
        self.assertIn("Manual fix:", both_en.stdout)
        self.assertIn("READY-TO-COPY AI FIX PROMPT", both_en.stdout)

        dev_json = json.loads(run_cli(str(VULN_NODE), "--json", "--mode", "dev").stdout)
        self.assertNotIn("ai_prompt", dev_json)
        ai_json = json.loads(run_cli(str(VULN_NODE), "--json", "--mode", "ai").stdout)
        self.assertIn("ai_prompt", ai_json)



    def test_interactive_wizard_drag_and_drop(self) -> None:
        prompt_path = ROOT / "orion-audit-prompt.md"
        html_path = ROOT / "orion-audit-report.html"
        for p in (prompt_path, html_path):
            if p.exists():
                p.unlink()

        with tempfile.TemporaryDirectory() as tmp:
            # Create a folder with a space in its name to test drag-and-drop handling
            spaced_dir = Path(tmp) / "My Project"
            spaced_dir.mkdir()
            (spaced_dir / "app.js").write_text(
                'const x = eval(req.query.q);\n',
                encoding="utf-8",
            )
            before_files = sorted(p.name for p in spaced_dir.iterdir())

            try:
                # 1) Quoted drag-and-drop path + invalid path re-prompt + mode 1 (ai)
                bad_path = str(Path(tmp) / "does-not-exist")
                quoted_path = f'"{spaced_dir}"'
                stdin_data = f"fr\n{bad_path}\n{quoted_path}\n1\n"
                proc = subprocess.run(
                    [sys.executable, str(SCANNER)],
                    input=stdin_data,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("Dossier introuvable", proc.stdout)
                self.assertIn("PROMPT IA PRÊT À COPIER-COLLER", proc.stdout)
                self.assertTrue(prompt_path.is_file(), "orion-audit-prompt.md should be saved in OrionAudit folder")
                saved_prompt = prompt_path.read_text(encoding="utf-8")
                self.assertIn("RCE-001", saved_prompt)

                # Target folder must remain 100% untouched (read-only)
                after_files = sorted(p.name for p in spaced_dir.iterdir())
                self.assertEqual(before_files, after_files)
                self.assertFalse((spaced_dir / "orion-audit-prompt.md").exists())

                # 2) macOS/Linux backslash-escaped space path + English + mode 2 (dev)
                escaped_path = str(spaced_dir).replace(" ", "\\ ")
                stdin_en = f"en\n{escaped_path}\n2\n"
                proc_en = subprocess.run(
                    [sys.executable, str(SCANNER)],
                    input=stdin_en,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_en.returncode, 1, proc_en.stderr)
                self.assertIn("Why       :", proc_en.stdout)
                self.assertNotIn("READY-TO-COPY AI FIX PROMPT", proc_en.stdout)
            finally:
                for p in (prompt_path, html_path):
                    if p.exists():
                        p.unlink()



    def test_vuln_python_supabase_firebase_detections(self) -> None:
        proc = run_cli(str(VULN_PY), "--json", "--lang", "fr")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        data = json.loads(proc.stdout)

        stacks = set(data["project"]["stacks"])
        self.assertIn("Python", stacks)
        self.assertIn("Django", stacks)
        self.assertIn("FastAPI", stacks)
        self.assertIn("Flask", stacks)
        self.assertIn("Firebase", stacks)

        found_ids = {f["rule_id"] for f in data["findings"]}
        expected = {
            "PY-001", "PY-002", "PY-003", "PY-004", "PY-005", "PY-006",
            "SUPA-001", "FIRE-001",
        }
        missing = expected - found_ids
        self.assertFalse(missing, f"Missing expected Python/Supabase/Firebase rules: {sorted(missing)}")

    def test_html_report_generation_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "report.html"
            proc = run_cli(str(VULN_NODE), "--lang", "fr", "--html", str(html_out))
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertTrue(html_out.is_file(), "HTML report should be created")
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", html_text)
            self.assertIn("/ 100", html_text)
            self.assertIn("copyPromptBtn", html_text)
            self.assertIn("Copier le prompt IA", html_text)
            # Zero external CDN links
            self.assertNotIn("https://cdn.", html_text)
            self.assertNotIn("fonts.googleapis.com", html_text)
            # Strict secret redaction in HTML
            for secret in PLANTED_SECRETS:
                self.assertNotIn(secret, html_text, f"Raw secret leaked in HTML report: {secret}")



    def test_cli_help_and_zero_syntax_warnings(self) -> None:
        proc = run_cli("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("OrionAudit", proc.stdout)
        self.assertIn("100% offline", proc.stdout)

        py_files = [str(SCANNER), *(str(f) for f in sorted((ROOT / "audit_core").glob("*.py")))]
        comp = subprocess.run(
            [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", *py_files],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(comp.returncode, 0, f"SyntaxWarning or compile error:\n{comp.stderr}")

    def test_active_rules_count_is_81(self) -> None:
        sys.path.insert(0, str(ROOT))
        from audit_core.rules import total_rules_count
        self.assertEqual(total_rules_count(), 81)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OrionAuditTests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
