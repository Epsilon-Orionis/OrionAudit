#!/usr/bin/env python3
"""OrionAudit CLI — 100% local, zero-dependency security scanner & AI fix-prompt generator.

Copyright (c) 2026 Epsilon-Orionis — MIT License.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import webbrowser
from pathlib import Path

from audit_core import __version__
from audit_core.engine import scan_directory
from audit_core.html_reporter import render_html_report
from audit_core.prompt_gen import generate_ai_prompt
from audit_core.reporter import render_json_report, render_text_report


def normalize_dropped_path(raw: str) -> str:
    """Clean a folder path pasted or dragged-and-dropped into a terminal window.

    Handles surrounding quotes, leading/trailing spaces, ~ expansion, and
    macOS/Linux backslash-escaped spaces (e.g. '/Users/me/My\\ Project').
    """
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        cleaned = cleaned[1:-1].strip()

    expanded = os.path.expanduser(cleaned)
    if Path(expanded).exists():
        return expanded

    if "\\" in cleaned:
        unescaped = re.sub(r"\\([ \(\)\[\]&'!$,;])", r"\1", cleaned)
        unescaped_expanded = os.path.expanduser(unescaped)
        if Path(unescaped_expanded).exists():
            return unescaped_expanded

    return expanded


def run_interactive_wizard() -> tuple[str, str, str]:
    """Launch a beginner-friendly interactive wizard when no target path is provided.

    Returns (target_path, lang, mode).
    """
    print("=" * 72)
    print(f"  OrionAudit v{__version__} — Audit de sécurité local / Local Security Scanner")
    print("  100 % hors ligne • Lecture seule / 100% offline • Read-only")
    print("=" * 72)
    print()

    try:
        raw_lang = input("1/3 — Langue / Language [fr/en] (défaut: fr) : ").strip().lower()
    except EOFError:
        raw_lang = "fr"
    lang = "en" if raw_lang in ("en", "english", "anglais") else "fr"

    print()
    if lang == "fr":
        print("2/3 — Dossier du projet à analyser :")
        print("      Glissez-déposez le dossier de votre projet dans cette fenêtre,")
        print("      ou collez son chemin complet, puis appuyez sur Entrée.")
    else:
        print("2/3 — Project folder to scan:")
        print("      Drag and drop your project folder into this window,")
        print("      or paste its full path, then press Enter.")

    target_path = ""
    while True:
        prompt_str = "      Chemin du projet : " if lang == "fr" else "      Project path: "
        try:
            raw_path = input(prompt_str)
        except EOFError:
            raise SystemExit(2)

        candidate = normalize_dropped_path(raw_path)
        if candidate and Path(candidate).is_dir():
            target_path = candidate
            break

        if lang == "fr":
            print("      [!] Dossier introuvable. Vérifiez le chemin et réessayez.")
        else:
            print("      [!] Folder not found. Please check the path and try again.")

    print()
    if lang == "fr":
        print("3/3 — Choisissez le mode de rapport :")
        print("      [1] Prompt IA prêt à copier-coller (recommandé pour Cursor / Claude / ChatGPT) [défaut]")
        print("      [2] Guide développeur manuel (explications + corrections, sans prompt IA)")
        print("      [3] Les deux (explications manuelles + prompt IA)")
        mode_prompt = "      Votre choix [1/2/3] (défaut: 1) : "
    else:
        print("3/3 — Choose your report mode:")
        print("      [1] Ready-to-copy AI fix prompt (recommended for Cursor / Claude / ChatGPT) [default]")
        print("      [2] Manual developer guide (explanations + fixes, no AI prompt)")
        print("      [3] Both (manual explanations + AI fix prompt)")
        mode_prompt = "      Your choice [1/2/3] (default: 1): "

    try:
        raw_mode = input(mode_prompt).strip().lower()
    except EOFError:
        raw_mode = "1"

    mode_map = {
        "": "ai",
        "1": "ai",
        "ai": "ai",
        "2": "dev",
        "dev": "dev",
        "3": "both",
        "both": "both",
    }
    mode = mode_map.get(raw_mode, "ai")
    print()
    return target_path, lang, mode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description=(
            "OrionAudit — 100% local, zero-dependency security scanner for Node.js/Next.js, Python, PHP, Supabase/Firebase, "
            "Docker & Config with interactive mode, clickable HTML reports, and AI fix prompts."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Target project directory to scan in read-only mode (omit to launch interactive wizard).",
    )
    parser.add_argument(
        "--lang",
        choices=("fr", "en"),
        default="fr",
        help="Output language: 'fr' (default) or 'en'.",
    )
    parser.add_argument(
        "--mode",
        choices=("ai", "dev", "both"),
        default="both",
        help=(
            "Output mode: "
            "'ai' (concise summary + ready-to-copy AI fix prompt), "
            "'dev' (human-friendly explanations + manual remediation, no AI prompt), "
            "'both' (default: manual explanations + AI fix prompt)."
        ),
    )
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="Include unit test files (*.spec.*, *.test.*, test_*.py, *_test.py, __tests__/) skipped by default.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Exclude a directory, relative path, or glob pattern (repeatable, e.g. --exclude backups --exclude deploy).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output report as JSON.",
    )
    parser.add_argument(
        "--html",
        metavar="FILE",
        dest="html_out",
        help="Write a standalone 100%% offline HTML security report with 1-click AI prompt copy.",
    )
    parser.add_argument(
        "--prompt-out",
        metavar="FILE",
        help="Write the ready-to-copy AI fix prompt to a file.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"orion-audit {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    interactive = args.path is None
    if interactive:
        try:
            target_path, lang, mode = run_interactive_wizard()
        except KeyboardInterrupt:
            print("\nAnnulé / Cancelled.")
            return 130
    else:
        target_path = args.path
        lang = args.lang
        mode = args.mode

    try:
        result = scan_directory(
            target_path,
            lang=lang,
            include_tests=args.include_tests,
            exclude_patterns=args.exclude,
        )
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.prompt_out:
        prompt_text = generate_ai_prompt(result, lang=lang)
        Path(args.prompt_out).write_text(prompt_text + "\n", encoding="utf-8")

    if args.html_out:
        html_text = render_html_report(result, lang=lang)
        Path(args.html_out).write_text(html_text, encoding="utf-8")

    if args.as_json:
        print(render_json_report(result, lang=lang, mode=mode))
    else:
        print(render_text_report(result, lang=lang, mode=mode))

    # In interactive mode, save the AI prompt and clickable HTML report inside the OrionAudit folder
    # (never inside the scanned target project!)
    if interactive:
        orion_dir = Path(__file__).resolve().parent
        if mode in ("ai", "both") and not args.prompt_out:
            prompt_file = orion_dir / "orion-audit-prompt.md"
            prompt_text = generate_ai_prompt(result, lang=lang)
            prompt_file.write_text(prompt_text + "\n", encoding="utf-8")
            if lang == "fr":
                print(f"[+] Prompt IA sauvegardé dans : {prompt_file}")
            else:
                print(f"[+] AI fix prompt saved to: {prompt_file}")

        if not args.html_out:
            html_file = orion_dir / "orion-audit-report.html"
            html_file.write_text(render_html_report(result, lang=lang), encoding="utf-8")
            if lang == "fr":
                print(f"[+] Rapport visuel HTML sauvegardé dans : {html_file}")
                print("    (Votre dossier projet n'a pas été modifié.)")
            else:
                print(f"[+] Visual HTML report saved to: {html_file}")
                print("    (Your project folder was not modified.)")

            if os.environ.get("ORION_NO_BROWSER") != "1" and sys.stdin.isatty():
                try:
                    webbrowser.open(html_file.as_uri())
                except Exception:
                    pass

    return 1 if result.has_blocking_findings() else 0


if __name__ == "__main__":
    raise SystemExit(main())
