#!/usr/bin/env python3
"""OrionAudit CLI — 100% local, zero-dependency security scanner & AI fix-prompt generator.

Copyright (c) 2026 Epsilon-Orionis — MIT License.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from audit_core import __version__
from audit_core.engine import scan_directory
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

    # Try unescaping macOS/Linux Finder drag-and-drop backslash escapes (\ , \(, \), etc.)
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
    print("  OrionAudit — Audit de sécurité local / Local Security Scanner")
    print("  100 % hors ligne • Lecture seule / 100% offline • Read-only")
    print("=" * 72)
    print()

    # Step 1: Language
    try:
        raw_lang = input("1/3 — Langue / Language [fr/en] (défaut: fr) : ").strip().lower()
    except EOFError:
        raw_lang = "fr"
    lang = "en" if raw_lang in ("en", "english", "anglais") else "fr"

    # Step 2: Project folder path (drag-and-drop supported)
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

    # Step 3: Output mode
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
            "100% local, zero-dependency security scanner for Node.js/Next.js, PHP, Docker & Config "
            "with interactive beginner mode, manual dev remediation, and ready-to-copy AI fix prompts."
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
        help="Include unit test files (*.spec.*, *.test.*, __tests__/) that are skipped by default.",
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

    if args.as_json:
        print(render_json_report(result, lang=lang, mode=mode))
    else:
        print(render_text_report(result, lang=lang, mode=mode))

    # In interactive mode, also save the AI prompt inside the OrionAudit folder (never in the scanned project)
    if interactive and mode in ("ai", "both") and not args.prompt_out:
        prompt_file = Path(__file__).resolve().parent / "orion-audit-prompt.md"
        prompt_text = generate_ai_prompt(result, lang=lang)
        prompt_file.write_text(prompt_text + "\n", encoding="utf-8")
        if lang == "fr":
            print(f"[+] Prompt IA sauvegardé dans : {prompt_file}")
            print("    (Votre dossier projet n'a pas été modifié.)")
        else:
            print(f"[+] AI fix prompt saved to: {prompt_file}")
            print("    (Your project folder was not modified.)")

    return 1 if result.has_blocking_findings() else 0


if __name__ == "__main__":
    raise SystemExit(main())
