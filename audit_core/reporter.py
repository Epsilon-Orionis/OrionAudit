"""Terminal and JSON reporters supporting --mode ai | dev | both and FR/EN."""

from __future__ import annotations

import json

from .models import ScanResult, Severity
from .prompt_gen import generate_ai_prompt
from .redaction import redact_text


def render_text_report(result: ScanResult, lang: str = "fr", mode: str = "both") -> str:
    """Render a human-friendly terminal report according to *mode* ('ai', 'dev', or 'both')."""
    counts = result.counts_by_severity()
    stacks = ", ".join(result.project.stacks)
    lines: list[str] = []

    sep = "=" * 72
    lines.append(sep)
    if lang == "fr":
        lines.append("  ORIONAUDIT — Rapport de sécurité local (100 % hors ligne)")
        lines.append(sep)
        lines.append(f"  Projet         : {result.project.root}")
        lines.append(f"  Stacks         : {stacks}")
        lines.append(f"  Fichiers lus   : {result.project.files_scanned} (ignorés : {result.project.files_skipped})")
        lines.append(f"  Règles actives : {result.rules_count}")
        lines.append(f"  Mode           : {mode}")
        lines.append(
            f"  Bilan          : {len(result.findings)} alerte(s) — "
            f"CRITIQUE: {counts[Severity.CRITICAL]} | "
            f"HAUTE: {counts[Severity.HIGH]} | "
            f"MOYENNE: {counts[Severity.MEDIUM]} | "
            f"BASSE: {counts[Severity.LOW]}"
        )
    else:
        lines.append("  ORIONAUDIT — Local Security Report (100% Offline)")
        lines.append(sep)
        lines.append(f"  Project        : {result.project.root}")
        lines.append(f"  Stacks         : {stacks}")
        lines.append(f"  Files scanned  : {result.project.files_scanned} (skipped: {result.project.files_skipped})")
        lines.append(f"  Active rules   : {result.rules_count}")
        lines.append(f"  Mode           : {mode}")
        lines.append(
            f"  Summary        : {len(result.findings)} finding(s) — "
            f"CRITICAL: {counts[Severity.CRITICAL]} | "
            f"HIGH: {counts[Severity.HIGH]} | "
            f"MEDIUM: {counts[Severity.MEDIUM]} | "
            f"LOW: {counts[Severity.LOW]}"
        )
    lines.append(sep)

    if not result.findings:
        lines.append("")
        if lang == "fr":
            lines.append("  [OK] Aucune faille détectée par les règles actives.")
        else:
            lines.append("  [OK] No security issues detected by active rules.")
        lines.append("")
        return "\n".join(lines)

    # Findings section
    lines.append("")
    if mode == "ai":
        header = "Résumé des alertes détectées :" if lang == "fr" else "Detected findings summary:"
        lines.append(header)
        for f in result.findings:
            lines.append(
                f"  - [{f.severity.label(lang)}] {f.rule_id} | {f.file_path}:{f.line} — {f.title.get(lang)}"
            )
    else:
        # 'dev' or 'both': full human explanations and manual remediation
        header = (
            "Détail des alertes et corrections manuelles :"
            if lang == "fr"
            else "Detailed findings & manual remediation:"
        )
        lines.append(header)
        for idx, f in enumerate(result.findings, start=1):
            lines.append("")
            lines.append(
                f"{idx}. [{f.severity.label(lang)}] {f.rule_id} — {f.file_path}:{f.line}"
            )
            lines.append(f"   {f.title.get(lang)}")
            if f.snippet:
                lbl = "Extrait   " if lang == "fr" else "Snippet   "
                lines.append(f"   {lbl}: {f.snippet}")
            why_lbl = "Pourquoi  " if lang == "fr" else "Why       "
            fix_lbl = "Correction" if lang == "fr" else "Manual fix"
            lines.append(f"   {why_lbl}: {f.description.get(lang)}")
            lines.append(f"   {fix_lbl}: {f.remediation.get(lang)}")

    # AI Fix Prompt section (only for 'ai' and 'both')
    if mode in ("ai", "both"):
        lines.append("")
        lines.append("-" * 72)
        if lang == "fr":
            lines.append("  PROMPT IA PRÊT À COPIER-COLLER (Cursor / Claude / ChatGPT / Grok Bot)")
        else:
            lines.append("  READY-TO-COPY AI FIX PROMPT (Cursor / Claude / ChatGPT / Grok Bot)")
        lines.append("-" * 72)
        lines.append(generate_ai_prompt(result, lang=lang))
        lines.append("-" * 72)

    lines.append("")
    return redact_text("\n".join(lines), lang=lang)


def render_json_report(result: ScanResult, lang: str = "fr", mode: str = "both") -> str:
    """Serialize the scan result to clean, redacted JSON."""
    counts = result.counts_by_severity()
    payload: dict = {
        "project": {
            "root": result.project.root,
            "stacks": result.project.stacks,
            "files_scanned": result.project.files_scanned,
            "files_skipped": result.project.files_skipped,
            "rules_count": result.rules_count,
        },
        "mode": mode,
        "lang": lang,
        "summary": {
            "total": len(result.findings),
            "critical": counts[Severity.CRITICAL],
            "high": counts[Severity.HIGH],
            "medium": counts[Severity.MEDIUM],
            "low": counts[Severity.LOW],
        },
        "findings": [f.to_dict(lang=lang) for f in result.findings],
    }
    if mode in ("ai", "both"):
        payload["ai_prompt"] = generate_ai_prompt(result, lang=lang)

    raw_json = json.dumps(payload, indent=2, ensure_ascii=False)
    return redact_text(raw_json, lang=lang)
