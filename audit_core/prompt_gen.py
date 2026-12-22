"""Ready-to-copy AI fix-prompt generator (FR / EN) with strict secret redaction."""

from __future__ import annotations

from .models import Finding, ScanResult, Severity
from .redaction import redact_text


def generate_ai_prompt(result: ScanResult, lang: str = "fr") -> str:
    """Build a structured, copy-pasteable AI fix prompt grouped by severity."""
    if not result.findings:
        if lang == "fr":
            return "Aucune vulnérabilité détectée : aucun prompt de correction nécessaire."
        return "No vulnerabilities detected: no fix prompt needed."

    stacks_str = ", ".join(result.project.stacks)
    counts = result.counts_by_severity()

    grouped: dict[Severity, list[Finding]] = {s: [] for s in Severity}
    for f in result.findings:
        grouped[f.severity].append(f)

    lines: list[str] = []

    if lang == "fr":
        lines.extend([
            "Tu es un ingénieur sécurité applicative senior.",
            f"Un audit local de ce projet ({stacks_str}) a détecté {len(result.findings)} point(s) de sécurité "
            f"({counts[Severity.CRITICAL]} critique(s), {counts[Severity.HIGH]} haute(s), {counts[Severity.MEDIUM]} moyenne(s)).",
            "",
            "Corrige chaque point ci-dessous par ordre de priorité en respectant ces garde-fous obligatoires :",
            "1. Applique les contrôles de sécurité côté serveur (ne te fie jamais uniquement au frontend).",
            "2. Préserve strictement les fonctionnalités existantes et les contrats d'API.",
            "3. Ne code JAMAIS de secret, mot de passe ou clé API en dur : utilise des variables d'environnement et indique les clés à révoquer/régénérer.",
            "4. Utilise des requêtes paramétrées, l'échappement natif, des listes blanches explicites et des primitives cryptographiques modernes.",
            "5. Pour chaque correction, ajoute ou mets à jour un test automatisé vérifiant que la faille est bien bloquée.",
            "6. Explique brièvement chaque changement effectué (fichier + ligne).",
            "",
            "Points à corriger :",
        ])
    else:
        lines.extend([
            "You are a senior application security engineer.",
            f"A local security audit of this project ({stacks_str}) found {len(result.findings)} issue(s) "
            f"({counts[Severity.CRITICAL]} critical, {counts[Severity.HIGH]} high, {counts[Severity.MEDIUM]} medium).",
            "",
            "Fix each item below in priority order while strictly following these safety guardrails:",
            "1. Enforce all security checks server-side (never rely on client-side validation alone).",
            "2. Preserve existing functionality and API contracts.",
            "3. NEVER hardcode secrets, passwords, or API keys: load them from environment variables and remind me which exposed secrets must be rotated.",
            "4. Use parameterized queries, proper output escaping, explicit allowlists, and modern cryptographic primitives.",
            "5. Add or update an automated verification test for each fix to prove the vulnerability is closed.",
            "6. Summarize each change concisely (file + line).",
            "",
            "Findings to fix:",
        ])

    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        items = grouped[sev]
        if not items:
            continue
        lines.append("")
        lines.append(f"### {sev.label(lang)} ({len(items)})")
        for idx, f in enumerate(items, start=1):
            lines.append(
                f"{idx}. [{f.rule_id}] `{f.file_path}:{f.line}` — {f.title.get(lang)}"
            )
            if f.is_secret:
                if lang == "fr":
                    lines.append("   - Note : valeur du secret volontairement masquée ([MASQUÉ]).")
                else:
                    lines.append("   - Note: secret value intentionally masked ([REDACTED]).")
            prefix = "   - Action : " if lang == "fr" else "   - Fix: "
            lines.append(f"{prefix}{f.remediation.get(lang)}")

    prompt = "\n".join(lines)
    # Defense-in-depth second redaction pass
    return redact_text(prompt, lang=lang)
