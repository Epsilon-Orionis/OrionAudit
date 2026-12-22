"""Strict secret redaction utilities.

Guarantees that raw secret values never appear in terminal reports, JSON output,
code snippets, or generated AI fix prompts.
"""

from __future__ import annotations

import re

# Patterns targeting known secret formats and credential assignments.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Private key blocks
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "{marker}",
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*"),
        "{marker}",
    ),
    # AWS Access Key IDs
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "{marker}"),
    # Stripe keys
    (re.compile(r"\b[sr]k_(live|test)_[0-9a-zA-Z]{12,}\b"), "{marker}"),
    (re.compile(r"\bwhsec_[0-9a-zA-Z]{12,}\b"), "{marker}"),
    # OpenAI / Anthropic / xAI / Google / Slack keys
    (re.compile(r"\bsk-(?:proj-|ant-api\d\d-|ant-)?[A-Za-z0-9_-]{16,}\b"), "{marker}"),
    (re.compile(r"\bxai-[A-Za-z0-9_-]{16,}\b"), "{marker}"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "{marker}"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "{marker}"),
    # GitHub tokens
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b"), "{marker}"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"), "{marker}"),
    # Database / broker URLs with embedded credentials: scheme://user:password@host
    (
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^/\s:@]+:)([^/\s@]+)(@)",
            re.IGNORECASE,
        ),
        r"\1{marker}\3",
    ),
    # Generic secret/token/password/api_key assignments in code or .env files
    (
        re.compile(
            r"((?:jwt|session|app|api|auth|client|webhook|signing|encryption|master|private|db|database|redis|aws|stripe|openai|anthropic|xai|github)?[_-]?(?:secret|token|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|service[_-]?role(?:[_-]?key)?)\s*[:=]\s*['\"]?)([^'\"\s,;\)\}}]{4,})(['\"]?)",
            re.IGNORECASE,
        ),
        r"\1{marker}\3",
    ),
]


def marker(lang: str = "fr") -> str:
    return "[MASQUÉ]" if lang == "fr" else "[REDACTED]"


def redact_text(text: str, lang: str = "fr") -> str:
    """Mask every recognizable secret or credential value inside *text*."""
    if not text:
        return text
    m = marker(lang)
    result = text
    for pattern, repl in _SECRET_PATTERNS:
        result = pattern.sub(repl.replace("{marker}", m), result)
    return result


def safe_snippet(line: str, is_secret: bool, lang: str = "fr", max_len: int = 120) -> str:
    """Produce a redacted, truncated single-line snippet.

    For secret findings, never expose the literal value on the line.
    """
    m = marker(lang)
    stripped = line.strip()
    if is_secret:
        # Try to keep only the variable/key name on the left of = or :, mask the rest.
        assign_match = re.match(r"^([A-Za-z0-9_$.'\"\s-]{1,64}\s*[:=])", stripped)
        if assign_match:
            return f"{assign_match.group(1)} {m}"
        return m
    redacted = redact_text(stripped, lang=lang)
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted
