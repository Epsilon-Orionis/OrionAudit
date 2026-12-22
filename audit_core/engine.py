"""Main read-only scan engine orchestrating detection, rules, redaction and sorting."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

from .detector import (
    detect_stacks,
    iter_project_files,
    read_text_safely,
    should_read_text,
)
from .models import Finding, ProjectInfo, ScanResult
from .rules import (
    run_file_structural_rules,
    run_line_rules,
    run_project_structural_rules,
    total_rules_count,
)


def scan_directory(
    target: str | Path,
    lang: str = "fr",
    include_tests: bool = False,
    exclude_patterns: Sequence[str] | None = None,
) -> ScanResult:
    """Scan *target* strictly in read-only mode and return a structured ScanResult."""
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {root}")

    candidate_files, skipped = iter_project_files(
        root,
        include_tests=include_tests,
        exclude_patterns=exclude_patterns,
    )
    stacks = detect_stacks(root, candidate_files)

    findings: list[Finding] = []
    scanned_count = 0

    # Project-level structural checks (.env/.gitignore, exposed .sql dumps in webroot)
    findings.extend(run_project_structural_rules(root, candidate_files, lang=lang))

    for fpath in candidate_files:
        if not should_read_text(fpath):
            skipped += 1
            continue
        content = read_text_safely(fpath)
        if content is None:
            skipped += 1
            continue

        scanned_count += 1
        rel_path = fpath.relative_to(root).as_posix()
        findings.extend(run_line_rules(fpath, rel_path, content, lang=lang))
        findings.extend(run_file_structural_rules(fpath, rel_path, content, lang=lang))

    # Deduplicate identical (rule_id, file_path, line)
    seen: set[tuple[str, str, int]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    # Sort by severity (CRITICAL -> HIGH -> MEDIUM -> LOW), then file, then line
    unique.sort(key=lambda f: (f.severity.rank, f.file_path, f.line, f.rule_id))

    project_info = ProjectInfo(
        root=str(root),
        stacks=stacks,
        files_scanned=scanned_count,
        files_skipped=skipped,
    )
    return ScanResult(
        project=project_info,
        findings=unique,
        rules_count=total_rules_count(),
    )
