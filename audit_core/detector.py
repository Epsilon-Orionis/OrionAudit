"""Project stack auto-detection and safe read-only file walker."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from pathlib import Path
from typing import Sequence

SKIP_DIRS = {
    "node_modules",
    "vendor",
    ".git",
    ".svn",
    ".hg",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".cache",
    ".turbo",
    ".venv",
    "venv",
    "site-packages",
    "__pycache__",
    "dist",
    "build",
    "out",
    "coverage",
    "target",
    ".idea",
    ".vscode",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".ogg",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".pyo",
    ".wasm", ".jar", ".war",
}

MAX_FILE_BYTES = 1_000_000  # 1 MB max per scanned text file

TEXT_EXTENSIONS = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
    ".php", ".phtml", ".blade.php", ".twig",
    ".py",
    ".rules",
    ".json", ".yml", ".yaml", ".toml", ".ini", ".conf", ".cfg",
    ".env", ".htaccess", ".sh", ".bash", ".sql", ".xml", ".html", ".htm",
}

SPECIAL_FILENAMES = {
    "dockerfile",
    ".gitignore",
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.staging",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "package.json",
    "composer.json",
    "requirements.txt",
    "pyproject.toml",
    "manage.py",
    "firestore.rules",
    "storage.rules",
    "database.rules.json",
    "php.ini",
    "wp-config.php",
}

_TEST_FILE_RE = re.compile(
    r"(?:\.(?:spec|test)\.[^.]+$|^test_.*\.py$|_test\.py$)",
    re.IGNORECASE,
)


def is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def is_compose_file(path: Path) -> bool:
    name = path.name.lower()
    return (
        name.startswith("docker-compose") or name in ("compose.yml", "compose.yaml")
    ) and name.endswith((".yml", ".yaml"))


def is_env_file(path: Path) -> bool:
    name = path.name.lower()
    return name == ".env" or name.startswith(".env.")


def is_env_example(path: Path) -> bool:
    name = path.name.lower()
    return any(
        name.endswith(suffix)
        for suffix in (".example", ".sample", ".template", ".dist")
    )


def is_github_workflow(path: Path) -> bool:
    parts_lower = [part.lower() for part in path.parts]
    return (
        ".github" in parts_lower
        and "workflows" in parts_lower
        and path.suffix.lower() in (".yml", ".yaml")
    )


def is_firebase_rules_file(path: Path) -> bool:
    name = path.name.lower()
    return name in ("firestore.rules", "storage.rules", "database.rules.json") or name.endswith(".rules")


def is_test_file(path: Path) -> bool:
    """Return True if *path* is a unit/integration test file (*.spec.*, *.test.*, test_*.py, *_test.py, or __tests__)."""
    if any(part.lower() == "__tests__" for part in path.parts[:-1]):
        return True
    return bool(_TEST_FILE_RE.search(path.name))


def matches_exclude(rel_posix: str, name: str, patterns: Sequence[str]) -> bool:
    """Return True if *rel_posix* or *name* matches any user-supplied --exclude pattern."""
    if not patterns:
        return False
    parts = rel_posix.split("/")
    for raw_pat in patterns:
        pat = raw_pat.strip().strip("/")
        if not pat:
            continue
        if pat in parts:
            return True
        if rel_posix == pat or rel_posix.startswith(pat + "/"):
            return True
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(name, pat):
            return True
    return False


def _looks_binary(raw: bytes) -> bool:
    if not raw:
        return False
    return b"\x00" in raw[:4096]


def iter_project_files(
    root: Path,
    include_tests: bool = False,
    exclude_patterns: Sequence[str] | None = None,
) -> tuple[list[Path], int]:
    """Walk *root* safely in read-only mode, returning (candidate_files, skipped_count)."""
    files: list[Path] = []
    skipped = 0
    patterns = list(exclude_patterns or [])

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            if not include_tests and d.lower() == "__tests__":
                skipped += 1
                continue
            rel_dir = (cur_dir / d).relative_to(root).as_posix()
            if matches_exclude(rel_dir, d, patterns):
                skipped += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = cur_dir / fname
            if fpath.is_symlink():
                skipped += 1
                continue
            rel_file = fpath.relative_to(root).as_posix()
            if matches_exclude(rel_file, fname, patterns):
                skipped += 1
                continue
            if not include_tests and is_test_file(fpath):
                skipped += 1
                continue
            ext = fpath.suffix.lower()
            if ext in BINARY_EXTENSIONS:
                skipped += 1
                continue
            files.append(fpath)
    return files, skipped


def should_read_text(path: Path) -> bool:
    """Return True if *path* is a supported text/code/config file within size limits."""
    name_lower = path.name.lower()
    ext = path.suffix.lower()
    is_supported = (
        ext in TEXT_EXTENSIONS
        or name_lower in SPECIAL_FILENAMES
        or is_dockerfile(path)
        or is_compose_file(path)
        or is_env_file(path)
        or is_firebase_rules_file(path)
        or name_lower.endswith(".blade.php")
    )
    if not is_supported:
        return False
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size > MAX_FILE_BYTES:
        return False
    return True


def read_text_safely(path: Path) -> str | None:
    """Read a text file if it is non-binary and readable."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if _looks_binary(raw):
        return None
    return raw.decode("utf-8", errors="replace")


def detect_stacks(root: Path, files: list[Path]) -> list[str]:
    """Auto-detect frameworks and runtimes present in *root*."""
    detected: list[str] = []

    def add(label: str) -> None:
        if label not in detected:
            detected.append(label)

    # Check package.json
    pkg_path = root / "package.json"
    if pkg_path.is_file():
        add("Node.js")
        text = read_text_safely(pkg_path)
        if text:
            try:
                data = json.loads(text)
                deps = {}
                for section in ("dependencies", "devDependencies"):
                    sec = data.get(section)
                    if isinstance(sec, dict):
                        deps.update(sec)
                if "next" in deps:
                    add("Next.js")
                if "@nestjs/core" in deps:
                    add("NestJS")
                if "express" in deps:
                    add("Express")
                if "react" in deps and "Next.js" not in detected:
                    add("React")
                if any(k.startswith("@supabase/") for k in deps):
                    add("Supabase")
                if "firebase" in deps or "firebase-admin" in deps:
                    add("Firebase")
            except json.JSONDecodeError:
                pass

    # Check composer.json
    composer_path = root / "composer.json"
    if composer_path.is_file():
        add("PHP")
        text = read_text_safely(composer_path)
        if text:
            try:
                data = json.loads(text)
                req = {}
                for section in ("require", "require-dev"):
                    sec = data.get(section)
                    if isinstance(sec, dict):
                        req.update(sec)
                if "laravel/framework" in req:
                    add("Laravel")
                if any(k.startswith("symfony/") for k in req):
                    add("Symfony")
            except json.JSONDecodeError:
                pass

    # Check Python dependency manifests
    for py_manifest in ("requirements.txt", "pyproject.toml"):
        mp = root / py_manifest
        if mp.is_file():
            add("Python")
            text = read_text_safely(mp)
            if text:
                low = text.lower()
                if "django" in low:
                    add("Django")
                if "fastapi" in low:
                    add("FastAPI")
                if "flask" in low:
                    add("Flask")

    # File-based hints
    for f in files:
        name = f.name.lower()
        ext = f.suffix.lower()
        if ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            add("Node.js")
        elif ext in (".php", ".phtml") or name.endswith(".blade.php"):
            add("PHP")
            if name == "wp-config.php":
                add("WordPress")
            elif name == "artisan":
                add("Laravel")
        elif ext == ".py":
            add("Python")
            if name == "manage.py":
                add("Django")
            else:
                py_text = read_text_safely(f)
                if py_text:
                    if re.search(r"^\s*(?:from|import)\s+django\b", py_text, re.MULTILINE):
                        add("Django")
                    if re.search(r"^\s*(?:from|import)\s+fastapi\b", py_text, re.MULTILINE):
                        add("FastAPI")
                    if re.search(r"^\s*(?:from|import)\s+flask\b", py_text, re.MULTILINE):
                        add("Flask")
        elif is_firebase_rules_file(f):
            add("Firebase")
        elif is_dockerfile(f) or is_compose_file(f):
            add("Docker")
        elif is_env_file(f):
            add("Config/.env")

    if not detected:
        detected.append("Generic")
    return detected
