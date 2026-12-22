"""Standalone 100% offline HTML security report generator with 1-click AI prompt copy.

Copyright (c) 2026 Epsilon-Orionis — MIT License.
"""

from __future__ import annotations

import html
import json

from . import __version__
from .models import ScanResult, Severity
from .prompt_gen import generate_ai_prompt
from .redaction import redact_text


def compute_security_score(result: ScanResult) -> int:
    """Calculate a 0..100 security score from severity counts."""
    counts = result.counts_by_severity()
    penalty = (
        counts[Severity.CRITICAL] * 20
        + counts[Severity.HIGH] * 10
        + counts[Severity.MEDIUM] * 4
        + counts[Severity.LOW] * 1
    )
    return max(0, min(100, 100 - penalty))


def render_html_report(result: ScanResult, lang: str = "fr") -> str:
    """Render a self-contained, 100% offline HTML report (zero external CDN/fonts/scripts)."""
    counts = result.counts_by_severity()
    score = compute_security_score(result)
    score_cls = "good" if score >= 80 else ("warn" if score >= 50 else "bad")

    ai_prompt = redact_text(generate_ai_prompt(result, lang=lang), lang=lang)
    ai_prompt_json = json.dumps(ai_prompt, ensure_ascii=False).replace("</", r"<\/")

    t = {
        "fr": {
            "title": "OrionAudit — Rapport de sécurité local",
            "subtitle": "Audit 100 % hors ligne • Lecture seule • Zéro dépendance externe",
            "score": "Score de sécurité",
            "files": "Fichiers analysés",
            "rules": "Règles actives",
            "total": "Alertes totales",
            "all": "Toutes",
            "search": "Filtrer par fichier, règle ou mot-clé...",
            "copy_btn": "Copier le prompt IA",
            "copied": "Prompt IA copié ! Collez-le dans Cursor / Claude / ChatGPT.",
            "prompt_title": "Prompt IA prêt à copier-coller",
            "prompt_hint": "Tous les secrets sont strictement masqués ([MASQUÉ]).",
            "why": "Pourquoi c'est risqué",
            "fix": "Comment corriger",
            "snippet": "Extrait",
            "clean": "Aucune faille détectée par les règles actives. Bravo !",
            "no_match": "Aucune alerte ne correspond à ce filtre.",
        },
        "en": {
            "title": "OrionAudit — Local Security Report",
            "subtitle": "100% Offline • Read-only • Zero External Dependencies",
            "score": "Security Score",
            "files": "Files scanned",
            "rules": "Active rules",
            "total": "Total findings",
            "all": "All",
            "search": "Filter by file, rule ID, or keyword...",
            "copy_btn": "Copy AI Fix Prompt",
            "copied": "AI Fix Prompt copied! Paste it into Cursor / Claude / ChatGPT.",
            "prompt_title": "Ready-to-Copy AI Fix Prompt",
            "prompt_hint": "All secret values are strictly masked ([REDACTED]).",
            "why": "Why it matters",
            "fix": "How to fix",
            "snippet": "Snippet",
            "clean": "No security issues detected by active rules. Great job!",
            "no_match": "No findings match this filter.",
        },
    }[lang if lang in ("fr", "en") else "en"]

    stack_badges = "".join(
        f'<span class="badge stack">{html.escape(s)}</span>'
        for s in result.project.stacks
    )

    cards_html: list[str] = []
    for f in result.findings:
        sev_val = f.severity.value
        sev_lbl = html.escape(f.severity.label(lang))
        rule_id = html.escape(f.rule_id)
        loc = html.escape(f"{f.file_path}:{f.line}")
        title = html.escape(redact_text(f.title.get(lang), lang=lang))
        desc = html.escape(redact_text(f.description.get(lang), lang=lang))
        rem = html.escape(redact_text(f.remediation.get(lang), lang=lang))
        snippet_block = ""
        if f.snippet:
            safe_snip = html.escape(redact_text(f.snippet, lang=lang))
            snippet_block = f'<div class="snippet"><strong>{t["snippet"]}:</strong> <code>{safe_snip}</code></div>'

        search_blob = html.escape(
            f"{f.rule_id} {f.file_path} {f.title.get(lang)} {f.category}".lower()
        )
        cards_html.append(
            f"""<article class="card sev-{sev_val.lower()}" data-sev="{sev_val}" data-search="{search_blob}">
  <div class="card-head">
    <span class="badge sev-badge-{sev_val.lower()}">{sev_lbl}</span>
    <span class="rule-id">{rule_id}</span>
    <span class="loc">{loc}</span>
  </div>
  <h3>{title}</h3>
  {snippet_block}
  <p class="desc"><strong>{t["why"]}:</strong> {desc}</p>
  <p class="fix"><strong>{t["fix"]}:</strong> {rem}</p>
</article>"""
        )

    findings_section = (
        "\n".join(cards_html)
        if cards_html
        else f'<div class="clean-banner">{html.escape(t["clean"])}</div>'
    )

    prompt_escaped = html.escape(ai_prompt)
    proj_root = html.escape(result.project.root)

    return f"""<!DOCTYPE html>
<html lang="{html.escape(lang)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(t["title"])}</title>
<style>
  :root {{
    --bg: #0f172a; --surface: #1e293b; --surface2: #0b1220; --border: #334155;
    --text: #f1f5f9; --muted: #94a3b8; --accent: #38bdf8;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #3b82f6; --ok: #22c55e;
  }}
  @media (prefers-color-scheme: light) {{
    :root {{
      --bg: #f8fafc; --surface: #ffffff; --surface2: #f1f5f9; --border: #cbd5e1;
      --text: #0f172a; --muted: #475569; --accent: #0284c7;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; padding: 24px 16px 64px; }}
  header {{ background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 22px 24px; margin-bottom: 20px; }}
  header h1 {{ margin: 0 0 4px; font-size: 1.55rem; }}
  .sub {{ color: var(--muted); font-size: 0.92rem; margin: 0 0 12px; }}
  .proj {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; color: var(--muted); word-break: break-all; margin-bottom: 12px; }}
  .stacks {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .stat {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
  .stat-label {{ font-size: 0.82rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .stat-val {{ font-size: 1.8rem; font-weight: 700; margin-top: 4px; }}
  .score-good {{ color: var(--ok); }}
  .score-warn {{ color: var(--med); }}
  .score-bad {{ color: var(--crit); }}
  .prompt-box {{ background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px; margin-bottom: 22px; }}
  .prompt-top {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 10px; }}
  .prompt-top h2 {{ margin: 0; font-size: 1.1rem; }}
  .copy-btn {{ background: var(--accent); color: #fff; border: none; border-radius: 8px; padding: 10px 16px; font-weight: 600; font-size: 0.95rem; cursor: pointer; }}
  .copy-btn:hover {{ opacity: 0.92; }}
  .copy-status {{ font-size: 0.88rem; color: var(--ok); margin-left: 8px; }}
  pre.prompt-pre {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; max-height: 220px; overflow: auto; font-size: 0.82rem; white-space: pre-wrap; margin: 8px 0 0; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 16px; }}
  .filter-btn {{ background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 999px; padding: 6px 14px; font-size: 0.86rem; cursor: pointer; }}
  .filter-btn.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
  .search-in {{ flex: 1; min-width: 220px; background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 0.9rem; }}
  .badge {{ display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 0.76rem; font-weight: 700; }}
  .badge.stack {{ background: var(--surface2); border: 1px solid var(--border); color: var(--accent); font-weight: 600; }}
  .sev-badge-critical {{ background: var(--crit); color: #fff; }}
  .sev-badge-high {{ background: var(--high); color: #fff; }}
  .sev-badge-medium {{ background: var(--med); color: #111; }}
  .sev-badge-low {{ background: var(--low); color: #fff; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 12px; padding: 16px 18px; margin-bottom: 12px; }}
  .card.sev-critical {{ border-left-color: var(--crit); }}
  .card.sev-high {{ border-left-color: var(--high); }}
  .card.sev-medium {{ border-left-color: var(--med); }}
  .card.sev-low {{ border-left-color: var(--low); }}
  .card-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }}
  .rule-id {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 700; font-size: 0.86rem; }}
  .loc {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; color: var(--muted); }}
  .card h3 {{ margin: 4px 0 8px; font-size: 1.02rem; }}
  .snippet {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 0.84rem; margin-bottom: 8px; overflow-x: auto; }}
  .desc, .fix {{ margin: 6px 0; font-size: 0.92rem; }}
  .clean-banner {{ background: var(--surface); border: 1px solid var(--ok); color: var(--ok); border-radius: 12px; padding: 24px; text-align: center; font-weight: 600; font-size: 1.05rem; }}
  .hidden {{ display: none !important; }}
  footer {{ margin-top: 32px; text-align: center; color: var(--muted); font-size: 0.82rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{html.escape(t["title"])}</h1>
    <p class="sub">{html.escape(t["subtitle"])}</p>
    <div class="proj">{proj_root}</div>
    <div class="stacks">{stack_badges}</div>
  </header>

  <section class="stats">
    <div class="stat">
      <div class="stat-label">{html.escape(t["score"])}</div>
      <div class="stat-val score-{score_cls}">{score} / 100</div>
    </div>
    <div class="stat">
      <div class="stat-label">{html.escape(t["total"])}</div>
      <div class="stat-val">{len(result.findings)}</div>
    </div>
    <div class="stat">
      <div class="stat-label">{html.escape(t["files"])}</div>
      <div class="stat-val">{result.project.files_scanned}</div>
    </div>
    <div class="stat">
      <div class="stat-label">{html.escape(t["rules"])}</div>
      <div class="stat-val">{result.rules_count}</div>
    </div>
  </section>

  <section class="prompt-box">
    <div class="prompt-top">
      <div>
        <h2>{html.escape(t["prompt_title"])}</h2>
        <div class="sub" style="margin:2px 0 0;">{html.escape(t["prompt_hint"])}</div>
      </div>
      <div>
        <button id="copyPromptBtn" class="copy-btn" type="button">{html.escape(t["copy_btn"])}</button>
        <span id="copyStatus" class="copy-status"></span>
      </div>
    </div>
    <pre class="prompt-pre" id="promptPre">{prompt_escaped}</pre>
  </section>

  <div class="toolbar">
    <button class="filter-btn active" data-filter="ALL" type="button">{html.escape(t["all"])} ({len(result.findings)})</button>
    <button class="filter-btn" data-filter="CRITICAL" type="button">{html.escape(Severity.CRITICAL.label(lang))} ({counts[Severity.CRITICAL]})</button>
    <button class="filter-btn" data-filter="HIGH" type="button">{html.escape(Severity.HIGH.label(lang))} ({counts[Severity.HIGH]})</button>
    <button class="filter-btn" data-filter="MEDIUM" type="button">{html.escape(Severity.MEDIUM.label(lang))} ({counts[Severity.MEDIUM]})</button>
    <button class="filter-btn" data-filter="LOW" type="button">{html.escape(Severity.LOW.label(lang))} ({counts[Severity.LOW]})</button>
    <input id="searchInput" class="search-in" type="search" placeholder="{html.escape(t["search"])}">
  </div>

  <main id="findingsList">
    {findings_section}
    <div id="noMatchMsg" class="clean-banner hidden" style="border-color:var(--border);color:var(--muted);">{html.escape(t["no_match"])}</div>
  </main>

  <footer>OrionAudit v{html.escape(__version__)} — MIT License — Copyright (c) 2026 Epsilon-Orionis</footer>
</div>
<script>
(function() {{
  var aiPromptText = {ai_prompt_json};
  var copiedMsg = {json.dumps(t["copied"], ensure_ascii=False)};
  var btn = document.getElementById("copyPromptBtn");
  var status = document.getElementById("copyStatus");
  if (btn) {{
    btn.addEventListener("click", function() {{
      function done() {{
        status.textContent = copiedMsg;
        setTimeout(function() {{ status.textContent = ""; }}, 4000);
      }}
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(aiPromptText).then(done).catch(fallbackCopy);
      }} else {{
        fallbackCopy();
      }}
      function fallbackCopy() {{
        var ta = document.createElement("textarea");
        ta.value = aiPromptText;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try {{ document.execCommand("copy"); }} catch (e) {{}}
        document.body.removeChild(ta);
        done();
      }}
    }});
  }}
  var activeSev = "ALL";
  var searchEl = document.getElementById("searchInput");
  var cards = Array.prototype.slice.call(document.querySelectorAll(".card"));
  var noMatch = document.getElementById("noMatchMsg");
  function applyFilters() {{
    var q = (searchEl ? searchEl.value : "").trim().toLowerCase();
    var visible = 0;
    cards.forEach(function(c) {{
      var sevOk = activeSev === "ALL" || c.getAttribute("data-sev") === activeSev;
      var qOk = !q || (c.getAttribute("data-search") || "").indexOf(q) !== -1;
      if (sevOk && qOk) {{
        c.classList.remove("hidden");
        visible++;
      }} else {{
        c.classList.add("hidden");
      }}
    }});
    if (noMatch && cards.length > 0) {{
      if (visible === 0) noMatch.classList.remove("hidden");
      else noMatch.classList.add("hidden");
    }}
  }}
  document.querySelectorAll(".filter-btn").forEach(function(fb) {{
    fb.addEventListener("click", function() {{
      document.querySelectorAll(".filter-btn").forEach(function(b) {{ b.classList.remove("active"); }});
      fb.classList.add("active");
      activeSev = fb.getAttribute("data-filter") || "ALL";
      applyFilters();
    }});
  }});
  if (searchEl) searchEl.addEventListener("input", applyFilters);
}})();
</script>
</body>
</html>
"""
