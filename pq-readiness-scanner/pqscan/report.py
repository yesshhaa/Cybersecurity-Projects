"""Human-readable output: terminal summary, Markdown (for PRs/tickets) and a
self-contained HTML report (no external fonts, scripts or requests)."""

from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict
from html import escape

from . import algorithms as alg
from .models import PRIORITIES, PRIORITY_LABEL, Finding, HostResult, ScanResult


def _counts(result: ScanResult) -> dict[str, int]:
    c = Counter(f.priority for f in result.findings)
    return {p: c.get(p, 0) for p in PRIORITIES}


def _verdict(result: ScanResult) -> str:
    c = _counts(result)
    parts = []
    if c["P1"]:
        parts.append(f"{c['P1']} to migrate first")
    if c["P2"]:
        parts.append(f"{c['P2']} to plan")
    if c["P3"]:
        parts.append(f"{c['P3']} hygiene")
    if not parts:
        return "No quantum-vulnerable cryptography found in scope."
    return ", ".join(parts) + "."


# --------------------------------------------------------------------------
# Terminal
# --------------------------------------------------------------------------

def terminal(result: ScanResult, limit: int = 15) -> str:
    lines = []
    c = _counts(result)
    lines.append(f"pqscan: {len(result.findings)} findings  "
                 f"P1={c['P1']}  P2={c['P2']}  P3={c['P3']}  OK={c['OK']}")
    for h in result.hosts:
        if not h.reachable:
            lines.append(f"  {h.target:<32} unreachable: {h.error}")
            continue
        pq = ", ".join(g for g, ok in h.pq_groups.items() if ok) or "none"
        lines.append(f"  {h.target:<32} negotiated {h.negotiated.get('group') or '?':<16}"
                     f" PQ groups: {pq}")
    if result.code_roots:
        lines.append(f"  code: {result.files_scanned} files under {', '.join(result.code_roots)}")
    ranked = [f for f in sorted(result.findings, key=lambda f: -f.score) if f.priority != "OK"]
    if ranked:
        lines.append("")
        lines.append("  Top of the migration queue:")
        for f in ranked[:limit]:
            lines.append(f"  {f.priority}  {f.score:>3}  {f.where[:44]:<44}  {f.title[:70]}")
        if len(ranked) > limit:
            lines.append(f"  ... {len(ranked) - limit} more in the report")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------

def _md(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def markdown(result: ScanResult) -> str:
    a = result.assumptions
    out = ["# Post-quantum readiness report", ""]
    out.append(f"Generated {result.finished} by pqscan {result.tool.get('version', '')}.  ")
    out.append(f"**{_verdict(result)}**")
    out.append("")
    if result.hosts:
        out += ["## Endpoints", "",
                "| Endpoint | PQ key exchange | Negotiated | TLS | Static RSA suites | Leaf key | Leaf expires |",
                "|---|---|---|---|---|---|---|"]
        for h in result.hosts:
            if not h.reachable:
                out.append(f"| {_md(h.target)} | unreachable | | | | | {_md(h.error)} |")
                continue
            leaf = h.chain[0] if h.chain else None
            out.append("| " + " | ".join(_md(x) for x in [
                h.target,
                ", ".join(g for g, ok in h.pq_groups.items() if ok) or "**none**",
                h.negotiated.get("group") or "",
                ", ".join(v.replace("TLSv", "") for v, ok in h.versions.items() if ok),
                str(sum(1 for s in h.tls12_suites if s["kx"] == "RSA")),
                leaf.key_detail if leaf else "",
                leaf.not_after if leaf else "",
            ]) + " |")
        out.append("")
    out += ["## Migration queue", "",
            "| Priority | Score | Where | Finding | Replace with |", "|---|---|---|---|---|"]
    for f in sorted(result.findings, key=lambda f: -f.score):
        if f.priority == "OK":
            continue
        out.append(f"| {f.priority} | {f.score} | `{_md(f.where)}` | {_md(f.title)} | "
                   f"{_md(f.alg.replacement)} |")
    out += ["", "## Assumptions", "",
            f"- Data shelf life: {a.get('data_shelf_life_years')} years",
            f"- Migration time: {a.get('migration_years')} years",
            f"- Deadline: {a.get('deadline_year')} ({a.get('years_to_deadline')} years away)",
            f"- Mosca's inequality exceeded: {'yes' if a.get('mosca_exceeded') else 'no'}", ""]
    return "\n".join(out)


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

CSS = r"""
:root{
  --ink:#14171c; --ink-2:#4a5260; --ink-3:#6b7380; --rule:#dfe3e8; --rule-2:#eef0f3;
  --paper:#ffffff; --tint:#f6f7f9;
  --p1:#b42318; --p2:#a15c07; --p3:#475467; --ok:#067647;
  --mono: ui-monospace,"Cascadia Mono","JetBrains Mono","SF Mono",Consolas,monospace;
  --sans: "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 var(--sans)}
main{max-width:1200px;margin:0 auto;padding:48px 32px 96px}
h1{font-size:30px;line-height:1.15;letter-spacing:-.01em;margin:0 0 6px;font-weight:650}
h2{font-size:13px;font-weight:650;letter-spacing:.08em;text-transform:uppercase;color:var(--ink-2);
   margin:56px 0 14px;padding-bottom:8px;border-bottom:2px solid var(--ink)}
h3{font-size:15px;margin:28px 0 8px;font-weight:650}
p{margin:0 0 12px;max-width:72ch}
code,.mono{font-family:var(--mono);font-size:13px}
.scope{color:var(--ink-2);margin:0 0 28px}
.scope code{color:var(--ink)}
.verdict{font-size:20px;font-weight:600;margin:0 0 14px}
.bar{display:flex;height:10px;width:100%;background:var(--rule-2);margin:0 0 10px}
.bar span{display:block;height:100%}
.legend{display:flex;flex-wrap:wrap;gap:6px 22px;font-size:13px;color:var(--ink-2);margin:0;padding:0;list-style:none}
.legend b{font-family:var(--mono);font-weight:650;color:var(--ink)}
.sw{display:inline-block;width:10px;height:10px;margin-right:6px;vertical-align:-1px}
.c-P1{color:var(--p1)}.c-P2{color:var(--p2)}.c-P3{color:var(--p3)}.c-OK{color:var(--ok)}
.b-P1{background:var(--p1)}.b-P2{background:var(--p2)}.b-P3{background:var(--p3)}.b-OK{background:var(--ok)}
.wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{border-collapse:collapse;width:100%;font-size:14px}
th{text-align:left;font-weight:600;font-size:12px;color:var(--ink-3);letter-spacing:.02em;
   padding:8px 12px 8px 0;border-bottom:1px solid var(--ink);white-space:nowrap;vertical-align:bottom}
td{padding:10px 12px 10px 0;border-bottom:1px solid var(--rule);vertical-align:top}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
td.num{font-family:var(--mono)}
.nw{white-space:nowrap}
tr.prio td:first-child{font-family:var(--mono);font-weight:700;white-space:nowrap}
.where{font-family:var(--mono);font-size:12.5px;color:var(--ink-2);overflow-wrap:anywhere}
.title{font-weight:550}
.evidence{display:block;font-family:var(--mono);font-size:12px;color:var(--ink-3);margin-top:3px;
          white-space:pre-wrap;word-break:break-word}
details{margin-top:6px}
summary{cursor:pointer;color:var(--ink-2);font-size:13px;width:max-content}
summary:hover{color:var(--ink)}
summary:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
details ul{margin:6px 0 0;padding-left:18px;color:var(--ink-2);font-size:13px}
.replace{font-size:13px;color:var(--ink-2);min-width:16ch}
.yes{color:var(--ok);font-weight:650}.no{color:var(--p1);font-weight:650}
.muted{color:var(--ink-3)}
.tools{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;margin:0 0 14px}
.tools input{font:inherit;font-size:14px;padding:7px 10px;border:1px solid var(--rule);
             border-radius:4px;min-width:260px;background:var(--paper);color:var(--ink)}
.tools input:hover{border-color:var(--ink-3)}
.seg{display:inline-flex;border:1px solid var(--rule);border-radius:4px;overflow:hidden}
.seg button{font:600 12px var(--mono);padding:7px 11px;border:0;border-right:1px solid var(--rule);
            background:var(--paper);color:var(--ink-2);cursor:pointer}
.seg button:last-child{border-right:0}
.seg button:hover{background:var(--tint);color:var(--ink)}
.seg button[aria-pressed="true"]{background:var(--ink);color:#fff}
.empty{padding:20px 0;color:var(--ink-3)}
.facts{display:grid;grid-template-columns:max-content 1fr;gap:6px 24px;margin:0;font-size:14px}
.facts dt{color:var(--ink-3)}.facts dd{margin:0}
.note{font-size:13px;color:var(--ink-2);max-width:80ch}
footer{margin-top:64px;padding-top:14px;border-top:1px solid var(--rule);font-size:12px;color:var(--ink-3)}
@media (max-width:720px){
  main{padding:28px 18px 64px} h1{font-size:24px} .verdict{font-size:17px}
  .tools input{min-width:0;width:100%}
  table.queue thead{display:none}
  table.queue tr{display:block;border-bottom:1px solid var(--rule);padding:10px 0}
  table.queue td{display:block;border:0;padding:2px 0}
  table.queue td.num{display:none}
  table.queue td[data-label]::before{content:attr(data-label) ": ";font-family:var(--sans);
    font-size:12px;color:var(--ink-3)}
}
@media print{
  main{padding:0;max-width:none} .tools{display:none} details{display:block}
  details>summary{display:none} details:not([open])>*:not(summary){display:block}
  h2{break-after:avoid} tr{break-inside:avoid}
}
"""

JS = r"""
(()=>{
  const q=document.getElementById('q'), rows=[...document.querySelectorAll('table.queue tbody tr')];
  const btns=[...document.querySelectorAll('.seg button')], empty=document.getElementById('none');
  let want=new Set(['P1','P2','P3']);
  function apply(){
    const t=(q.value||'').toLowerCase(); let n=0;
    rows.forEach(r=>{const ok=want.has(r.dataset.p)&&(!t||r.textContent.toLowerCase().includes(t));
      r.hidden=!ok; if(ok)n++;});
    empty.hidden=n>0;
  }
  btns.forEach(b=>b.addEventListener('click',()=>{
    const p=b.dataset.p, on=b.getAttribute('aria-pressed')==='true';
    b.setAttribute('aria-pressed',String(!on)); on?want.delete(p):want.add(p); apply();}));
  q.addEventListener('input',apply); apply();
})();
"""


def _e(s) -> str:
    return escape(str(s) if s is not None else "")


def _path(s: str) -> str:
    """Escape a path and allow line breaks only after separators."""
    return _e(s).replace("/", "/<wbr>")


def _human(ts: str) -> str:
    try:
        d = dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return ts or ""
    return f"{d.day} {d:%b %Y}, {d:%H:%M} UTC"


def _host_matrix(hosts: list[HostResult]) -> str:
    rows = []
    for h in hosts:
        if not h.reachable:
            rows.append(f"<tr><td class='where'>{_e(h.target)}</td>"
                        f"<td colspan='7' class='muted'>Not reachable: {_e(h.error)}</td></tr>")
            continue
        pq = [g for g, ok in h.pq_groups.items() if ok]
        neg = h.negotiated.get("group") or "?"
        leaf = h.chain[0] if h.chain else None
        rsa_kx = sum(1 for s in h.tls12_suites if s["kx"] == "RSA")
        versions = " ".join(v.replace("TLSv", "") for v, ok in h.versions.items() if ok)
        pq_cell = (f"<span class='yes'>Yes</span> <span class='mono'>{_e(', '.join(pq))}</span>"
                   if pq else "<span class='no'>No</span>")
        ver = ("" if h.verified else
               f"<span class='evidence'>chain not verified: {_e(h.verify_error)}</span>"
               if h.verified is False else "")
        rows.append(
            "<tr>"
            f"<td class='mono nw'>{_e(h.target)}</td>"
            f"<td class='nw'>{pq_cell}</td>"
            f"<td class='mono nw'>{_e(neg)}</td>"
            f"<td class='mono nw'>{_e(versions)}</td>"
            f"<td class='num'>{rsa_kx}</td>"
            f"<td class='mono nw'>{_e(leaf.key_detail if leaf else '')}</td>"
            f"<td class='mono nw'>{_e(leaf.signature_algorithm if leaf else '')}</td>"
            f"<td class='mono nw'>{_e(leaf.not_after if leaf else '')}{ver}</td>"
            "</tr>")
    return (
        "<div class='wrap'><table><thead><tr>"
        "<th>Endpoint</th><th>ML-KEM hybrid accepted</th><th>Group a modern client gets</th>"
        "<th>TLS versions</th><th class='num'>Static-RSA suites</th><th>Leaf key</th>"
        "<th>Leaf signature</th><th>Leaf expires</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>")


def _queue(findings: list[Finding]) -> str:
    rows = []
    for f in sorted(findings, key=lambda f: (-f.score, f.where)):
        if f.priority == "OK":
            continue
        reasons = "".join(f"<li>{_e(r)}</li>" for r in f.reasons)
        detail = f"<p class='note'>{_e(f.detail)}</p>" if f.detail else ""
        ev = f"<span class='evidence'>{_e(f.evidence)}</span>" if f.evidence else ""
        rows.append(
            f"<tr class='prio' data-p='{f.priority}'>"
            f"<td class='c-{f.priority}'>{f.priority}</td>"
            f"<td class='num'>{f.score}</td>"
            f"<td><span class='title'>{_e(f.title)}</span>{ev}"
            f"<details><summary>Why this score</summary>{detail}<ul>{reasons}</ul>"
            + (f"<p class='note'><b>Migration:</b> {_e(f.alg.replacement)}</p>"
               if f.alg.replacement else "")
            + "</details></td>"
            f"<td class='where' data-label='Where'>{_path(f.where)}</td>"
            f"<td class='mono nw' data-label='Algorithm'>{_e(f.alg.name)}</td>"
            f"<td class='replace' data-label='Replace with'>{_e(alg.short_replacement(f.algorithm))}</td>"
            "</tr>")
    if not rows:
        return "<p class='empty'>Nothing to migrate in scope.</p>"
    return (
        "<div class='tools'>"
        "<input id='q' type='search' placeholder='Filter by file, host or algorithm' "
        "aria-label='Filter findings'>"
        "<div class='seg' role='group' aria-label='Show priorities'>"
        + "".join(f"<button type='button' data-p='{p}' aria-pressed='true'>{p}</button>"
                  for p in ("P1", "P2", "P3"))
        + "</div></div>"
        "<div class='wrap'><table class='queue'><thead><tr>"
        "<th>Priority</th><th class='num'>Score</th><th>Finding</th><th>Where</th>"
        "<th>Algorithm</th><th>Replace with</th></tr></thead><tbody>"
        + "".join(rows) +
        "</tbody></table></div><p id='none' class='empty' hidden>No findings match.</p>")


def _inventory(findings: list[Finding]) -> str:
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[f.algorithm].append(f)
    order = {alg.SHOR: 0, alg.CLASSICAL: 1, alg.GROVER: 2, alg.HYBRID: 3, alg.PQC: 4,
             alg.RESISTANT: 5}
    rows = []
    for key, fs in sorted(groups.items(), key=lambda kv: (order[alg.get(kv[0]).threat],
                                                           -len(kv[1]))):
        a = alg.get(key)
        places = sorted({f.location for f in fs})
        shown = ", ".join(places[:3]) + (f" and {len(places) - 3} more" if len(places) > 3 else "")
        worst = min((f.priority for f in fs), key=PRIORITIES.index)
        rows.append(
            "<tr>"
            f"<td class='mono'>{_e(a.name)}</td>"
            f"<td>{_e(a.primitive)}</td>"
            f"<td>{_e(alg.THREAT_LABEL[a.threat])}</td>"
            f"<td class='num'>{len(fs)}</td>"
            f"<td class='mono c-{worst}'>{worst}</td>"
            f"<td class='where'>{_e(shown)}</td>"
            "</tr>")
    return (
        "<div class='wrap'><table><thead><tr><th>Algorithm</th><th>Primitive</th>"
        "<th>Quantum status</th><th class='num'>Seen</th><th>Worst</th><th>Where</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>")


def html(result: ScanResult) -> str:
    c = _counts(result)
    total = sum(c.values()) or 1
    a = result.assumptions
    scope = []
    if result.hosts:
        scope.append(f"{len(result.hosts)} TLS endpoint{'s' if len(result.hosts) != 1 else ''}")
    if result.code_roots:
        scope.append(f"{result.files_scanned} files under "
                     + ", ".join(f"<code>{_e(r)}</code>" for r in result.code_roots))
    bar = "".join(f"<span class='b-{p}' style='width:{100 * c[p] / total:.2f}%' "
                  f"title='{p}: {c[p]}'></span>" for p in PRIORITIES if c[p])
    legend = "".join(f"<li><span class='sw b-{p}'></span><b>{p}</b> {PRIORITY_LABEL[p]}: "
                     f"{c[p]}</li>" for p in PRIORITIES)
    code_findings = [f for f in result.findings if f.source != "tls"]

    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>Post-quantum readiness report</title>",
        f"<style>{CSS}</style></head><body><main>",
        "<h1>Post-quantum readiness report</h1>",
        f"<p class='scope'>{' and '.join(scope) or 'Nothing scanned'}. "
        f"Generated <time datetime='{_e(result.finished)}'>{_e(_human(result.finished))}</time>.</p>",
        f"<p class='verdict'>{_e(_verdict(result))}</p>",
        f"<div class='bar' role='img' aria-label='Findings by priority'>{bar}</div>",
        f"<ul class='legend'>{legend}</ul>",
    ]
    if result.hosts:
        parts += ["<h2>Endpoints</h2>",
                  "<p class='note'>Each endpoint was offered X25519MLKEM768 alongside classical "
                  "groups, the way current browsers do. If the second column says No, traffic "
                  "to it can be recorded today and decrypted once RSA and elliptic curves fall.</p>",
                  _host_matrix(result.hosts)]
    parts += ["<h2>Migration queue</h2>", _queue(result.findings)]
    if code_findings or result.code_roots:
        by_file: dict[str, list[Finding]] = defaultdict(list)
        for f in code_findings:
            by_file[f.location].append(f)
        rows = []
        for loc, fs in sorted(by_file.items(),
                              key=lambda kv: (-max(f.score for f in kv[1]), kv[0])):
            for f in sorted(fs, key=lambda f: f.line or 0):
                rows.append(
                    f"<tr><td class='where'>{_path(f.where)}</td>"
                    f"<td class='mono c-{f.priority}'>{f.priority}</td>"
                    f"<td class='mono'>{_e(f.alg.name)}</td>"
                    f"<td>{_e(f.title)}<span class='evidence'>{_e(f.evidence)}</span></td>"
                    f"<td class='muted'>{_e(f.confidence)}</td></tr>")
        parts += ["<h2>Code, configuration and key material</h2>",
                  "<div class='wrap'><table><thead><tr><th>Location</th><th>Priority</th>"
                  "<th>Algorithm</th><th>Match</th><th>Confidence</th></tr></thead><tbody>"
                  + ("".join(rows) or "<tr><td colspan='5' class='empty'>No cryptography "
                                      "found.</td></tr>")
                  + "</tbody></table></div>"]
    parts += ["<h2>Cryptographic inventory</h2>",
              "<p class='note'>Every algorithm found, including the ones that are already fine. "
              "The full machine-readable inventory is in the CycloneDX 1.6 CBOM.</p>",
              _inventory(result.findings)]
    parts += [
        "<h2>Assumptions and method</h2>",
        "<dl class='facts'>",
        f"<dt>Data shelf life (x)</dt><dd>{_e(a.get('data_shelf_life_years'))} years</dd>",
        f"<dt>Migration time (y)</dt><dd>{_e(a.get('migration_years'))} years</dd>",
        f"<dt>Deadline (z)</dt><dd>{_e(a.get('deadline_year'))}, "
        f"{_e(a.get('years_to_deadline'))} years from now</dd>",
        f"<dt>x + y &gt; z</dt><dd>{'Yes: key exchange protecting this data is already late' if a.get('mosca_exceeded') else 'No'}</dd>",
        "</dl>",
        "<p class='note' style='margin-top:14px'>Scores start from the quantum threat to the "
        "algorithm (Shor-broken public key, classically broken, Grover-weakened) and move with "
        "exposure: confidentiality uses rank above signatures because recorded traffic can be "
        "decrypted later, network-facing and no-forward-secrecy uses rank higher, certificates "
        "that expire before the deadline rank lower. The default deadline is the 2035 date in "
        "NIST IR 8547 (draft) for disallowing RSA and elliptic-curve cryptography; x and y are "
        "your inputs.</p>",
        "<p class='note'>Code findings come from pattern matching and cannot follow data flow; "
        "confidence marks how specific each match is. Certificates and keys found in files are "
        "parsed, not guessed.</p>",
        f"<footer>pqscan {_e(result.tool.get('version', ''))}, "
        f"{_e(result.tool.get('openssl', ''))}. Scan started {_e(result.started)}.</footer>",
        f"</main><script>{JS}</script></body></html>",
    ]
    return "".join(parts)
