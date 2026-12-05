#!/usr/bin/env python3
"""Build reports/slides/external_evaluation.pptx from eval/results/external/*/LATEST.json.

Slide 1: what was tested (targets, ground truth, dev vs held-out) and what every tool returned (R / P).
Slide 2: per-endpoint verdicts (which tool found which vulnerable endpoint, which secure ones stayed clean).

Usage: .venv-thesis/bin/python scripts/build_external_slide.py
"""
from __future__ import annotations

import json
import statistics
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "eval" / "results" / "external"
OUT = ROOT / "reports" / "slides" / "external_evaluation.pptx"

TARGETS = [  # key, label, role
    ("juice", "OWASP Juice Shop", "dev"),
    ("vampi", "VAmPI", "dev"),
    ("crapi", "OWASP crAPI", "dev"),
    ("dvra", "Damn Vulnerable RESTaurant", "held-out #1"),
    ("dvapi", "DVAPI", "held-out #2"),
]
TOOLS = [
    ("ours", "Our fuzzer"),
    ("authprobe_auto", "AuthProbe auto"),
    ("authprobe_manual", "AuthProbe manual"),
    ("evomaster", "EvoMaster"),
    ("restler", "RESTler"),
]
NAVY = RGBColor(0x1F, 0x2A, 0x44)
GREEN = RGBColor(0xDF, 0xF3, 0xE3)
RED = RGBColor(0xFA, 0xDC, 0xDC)
GREY = RGBColor(0xEE, 0xEE, 0xEE)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)


def load(key: str) -> dict | None:
    p = RES / key / "LATEST.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def mean(vals):
    vals = [v for v in vals if v is not None]
    return statistics.mean(vals) if vals else None


def cell(tf, text, size=11, bold=False, color=None, align=PP_ALIGN.CENTER):
    tf.text = ""
    p = tf.paragraphs[0]
    p.alignment = align
    r = p.add_run()
    r.text = text
    r.font.size = Pt(size)
    r.font.bold = bold
    if color is not None:
        r.font.color.rgb = color


def fill(c, rgb):
    c.fill.solid()
    c.fill.fore_color.rgb = rgb


def title(slide, text, sub=None):
    tb = slide.shapes.add_textbox(Inches(0.4), Inches(0.2), Inches(12.5), Inches(0.7))
    cell(tb.text_frame, text, 26, True, NAVY, PP_ALIGN.LEFT)
    if sub:
        sb = slide.shapes.add_textbox(Inches(0.4), Inches(0.82), Inches(12.5), Inches(0.4))
        cell(sb.text_frame, sub, 12, False, RGBColor(0x55, 0x55, 0x55), PP_ALIGN.LEFT)


def note(slide, text, top, size=10):
    tb = slide.shapes.add_textbox(Inches(0.4), Inches(top), Inches(12.5), Inches(1.2))
    tb.text_frame.word_wrap = True
    cell(tb.text_frame, text, size, False, RGBColor(0x44, 0x44, 0x44), PP_ALIGN.LEFT)


def slide_summary(prs: Presentation) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    title(
        s,
        "External evaluation: what we tested and what each tool returned",
        "5 intentionally vulnerable, self-hosted APIs (localhost); every tool run live on identical state; mean over repetitions",
    )
    rows, cols = len(TARGETS) + 1, 3 + len(TOOLS)
    tbl = s.shapes.add_table(rows, cols, Inches(0.35), Inches(1.25), Inches(12.6), Inches(0.52 * rows)).table
    heads = ["Target", "Role", "GT vuln / secure"] + [n for _, n in TOOLS]
    widths = [2.7, 1.2, 1.3] + [1.46] * len(TOOLS)
    for i, w in enumerate(widths):
        tbl.columns[i].width = Inches(w)
    for i, h in enumerate(heads):
        cell(tbl.cell(0, i).text_frame, h, 12, True, WHITE)
        fill(tbl.cell(0, i), NAVY)
    for r, (key, label, role) in enumerate(TARGETS, start=1):
        data = load(key)
        cell(tbl.cell(r, 0).text_frame, label, 12, True, None, PP_ALIGN.LEFT)
        cell(tbl.cell(r, 1).text_frame, role, 11)
        fill(tbl.cell(r, 0), GREY)
        fill(tbl.cell(r, 1), GREY)
        fill(tbl.cell(r, 2), GREY)
        if not data:
            cell(tbl.cell(r, 2).text_frame, "?", 11)
            continue
        runs = data["runs"]
        ep = next((x["endpoints"] for x in runs if x.get("endpoints")), [])
        nv = sum(e["truth"] == "vuln" for e in ep)
        cell(tbl.cell(r, 2).text_frame, f"{nv} / {len(ep) - nv}", 11)
        for c, (tk, _) in enumerate(TOOLS, start=3):
            rs = [x for x in runs if x["tool"] == tk and not x.get("error")]
            if not rs:
                cell(tbl.cell(r, c).text_frame, "n/a", 11)
                fill(tbl.cell(r, c), GREY)
                continue
            rec = mean([x["recall"] for x in rs])
            prec = mean([x["precision"] for x in rs])
            fp = mean([x["fp"] for x in rs])
            ptxt = "P n/a" if prec is None else f"P {prec:.2f}"
            cell(tbl.cell(r, c).text_frame, f"R {rec:.2f}\n{ptxt}" + (f"  FP {fp:.0f}" if fp else ""), 11, True)
            fill(tbl.cell(r, c), GREEN if rec >= 0.99 else (RED if rec < 0.5 else RGBColor(0xFF, 0xF1, 0xCC)))
    reps = max((load(k) or {"meta": {"reps": 0}})["meta"]["reps"] for k, _, _ in TARGETS)
    note(
        s,
        f"R = BOLA recall, P = precision (n/a means the tool reported nothing). n = {reps}, target reset every repetition. Green = R 1.00, amber = partial, red = R < 0.50.\n"
        "EvoMaster and RESTler do not claim BOLA detection (Metric A). Slide 2 is the per-endpoint verdict. "
        "Held-out FIRST run, before any fix: DVRA R=0.50 (ours and AuthProbe); DVAPI R=0.00 (every tool). The table above is after those fixes.",
        4.55,
        13,
    )


def slide_endpoints(prs: Presentation) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    title(s, "Per-endpoint results", "FOUND = reported as BOLA; clean = secure endpoint correctly left unreported; cells show repetitions where the verdict was correct")
    lines: list[tuple[str, str, dict]] = []
    for key, label, _ in TARGETS:
        data = load(key)
        if not data:
            continue
        by_tool: dict[str, list[dict]] = {}
        for r in data["runs"]:
            if not r.get("error") and r.get("endpoints"):
                by_tool.setdefault(r["tool"], []).append(r)
        ref = next(iter(by_tool.values()), [])
        if not ref:
            continue
        for e in ref[-1]["endpoints"]:
            cells = {}
            for tk, _ in TOOLS:
                rs = by_tool.get(tk)
                if not rs:
                    cells[tk] = None
                    continue
                ok = 0
                for r in rs:
                    m = next((x for x in r["endpoints"] if x["method"] == e["method"] and x["path"] == e["path"]), None)
                    ok += bool(m and m["ok"])
                cells[tk] = (ok, len(rs))
            short = {"juice": "Juice", "vampi": "VAmPI", "crapi": "crAPI", "dvra": "DVRA", "dvapi": "DVAPI"}[key]
            lines.append((short, f"{e['method']} {e['path']}", {"truth": e["truth"], **cells}))
    rows = len(lines) + 1
    tbl = s.shapes.add_table(rows, 2 + len(TOOLS), Inches(0.25), Inches(1.15), Inches(12.85), Inches(0.22 * rows)).table
    widths = [1.0, 4.6] + [1.42] * len(TOOLS)
    for i, w in enumerate(widths):
        tbl.columns[i].width = Inches(w)
    for i, h in enumerate(["Target", "Endpoint (truth)"] + [n for _, n in TOOLS]):
        cell(tbl.cell(0, i).text_frame, h, 9, True, WHITE)
        fill(tbl.cell(0, i), NAVY)
    for r, (tgt, ep, cells) in enumerate(lines, start=1):
        cell(tbl.cell(r, 0).text_frame, tgt, 8, True, None, PP_ALIGN.LEFT)
        cell(tbl.cell(r, 1).text_frame, f"{ep}  [{cells['truth']}]", 8, False, None, PP_ALIGN.LEFT)
        for c, (tk, _) in enumerate(TOOLS, start=2):
            v = cells.get(tk)
            if v is None:
                cell(tbl.cell(r, c).text_frame, "-", 8)
                fill(tbl.cell(r, c), GREY)
                continue
            ok, n = v
            word = "found" if cells["truth"] == "vuln" else "clean"
            if ok == n:
                cell(tbl.cell(r, c).text_frame, f"{word} {ok}/{n}", 8, True)
                fill(tbl.cell(r, c), GREEN)
            else:
                cell(tbl.cell(r, c).text_frame, ("missed" if cells["truth"] == "vuln" else "FP") + f" {n - ok}/{n}", 8, True)
                fill(tbl.cell(r, c), RED)
    for row in tbl.rows:
        row.height = Emu(int(Inches(0.215)))


def check_complete() -> None:
    """Refuse to build a half-empty slide (e.g. from a quick one-tool test run)."""
    problems = []
    for key, label, _ in TARGETS:
        data = load(key)
        have = {r["tool"] for r in (data or {}).get("runs", []) if not r.get("error")}
        need = {"ours", "authprobe_auto", "evomaster", "restler"}
        if not data or not need <= have or data["meta"]["reps"] < 3:
            problems.append(f"{label}: tools={sorted(have)} reps={(data or {}).get('meta', {}).get('reps')}")
    if problems:
        raise SystemExit("results incomplete, not building the slide:\n  " + "\n  ".join(problems))


def main() -> None:
    check_complete()
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    slide_summary(prs)
    slide_endpoints(prs)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    prs.save(OUT)
    print("wrote", OUT)


if __name__ == "__main__":
    main()
