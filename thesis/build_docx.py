#!/usr/bin/env python3
"""Convert thesis/THESIS.md into a simple Word document for advisor review."""

from __future__ import annotations

import re
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "THESIS.md"
OUT = ROOT / "THESIS.docx"


def set_rtl(paragraph) -> None:
    pPr = paragraph._p.get_or_add_pPr()
    bidi = OxmlElement("w:bidi")
    bidi.set(qn("w:val"), "1")
    pPr.append(bidi)
    for run in paragraph.runs:
        rPr = run._r.get_or_add_rPr()
        rtl = OxmlElement("w:rtl")
        rtl.set(qn("w:val"), "1")
        rPr.append(rtl)


def add_para(doc: Document, text: str, *, style: str | None = None, bold: bool = False, size: int = 12) -> None:
    p = doc.add_paragraph(style=style) if style else doc.add_paragraph()
    run = p.add_run(text)
    run.font.name = "B Nazanin"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "B Nazanin")
    run.font.size = Pt(size)
    run.bold = bold
    p.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
    p.paragraph_format.space_after = Pt(6)
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    set_rtl(p)


def add_heading_fa(doc: Document, text: str, level: int) -> None:
    # Use paragraph instead of built-in heading to keep RTL simpler
    sizes = {1: 18, 2: 16, 3: 14, 4: 13}
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold = True
    run.font.name = "B Nazanin"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "B Nazanin")
    run.font.size = Pt(sizes.get(level, 12))
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(8)
    set_rtl(p)


def add_code(doc: Document, text: str) -> None:
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.font.name = "Consolas"
    run.font.size = Pt(9)
    p.paragraph_format.left_indent = Cm(0.5)
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT


def add_table(doc: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    cols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=cols)
    table.style = "Table Grid"
    for i, row in enumerate(rows):
        for j in range(cols):
            cell = table.rows[i].cells[j]
            cell.text = row[j] if j < len(row) else ""
            for p in cell.paragraphs:
                set_rtl(p)
                p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
                for run in p.runs:
                    run.font.name = "B Nazanin"
                    run.font.size = Pt(10)
                    if i == 0:
                        run.bold = True
    doc.add_paragraph()


def parse_md_table(lines: list[str], start: int) -> tuple[list[list[str]], int]:
    rows: list[list[str]] = []
    i = start
    while i < len(lines) and lines[i].strip().startswith("|"):
        line = lines[i].strip()
        if re.match(r"^\|[\s:-]+\|", line):
            i += 1
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        rows.append(cells)
        i += 1
    return rows, i


def main() -> None:
    text = SRC.read_text(encoding="utf-8")
    lines = text.splitlines()
    doc = Document()
    section = doc.sections[0]
    section.top_margin = Cm(2.5)
    section.bottom_margin = Cm(2.5)
    section.left_margin = Cm(2.5)
    section.right_margin = Cm(2.5)

    i = 0
    in_code = False
    code_buf: list[str] = []

    while i < len(lines):
        line = lines[i]

        if line.startswith("```"):
            if not in_code:
                in_code = True
                code_buf = []
            else:
                add_code(doc, "\n".join(code_buf))
                in_code = False
            i += 1
            continue

        if in_code:
            code_buf.append(line)
            i += 1
            continue

        if not line.strip():
            i += 1
            continue

        if line.startswith("|") and i + 1 < len(lines) and lines[i + 1].strip().startswith("|"):
            rows, i = parse_md_table(lines, i)
            add_table(doc, rows)
            continue

        if line.startswith("# "):
            add_heading_fa(doc, line[2:].strip(), 1)
        elif line.startswith("## "):
            add_heading_fa(doc, line[3:].strip(), 2)
        elif line.startswith("### "):
            add_heading_fa(doc, line[4:].strip(), 3)
        elif line.startswith("#### "):
            add_heading_fa(doc, line[5:].strip(), 4)
        elif line.startswith("> "):
            add_para(doc, line[2:].strip(), size=11)
        elif line.startswith("- ") or line.startswith("* "):
            add_para(doc, "• " + line[2:].strip(), size=12)
        elif re.match(r"^\d+\.\s", line):
            add_para(doc, line.strip(), size=12)
        elif line.strip() == "---":
            pass
        else:
            # strip light markdown bold/italic markers for readability
            clean = re.sub(r"\*\*(.+?)\*\*", r"\1", line)
            clean = re.sub(r"`([^`]+)`", r"\1", clean)
            clean = re.sub(r"\*(.+?)\*", r"\1", clean)
            add_para(doc, clean.strip(), size=12)

        i += 1

    doc.save(OUT)
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
