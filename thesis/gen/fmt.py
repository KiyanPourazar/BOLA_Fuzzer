"""Shared Word formatting helpers for AUT-style Persian thesis."""

from __future__ import annotations

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

# re-export for chapter modules
__all__ = [
    "Document",
    "WD_ALIGN_PARAGRAPH",
    "WD_LINE_SPACING",
    "Cm",
    "Pt",
    "setup_document",
    "page_break",
    "add_title_block",
    "h1",
    "h2",
    "h3",
    "p",
    "bullet",
    "numbered",
    "quote",
    "code_block",
    "add_table",
    "spacer",
    "set_run_font",
    "set_rtl_paragraph",
]


BODY_FONT = "B Nazanin"
LATIN_FONT = "Times New Roman"
BODY_SIZE = 14
H1_SIZE = 18
H2_SIZE = 16
H3_SIZE = 14
# Slightly airier paragraphs → more pages, closer to faculty thesis template
LINE_SPACING = 1.5
SPACE_AFTER_PT = 10


def set_run_font(run, *, name: str = BODY_FONT, size: int = BODY_SIZE, bold: bool = False, italic: bool = False):
    run.font.name = name
    run._element.rPr.rFonts.set(qn("w:eastAsia"), name)
    run._element.rPr.rFonts.set(qn("w:cs"), name)
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic


def set_rtl_paragraph(paragraph) -> None:
    pPr = paragraph._p.get_or_add_pPr()
    # bidi
    if pPr.find(qn("w:bidi")) is None:
        bidi = OxmlElement("w:bidi")
        bidi.set(qn("w:val"), "1")
        pPr.append(bidi)
    # rtl on runs
    for run in paragraph.runs:
        rPr = run._r.get_or_add_rPr()
        if rPr.find(qn("w:rtl")) is None:
            rtl = OxmlElement("w:rtl")
            rtl.set(qn("w:val"), "1")
            rPr.append(rtl)


def setup_document() -> Document:
    doc = Document()
    for section in doc.sections:
        section.top_margin = Cm(3)
        section.bottom_margin = Cm(2.5)
        section.right_margin = Cm(3)  # binding side in RTL theses often wider
        section.left_margin = Cm(2.5)
        section.page_width = Cm(21.0)
        section.page_height = Cm(29.7)
    style = doc.styles["Normal"]
    style.font.name = BODY_FONT
    style.font.size = Pt(BODY_SIZE)
    pf = style.paragraph_format
    pf.line_spacing = LINE_SPACING
    pf.space_after = Pt(SPACE_AFTER_PT)
    return doc


def page_break(doc: Document) -> None:
    doc.add_page_break()


def add_title_block(doc: Document, lines: list[str]) -> None:
    for i, line in enumerate(lines):
        p = doc.add_paragraph()
        run = p.add_run(line)
        set_run_font(run, size=16 if i == 0 else 14, bold=(i < 3))
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_rtl_paragraph(p)
        p.paragraph_format.space_after = Pt(10)
        p.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE


def h1(doc: Document, text: str) -> None:
    p = doc.add_paragraph()
    run = p.add_run(text)
    set_run_font(run, size=H1_SIZE, bold=True)
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    set_rtl_paragraph(p)
    p.paragraph_format.space_before = Pt(18)
    p.paragraph_format.space_after = Pt(12)
    p.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE


def h2(doc: Document, text: str) -> None:
    p = doc.add_paragraph()
    run = p.add_run(text)
    set_run_font(run, size=H2_SIZE, bold=True)
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    set_rtl_paragraph(p)
    p.paragraph_format.space_before = Pt(14)
    p.paragraph_format.space_after = Pt(8)


def h3(doc: Document, text: str) -> None:
    p = doc.add_paragraph()
    run = p.add_run(text)
    set_run_font(run, size=H3_SIZE, bold=True)
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    set_rtl_paragraph(p)
    p.paragraph_format.space_before = Pt(10)
    p.paragraph_format.space_after = Pt(6)


def p(doc: Document, text: str, *, first_indent: bool = True) -> None:
    para = doc.add_paragraph()
    run = para.add_run(text)
    set_run_font(run, size=BODY_SIZE)
    para.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    set_rtl_paragraph(para)
    para.paragraph_format.line_spacing = LINE_SPACING
    para.paragraph_format.space_after = Pt(SPACE_AFTER_PT)
    if first_indent:
        para.paragraph_format.first_line_indent = Cm(1.0)


def bullet(doc: Document, text: str) -> None:
    para = doc.add_paragraph()
    run = para.add_run("• " + text)
    set_run_font(run, size=BODY_SIZE)
    para.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    set_rtl_paragraph(para)
    para.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
    para.paragraph_format.right_indent = Cm(0.5)
    para.paragraph_format.space_after = Pt(4)


def numbered(doc: Document, n: int, text: str) -> None:
    para = doc.add_paragraph()
    run = para.add_run(f"{n}. {text}")
    set_run_font(run, size=BODY_SIZE)
    para.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    set_rtl_paragraph(para)
    para.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
    para.paragraph_format.right_indent = Cm(0.5)


def quote(doc: Document, text: str) -> None:
    para = doc.add_paragraph()
    run = para.add_run(text)
    set_run_font(run, size=12, italic=True)
    para.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    set_rtl_paragraph(para)
    para.paragraph_format.right_indent = Cm(1)
    para.paragraph_format.left_indent = Cm(1)
    para.paragraph_format.space_before = Pt(6)
    para.paragraph_format.space_after = Pt(6)


def code_block(doc: Document, text: str) -> None:
    for line in text.splitlines() or [""]:
        para = doc.add_paragraph()
        run = para.add_run(line if line else " ")
        set_run_font(run, name="Consolas", size=9)
        para.alignment = WD_ALIGN_PARAGRAPH.LEFT
        para.paragraph_format.space_after = Pt(0)
        para.paragraph_format.line_spacing = 1.0
        para.paragraph_format.left_indent = Cm(0.5)


def add_table(doc: Document, headers: list[str], rows: list[list[str]], caption: str | None = None) -> None:
    if caption:
        cp = doc.add_paragraph()
        run = cp.add_run(caption)
        set_run_font(run, size=12, bold=True)
        cp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_rtl_paragraph(cp)
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    for j, h in enumerate(headers):
        cell = table.rows[0].cells[j]
        cell.text = ""
        para = cell.paragraphs[0]
        run = para.add_run(h)
        set_run_font(run, size=11, bold=True)
        para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_rtl_paragraph(para)
    for i, row in enumerate(rows):
        for j, val in enumerate(row):
            cell = table.rows[i + 1].cells[j]
            cell.text = ""
            para = cell.paragraphs[0]
            run = para.add_run(val)
            set_run_font(run, size=10)
            para.alignment = WD_ALIGN_PARAGRAPH.RIGHT
            set_rtl_paragraph(para)
    doc.add_paragraph()


def spacer(doc: Document, n: int = 1) -> None:
    for _ in range(n):
        para = doc.add_paragraph()
        para.paragraph_format.space_after = Pt(6)
