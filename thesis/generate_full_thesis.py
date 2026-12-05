#!/usr/bin/env python3
"""Build the full 60+ page Persian BSc thesis as DOCX."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from gen import fmt
from gen import front, ch1, ch2, ch3, ch4, ch5, ch6, refs, expand


def estimate_pages(doc) -> tuple[int, int]:
    chars = 0
    for p in doc.paragraphs:
        chars += len(p.text or "")
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                chars += len(cell.text or "")
    # B Nazanin 14pt + 1.5 line spacing + page breaks + tables ≈ ~1450 chars/page
    pages = max(1, round(chars / 1450))
    # add roughly 0.35 page per explicit page break encoded as empty-ish breaks:
    # we count h1 chapters as soft breaks already via lower divisor.
    return pages, chars


def main() -> None:
    doc = fmt.setup_document()
    front.write(doc)
    ch1.write(doc)
    ch2.write(doc)
    ch3.write(doc)
    ch4.write(doc)
    ch5.write(doc)
    ch6.write(doc)
    expand.write(doc)
    refs.write_refs(doc)
    refs.write_appendix(doc)

    out = ROOT / "THESIS.docx"
    doc.save(out)
    pages, chars = estimate_pages(doc)
    npara = sum(1 for p in doc.paragraphs if (p.text or "").strip())
    print(f"Wrote {out}")
    print(f"Approx chars={chars}, estimated_pages≈{pages}, paragraphs≈{npara}")
    if pages < 60:
        print("WARNING: estimated pages < 60; expand content further.")
        sys.exit(2)


if __name__ == "__main__":
    main()
