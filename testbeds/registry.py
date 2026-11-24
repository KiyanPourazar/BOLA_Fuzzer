"""Registry of micro-testbeds: module, port, ground-truth path."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent

TESTBEDS = [
    {
        "id": "blog",
        "module": "testbeds.tb_blog:app",
        "port": 8101,
        "truth": ROOT / "truth" / "blog.json",
        "title": "Blog notes BOLA",
    },
    {
        "id": "bank",
        "module": "testbeds.tb_bank:app",
        "port": 8102,
        "truth": ROOT / "truth" / "bank.json",
        "title": "Bank nested transfers",
    },
    {
        "id": "files",
        "module": "testbeds.tb_files:app",
        "port": 8103,
        "truth": ROOT / "truth" / "files.json",
        "title": "Files without list",
    },
    {
        "id": "tenant",
        "module": "testbeds.tb_tenant:app",
        "port": 8104,
        "truth": ROOT / "truth" / "tenant.json",
        "title": "Multi-tenant org bypass",
    },
    {
        "id": "social",
        "module": "testbeds.tb_social:app",
        "port": 8105,
        "truth": ROOT / "truth" / "social.json",
        "title": "Wrapped DMs",
    },
    {
        "id": "clinic",
        "module": "testbeds.tb_clinic:app",
        "port": 8106,
        "truth": ROOT / "truth" / "clinic.json",
        "title": "Clinic records",
    },
    {
        "id": "secure",
        "module": "testbeds.tb_secure:app",
        "port": 8107,
        "truth": ROOT / "truth" / "secure.json",
        "title": "All-secure negative control",
    },
    {
        "id": "hard",
        "module": "testbeds.tb_hard:app",
        "port": 8108,
        "truth": ROOT / "truth" / "hard.json",
        "title": "Sparse large-ID hard search space",
    },
]
