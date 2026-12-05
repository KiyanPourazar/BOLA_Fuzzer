"""Load YAML-ish config without requiring PyYAML (JSON subset + minimal YAML)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .session import Identity


def load_config(path: str | Path) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    # Prefer JSON if the file is JSON; otherwise a tiny YAML subset for our config shape.
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return json.loads(text)
    return _parse_simple_yaml(text)


def identities_from_config(cfg: dict[str, Any]) -> list[Identity]:
    default_scheme = str((cfg.get("auth") or {}).get("scheme") or "token")
    out: list[Identity] = []
    for raw in cfg.get("identities", []):
        headers = dict(raw.get("headers") or {})
        token = raw.get("token")
        auth = headers.get("Authorization") or headers.get("authorization")
        scheme = str(raw.get("auth_scheme") or default_scheme)
        if not token and auth:
            low = auth.lower()
            if low.startswith("token "):
                token = auth.split(" ", 1)[1].strip()
                scheme = "token"
            elif low.startswith("bearer "):
                token = auth.split(" ", 1)[1].strip()
                scheme = "bearer"
        out.append(
            Identity(
                name=raw["name"],
                username=raw.get("username"),
                password=raw.get("password"),
                token=token,
                auth_scheme=scheme,
                user_id=raw.get("user_id"),
                email=raw.get("email"),
                extra_headers={k: v for k, v in headers.items() if k.lower() != "authorization"},
            )
        )
    return out


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """
    Minimal indented YAML reader for our config files.
    Supports maps, lists of maps, and inline `{ k: v }` maps.
    """
    # Strip comments
    lines = []
    for line in text.splitlines():
        if "#" in line:
            in_single = False
            in_double = False
            out_chars = []
            for ch in line:
                if ch == "'" and not in_double:
                    in_single = not in_single
                elif ch == '"' and not in_single:
                    in_double = not in_double
                elif ch == "#" and not in_single and not in_double:
                    break
                out_chars.append(ch)
            line = "".join(out_chars)
        lines.append(line.rstrip())

    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]

    def parse_scalar(val: str) -> Any:
        val = val.strip()
        if val == "":
            return {}
        if val.startswith("{") and val.endswith("}"):
            inner = val[1:-1].strip()
            if not inner:
                return {}
            obj: dict[str, Any] = {}
            # split on commas not perfect but enough for Authorization headers
            for part in re.split(r",(?![^\"]*\")", inner):
                if ":" not in part:
                    continue
                k, v = part.split(":", 1)
                obj[k.strip()] = parse_scalar(v.strip())
            return obj
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            return val[1:-1]
        if val.lower() in {"true", "false"}:
            return val.lower() == "true"
        if re.fullmatch(r"-?\d+", val):
            return int(val)
        return val

    for line in lines:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if content.startswith("- "):
            item_raw = content[2:].strip()
            if not isinstance(parent, list):
                raise ValueError(f"List item under non-list parent: {line}")
            if ":" in item_raw and not item_raw.startswith("{"):
                key, _, rest = item_raw.partition(":")
                node: dict[str, Any] = {key.strip(): parse_scalar(rest)}
                parent.append(node)
                stack.append((indent, node))
            else:
                parent.append(parse_scalar(item_raw))
            continue

        if ":" not in content:
            raise ValueError(f"Cannot parse line: {line}")
        key, _, rest = content.partition(":")
        key = key.strip()
        rest = rest.strip()
        if rest == "":
            # Lookahead: if next non-empty line is a list item, create list, else dict
            node_container: Any = {}
            # peek
            # default dict; convert later if needed — we decide by next lines via stack usage
            # Heuristic: keys that are typically lists in our configs
            if key in {"identities"}:
                node_container = []
            parent[key] = node_container
            stack.append((indent, node_container))
        else:
            parent[key] = parse_scalar(rest)

    return root
