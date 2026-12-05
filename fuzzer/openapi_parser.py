"""Extract BOLA candidate operations from an OpenAPI document."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.request import urlopen

ID_NAME_RE = re.compile(
    r"(^id$|_id$|Id$|ID$|pk$|uuid$|order_id|user_id|profile_id|receipt_id|shipment_id)",
    re.I,
)
PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")


@dataclass
class Operation:
    method: str
    path: str  # template with {params}
    path_params: list[str] = field(default_factory=list)
    query_params: list[str] = field(default_factory=list)
    body_params: list[str] = field(default_factory=list)
    body_types: dict[str, str] = field(default_factory=dict)
    id_like: list[str] = field(default_factory=list)  # union of id-like names
    has_list_sibling: bool = False
    list_path: str | None = None

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"


def load_openapi(source: str) -> dict[str, Any]:
    """Load from URL or local file path."""
    if source.startswith("http://") or source.startswith("https://"):
        with urlopen(source, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    return json.loads(Path(source).read_text(encoding="utf-8"))


BODY_SELF_ID_NAMES = {"username", "user_name", "login", "handle", "email"}


def _is_id_like(name: str) -> bool:
    return bool(ID_NAME_RE.search(name))


def _resolve_ref(spec: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        return {}
    node: Any = spec
    for part in ref[2:].split("/"):
        if not isinstance(node, dict):
            return {}
        node = node.get(part, {})
    return node if isinstance(node, dict) else {}


def _schema_properties(spec: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    if not schema:
        return []
    if "$ref" in schema:
        schema = _resolve_ref(spec, schema["$ref"])
    props = schema.get("properties") or {}
    names = list(props.keys())
    for sub in schema.get("allOf") or []:
        if isinstance(sub, dict):
            names.extend(_schema_properties(spec, sub))
    return names


def _body_property_types(spec: dict[str, Any], op_obj: dict[str, Any]) -> dict[str, str]:
    """name -> JSON schema type (best effort) for request-body properties."""
    types: dict[str, str] = {}

    def walk(schema: dict[str, Any]) -> None:
        if not schema:
            return
        if "$ref" in schema:
            schema = _resolve_ref(spec, schema["$ref"])
        for name, sub in (schema.get("properties") or {}).items():
            if isinstance(sub, dict):
                if "$ref" in sub:
                    sub = _resolve_ref(spec, sub["$ref"])
                types[name] = str(sub.get("type") or "string")
        for sub in schema.get("allOf") or []:
            if isinstance(sub, dict):
                walk(sub)

    for media in ((op_obj.get("requestBody") or {}).get("content") or {}).values():
        walk(media.get("schema") or {})
    return types


def _body_properties(spec: dict[str, Any], op_obj: dict[str, Any]) -> list[str]:
    names: list[str] = []
    rb = op_obj.get("requestBody") or {}
    content = rb.get("content") or {}
    for media in content.values():
        schema = media.get("schema") or {}
        names.extend(_schema_properties(spec, schema))
    return names


def _normalize_coll_path(path: str) -> str | None:
    """If path is /x/{id}/ return /x/; else None."""
    m = re.match(r"^(?P<coll>.+)/\{[^}]+\}/?$", path)
    if not m:
        return None
    coll = m.group("coll")
    return coll if coll.endswith("/") else coll + "/"


def extract_operations(spec: dict[str, Any]) -> list[Operation]:
    paths = spec.get("paths") or {}
    path_set = set(paths.keys())
    ops: list[Operation] = []

    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        path_params = PATH_PARAM_RE.findall(path)
        for method, op_obj in item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            if not isinstance(op_obj, dict):
                continue
            query_params = []
            for p in op_obj.get("parameters") or []:
                if not isinstance(p, dict):
                    continue
                if p.get("in") == "query":
                    query_params.append(p.get("name", ""))
            body_params = _body_properties(spec, op_obj)
            id_like = []
            for n in path_params + query_params + body_params:
                if n and _is_id_like(n):
                    id_like.append(n)
            # bare trailing {id} style always counts
            for n in path_params:
                if n not in id_like:
                    id_like.append(n)

            # Owner referenced from the request BODY (PUT /profile {"username": ...}): a write whose
            # target is named by a self-identifying body field counts as an object reference.
            if method.lower() in {"put", "patch"} and not path_params:
                for n in body_params:
                    if n.lower() in BODY_SELF_ID_NAMES and n not in id_like:
                        id_like.append(n)

            # Same for a self-identifying QUERY parameter (GET /getNote?username=...).
            if not path_params:
                for n in query_params:
                    if n and n.lower() in BODY_SELF_ID_NAMES and n not in id_like:
                        id_like.append(n)

            list_path = _normalize_coll_path(path)
            # multi-param nested: list sibling may be parent without last param
            has_list = False
            sibling = None
            if list_path and list_path in path_set:
                # list must expose GET
                if "get" in (paths.get(list_path) or {}):
                    has_list = True
                    sibling = list_path
            # nested: /users/{user_id}/orders/{order_id}/ -> /users/{user_id}/orders/
            if len(path_params) >= 2:
                parent = re.sub(r"/\{[^}]+\}/?$", "/", path)
                if not parent.endswith("/"):
                    parent += "/"
                if parent in path_set and "get" in (paths.get(parent) or {}):
                    has_list = True
                    sibling = parent

            # skip pure auth
            if "auth/login" in path:
                continue

            # keep operations that either have id-like params OR are GET lists (for seeding)
            if not id_like and method.lower() != "get":
                continue

            ops.append(
                Operation(
                    method=method.upper(),
                    path=path,
                    path_params=path_params,
                    query_params=[q for q in query_params if q],
                    body_params=body_params,
                    body_types=_body_property_types(spec, op_obj),
                    id_like=list(dict.fromkeys(id_like)),
                    has_list_sibling=has_list,
                    list_path=sibling,
                )
            )
    return ops


def candidates_for_fuzzing(ops: list[Operation]) -> list[Operation]:
    """Operations that look like object access (have id-like params)."""
    return [o for o in ops if o.id_like]


def list_operations(ops: list[Operation]) -> list[Operation]:
    return [o for o in ops if o.method == "GET" and not o.path_params]
