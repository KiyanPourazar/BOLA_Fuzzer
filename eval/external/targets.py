"""External evaluation targets (intentionally vulnerable, self-hosted, localhost only).

Each target knows how to (1) reset itself to a clean state, (2) create the two test
identities + seed data, (3) expose a spec file, ground truth and the login convention
that every tool is configured with. All four tools see the SAME state and the SAME spec.
"""
from __future__ import annotations

import json
import quopri
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CRAPI_DIR = HERE / "crapi"


EVAL_NET = "bolaeval"


def attach_to_eval_network(t: "Target") -> None:
    """Make the (already running) target container reachable as host `target` from tool containers."""
    sh(["docker", "network", "create", EVAL_NET])
    stale = sh(["docker", "network", "inspect", EVAL_NET, "-f", "{{range .Containers}}{{.Name}} {{end}}"]).stdout.split()
    for name in stale:  # only the current target may answer to the alias `target`
        sh(["docker", "network", "disconnect", "-f", EVAL_NET, name])
    r = sh(["docker", "network", "connect", "--alias", "target", EVAL_NET, t.container])
    if r.returncode != 0 and "already exists" not in r.stderr:
        raise RuntimeError(f"cannot attach {t.container} to {EVAL_NET}: {r.stderr[-200:]}")


def http(method: str, base: str, path: str, token: str | None = None, body: Any = None, timeout: int = 20):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base.rstrip("/") + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def jloads(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return None


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def wait_http(url: str, timeout: float = 120.0, ok=lambda code: code < 500) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if ok(r.status):
                    return
        except urllib.error.HTTPError as e:
            if ok(e.code):
                return
            last = e
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(1.0)
    raise RuntimeError(f"timeout waiting for {url}: {last}")


@dataclass
class Identity:
    name: str
    username: str
    password: str
    token: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Target:
    key: str
    title: str
    base_url: str
    host_port: int
    gt_file: Path
    login_path: str
    username_field: str = "username"
    password_field: str = "password"
    token_path: str | None = None
    # docker-network access for the containerised baselines (avoids the flaky host port-forward)
    container: str = ""
    container_port: int = 0
    static_tokens: bool = False  # login does not return the token in the body: give tools the token directly
    login_json: bool = True  # False -> application/x-www-form-urlencoded (OAuth2 password flow)
    # spec: either a bundled file or fetched from the running target at setup time
    spec_file: Path | None = None
    spec_path_on_server: str | None = None
    reset: Callable[["Target"], None] = lambda t: None
    setup: Callable[["Target"], list[Identity]] = lambda t: []
    # AuthProbe manual-resource declarations (list endpoint + fetch endpoint pairs)
    authprobe_resources: list[dict[str, str]] = field(default_factory=list)
    expected_vuln: int = 0
    # tool knobs
    fuzzer_max_requests: int = 3000

    def truth(self) -> list[dict]:
        return json.loads(self.gt_file.read_text(encoding="utf-8"))["endpoints"]


# --------------------------------------------------------------------- Juice Shop
JUICE_IMAGE = "bkimminich/juice-shop:latest"
JUICE_PASSWORD = "Passw0rd!x1"


def _juice_reset(t: Target) -> None:
    sh(["docker", "rm", "-f", "juice"])
    r = sh(["docker", "run", "-d", "--name", "juice", "-p", "127.0.0.1:3001:3000", JUICE_IMAGE])
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    wait_http(t.base_url + "/rest/admin/application-version", timeout=120)


def _juice_setup(t: Target) -> list[Identity]:
    out = []
    for name in ("alice", "bob"):
        email = f"{name}@bola.test"
        http(
            "POST",
            t.base_url,
            "/api/Users",
            body={
                "email": email,
                "password": JUICE_PASSWORD,
                "passwordRepeat": JUICE_PASSWORD,
                "securityQuestion": {"id": 1, "question": "q", "createdAt": "2020-01-01", "updatedAt": "2020-01-01"},
                "securityAnswer": "a",
            },
        )
        s, txt = http("POST", t.base_url, "/rest/user/login", body={"email": email, "password": JUICE_PASSWORD})
        auth = (jloads(txt) or {}).get("authentication") or {}
        if not auth.get("token"):
            raise RuntimeError(f"juice login failed for {name}: {s} {txt[:200]}")
        ident = Identity(name, email, JUICE_PASSWORD, auth["token"], {"bid": auth.get("bid")})
        # seed data each user owns: basket item, card, address
        http("POST", t.base_url, "/api/BasketItems", ident.token, {"ProductId": 1, "BasketId": str(auth.get("bid")), "quantity": 1})
        http("POST", t.base_url, "/api/Cards", ident.token, {"fullName": name, "cardNum": 4111111111111111, "expMonth": 1, "expYear": 2090})
        http(
            "POST",
            t.base_url,
            "/api/Addresss",
            ident.token,
            {"country": "X", "fullName": name, "mobileNum": 1234567, "zipCode": "12345", "streetAddress": "s", "city": "c", "state": "s"},
        )
        out.append(ident)
    return out


JUICE = Target(
    key="juice",
    title="OWASP Juice Shop",
    base_url="http://127.0.0.1:3001",
    container="juice",
    container_port=3000,
    host_port=3001,
    gt_file=HERE / "ground_truth" / "juice.json",
    login_path="/rest/user/login",
    username_field="email",
    token_path="authentication.token",
    spec_file=HERE / "specs" / "juice_shop.openapi.json",
    reset=_juice_reset,
    setup=_juice_setup,
    authprobe_resources=[
        {"name": "basket_items", "list_path": "/api/BasketItems", "fetch_path": "/api/BasketItems/{id}", "id_param": "id", "id_field": "id"},
        {"name": "cards", "list_path": "/api/Cards", "fetch_path": "/api/Cards/{id}", "id_param": "id", "id_field": "id"},
        {"name": "addresses", "list_path": "/api/Addresss", "fetch_path": "/api/Addresss/{id}", "id_param": "id", "id_field": "id"},
        {"name": "products", "list_path": "/api/Products", "fetch_path": "/api/Products/{id}", "id_param": "id", "id_field": "id"},
    ],
)


# --------------------------------------------------------------------- VAmPI
VAMPI_IMAGE = "erev0s/vampi:latest"


def _vampi_reset(t: Target) -> None:
    sh(["docker", "rm", "-f", "vampi"])
    r = sh(
        [
            "docker", "run", "-d", "--name", "vampi", "-e", "vulnerable=1", "-e", "tokentimetolive=7200",
            "-p", "127.0.0.1:5002:5000", VAMPI_IMAGE,
        ]
    )
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    wait_http(t.base_url + "/", timeout=60)
    http("GET", t.base_url, "/createdb")


def _vampi_setup(t: Target) -> list[Identity]:
    out = []
    for name, pw in (("name1", "pass1"), ("name2", "pass2")):
        s, txt = http("POST", t.base_url, "/users/v1/login", body={"username": name, "password": pw})
        tok = (jloads(txt) or {}).get("auth_token")
        if not tok:
            raise RuntimeError(f"vampi login failed for {name}: {s} {txt[:200]}")
        out.append(Identity(name, name, pw, tok))
    return out


VAMPI = Target(
    key="vampi",
    title="VAmPI",
    base_url="http://127.0.0.1:5002",
    container="vampi",
    container_port=5000,
    host_port=5002,
    gt_file=HERE / "ground_truth" / "vampi.json",
    login_path="/users/v1/login",
    spec_path_on_server="/openapi.json",
    reset=_vampi_reset,
    setup=_vampi_setup,
    authprobe_resources=[
        {"name": "books", "list_path": "/books/v1", "fetch_path": "/books/v1/{book_title}", "id_param": "book_title", "id_field": "book_title"},
        {"name": "users", "list_path": "/users/v1", "fetch_path": "/users/v1/{username}", "id_param": "username", "id_field": "username"},
    ],
)


# --------------------------------------------------------------------- crAPI
CRAPI_PASSWORD = "Passw0rd!x1"


def _crapi_reset(t: Target) -> None:
    # crAPI is a multi-container stack. A full reset (down -v) makes ids deterministic
    # (default users own ids 1..5, our identities start right after) but takes ~1 minute.
    # Set CRAPI_FAST_RESET=1 to skip it; ids then keep climbing across runs.
    import os

    if os.environ.get("CRAPI_FAST_RESET") != "1":
        sh(["docker", "compose", "down", "-v"], cwd=str(CRAPI_DIR))
    sh(["docker", "rm", "-f", "nodejs", "mongodb"])  # leftovers of DVAPI use the same container names
    r = sh(["docker", "compose", "up", "-d"], cwd=str(CRAPI_DIR))
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    wait_http(t.base_url + "/identity/api/auth/login", timeout=300, ok=lambda c: c < 600)
    # identity service must accept signups (health: healthy) before we continue
    deadline = time.time() + 240
    while time.time() < deadline:
        s, _ = http("POST", t.base_url, "/identity/api/auth/login", body={"email": "probe@x.invalid", "password": "x"})
        if s in (400, 401, 403, 404):
            break
        time.sleep(3)
    time.sleep(10)


def _mailhog_messages(limit: int = 50) -> list[dict]:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8025/api/v2/messages?limit=%d" % limit, timeout=5) as r:
            return json.loads(r.read().decode()).get("items", [])
    except Exception:
        return []


def _crapi_setup(t: Target) -> list[Identity]:
    import re

    run = uuid.uuid4().hex[:8]
    out = []
    for i, name in enumerate(("alice", "bob")):
        email = f"{name}.{run}@bola.test"
        number = f"9{int(run[:7], 16) % 10**9:09d}"[:10]
        number = str(int(number) + i)
        s, txt = http(
            "POST",
            t.base_url,
            "/identity/api/auth/signup",
            body={"name": f"{name}-{run}", "email": email, "number": number, "password": CRAPI_PASSWORD},
        )
        if s not in (200, 201):
            raise RuntimeError(f"crapi signup {name}: {s} {txt[:200]}")
        s, txt = http("POST", t.base_url, "/identity/api/auth/login", body={"email": email, "password": CRAPI_PASSWORD})
        tok = (jloads(txt) or {}).get("token")
        if not tok:
            raise RuntimeError(f"crapi login {name}: {s} {txt[:200]}")
        ident = Identity(name, email, CRAPI_PASSWORD, tok)
        # vehicle: VIN + pincode arrive by e-mail (mailhog)
        vin = pin = None
        for _ in range(20):
            for msg in _mailhog_messages():
                if email.split("@")[0] not in json.dumps(msg.get("To")):
                    continue
                raw = (msg.get("Raw") or {}).get("Data", "") or msg.get("Content", {}).get("Body", "")
                body = raw.split("\r\n\r\n", 1)[-1] if "\r\n\r\n" in raw else raw.split("\n\n", 1)[-1]
                text = quopri.decodestring(body.encode("utf-8", "ignore")).decode("utf-8", "ignore")
                text = re.sub(r"<[^>]+>", " ", text)
                mv = re.search(r"VIN:\s*([A-Z0-9]{17})", text)
                mp = re.search(r"Pincode:\s*(\d{4})", text)
                if mv and mp:
                    vin, pin = mv.group(1), mp.group(1)
                    break
            if vin:
                break
            time.sleep(1)
        if vin:
            s2, t2 = http("POST", t.base_url, "/identity/api/v2/vehicle/add_vehicle", tok, {"vin": vin, "pincode": pin})
            ident.extra["vehicle_add"] = s2
        # shop order (places an order owned by this user)
        http("POST", t.base_url, "/workshop/api/shop/orders", tok, {"product_id": 1, "quantity": 1})
        # mechanic service request -> report owned by this user
        if vin:
            http(
                "POST",
                t.base_url,
                "/workshop/api/merchant/contact_mechanic",
                tok,
                {
                    "mechanic_code": "TRAC_JME",
                    "problem_details": f"{name} engine noise",
                    "vin": vin,
                    "mechanic_api": "http://crapi-workshop:8000/workshop/api/mechanic/receive_report",
                    "repeat_request_if_failed": False,
                    "number_of_repeats": 1,
                },
            )
        out.append(ident)
    return out


CRAPI = Target(
    key="crapi",
    title="OWASP crAPI",
    base_url="http://127.0.0.1:8888",
    container="crapi-web",
    container_port=80,
    host_port=8888,
    gt_file=HERE / "ground_truth" / "crapi.json",
    login_path="/identity/api/auth/login",
    username_field="email",
    token_path="token",
    spec_file=HERE / "specs" / "crapi.openapi.json",
    reset=_crapi_reset,
    setup=_crapi_setup,
    authprobe_resources=[
        {"name": "orders", "list_path": "/workshop/api/shop/orders/all", "fetch_path": "/workshop/api/shop/orders/{order_id}", "id_param": "order_id", "id_field": "id"},
        {"name": "vehicles", "list_path": "/identity/api/v2/vehicle/vehicles", "fetch_path": "/identity/api/v2/vehicle/{vehicleId}/location", "id_param": "vehicleId", "id_field": "uuid"},
    ],
)

# --------------------------------------------------------------------- DVRA (held-out)
# Damn Vulnerable RESTaurant (FastAPI). Added AFTER the fuzzer heuristics were frozen:
# it is the held-out generalisation target (no detection logic was tuned on it).
DVRA_DIR = HERE / "_vendor" / "dvra"
DVRA_REPO = "https://github.com/theowni/Damn-Vulnerable-RESTaurant-API-Game.git"
DVRA_PASSWORD = "Passw0rd!x1"


def _dvra_reset(t: Target) -> None:
    if not DVRA_DIR.exists():
        DVRA_DIR.parent.mkdir(parents=True, exist_ok=True)
        r = sh(["git", "clone", "--depth", "1", DVRA_REPO, str(DVRA_DIR)])
        if r.returncode != 0:
            raise RuntimeError(r.stderr)
    sh(["docker", "compose", "-p", "dvra", "down", "-v"], cwd=str(DVRA_DIR))
    r = sh(["docker", "compose", "-p", "dvra", "up", "-d", "--build"], cwd=str(DVRA_DIR))
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-400:])
    wait_http(t.base_url + "/healthcheck", timeout=180)
    time.sleep(3)


def _form_login(base: str, path: str, username: str, password: str) -> str:
    from urllib.parse import urlencode

    req = urllib.request.Request(
        base + path,
        data=urlencode({"username": username, "password": password}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())["access_token"]


def _dvra_setup(t: Target) -> list[Identity]:
    out = []
    for n, name in enumerate(("alice", "bob")):
        user = f"{name}{uuid.uuid4().hex[:6]}"
        body = {
            "username": user, "password": DVRA_PASSWORD, "first_name": name.title(), "last_name": "Tester",
            "phone_number": f"+1555{uuid.uuid4().int % 10**7:07d}",
        }
        s, txt = http("POST", t.base_url, "/register", body=body)
        if s >= 300:
            raise RuntimeError(f"dvra register {name}: {s} {txt[:200]}")
        tok = _form_login(t.base_url, "/token", user, DVRA_PASSWORD)
        ident = Identity(name, user, DVRA_PASSWORD, tok)
        s2, txt2 = http(
            "POST", t.base_url, "/orders", tok,
            {"delivery_address": f"{name} street 1", "phone_number": body["phone_number"],
             "items": [{"menu_item_id": 1, "quantity": 1}]},
        )
        ident.extra["order_status"] = s2
        out.append(ident)
    return out


DVRA = Target(
    key="dvra",
    title="Damn Vulnerable RESTaurant (held-out)",
    base_url="http://127.0.0.1:8091",
    container="dvra-web-1",
    container_port=8091,
    host_port=8091,
    gt_file=HERE / "ground_truth" / "dvra.json",
    login_path="/token",
    token_path="access_token",
    login_json=False,
    spec_path_on_server="/openapi.json",
    reset=_dvra_reset,
    setup=_dvra_setup,
    authprobe_resources=[
        {"name": "orders", "list_path": "/orders", "fetch_path": "/orders/{order_id}", "id_param": "order_id", "id_field": "id"},
    ],
)

# --------------------------------------------------------------------- DVAPI (held-out #2)
# Damn Vulnerable API (Node/Mongo). Spec = the OpenAPI file shipped by the project (tabs expanded, YAML->JSON).
DVAPI_DIR = HERE / "_vendor" / "dvapi"
DVAPI_REPO = "https://github.com/payatu/DVAPI.git"
DVAPI_PASSWORD = "Passw0rd!x1"


def _dvapi_reset(t: Target) -> None:
    if not DVAPI_DIR.exists():
        r = sh(["git", "clone", "--depth", "1", DVAPI_REPO, str(DVAPI_DIR)])
        if r.returncode != 0:
            raise RuntimeError(r.stderr)
    sh(["docker", "compose", "down", "-v"], cwd=str(CRAPI_DIR))  # crAPI also owns a container named `mongodb`
    sh(["docker", "compose", "-p", "dvapi", "down", "-v"], cwd=str(DVAPI_DIR))
    r = sh(["docker", "compose", "-p", "dvapi", "up", "-d", "--build"], cwd=str(DVAPI_DIR))
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-400:])
    wait_http(t.base_url + "/login", timeout=180)
    time.sleep(3)


def _dvapi_setup(t: Target) -> list[Identity]:
    out = []
    for name in ("alice", "bob"):
        user = f"{name}{uuid.uuid4().hex[:6]}"
        s, txt = http("POST", t.base_url, "/api/register", body={"username": user, "password": DVAPI_PASSWORD})
        if s >= 300:
            raise RuntimeError(f"dvapi register {name}: {s} {txt[:200]}")
        # the token is returned in the Authorization RESPONSE HEADER, not in the body
        req = urllib.request.Request(
            t.base_url + "/api/login",
            data=json.dumps({"username": user, "password": DVAPI_PASSWORD}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as r:
            tok = (r.headers.get("Authorization") or "").split(" ", 1)[-1].strip()
        if not tok:
            raise RuntimeError(f"dvapi login for {name} returned no token")
        http("POST", t.base_url, "/api/addNote", tok, {"note": f"{name}-secret-note-{uuid.uuid4().hex[:6]}"})
        out.append(Identity(name, user, DVAPI_PASSWORD, tok))
    return out


DVAPI = Target(
    key="dvapi",
    title="DVAPI (held-out #2)",
    base_url="http://127.0.0.1:3000",
    container="nodejs",
    container_port=3000,
    host_port=3000,
    gt_file=HERE / "ground_truth" / "dvapi.json",
    login_path="/api/login",
    static_tokens=True,
    spec_file=HERE / "specs" / "dvapi.openapi.json",
    reset=_dvapi_reset,
    setup=_dvapi_setup,
    authprobe_resources=[],
)

TARGETS: dict[str, Target] = {t.key: t for t in (JUICE, VAMPI, CRAPI, DVRA, DVAPI)}
HELD_OUT = {"dvra", "dvapi"}
