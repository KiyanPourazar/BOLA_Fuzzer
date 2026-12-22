"""CLI: python -m fuzzer --config fuzzer/config.yaml --mode evo"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .client import HttpClient
from .config import identities_from_config, load_config
from .engine import BolaFuzzer
from .probe_cross_get import probe_orders
from .redact import redact
from .session import SessionManager


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evolutionary BOLA fuzzer")
    parser.add_argument(
        "--config",
        default=str(Path(__file__).resolve().parent / "config.yaml"),
        help="Path to config.yaml",
    )
    parser.add_argument("--json-out", default="", help="Write report JSON")
    parser.add_argument("--generations", type=int, default=5)
    parser.add_argument("--pop-size", type=int, default=14)
    parser.add_argument(
        "--mode",
        choices=["evo", "seed_only", "random", "brute"],
        default="evo",
        help="evo=full GA; seed_only/random=ablation; brute=exhaustive baseline",
    )
    parser.add_argument(
        "--no-dedupe",
        action="store_true",
        help="Keep every concrete finding (default: one per method+path template)",
    )
    parser.add_argument(
        "--no-smart-seeds",
        action="store_true",
        help="Disable cross-identity smart seeds (harder search; for paper ablations)",
    )
    parser.add_argument(
        "--extra-id-max",
        type=int,
        default=0,
        help="Expand numeric id pool to 1..N (stresses brute-force; 0=off)",
    )
    parser.add_argument(
        "--brute-no-early-stop",
        action="store_true",
        help="For brute mode, do not stop after first hit per endpoint",
    )
    parser.add_argument(
        "--blind-pool",
        action="store_true",
        help="Do not put foreign listed IDs into the search pool (hard-space ablation)",
    )
    parser.add_argument(
        "--id-universe-max",
        type=int,
        default=0,
        help="Upper bound for blind random ID draws (0=off)",
    )
    parser.add_argument(
        "--universe-samples",
        type=int,
        default=100,
        help="Initial blind ID samples drawn from 1..id-universe-max",
    )
    parser.add_argument(
        "--probe-budget",
        type=int,
        default=0,
        help="Max probe HTTP requests after bootstrap (0=unlimited)",
    )
    parser.add_argument(
        "--expected-vuln",
        type=int,
        default=0,
        help="Expected vulnerable endpoints (for Success@budget / Req→all)",
    )
    parser.add_argument(
        "--rng-seed",
        type=int,
        default=42,
        help="RNG seed for reproducible ablations",
    )
    parser.add_argument(
        "--legacy-cross-get",
        action="store_true",
        help="Only run week-3 orders cross-GET (no evolution)",
    )
    parser.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="Required for any non-localhost target: you own it or have written permission",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="Extra non-local host allowed (repeatable). Needs --i-am-authorized",
    )
    parser.add_argument(
        "--allow-writes",
        action="store_true",
        help="Allow POST/PUT/PATCH/DELETE (default: read-only for non-local targets)",
    )
    parser.add_argument("--delay-ms", type=int, default=-1, help="Pause between requests")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS verification (labs only)")
    parser.add_argument(
        "--profile",
        choices=["testbed", "generic"],
        default=None,
        help="testbed=shop shortcuts; generic=any other API. Default: settings.profile, else testbed",
    )
    parser.add_argument(
        "--exit-zero",
        action="store_true",
        help="Always exit 0 on successful run (default: exit 1 if findings)",
    )
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    target = cfg.get("target") or {}
    base_url = target.get("base_url", "http://127.0.0.1:8000")
    settings = cfg.get("settings") or {}
    auth_cfg = cfg.get("auth") or {}
    max_requests = settings.get("max_requests", 5000)

    def _as_list(v):
        if not v:
            return []
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        return list(v)

    allowed_hosts = tuple(_as_list(target.get("allow_hosts")) + list(args.allow_host))
    authorized = bool(args.i_am_authorized or target.get("authorized"))
    read_only_cfg = settings.get("read_only")
    if args.allow_writes:
        read_only = False
    elif read_only_cfg is not None:
        read_only = bool(read_only_cfg)
    else:
        read_only = None  # auto: read-only unless localhost
    delay_ms = args.delay_ms if args.delay_ms >= 0 else int(settings.get("delay_ms") or 0)
    client = HttpClient(
        base_url=base_url,
        max_requests=max_requests,
        localhost_only=True,
        allowed_hosts=allowed_hosts,
        authorized=authorized,
        read_only=read_only,
        delay_s=delay_ms / 1000.0,
        extra_headers=dict(settings.get("headers") or {}),
        verify_tls=not (args.insecure or settings.get("verify_tls") is False),
    )
    sessions = SessionManager(
        client,
        identities_from_config(cfg),
        login_path=str(auth_cfg.get("login_path") or "/api/auth/login/"),
        login_json=bool(auth_cfg.get("login_json") or False),
        auth_scheme=str(auth_cfg.get("scheme") or "token"),
        username_field=str(auth_cfg.get("username_field") or "username"),
        password_field=str(auth_cfg.get("password_field") or "password"),
        token_path=auth_cfg.get("token_path") or None,
        token_header=auth_cfg.get("token_header") or None,
    )

    if args.legacy_cross_get:
        sessions.ensure_tokens()
        ownership, findings = probe_orders(sessions)
        report = {
            "summary": {"total": len(findings), "by_severity": {"high": len(findings)}, "mode": "legacy"},
            "resources": ["orders"],
            "findings": [
                {
                    "probe": "bola",
                    "severity": f.severity,
                    "resource": f.resource,
                    "endpoint": f.path,
                    "method": "GET",
                    "path_template": "/api/orders/{id}/",
                    "title": "legacy cross-get",
                    "description": "",
                    "remediation": "",
                    "evidence": f.evidence,
                }
                for f in findings
            ],
            "stats": client.stats(),
            "metrics": {"mode": "legacy", "total_requests": client.request_count},
            "owned": ownership.owned,
        }
        print(f"Legacy findings: {len(findings)}")
        for f in findings:
            print(f"  [{f.severity}] {f.attacker} -> {f.victim} {f.path}")
    else:
        fuzzer = BolaFuzzer(
            client,
            sessions,
            generations=args.generations,
            pop_size=args.pop_size,
            mode=args.mode,
            dedupe_endpoints=not args.no_dedupe,
            smart_seeds=not args.no_smart_seeds,
            extra_id_max=args.extra_id_max or None,
            brute_early_stop=not args.brute_no_early_stop,
            blind_pool=args.blind_pool,
            id_universe_max=args.id_universe_max or None,
            universe_samples=args.universe_samples,
            probe_budget=args.probe_budget or None,
            expected_vuln_count=args.expected_vuln or None,
            rng_seed=args.rng_seed,
            profile=args.profile or str(settings.get("profile") or "testbed"),
            spec_url=target.get("spec")
            if target.get("spec") and target.get("spec") != "auto"
            else None,
        )
        report = fuzzer.run()
        print(f"Mode: {args.mode}")
        print(f"Findings (unique endpoints): {report['summary']['total']}")
        for f in report["findings"]:
            fit = f.get("fitness")
            fit_s = f"{fit:.2f}" if isinstance(fit, (int, float)) else "?"
            print(
                f"  [{f['severity']}] {f.get('method')} {f.get('path_template')} "
                f"ex={f.get('endpoint')} attacker={f.get('attacker')} victim={f.get('victim')} fit={fit_s}"
            )
        m = report.get("metrics") or {}
        print(
            f"HTTP: total={m.get('total_requests')} bootstrap={m.get('bootstrap_requests')} "
            f"probe={m.get('probe_requests')} first_finding_at={m.get('first_finding_at_request')}"
        )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(redact(report), indent=2, default=str), encoding="utf-8")
        print(f"Wrote {args.json_out}")

    if args.exit_zero:
        return 0
    # Scanner-style: non-zero when BOLA findings were reported
    return 1 if report.get("findings") else 0


if __name__ == "__main__":
    sys.exit(main())
