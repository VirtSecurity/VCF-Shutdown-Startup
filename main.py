"""CLI entry point for local network infrastructure management."""

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Any

import requests

from config import ConfigError, build_mikrotik_targets, load_env_file, load_inventory
from providers.mikrotik import MikroTikClient, SwitchTarget, format_switch_report

BASE_DIR = Path(__file__).resolve().parent


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Query and audit local network infrastructure (MikroTik RouterOS 7, with UniFi & VCF 9.x planned)."
    )
    parser.add_argument(
        "--inventory",
        type=Path,
        default=BASE_DIR / "inventory.json",
        help="Path to inventory JSON file (default: inventory.json).",
    )
    parser.add_argument(
        "--env",
        type=Path,
        default=BASE_DIR / ".env",
        help="Path to .env credentials file (default: .env).",
    )
    parser.add_argument(
        "--switch",
        action="append",
        dest="switches",
        default=[],
        help="Filter by switch name or host from inventory (repeatable).",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List configured inventory targets without connecting.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output collected switch state as JSON.",
    )

    adhoc = parser.add_argument_group("ad-hoc single-switch options (bypasses inventory.json)")
    adhoc.add_argument("--host", help="Single switch IP or hostname.")
    adhoc.add_argument("--username", help="Username for --host (defaults to MIKROTIK_USERNAME or 'admin').")
    adhoc.add_argument("--port", type=int, help="Optional custom REST API port.")
    adhoc.add_argument("--http", action="store_true", help="Use HTTP instead of HTTPS for --host.")
    adhoc.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds (default: 5).")

    return parser.parse_args(argv)


def _build_adhoc_target(args: argparse.Namespace) -> SwitchTarget:
    username = args.username or os.environ.get("MIKROTIK_USERNAME") or "admin"
    password = os.environ.get("MIKROTIK_PASSWORD") or getpass.getpass(
        f"Password for {username}@{args.host}: "
    )
    return SwitchTarget(
        name=args.host,
        host=args.host,
        port=args.port,
        username=username,
        password=password,
        use_https=not args.http,
        verify_ssl=False,
        timeout=args.timeout,
    )


def _print_inventory_summary(inventory: dict[str, Any]) -> None:
    mt_switches = inventory.get("mikrotik", {}).get("switches", [])
    print(f"MikroTik switches ({len(mt_switches)}):")
    for sw in mt_switches:
        status = "enabled" if sw.get("enabled", True) else "disabled"
        tags = [part for part in (sw.get("role"), sw.get("rack")) if part]
        tag_str = f" [{' | '.join(tags)}]" if tags else ""
        print(f"  - {sw.get('name', sw.get('host'))}: {sw.get('host')}{tag_str} ({status})")

    unifi = inventory.get("unifi", {})
    print(f"UniFi: {'enabled' if unifi.get('enabled') else 'planned/disabled'} ({unifi.get('host', '-')})")

    vcf = inventory.get("vmware_vcf", {})
    print(f"VMware VCF 9.x: {'enabled' if vcf.get('enabled') else 'planned/disabled'}")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    load_env_file(args.env)

    try:
        if args.list:
            inventory = load_inventory(args.inventory)
            _print_inventory_summary(inventory)
            return 0

        if args.host:
            targets = [_build_adhoc_target(args)]
        else:
            inventory = load_inventory(args.inventory)
            targets = build_mikrotik_targets(inventory, switch_filters=args.switches)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for index, target in enumerate(targets):
        try:
            with MikroTikClient(target) as client:
                state = client.collect_state()
                results.append(state)
                if not args.json:
                    if index > 0:
                        print()
                    print(format_switch_report(state))
        except requests.exceptions.ConnectTimeout:
            msg = f"Connection timed out reaching {target.host}. Verify IP and network reachability."
            errors.append({"switch": target.name, "host": target.host, "error": msg})
            if not args.json:
                print(f"\n[{target.name}] {msg}", file=sys.stderr)
        except requests.exceptions.HTTPError as exc:
            status_code = exc.response.status_code if exc.response is not None else "unknown"
            msg = f"HTTP Error {status_code}: Check username/password or API permissions."
            errors.append({"switch": target.name, "host": target.host, "error": msg})
            if not args.json:
                print(f"\n[{target.name}] {msg}", file=sys.stderr)
        except requests.exceptions.RequestException as exc:
            msg = f"Request failed reaching {target.host}: {exc}"
            errors.append({"switch": target.name, "host": target.host, "error": msg})
            if not args.json:
                print(f"\n[{target.name}] {msg}", file=sys.stderr)
        except Exception as exc:
            msg = f"Unexpected error: {exc}"
            errors.append({"switch": target.name, "host": target.host, "error": msg})
            if not args.json:
                print(f"\n[{target.name}] {msg}", file=sys.stderr)

    if args.json:
        print(json.dumps({"switches": results, "errors": errors}, indent=2))

    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
