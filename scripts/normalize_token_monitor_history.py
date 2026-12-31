#!/usr/bin/env python3
"""Normalize client ids in local Token Monitor hub history."""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_HUB_FILE = Path(
    os.path.expandvars(r"%APPDATA%\Token Monitor\hub-devices.json")
)
DEFAULT_OUT_DIR = REPO_ROOT / "data" / "token-monitor-history-normalized"
DEFAULT_DEVICE_MAPPINGS = {
    "desktop-nsh112h-wb2api": {
        "go-http-client": "ARTEX",
        "artex": "ARTEX",
    },
    "kali-artex": {
        "artex-mobile": "ARTEX",
        "artex": "ARTEX",
    },
    "kali-deepseek-harness": {
        "deepseek-harness": "dsh",
        "deepseekharness": "dsh",
        "dsh": "dsh",
    },
    "wb2api-ua-gateway": {
        "go-http-client": "ARTEX",
        "artex": "ARTEX",
    },
    "kali-cc-switch": {
        "deepseek-harness": "dsh",
        "deepseekharness": "dsh",
        "dsh": "dsh",
    },
    "local-cc-switch": {
        "deepseek-harness": "dsh",
        "deepseekharness": "dsh",
        "dsh": "dsh",
    },
    "artex-mobile-cloud": {
        "artex-mobile": "ARTEX",
        "artex": "ARTEX",
    },
    "local-deepseek-harness": {
        "deepseek-harness": "dsh",
        "deepseekharness": "dsh",
        "dsh": "dsh",
    },
}
CLIENT_MAPS = (
    "clients",
    "clientCosts",
    "clientCacheReads",
    "clientCacheWrites",
    "clientOutputs",
    "clientUnclassifiedTokens",
    "clientUnpricedTokens",
)
NESTED_CLIENT_MAPS = (
    "clientModels",
    "clientModelCosts",
    "clientModelUnpricedTokens",
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Merge historical Token Monitor client ids without changing totals."
    )
    parser.add_argument("--hub-file", type=Path, default=DEFAULT_HUB_FILE)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--device", action="append", dest="devices")
    parser.add_argument("--hub-url", default="http://127.0.0.1:17321")
    parser.add_argument("--secret-file", type=Path)
    parser.add_argument(
        "--apply-api",
        action="store_true",
        help="delete and re-ingest normalized target devices through the local hub",
    )
    parser.add_argument("--yes", action="store_true", help="required with --apply-api")
    return parser.parse_args(argv)


def display_client(value: Any, mapping: dict[str, str]) -> str:
    raw = str(value or "")
    return mapping.get(raw, mapping.get(raw.lower(), raw))


def relabel_number_map(values: Any, mapping: dict[str, str]) -> dict[str, int | float]:
    out: dict[str, int | float] = {}
    if not isinstance(values, dict):
        return out
    for key, value in values.items():
        label = display_client(key, mapping)
        number = value if isinstance(value, float) else int(value or 0)
        out[label] = out.get(label, 0) + number
    return dict(sorted(out.items()))


def relabel_nested_map(
    values: Any,
    mapping: dict[str, str],
) -> dict[str, dict[str, int | float]]:
    out: dict[str, dict[str, int | float]] = {}
    if not isinstance(values, dict):
        return out
    for key, nested in values.items():
        if not isinstance(nested, dict):
            continue
        label = display_client(key, mapping)
        bucket = out.setdefault(label, {})
        for nested_key, value in nested.items():
            number = value if isinstance(value, float) else int(value or 0)
            bucket[str(nested_key)] = bucket.get(str(nested_key), 0) + number
    return {
        key: dict(sorted(value.items()))
        for key, value in sorted(out.items())
    }


def relabel_sessions(values: Any, mapping: dict[str, str]) -> dict[str, Any]:
    if not isinstance(values, dict):
        return {}
    out: dict[str, Any] = {}
    for key, session in values.items():
        raw_key = str(key)
        if ":" in raw_key:
            client, suffix = raw_key.split(":", 1)
            next_key = f"{display_client(client, mapping)}:{suffix}"
        else:
            next_key = raw_key
        item = copy.deepcopy(session)
        if isinstance(item, dict) and item.get("client"):
            item["client"] = display_client(item["client"], mapping)
        out[next_key] = item
    return out


def relabel_period(period: Any, mapping: dict[str, str]) -> Any:
    if not isinstance(period, dict):
        return period
    out = copy.deepcopy(period)
    for key in CLIENT_MAPS:
        if key in out:
            out[key] = relabel_number_map(out[key], mapping)
    for key in NESTED_CLIENT_MAPS:
        if key in out:
            out[key] = relabel_nested_map(out[key], mapping)
    if "sessions" in out:
        out["sessions"] = relabel_sessions(out["sessions"], mapping)
    return out


def relabel_per_client_rows(rows: Any, mapping: dict[str, str]) -> Any:
    if not isinstance(rows, list):
        return rows
    out = []
    for row in rows:
        item = copy.deepcopy(row)
        if isinstance(item, dict) and isinstance(item.get("perClient"), dict):
            per_client: dict[str, dict[str, Any]] = {}
            for client, value in item["perClient"].items():
                label = display_client(client, mapping)
                target = per_client.setdefault(label, {})
                if not isinstance(value, dict):
                    continue
                for key, number in value.items():
                    if isinstance(number, (int, float)):
                        target[key] = target.get(key, 0) + number
                    else:
                        target.setdefault(key, copy.deepcopy(number))
            item["perClient"] = {
                client: dict(sorted(value.items()))
                for client, value in sorted(per_client.items())
            }
        out.append(item)
    return out


def relabel_history(history: Any, mapping: dict[str, str]) -> Any:
    if not isinstance(history, dict):
        return history
    out = copy.deepcopy(history)
    out["daily"] = relabel_per_client_rows(out.get("daily"), mapping)
    out["monthly"] = relabel_per_client_rows(out.get("monthly"), mapping)
    return out


def normalize_device(device: dict[str, Any], mapping: dict[str, str]) -> dict[str, Any]:
    out = copy.deepcopy(device)
    tracked = [
        display_client(client, mapping)
        for client in out.get("trackedClients") or []
    ]
    out["trackedClients"] = list(dict.fromkeys(client for client in tracked if client))
    if isinstance(out.get("clientStatus"), dict):
        status: dict[str, str] = {}
        for client, value in out["clientStatus"].items():
            label = display_client(client, mapping)
            if status.get(label) != "active":
                status[label] = str(value or "active")
        out["clientStatus"] = dict(sorted(status.items()))
    if isinstance(out.get("clientHealth"), dict):
        out["clientHealth"] = {
            display_client(client, mapping): copy.deepcopy(value)
            for client, value in out["clientHealth"].items()
        }
    if isinstance(out.get("periods"), dict):
        out["periods"] = {
            period: relabel_period(value, mapping)
            for period, value in out["periods"].items()
        }
    if isinstance(out.get("history"), dict):
        out["history"] = relabel_history(out["history"], mapping)
    return out


def all_time_clients(device: dict[str, Any]) -> dict[str, Any]:
    periods = device.get("periods") or {}
    return (periods.get("allTime") or {}).get("clients") or {}


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def read_secret(args: argparse.Namespace) -> str:
    if args.secret_file:
        path = args.secret_file.expanduser().resolve()
    else:
        path = Path(os.path.expandvars(r"%APPDATA%\Token Monitor\credentials.json"))
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    return str(
        data.get("credentials", {}).get("hub", {}).get("hostSecret", "")
    ).strip()


def api_request(
    base_url: str,
    secret: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data = (
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if payload is not None
        else None
    )
    headers = {"x-token-monitor-response": "minimal"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    request = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode("utf-8", "replace")
            return json.loads(body) if body.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:1000]
        raise RuntimeError(f"{method} {path} failed ({exc.code}): {body}") from exc


def apply_devices(
    args: argparse.Namespace,
    originals: dict[str, dict[str, Any]],
    normalized: dict[str, dict[str, Any]],
) -> None:
    secret = read_secret(args)
    applied: list[str] = []
    try:
        for device_id in originals:
            encoded = urllib.parse.quote(device_id, safe="")
            api_request(args.hub_url, secret, "DELETE", f"/api/devices/{encoded}")
            applied.append(device_id)
            api_request(args.hub_url, secret, "POST", "/api/ingest", normalized[device_id])
            print(f"[normalize-history] reingested {device_id}", flush=True)
    except Exception:
        for device_id in reversed(applied):
            encoded = urllib.parse.quote(device_id, safe="")
            try:
                api_request(args.hub_url, secret, "DELETE", f"/api/devices/{encoded}")
                api_request(args.hub_url, secret, "POST", "/api/ingest", originals[device_id])
                print(
                    f"[normalize-history] rolled back {device_id}",
                    file=sys.stderr,
                    flush=True,
                )
            except Exception as rollback_exc:
                print(
                    f"[normalize-history] rollback failed for {device_id}: {rollback_exc}",
                    file=sys.stderr,
                    flush=True,
                )
        raise


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.apply_api and not args.yes:
        print("[normalize-history] error: --apply-api requires --yes", file=sys.stderr)
        return 2
    hub_file = args.hub_file.expanduser().resolve()
    if not hub_file.exists():
        print(f"[normalize-history] error: hub file does not exist: {hub_file}", file=sys.stderr)
        return 2
    try:
        hub = json.loads(hub_file.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[normalize-history] error: read {hub_file}: {exc}", file=sys.stderr)
        return 2
    devices = hub.get("devices")
    if not isinstance(devices, dict):
        print("[normalize-history] error: devices map is missing", file=sys.stderr)
        return 2

    selected = args.devices or list(DEFAULT_DEVICE_MAPPINGS)
    originals: dict[str, dict[str, Any]] = {}
    normalized: dict[str, dict[str, Any]] = {}
    normalized_hub = copy.deepcopy(hub)
    for device_id in selected:
        device = devices.get(device_id)
        if not isinstance(device, dict):
            print(f"[normalize-history] warning: device not found: {device_id}", file=sys.stderr)
            continue
        mapping = DEFAULT_DEVICE_MAPPINGS.get(device_id)
        if not mapping:
            print(f"[normalize-history] warning: no mapping for {device_id}", file=sys.stderr)
            continue
        before = all_time_clients(device)
        next_device = normalize_device(device, mapping)
        after = all_time_clients(next_device)
        before_total = sum(int(value or 0) for value in before.values())
        after_total = sum(int(value or 0) for value in after.values())
        if before_total != after_total:
            print(
                f"[normalize-history] error: token total changed for {device_id}: "
                f"{before_total} -> {after_total}",
                file=sys.stderr,
            )
            return 1
        originals[device_id] = device
        normalized[device_id] = next_device
        normalized_hub["devices"][device_id] = next_device
        print(
            f"[normalize-history] {device_id}: "
            f"{sorted(before)} -> {sorted(after)} tokens={after_total}",
            flush=True,
        )

    out_dir = args.out_dir.expanduser().resolve()
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_path = out_dir / f"hub-devices-before-{stamp}.json"
    write_json(backup_path, hub)
    write_json(out_dir / "hub-devices-normalized.json", normalized_hub)
    for device_id, device in normalized.items():
        write_json(out_dir / f"payload-{device_id}.json", device)
    print(f"[normalize-history] backup={backup_path}", flush=True)
    print(f"[normalize-history] output={out_dir}", flush=True)

    if args.apply_api:
        try:
            apply_devices(args, originals, normalized)
        except Exception as exc:
            print(f"[normalize-history] error: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
