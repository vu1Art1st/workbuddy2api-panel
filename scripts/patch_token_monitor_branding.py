#!/usr/bin/env python3
"""Register custom client brand icons (ARTEX, Ghoul, SiYuan) in Token Monitor.

Token Monitor's usage push protocol does not carry icons: the renderer only draws
masks for ids listed in ``VENDOR_IDS`` from ``src/shared/vendorPresentation.js``.
This script patches the installed ``app.asar`` locally without touching unrelated
file bytes, keeps a one-time backup, and restarts Token Monitor on request.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
ICON_DIR = SCRIPT_DIR / "token_monitor_icons"
DEFAULT_ASAR = Path(
    os.environ.get("TOKEN_MONITOR_ASAR")
    or r"E:\SecTools\AI-LLM\Token Monitor\resources\app.asar"
)

CUSTOM_CLIENTS = (
    ("artex", "ARTEX", "#6b34db"),
    ("ghoul", "Ghoul", "#a855f7"),
    ("siyuan", "SiYuan", "#d23f31"),
)

VENDOR_MARKER_START = "// >>> wb2api custom brand icons >>>"
VENDOR_MARKER_END = "// <<< wb2api custom brand icons <<<"
LABEL_MARKER_START = "// >>> wb2api custom brand labels >>>"
LABEL_MARKER_END = "// <<< wb2api custom brand labels <<<"


def _read_asar(path: Path) -> tuple[dict[str, Any], list[tuple[str, dict[str, Any], bytes]]]:
    raw = path.read_bytes()
    header_pickle_size = struct.unpack("<I", raw[4:8])[0]
    json_size = struct.unpack("<I", raw[12:16])[0]
    header = json.loads(raw[16 : 16 + json_size].decode("utf-8"))
    base = 8 + header_pickle_size
    entries: list[tuple[str, dict[str, Any], bytes]] = []

    def walk(node: dict[str, Any], prefix: str = "") -> None:
        for name, meta in node.get("files", {}).items():
            rel = f"{prefix}/{name}" if prefix else name
            if "files" in meta:
                walk(meta, rel)
            elif not meta.get("unpacked") and "offset" in meta:
                start = base + int(meta["offset"])
                entries.append((rel, meta, raw[start : start + meta["size"]]))

    walk(header)
    entries.sort(key=lambda item: int(item[1]["offset"]))
    return header, entries


def _integrity(data: bytes) -> dict[str, Any]:
    digest = hashlib.sha256(data).hexdigest()
    return {"algorithm": "SHA256", "hash": digest, "blockSize": 4194304, "blocks": [digest]}


def _write_asar(path: Path, header: dict[str, Any], files: dict[str, bytes]) -> None:
    new_offsets: dict[str, tuple[int, int, dict[str, Any]]] = {}
    pos = 0

    def collect(node: dict[str, Any], prefix: str = "") -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        for name, meta in node.get("files", {}).items():
            rel = f"{prefix}/{name}" if prefix else name
            if "files" in meta:
                out.extend(collect(meta, rel))
            elif not meta.get("unpacked"):
                out.append((rel, meta))
        return out

    existing_order = sorted(
        (item for item in collect(header) if "offset" in item[1]),
        key=lambda item: int(item[1]["offset"]),
    )
    ordered_paths = [rel for rel, _ in existing_order] + [
        rel for rel in sorted(files) if rel not in {p for p, _ in existing_order}
    ]

    offset_metas: dict[str, dict[str, Any]] = {}
    for rel in ordered_paths:
        data = files[rel]
        meta = offset_metas.setdefault(rel, {})
        meta.update({"size": len(data), "offset": str(pos)})
        meta["integrity"] = _integrity(data)
        pos += len(data)

    def apply_offsets(node: dict[str, Any], prefix: str = "") -> None:
        for name, meta in node.get("files", {}).items():
            rel = f"{prefix}/{name}" if prefix else name
            if "files" in meta:
                apply_offsets(meta, rel)
            elif rel in offset_metas:
                new_meta = offset_metas[rel]
                meta.clear()
                meta.update(new_meta)
            elif "offset" in meta:
                raise ValueError(f"missing payload for existing file: {rel}")

    apply_offsets(header)

    def find_or_add(parent: dict[str, Any], rel: str) -> dict[str, Any]:
        parts = rel.split("/")
        node = parent
        for part in parts[:-1]:
            node = node["files"].setdefault(part, {"files": {}})
        name = parts[-1]
        meta = node["files"].setdefault(name, {})
        new_meta = offset_metas[rel]
        meta.clear()
        meta.update(new_meta)
        return meta

    for rel in files:
        find_or_add(header, rel)

    encoded = json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    # Chromium pickle string field: 4-byte byte length + string + zero pad to 4,
    # preceded by the pickle payload size (4 bytes).
    json_size = len(encoded)
    padded_json = (json_size + 3) & ~3
    pickle_blob = struct.pack("<I", json_size) + encoded + b"\x00" * (padded_json - json_size)
    pickle_blob_len = len(pickle_blob)
    header_pickle_size = 4 + pickle_blob_len
    prefix_blob = (
        struct.pack("<I", 4)
        + struct.pack("<I", header_pickle_size)
        + struct.pack("<I", pickle_blob_len)
        + pickle_blob
    )

    tmp = path.with_suffix(path.suffix + ".tmp-branding")
    with tmp.open("wb") as handle:
        handle.write(prefix_blob)
        for rel in ordered_paths:
            handle.write(files[rel])
    os.replace(tmp, path)


def _patch_vendor_presentation(source: str) -> str:
    pattern = re.compile(
        r"(?:[ \t]*//[^\n]*\r?\n)*[ \t]*" + re.escape(VENDOR_MARKER_START)
        + r".*?" + re.escape(VENDOR_MARKER_END) + r"\r?\n",
        re.DOTALL,
    )
    source = pattern.sub("", source)
    entries = ",\n".join(
        f"    {{ id: '{cid}', label: '{label}', color: '{color}' }}"
        for cid, label, color in CUSTOM_CLIENTS
    )
    block = f"    {VENDOR_MARKER_START}\n{entries},\n    {VENDOR_MARKER_END}\n"
    anchor = "    { id: 'augment', color: '#1AA049' },\n"
    if anchor not in source:
        raise RuntimeError("vendorPresentation.js anchor not found (unsupported Token Monitor version)")
    return source.replace(anchor, anchor + block, 1)


def _patch_client_catalog(source: str) -> str:
    entries = ", ".join(f"{cid}: '{label}'" for cid, label, _ in CUSTOM_CLIENTS)
    block = (
        f"  {LABEL_MARKER_START}\n"
        f"  Object.assign(labels, {{ {entries} }});\n"
        f"  {LABEL_MARKER_END}\n"
    )
    target_block = (
        "  const labels = Object.fromEntries([\n"
        "    ...CLIENT_CATALOG.map((client) => [client.id, client.label]),\n"
        "    ...Object.entries(NON_CATALOG_CLIENT_LABELS)\n"
        "  ]);\n"
        f"{block}"
        "  const CLIENT_LABELS = Object.freeze(labels);"
    )
    section = re.compile(
        r"  (?:const labels = Object\.fromEntries\(|const CLIENT_LABELS = Object\.freeze\(Object\.fromEntries\()"
        r".*?  const CLIENT_LABELS = Object\.freeze\([a-zA-Z]+\);?(?:\s*\]\);)?",
        re.DOTALL,
    )
    new_section = target_block + "\n"
    if "  const labels = Object.fromEntries(" in source:
        match = re.search(
            r"  const labels = Object\.fromEntries\(.*?const CLIENT_LABELS = Object\.freeze\(labels\);",
            source,
            re.DOTALL,
        )
        if match:
            return source[: match.start()] + target_block + source[match.end() :]
    full_old = (
        "  const CLIENT_LABELS = Object.freeze(Object.fromEntries([\n"
        "    ...CLIENT_CATALOG.map((client) => [client.id, client.label]),\n"
        "    ...Object.entries(NON_CATALOG_CLIENT_LABELS)\n"
        "  ]));"
    )
    if full_old not in source:
        raise RuntimeError("clientCatalog.js anchor not found (unsupported Token Monitor version)")
    return source.replace(full_old, target_block, 1)


def apply_patch_to_asar(asar_path: Path, restart: bool = True) -> None:
    asar_path = asar_path.resolve()
    if not asar_path.is_file():
        raise FileNotFoundError(f"Token Monitor app.asar not found: {asar_path}")

    raw = asar_path.read_bytes()
    header_pickle_size = struct.unpack("<I", raw[4:8])[0]
    json_size = struct.unpack("<I", raw[12:16])[0]
    base = 8 + header_pickle_size

    # Extract all packed file payloads verbatim, keyed by archive path.
    header, entries = _read_asar(asar_path)
    files: dict[str, bytes] = {rel: data for rel, _, data in entries}

    def ensure_node(path_parts: list[str]) -> dict[str, Any]:
        node = header
        for part in path_parts:
            node = node["files"].setdefault(part, {"files": {}})
        return node

    vendor_path = "src/shared/vendorPresentation.js"
    catalog_path = "src/shared/clientCatalog.js"
    vendor_source = files[vendor_path].decode("utf-8")
    catalog_source = files[catalog_path].decode("utf-8")

    for cid, _, _ in CUSTOM_CLIENTS:
        icon_file = ICON_DIR / f"{cid}.svg"
        files[f"assets/icons/{cid}.svg"] = icon_file.read_bytes()

    # New files are registered via ensure_node below; strip their size/offset meta
    # from _write_asar's order dedup by giving them a deterministic order.
    vendor_path_parts = vendor_path.split("/")
    catalog_path_parts = catalog_path.split("/")
    vendor_node = ensure_node(vendor_path_parts[:-1]).setdefault(vendor_path_parts[-1], {})
    catalog_node = ensure_node(catalog_path_parts[:-1]).setdefault(catalog_path_parts[-1], {})

    files[vendor_path] = _patch_vendor_presentation(vendor_source).encode("utf-8")
    files[catalog_path] = _patch_client_catalog(catalog_source).encode("utf-8")

    for cid, _, _ in CUSTOM_CLIENTS:
        rel = f"assets/icons/{cid}.svg"
        parts = rel.split("/")
        ensure_node(parts[:-1]).setdefault(parts[-1], {})

    install_dir = asar_path.parent.parent
    if restart:
        stop_token_monitor()

    backup = asar_path.with_suffix(".asar.bak-branding")
    if not backup.exists():
        shutil.copy2(asar_path, backup)

    try:
        _write_asar(asar_path, header, files)
    except Exception:
        if restart:
            start_token_monitor(install_dir)
        raise

    # Verify round-trip offsets, sizes and hashes.
    verify_header, verify_entries = _read_asar(asar_path)
    verify_map = {rel: data for rel, _, data in verify_entries}
    for rel in (vendor_path, catalog_path, *(f"assets/icons/{c}.svg" for c, _, _ in CUSTOM_CLIENTS)):
        if verify_map.get(rel) != files[rel]:
            raise RuntimeError(f"verification failed for {rel}")
    print(f"[branding] patched {asar_path} (backup: {backup})")

    if restart:
        start_token_monitor(install_dir)


def stop_token_monitor() -> None:
    import time

    subprocess.run(["taskkill", "/IM", "Token Monitor.exe", "/T", "/F"], check=False, capture_output=True)
    time.sleep(2)


def start_token_monitor(install_dir: Path) -> None:
    exe = install_dir / "Token Monitor.exe"
    if not exe.is_file():
        print(f"[branding] restart skipped: {exe} not found")
        return
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
        subprocess, "DETACHED_PROCESS", 0
    )
    subprocess.Popen(
        [str(exe)],
        cwd=str(install_dir),
        creationflags=creationflags,
        close_fds=True,
    )
    print(f"[branding] restarted {exe}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asar", type=Path, default=DEFAULT_ASAR)
    parser.add_argument("--no-restart", action="store_true")
    args = parser.parse_args(argv)
    apply_patch_to_asar(args.asar, restart=not args.no_restart)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
