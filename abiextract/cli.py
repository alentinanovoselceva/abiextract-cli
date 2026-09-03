"""Command line interface for abiextract."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .abi import AbiError, Entry, load_abi, select_events, select_functions


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="abiextract",
        description="Extract function selectors and event topics from an ABI JSON file.",
    )
    parser.add_argument("abi", type=Path, help="ABI or compiler artifact JSON file")
    parser.add_argument("--selectors", action="store_true", help="only print function selectors")
    parser.add_argument("--topics", action="store_true", help="only print event topics")
    parser.add_argument("--json", dest="as_json", action="store_true", help="print JSON rows instead of text")
    parser.add_argument("--db", type=Path, help="also store the rows in a sqlite database")
    return parser


def collect(args: argparse.Namespace) -> list[Entry]:
    entries = load_abi(args.abi)
    if args.selectors and not args.topics:
        return select_functions(entries)
    if args.topics and not args.selectors:
        return select_events(entries)
    return entries


def as_rows(entries: list[Entry]) -> list[dict]:
    return [
        {"kind": entry.kind, "name": entry.name, "signature": entry.signature, "value": entry.value}
        for entry in entries
    ]


def store(db_path: Path, rows: list[dict]) -> None:
    connection = sqlite3.connect(db_path)
    try:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS abi_entries ("
            "kind TEXT, name TEXT, signature TEXT, value TEXT, "
            "PRIMARY KEY (kind, signature))"
        )
        connection.executemany(
            "INSERT OR REPLACE INTO abi_entries (kind, name, signature, value) VALUES (?, ?, ?, ?)",
            [(row["kind"], row["name"], row["signature"], row["value"]) for row in rows],
        )
        connection.commit()
    finally:
        connection.close()


def render(rows: list[dict]) -> str:
    return "\n".join(f"{row['value']}  {row['signature']}" for row in rows)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rows = as_rows(collect(args))
    except AbiError as exc:
        print(f"abiextract: {exc}", file=sys.stderr)
        return 2
    if args.db is not None:
        store(args.db, rows)
    if args.as_json:
        print(json.dumps(rows, indent=2))
    else:
        print(render(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
