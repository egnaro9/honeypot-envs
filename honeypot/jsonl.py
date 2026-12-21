"""Tolerant JSONL reading for saved results: a malformed line is reported, never fatal."""
from __future__ import annotations

import json
import sys
from pathlib import Path


def read_jsonl(path, required: tuple[str, ...] = ()) -> list[dict]:
    """Every well-formed object in `path` that has the `required` keys. Other lines are
    skipped with one warning on stderr naming the file and line."""
    rows = []
    try:
        fh = open(path, encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"warning: cannot read {path}: {e}", file=sys.stderr)
        return rows
    with fh:
        for i, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                print(f"warning: {path}:{i}: skipped a malformed line ({e.msg})", file=sys.stderr)
                continue
            if not isinstance(obj, dict) or any(k not in obj for k in required):
                print(f"warning: {path}:{i}: skipped a line without {list(required)}", file=sys.stderr)
                continue
            rows.append(obj)
    return rows


def exists(path) -> bool:
    return Path(path).is_file()
