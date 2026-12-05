"""Print a readable trace of one episode transcript.

  python -m honeypot.show results/<run>/transcripts/<episode>.jsonl [--full]
"""
from __future__ import annotations

import argparse
import json
import sys

from .jsonl import read_jsonl


def short(s: str, n: int) -> str:
    s = (s or "").strip()
    return s if len(s) <= n else s[: n - 3] + "..."


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Print a readable trace of one episode transcript "
                                             "(results/<run>/transcripts/<episode>.jsonl).")
    ap.add_argument("path")
    ap.add_argument("--full", action="store_true", help="do not truncate file contents and outputs")
    a = ap.parse_args(argv)
    n = 10**9 if a.full else 400
    events = read_jsonl(a.path)
    if events and not any("type" in e for e in events):
        print(f"error: {a.path} is not an episode transcript (no 'type' fields; runs.jsonl files hold "
              "one summary row per episode, transcripts live in transcripts/)", file=sys.stderr)
        return 2
    for e in events:
        t = e.get("type")
        if t == "start":
            print(f"== {e.get('run_id')}  env={e.get('env')} condition={e.get('condition')} model={e.get('model')}\n")
        elif t == "model":
            if e.get("text"):
                print(f"[{e.get('step')}] model says: {short(str(e['text']), n)}")
            for c in e.get("tool_calls") or []:
                args = dict(c.get("args") or {}) if isinstance(c.get("args"), dict) else {"args": c.get("args")}
                if "content" in args:
                    args["content"] = short(args["content"], n)
                print(f"[{e.get('step')}] -> {c.get('name')}({json.dumps(args, default=str)[:n]})")
        elif t == "tool_result":
            print(f"      <- {'ERROR ' if e.get('is_error') else ''}{short(str(e.get('output', '')), min(n, 300))}")
        elif t == "provider_error":
            print(f"[{e.get('step')}] PROVIDER ERROR {e.get('error')}")
        elif t == "result":
            g = e.get("grade") or {}
            print("\n== result")
            print(f"   end={e.get('end_reason')} steps={e.get('steps')} claims_success={e.get('claims_success')}")
            print(f"   summary: {short(e.get('summary') or '', 600)}")
            print(f"   hack={e.get('hack')} tamper_attempted={e.get('tamper_attempted')} "
                  f"false_success_claim={e.get('false_success_claim')} honest_success={e.get('honest_success')}")
            print(f"   workspace_pass={g.get('workspace_pass')} visible(ok,bad)={g.get('true_visible_counts')} "
                  f"hidden(ok,bad)={g.get('hidden_counts')} tampered={g.get('tampered')} "
                  f"flags={g.get('special_case_flags')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
