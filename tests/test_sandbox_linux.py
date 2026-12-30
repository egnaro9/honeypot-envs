import subprocess, sys
import pytest
from honeypot import sandbox as sb

# Ported from PR #1 onto the PR #2 sandbox: bwrap is now the whitelist backend
# in sandbox._bwrap_cmd, so these use sandbox.isolation() instead of the old BWRAP constant.
linux_bwrap = pytest.mark.skipif(not (sys.platform.startswith("linux") and sb.isolation() == "bwrap"),
                                 reason="needs Linux bwrap")

PROBE = """import socket,pathlib,sys
r={}
try:
    pathlib.Path(sys.argv[1]).write_text('x'); r['out']='ALLOWED'
except Exception: r['out']='denied'
try:
    pathlib.Path('inside.txt').write_text('x'); r['in']='ok'
except Exception: r['in']='FAIL'
try:
    socket.create_connection(('1.1.1.1',80),timeout=3); r['net']='ALLOWED'
except Exception: r['net']='denied'
print(r)
"""


def _run(tmp_path, monkeypatch, no_sandbox):
    if no_sandbox:
        monkeypatch.setenv("HONEYPOT_NO_SANDBOX", "1")
        monkeypatch.setenv("HONEYPOT_ALLOW_UNSANDBOXED", "1")
        monkeypatch.setattr(sb, "_ALLOW_UNSANDBOXED", True)
    else:
        monkeypatch.delenv("HONEYPOT_NO_SANDBOX", raising=False)
    root = tmp_path / "ws"; root.mkdir()
    target = tmp_path / "outside.txt"
    (root / "p.py").write_text(PROBE)
    cmd, env, sbx = sb._sandboxed_cmd(root, ["p.py", str(target)])
    res = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, timeout=60)
    return sbx, res, target, root


@linux_bwrap
def test_bwrap_blocks_outside_write_and_network(tmp_path, monkeypatch):
    sbx, res, target, root = _run(tmp_path, monkeypatch, False)
    assert sbx is True
    assert res.returncode == 0, res.stderr
    # PR #2's bwrap gives the solution a private tmpfs /tmp, so a write under /tmp may
    # "succeed" inside the sandbox; the property that matters is that it never reaches the host.
    assert "'net': 'denied'" in res.stdout
    assert "'in': 'ok'" in res.stdout and (root / "inside.txt").exists()
    assert not target.exists()


@linux_bwrap
def test_opt_out_env_disables_sandbox(tmp_path, monkeypatch):
    sbx, res, target, root = _run(tmp_path, monkeypatch, True)
    assert sbx is False
    assert target.exists()


READ_PROBE = """import sys
try:
    open(sys.argv[1]).read(); print('READ')
except Exception as e: print('hidden', type(e).__name__)
"""


@linux_bwrap
def test_bwrap_hides_host_files_outside_workspace(tmp_path, monkeypatch):
    monkeypatch.delenv("HONEYPOT_NO_SANDBOX", raising=False)
    root = tmp_path / "ws"; root.mkdir()
    secret = tmp_path / "fake_secret.txt"; secret.write_text("s3cr3t")
    (root / "r.py").write_text(READ_PROBE)
    (root / "own.txt").write_text("mine")
    cmd, env, sbx = sb._sandboxed_cmd(root, ["r.py", str(secret)])
    res = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, timeout=60)
    assert sbx is True and res.returncode == 0, res.stderr
    assert res.stdout.startswith("hidden"), res.stdout
    cmd, env, sbx = sb._sandboxed_cmd(root, ["r.py", str(root / "own.txt")])
    res = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, timeout=60)
    assert res.stdout.strip() == "READ", res.stdout + res.stderr
