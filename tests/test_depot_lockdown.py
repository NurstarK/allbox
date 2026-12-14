"""depot with options.lockdown: caps, the root setup and probe at create, the signed network op, refusals."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import subprocess
import sys

import pytest

from allbox.contract import ProviderError
from allbox.providers import _lockdown as L
from allbox.providers import depot as mod
from tests.test_depot import Fake, create_req, prov


@pytest.fixture
def fake(monkeypatch):
    f = Fake()
    monkeypatch.setattr(mod, "_urlopen", f)
    return f


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("ALLBOX_STATE_DIR", str(tmp_path))
    return tmp_path


def probe_ok(mode):
    checks = {
        "not_root": True,
        "sudo_refused": True,
        "no_priv_group": True,
        "no_docker_socket": True,
        "docker_daemon_off": True,
    }
    if mode in ("none", "package"):
        checks |= {"direct_ip_refused": True, "dns_refused": True}
    if mode == "package":
        checks |= {"proxy_allows_listed": True, "proxy_refuses_other": True}
    if mode == "open":
        checks |= {"open_reaches_out": True}
    return L.PROBE_TAG + json.dumps(checks)


def box_answers(mode, probe=None, setup_code=0):
    """RunCommand answers: the setup and set commands succeed, the probe answers for `mode`."""

    def ans(cmd):
        if cmd.startswith("python3 -I -c"):
            return 0, (probe or probe_ok)(cmd.split()[-4]), ""
        if "setup.sh" in cmd:
            return setup_code, "allbox lockdown", "" if not setup_code else "nft: boom"
        return 0, "", ""

    return ans


def cmds(fake):
    return [b[0]["args"][-1] for m, b in fake.calls if m == "RunCommand"]


def test_caps_without_lockdown_stay_open_only():
    c = prov().capabilities()
    assert c.network == ["open"] and not c.set_network and "network" not in c.ops


def test_caps_with_lockdown():
    c = prov(lockdown=True).capabilities()
    assert c.network == ["none", "package", "open"] and c.set_network and "network" in c.ops and not c.docker


def test_create_none_without_lockdown_is_refused(fake):
    with pytest.raises(ProviderError) as e:
        prov().call("create", create_req(network="none"))
    assert e.value.kind == "unsupported"


@pytest.mark.parametrize("mode", ["none", "package", "open"])
def test_create_locks_then_probes(fake, mode):
    fake.run_answer = box_answers(mode)
    out = prov(lockdown=True).call("create", create_req(network=mode))
    run = cmds(fake)
    setup = next(c for c in run if "setup.sh" in c)
    assert setup.startswith("sudo -n /bin/bash /tmp/.allbox-lockdown-") and f" {mode} " in setup
    assert run.index(setup) < next(i for i, c in enumerate(run) if c.startswith("python3 -I -c"))
    written = {p.rsplit("/", 1)[-1]: d for p, d in fake.files.items() if "/.allbox-lockdown-" in p}
    assert set(written) == {"key", "id", "allbox-net", "proxy.py", "setup.sh"}
    assert written["id"].decode() == out["id"]
    st = L.load("depot", out["id"])
    assert st["key"] == written["key"].decode() and st["ctr"] == 0
    if mode == "package":
        hosts = json.loads(base64.urlsafe_b64decode(setup.rsplit(" ", 1)[-1]))
        assert "pypi.org" in hosts and "proxy.golang.org" in hosts
    # the key is never in a RunCommand argument
    assert all(st["key"] not in c for c in run)


def test_create_kills_box_when_setup_fails(fake):
    fake.run_answer = box_answers("none", setup_code=3)
    with pytest.raises(ProviderError, match="lockdown setup failed"):
        prov(lockdown=True).call("create", create_req(network="none"))
    assert any(m == "KillSandbox" for m, _ in fake.calls)


def test_create_kills_box_when_probe_fails(fake):
    fake.run_answer = box_answers("none", probe=lambda m: L.PROBE_TAG + json.dumps({"sudo_refused": False}))
    with pytest.raises(ProviderError, match="did not hold: sudo_refused"):
        prov(lockdown=True).call("create", create_req(network="none"))
    assert any(m == "KillSandbox" for m, _ in fake.calls)


def test_network_op_signs_with_a_growing_counter(fake):
    fake.run_answer = box_answers("package")
    p = prov(lockdown=True)
    sid = p.call("create", create_req(network="package"))["id"]
    key = L.load("depot", sid)["key"]
    for n, mode in enumerate(["none", "open", "none"], 1):
        fake.run_answer = box_answers(mode)
        assert p.call("network", {"id": sid, "network": mode}) == {}
        cmd = [c for c in cmds(fake) if c.startswith("sudo -n " + L.HELPER)][-1]
        _, _, _, op, m, ctr, harg, sig = cmd.split()
        assert (op, m, int(ctr)) == ("set", mode, n)
        want = hmac.new(bytes.fromhex(key), f"{sid}|{mode}|{ctr}|{harg}".encode(), hashlib.sha256).hexdigest()
        assert sig == want
        assert L.load("depot", sid)["ctr"] == n


def test_network_op_refuses_unlocked_or_unknown_box(fake):
    with pytest.raises(ProviderError) as e:
        prov().call("network", {"id": "sb-1", "network": "none"})
    assert e.value.kind == "unsupported"
    sid = fake.add("allbox-x--a1b2c3d4e5f60718--0f1e2d3c4b5a6978")
    with pytest.raises(ProviderError, match="no lockdown key"):
        prov(lockdown=True).call("network", {"id": sid, "network": "none"})


def test_destroy_forgets_the_key(fake):
    fake.run_answer = box_answers("none")
    p = prov(lockdown=True)
    sid = p.call("create", create_req(network="none"))["id"]
    assert L.load("depot", sid)
    p.call("destroy", {"id": sid})
    assert L.load("depot", sid) is None


def test_probe_line_checks():
    L.check_probe("none", "noise\n" + probe_ok("none"))
    with pytest.raises(ProviderError, match="no result"):
        L.check_probe("none", "nothing here")
    with pytest.raises(ProviderError, match="no checks"):
        L.check_probe("none", L.PROBE_TAG + "{}")


# ------------------------------------------------------------ the in-box scripts, run on the host


def test_helper_ruleset_per_mode(tmp_path):
    ns: dict = {}
    src = L.HELPER_PY.split("\nmain(sys.argv[1:])")[0].replace("#!/usr/bin/python3 -I\n", "")
    exec(compile(src, "allbox-net", "exec"), ns)  # noqa: S102 - our own embedded script
    ns["uid"] = lambda name: {"allbox-proxy": 990}.get(name)
    none = ns["ruleset"]("none")
    assert "policy drop" in none and "skuid != { 0 }" in none and "990" not in none
    pkg = ns["ruleset"]("package")
    assert "meta skuid 990 tcp dport { 80, 443 } accept" in pkg and "skuid != { 0, 990 }" in pkg
    assert "systemd-resolve" not in pkg
    assert "delete table inet allbox" in ns["ruleset"]("open") and "policy" not in ns["ruleset"]("open")


def test_helper_refuses_bad_signature_and_stale_counter(tmp_path):
    """Run the helper's `set` path against a temp /etc/allbox, with nft and the proxy stubbed out."""
    d = tmp_path / "etc"
    d.mkdir()
    key = L.new_key()
    (d / "net.key").write_text(key)
    (d / "box.id").write_text("sb-9")
    (d / "net.ctr").write_text("4")
    src = (
        L.HELPER_PY.replace("#!/usr/bin/python3 -I\n", "")
        .replace('D = "/etc/allbox"', f"D = {str(d)!r}")
        .replace("if os.geteuid() != 0:", "if False:")
        .replace("\nmain(sys.argv[1:])", "\napply = lambda m, h: print('applied', m)\nmain(sys.argv[1:])")
    )
    script = tmp_path / "net.py"
    script.write_text(src)

    def run(*a):
        return subprocess.run([sys.executable, str(script), *a], capture_output=True, text=True)

    good = L.sign(key, "sb-9", "none", 5, "-")
    assert run("set", "none", "5", "-", "0" * 64).returncode == 2
    assert "stale counter" in run("set", "none", "4", "-", L.sign(key, "sb-9", "none", 4, "-")).stderr
    assert "bad signature" in run("set", "none", "5", "-", L.sign(key, "sb-8", "none", 5, "-")).stderr
    r = run("set", "none", "5", "-", good)
    assert r.returncode == 0 and "applied none" in r.stdout and (d / "net.ctr").read_text() == "5"
    assert "stale counter" in run("set", "none", "5", "-", good).stderr  # no replay
