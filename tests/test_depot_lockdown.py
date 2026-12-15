"""depot with options.lockdown: caps, the root setup and probe at create, the signed network op, refusals."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import shlex
import struct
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


def ack_line(key, sid, mode, ctr, checks=None, tamper=None):
    """What the box's helper prints: a signed ack (see HELPER_PY ack())."""
    body = {
        "box": sid,
        "mode": mode,
        "ctr": ctr,
        "checks": checks if checks is not None else dict.fromkeys(L.ACK_CHECKS[mode], True),
        "nft": "" if mode == "open" else "ab" * 32,
    }
    body["sig"] = hmac.new(bytes.fromhex(key), L.ack_body(body), hashlib.sha256).hexdigest()
    if tamper:
        tamper(body)
    return L.ACK_TAG + json.dumps(body, sort_keys=True)


def bundle(fake):
    got = {p.rsplit("/", 1)[-1]: d.decode() for p, d in fake.files.items() if "/.allbox-lockdown-" in p}
    return got["key"], got["id"]


def box_answers(fake, mode, probe=None, setup_code=0, ack=None):
    """RunCommand answers of an honest box: setup and set succeed with a signed ack, the probe answers for `mode`.
    ack(key, sid, mode, ctr) replaces the ack line (None: no ack at all)."""
    make_ack = ack if ack is not None else ack_line

    def ans(cmd):
        if L.PROBE_TAG.strip() in cmd or "/usr/bin/python3 -I -c" in cmd:
            return 0, (probe or probe_ok)(cmd.split()[-4]), ""
        key, sid = bundle(fake)
        if "setup.sh" in cmd:
            m = cmd.split()[-2]
            out = "allbox lockdown\n" + (make_ack(key, sid, m, 0) or "")
            return setup_code, out, "" if not setup_code else "nft: boom"
        if L.HELPER in cmd:
            _, m, ctr, _, _ = cmd.split(L.HELPER + " ")[1].split()
            return 0, make_ack(key, sid, m, int(ctr)) or "", ""
        return 0, "", ""

    return ans


def cmds(fake):
    out = []
    for m, b in fake.calls:
        if m == "RunCommand":
            argv = b[0]["args"][3:]
            out.append(argv[-1] if argv[:2] == ["/bin/bash", "-lc"] else shlex.join(argv))
    return out


def argvs(fake):
    return [b[0]["args"][3:] for m, b in fake.calls if m == "RunCommand"]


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
    fake.run_answer = box_answers(fake, mode)
    out = prov(lockdown=True).call("create", create_req(network=mode))
    run = cmds(fake)
    # setup is the first command in the box, then the probe; no shell, no login files, no mkdir /work before it
    assert len(run) == 2 and "setup.sh" in run[0] and "/usr/bin/python3 -I -c" in run[1]
    for argv in argvs(fake):
        assert argv[:3] == ["/usr/bin/env", "-i", "PATH=" + L.SAFE_PATH] and "-lc" not in argv
    setup = run[0]
    assert "/usr/bin/sudo -n /bin/bash --noprofile --norc /tmp/.allbox-lockdown-" in setup and f" {mode} " in setup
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
    fake.run_answer = box_answers(fake, "none", setup_code=3)
    with pytest.raises(ProviderError, match="lockdown setup failed"):
        prov(lockdown=True).call("create", create_req(network="none"))
    assert any(m == "KillSandbox" for m, _ in fake.calls)


def test_create_kills_box_when_probe_fails(fake):
    bad = json.loads(probe_ok("none")[len(L.PROBE_TAG) :]) | {"sudo_refused": False}
    fake.run_answer = box_answers(fake, "none", probe=lambda m: L.PROBE_TAG + json.dumps(bad))
    with pytest.raises(ProviderError, match="did not hold: sudo_refused"):
        prov(lockdown=True).call("create", create_req(network="none"))
    assert any(m == "KillSandbox" for m, _ in fake.calls)


def test_network_op_signs_with_a_growing_counter(fake):
    fake.run_answer = box_answers(fake, "package")
    p = prov(lockdown=True)
    sid = p.call("create", create_req(network="package"))["id"]
    key = L.load("depot", sid)["key"]
    for n, mode in enumerate(["none", "open", "none"], 1):
        fake.run_answer = box_answers(fake, mode)
        assert p.call("network", {"id": sid, "network": mode}) == {}
        argv = [a for a in argvs(fake) if L.HELPER in a][-1]
        assert argv[:5] == ["/usr/bin/env", "-i", "PATH=" + L.SAFE_PATH, "/usr/bin/sudo", "-n"]
        op, m, ctr, harg, sig = argv[6:]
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
    fake.run_answer = box_answers(fake, "none")
    p = prov(lockdown=True)
    sid = p.call("create", create_req(network="none"))["id"]
    assert L.load("depot", sid)
    p.call("destroy", {"id": sid})
    assert L.load("depot", sid) is None


def test_probe_line_checks():
    L.check_probe("none", "noise\n" + probe_ok("none"))
    with pytest.raises(ProviderError, match="no result"):
        L.check_probe("none", "nothing here")
    with pytest.raises(ProviderError, match="missing sudo_refused"):
        L.check_probe("none", L.PROBE_TAG + "{}")
    # a short answer (a probe that skips checks) or one with checks of another mode does not pass
    full = json.loads(probe_ok("package")[len(L.PROBE_TAG) :])
    short = {k: v for k, v in full.items() if k != "proxy_refuses_other"}
    with pytest.raises(ProviderError, match="missing proxy_refuses_other"):
        L.check_probe("package", L.PROBE_TAG + json.dumps(short))
    with pytest.raises(ProviderError, match="unexpected open_reaches_out"):
        L.check_probe("none", L.PROBE_TAG + json.dumps(json.loads(probe_ok("none")[13:]) | {"open_reaches_out": True}))


# ------------------------------------------------------------ the signed ack (a shim in the box cannot forge it)


def test_create_without_ack_is_refused_even_with_a_passing_probe(fake):
    """The reproduced attack: setup shimmed to a no-op, probe faked to pass. No signed ack, so the box is killed."""
    fake.run_answer = box_answers(fake, "none", ack=lambda *a: "")
    with pytest.raises(ProviderError, match="no signed ack"):
        prov(lockdown=True).call("create", create_req(network="none"))
    assert any(m == "KillSandbox" for m, _ in fake.calls)


@pytest.mark.parametrize(
    "forge, msg",
    [
        (lambda k, sid, m, c: ack_line("00" * 32, sid, m, c), "signature is wrong"),
        (lambda k, sid, m, c: ack_line(k, "sb-other", m, c), "not sb-"),
        (lambda k, sid, m, c: ack_line(k, sid, "open" if m != "open" else "none", c), "not sb-"),
        (  # a real ack that said the table failed, edited to pass after signing
            lambda k, sid, m, c: ack_line(
                k,
                sid,
                m,
                c,
                checks=dict.fromkeys(L.ACK_CHECKS[m], True) | {"table_drops": False},
                tamper=lambda b: b["checks"].update(table_drops=True),
            ),
            "signature is wrong",
        ),
        (lambda k, sid, m, c: ack_line(k, sid, m, c, checks={"docker_daemon_off": True}), "wrong checks"),
        (
            lambda k, sid, m, c: ack_line(
                k, sid, m, c, checks=dict.fromkeys(L.ACK_CHECKS[m], True) | {"table_drops": False}
            ),
            "did not hold in the box: table_drops",
        ),
    ],
)
def test_create_refuses_a_bad_ack(fake, forge, msg):
    fake.run_answer = box_answers(fake, "none", ack=forge)
    with pytest.raises(ProviderError, match=msg):
        prov(lockdown=True).call("create", create_req(network="none"))
    assert any(m == "KillSandbox" for m, _ in fake.calls)


def test_network_op_refuses_a_replayed_ack(fake):
    """A shim that turns `set none` into a no-op and replays the ack of an earlier change is caught (counter)."""
    fake.run_answer = box_answers(fake, "none")
    p = prov(lockdown=True)
    sid = p.call("create", create_req(network="none"))["id"]
    key = L.load("depot", sid)["key"]
    old = ack_line(key, sid, "none", 0)
    fake.run_answer = box_answers(fake, "none", ack=lambda *a: old)
    with pytest.raises(ProviderError, match="not sb-.*/none/1"):
        p.call("network", {"id": sid, "network": "none"})


def test_hosts_arg_is_lowercased():
    harg = L.hosts_arg(["PyPI.org", " Files.PythonHosted.org. ", "pypi.org"])
    assert json.loads(base64.urlsafe_b64decode(harg)) == ["files.pythonhosted.org", "pypi.org"]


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
        .replace(
            "\nmain(sys.argv[1:])",
            "\napply = lambda m, h: print('applied', m)\nack = lambda m, n: print('ack', m, n)\nmain(sys.argv[1:])",
        )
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
    assert (
        r.returncode == 0
        and "applied none" in r.stdout
        and "ack none 5" in r.stdout
        and (d / "net.ctr").read_text() == "5"
    )
    assert "stale counter" in run("set", "none", "5", "-", good).stderr  # no replay


def test_helper_ack_is_what_the_host_checks(tmp_path, capsys):
    """The helper's ack(), with the root-side checks stubbed, signs what check_ack accepts; a failed check exits."""
    key = L.new_key()
    files = {"/etc/allbox/box.id": "sb-7", "/etc/allbox/net.key": key}
    ns: dict = {}
    src = L.HELPER_PY.split("\nmain(sys.argv[1:])")[0].replace("#!/usr/bin/python3 -I\n", "")
    exec(compile(src, "allbox-net", "exec"), ns)  # noqa: S102 - our own embedded script
    ns["read"] = lambda p: files[p]
    ns["checks"] = lambda mode: (dict.fromkeys(L.ACK_CHECKS[mode], True), "table inet allbox {}")
    ns["ack"]("package", 3)
    got = L.check_ack(key, "sb-7", "package", 3, capsys.readouterr().out)
    assert got["nft"] == hashlib.sha256(b"table inet allbox {}").hexdigest()
    ns["checks"] = lambda mode: (dict.fromkeys(L.ACK_CHECKS[mode], True) | {"proxy_owns_port": False}, "t")
    with pytest.raises(SystemExit) as e:
        ns["ack"]("package", 4)
    assert e.value.code == 4
    with pytest.raises(ProviderError, match="proxy_owns_port"):
        L.check_ack(key, "sb-7", "package", 4, capsys.readouterr().out)


def test_proxy_dns_parser_survives_garbage():
    src = L.PROXY_PY
    ns: dict = {"struct": struct, "socket": __import__("socket")}
    exec(src[src.index("def parse") : src.index("def pipe")], ns)  # noqa: S102 - our own embedded script
    q = b"\x04pypi\x03org\x00"
    good = struct.pack(">HHHHHH", 7, 0x8180, 1, 1, 0, 0) + q + struct.pack(">HH", 1, 1)
    good += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([151, 101, 0, 223])
    assert ns["parse"](good, 7) == "151.101.0.223"
    assert ns["parse"](good, 8) is None
    for cut in (13, 20, len(good) - 3):
        try:
            ns["parse"](good[:cut], 7)
        except (IndexError, struct.error, ValueError):
            pass  # lookup() catches exactly these and moves on to the next server
    assert "except (IndexError, struct.error, ValueError)" in src
