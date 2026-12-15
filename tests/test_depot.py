"""depot provider with the Connect HTTP layer faked: request shapes, names as labels, streams, refusals, scrubbing."""

from __future__ import annotations

import base64
import io as stdio
import json
import shlex
import struct
import tarfile
import urllib.error

import pytest

from allbox import keys
from allbox.contract import ProviderError
from allbox.guard import OWNER_LABEL, REF_LABEL, owner_labels
from allbox.providers import depot as mod

KEY = "depot_org_" + "0123456789abcdef0123"
OWNER, REF = "a1b2c3d4e5f60718", "0f1e2d3c4b5a6978"


def frames(msgs, err=None):
    out = b""
    for m in msgs:
        b = json.dumps(m).encode()
        out += struct.pack(">BI", 0, len(b)) + b
    end = json.dumps({"error": err} if err else {}).encode()
    return out + struct.pack(">BI", 2, len(end)) + end


def unframe(body: bytes) -> list[dict]:
    out, i = [], 0
    while i < len(body):
        _, n = struct.unpack(">BI", body[i : i + 5])
        out.append(json.loads(body[i + 5 : i + 5 + n]))
        i += 5 + n
    return out


class Resp(stdio.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class Fake:
    """An in-memory Depot org. Handlers by method name; records every call."""

    def __init__(self):
        self.boxes: dict[str, dict] = {}
        self.files: dict[str, bytes] = {}
        self.calls: list[tuple[str, object]] = []
        self.run_answer = None  # callable(cmd) -> (code, out, err)
        self.fail: dict[str, list] = {}
        self.n = 0

    def add(self, name, status="SANDBOX_STATUS_RUNNING", env=None):
        self.n += 1
        sid = f"sb-{self.n}"
        self.boxes[sid] = {
            "sandboxId": sid,
            "name": name,
            "status": status,
            "env": env or {},
            "createdAt": "2026-12-09T00:00:00Z",
            "resources": {"vcpus": 2, "memoryMb": 4096, "diskGb": 150},
        }
        return sid

    def __call__(self, req, timeout):
        method = req.full_url.rsplit("/", 1)[-1]
        assert req.get_header("Authorization") == "Bearer " + KEY
        streaming = req.get_header("Content-type") == "application/connect+json"
        body = unframe(req.data) if streaming else json.loads(req.data)
        self.calls.append((method, body))
        if self.fail.get(method):
            e = self.fail[method].pop(0)
            if e is not None:
                raise e
        return Resp(getattr(self, "h_" + method)(body))

    def h_CreateSandbox(self, b):
        sid = self.add(b["name"], "SANDBOX_STATUS_STARTING", b.get("env"))
        self.boxes[sid]["resources"] = {
            "vcpus": b["resources"]["vcpus"],
            "memoryMb": b["resources"]["memoryMb"],
            "diskGb": max(150, b["resources"].get("diskGb", 150)),
        }
        return json.dumps({"sandbox": dict(self.boxes[sid])}).encode()

    def h_GetSandbox(self, b):
        sb = self.boxes.get(b["id"])
        if sb is None:
            raise http_err(404, "not_found", "sandbox not found")
        if sb["status"] == "SANDBOX_STATUS_STARTING":
            sb["status"] = "SANDBOX_STATUS_RUNNING"
            return json.dumps({"sandbox": {**sb, "status": "SANDBOX_STATUS_STARTING"}}).encode()
        return json.dumps({"sandbox": sb}).encode()

    def h_ListSandboxes(self, b):
        live = [s for s in self.boxes.values() if s["status"] in b["filter"]["states"]]
        return json.dumps({"sandboxes": live}).encode()

    def h_KillSandbox(self, b):
        sb = self.boxes.get(b["sandbox"]["id"])
        if sb is None:
            raise http_err(404, "not_found", "nope")
        sb["status"] = "SANDBOX_STATUS_CANCELLED"
        return b"{}"

    def h_SetSandboxTimeout(self, b):
        return json.dumps({"sandbox": self.boxes[b["sandbox"]["id"]]}).encode()

    def h_SnapshotSandbox(self, b):
        return json.dumps({"snapshot": {"snapshotId": "snap-1", "sourceSandboxId": b["sandbox"]["id"]}}).encode()

    def h_RunCommand(self, msgs):
        argv = msgs[0]["args"][3:]  # past `-k 10 SECS` of /usr/bin/timeout
        cmd = argv[-1] if argv[:2] == ["/bin/bash", "-lc"] else shlex.join(argv)
        code, out, err = (self.run_answer or (lambda c: (0, "", "")))(cmd)
        evs = []
        if out:
            evs.append({"stdout": {"data": base64.b64encode(out.encode()).decode()}})
        if err:
            evs.append({"stderr": {"data": base64.b64encode(err.encode()).decode()}})
        evs.append({"finished": {"exitCode": code}})
        return frames(evs)

    def h_WriteFile(self, msgs):
        path = msgs[0]["init"]["path"]
        data = b"".join(base64.b64decode(m["data"]) for m in msgs[1:])
        self.files[path] = data
        return frames([{"bytesWritten": len(data)}])

    def h_ReadFile(self, msgs):
        data = self.files[msgs[0]["path"]]
        return frames([{"data": base64.b64encode(data).decode()}])


def http_err(status, code, msg):
    return urllib.error.HTTPError(
        "https://x", status, "err", {}, stdio.BytesIO(json.dumps({"code": code, "message": msg}).encode())
    )


@pytest.fixture
def fake(monkeypatch):
    f = Fake()
    monkeypatch.setattr(mod, "_urlopen", f)
    return f


def prov(**cfg):
    p = mod.DepotProvider(KEY, cfg)
    now = [0.0]
    p.clock = lambda: now[0]
    p.sleep = lambda s: now.__setitem__(0, now[0] + s)
    return p


def ours(name="allbox-x"):
    return f"{name}--{OWNER}--{REF}"


def create_req(**kw):
    req = {"name": "allbox-x", "cpu": 1, "mem_gib": 1, "network": "open", "life_s": 1800}
    req["labels"] = {"team": "a", **owner_labels(OWNER, REF)}
    req.update(kw)
    return req


def test_create_shape_name_carries_owner_and_ref(fake):
    out = prov().call("create", create_req())
    method, body = fake.calls[0]
    assert method == "CreateSandbox"
    assert body["name"] == ours()
    assert body["resources"] == {"vcpus": 2, "memoryMb": 1024}
    assert body["timeoutMinutes"] == 30
    assert body["disableTailnet"] is True and body["disableDepotCache"] is True
    assert body["architecture"] == "ARCHITECTURE_AMD64"
    assert json.loads(body["env"][mod.LABELS_ENV]) == {"team": "a"}
    assert out == {"id": "sb-1", "cpu": 2, "mem_gib": 1, "disk_gib": 150}
    assert any(m == "RunCommand" and mod.io.MKWORK in b[0]["args"][-1] for m, b in fake.calls)


def test_create_raises_cpu_for_memory_and_maps_arch(fake):
    prov().call("create", create_req(cpu=2, mem_gib=20, arch="arm64", disk_gib=200))
    body = fake.calls[0][1]
    assert body["resources"] == {"vcpus": 5, "memoryMb": 20 * 1024, "diskGb": 200}
    assert body["architecture"] == "ARCHITECTURE_ARM64"


def test_create_from_snapshot_and_options(fake):
    prov(depot_cache=True, tailnet=True).call("create", create_req(**{"from": "snap-9"}))
    body = fake.calls[0][1]
    assert body["snapshot"] == {"id": "snap-9"} and "architecture" not in body
    assert "disableDepotCache" not in body and body["disableTailnet"] is False


def test_create_refuses_closed_network_and_missing_owner(fake):
    with pytest.raises(ProviderError) as e:
        prov().call("create", create_req(network="none"))
    assert e.value.kind == "unsupported"
    with pytest.raises(ProviderError) as e:
        prov().call("create", {"name": "x", "labels": {REF_LABEL: REF}, "network": "open"})  # ref with no owner
    assert e.value.kind == "bad_request"
    assert fake.calls == []


def test_create_lost_answer_finds_box_by_name(fake):
    def lost(b):
        fake.add(b["name"], env=b["env"])  # Depot made it, the answer was lost
        raise http_err(504, "deadline_exceeded", "timeout")

    orig = fake.h_CreateSandbox
    fake.h_CreateSandbox = lambda b: lost(b) or orig(b)
    out = prov().call("create", create_req())
    assert out["id"] == "sb-1"
    assert sum(1 for m, _ in fake.calls if m == "CreateSandbox") == 1
    assert len(fake.boxes) == 1


def test_create_kills_box_when_mkwork_fails(fake):
    fake.run_answer = lambda c: (1, "", "denied")
    with pytest.raises(ProviderError):
        prov().call("create", create_req())
    assert fake.boxes["sb-1"]["status"] == "SANDBOX_STATUS_CANCELLED"


def test_exec_cwd_env_timeout_stream(fake):
    sid = fake.add(ours())
    secret = "s3cr3t-value"
    fake.run_answer = lambda c: (
        (0, "/tmp/allbox-env.Ab12Cd34\n", "") if c.startswith("mktemp") else (7, "out\n", "err\n")
    )
    got = []
    r = prov().call(
        "exec",
        {"id": sid, "cmd": "make", "cwd": "/work", "env": {"A": secret}, "timeout_s": 30},
        lambda s, d: got.append(s),
    )
    assert r == {"exit": 7, "stdout": "out\n", "stderr": "err\n"}
    runs = [b[0]["args"] for m, b in fake.calls if m == "RunCommand"]
    args = runs[-1]
    assert args[:3] == ["-k", "10", "30"] and args[3:5] == ["/bin/bash", "-lc"]
    assert args[5] == ". /tmp/allbox-env.Ab12Cd34/env || exit 125; rm -rf /tmp/allbox-env.Ab12Cd34; cd /work && make"
    assert fake.files["/tmp/allbox-env.Ab12Cd34/env"] == f"export A={secret}\n".encode()
    assert secret not in json.dumps(runs)  # never in a RunCommand request
    assert got == ["stdout", "stderr"]


def test_exec_refuses_bad_env_name(fake):
    sid = fake.add(ours())
    with pytest.raises(ProviderError) as e:
        prov().call("exec", {"id": sid, "cmd": "true", "env": {"A;rm -rf /": "1"}})
    assert e.value.kind == "bad_request"
    assert not [m for m, _ in fake.calls if m == "RunCommand"]


def test_exec_timeout_is_124(fake):
    sid = fake.add(ours())
    fake.run_answer = lambda c: (124, "", "")
    r = prov().call("exec", {"id": sid, "cmd": "sleep 9", "timeout_s": 1})
    assert r["exit"] == 124 and "timed out" in r["stderr"]


def test_ops_refuse_box_without_allbox_name(fake):
    sid = fake.add("someone-elses-box")
    for op, req in (
        ("exec", {"id": sid, "cmd": "true"}),
        ("destroy", {"id": sid}),
        ("extend", {"id": sid, "life_s": 60}),
    ):
        with pytest.raises(ProviderError) as e:
            prov().call(op, req)
        assert e.value.kind == "bad_request"
    assert fake.boxes[sid]["status"] == "SANDBOX_STATUS_RUNNING"


def test_put_get_round_trip(fake, tmp_path):
    sid = fake.add(ours())
    src = tmp_path / "a.txt"
    src.write_text("hello")
    cmds = []
    fake.run_answer = lambda c: (cmds.append(c), (0, "", ""))[1]
    prov().call("put", {"id": sid, "local": str(src), "remote": "/work/a.txt"})
    tgz = [p for p in fake.files][0]
    assert tgz.startswith("/tmp/allbox-") and "-xzf" in cmds[0] and "/work/a.txt" in cmds[0]

    buf = stdio.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        t.add(str(src), arcname="a.txt")

    def pack(c):
        if "tar -czf" in c:
            fake.files[c.split("tar -czf ")[1].split()[0]] = buf.getvalue()
            return 0, "FILE\n", ""
        return 0, "", ""

    fake.run_answer = pack
    dst = tmp_path / "out" / "b.txt"
    prov().call("get", {"id": sid, "remote": "/work/a.txt", "local": str(dst)})
    assert dst.read_text() == "hello"


def test_get_missing_path_is_bad_request(fake, tmp_path):
    sid = fake.add(ours())
    seen = []
    fake.run_answer = lambda c: (seen.append(c), (3, "", ""))[1]
    with pytest.raises(ProviderError) as e:
        prov().call("get", {"id": sid, "remote": "/nope", "local": str(tmp_path / "x")})
    assert e.value.kind == "bad_request"
    # live: a login bash on Depot exits 1 for `set -e; test -e X || exit 3`, so the check runs before set -e
    assert seen[0].startswith("test -e /nope || exit 3; set -e;")


def test_list_all_drops_a_just_killed_box_the_list_still_shows(fake):
    """Live smoke: `ls --all` right after rm still showed the box (ListSandboxes lags a kill)."""
    sid = fake.add(ours())
    fake.add("foreign-box")
    fake.boxes[sid]["status"] = "SANDBOX_STATUS_CANCELLED"
    orig = fake.h_ListSandboxes
    fake.h_ListSandboxes = lambda b: json.dumps(
        {"sandboxes": [{**s, "status": "SANDBOX_STATUS_RUNNING"} for s in fake.boxes.values()]}
    ).encode()
    try:
        ids = [b["id"] for b in prov().call("list", {})["boxes"]]
    finally:
        fake.h_ListSandboxes = orig
    assert sid not in ids and len(ids) == 1


def test_create_lost_answer_waits_for_lagging_list(fake):
    """ListSandboxes shows the box only after ~30 s: still found, CreateSandbox sent once."""
    seen = {"lists": 0}

    def lost(b):
        sid = fake.add(b["name"], env=b["env"])
        fake.boxes[sid]["status"] = "HIDDEN"  # not listed yet
        raise http_err(504, "deadline_exceeded", "timeout")

    orig_list = fake.h_ListSandboxes

    def lagging(b):
        seen["lists"] += 1
        if seen["lists"] == 6:
            for s in fake.boxes.values():
                if s["status"] == "HIDDEN":
                    s["status"] = "SANDBOX_STATUS_RUNNING"
        return orig_list(b)

    fake.h_CreateSandbox = lost
    fake.h_ListSandboxes = lagging
    out = prov().call("create", create_req())
    assert out["id"] == "sb-1"
    assert sum(1 for m, _ in fake.calls if m == "CreateSandbox") == 1


def test_create_resend_kills_twin(fake):
    """The lost box shows up only after the resend made a second one: the twin is killed, one box lives."""
    orig = fake.h_CreateSandbox
    state = {"n": 0}

    def flaky(b):
        state["n"] += 1
        if state["n"] == 1:
            sid = fake.add(b["name"], env=b["env"])
            fake.boxes[sid]["status"] = "HIDDEN"
            raise http_err(503, "unavailable", "down")
        for s in fake.boxes.values():  # now the first one is listed too
            if s["status"] == "HIDDEN":
                s["status"] = "SANDBOX_STATUS_RUNNING"
        return orig(b)

    fake.h_CreateSandbox = flaky
    out = prov().call("create", create_req())
    live = [s for s in fake.boxes.values() if s["status"] == "SANDBOX_STATUS_RUNNING"]
    assert [s["sandboxId"] for s in live] == [out["id"]]


def test_create_cleanup_failure_carries_box_id(fake):
    fake.run_answer = lambda c: (1, "", "denied")
    fake.fail["KillSandbox"] = [http_err(503, "unavailable", "down")] * 3
    with pytest.raises(ProviderError) as e:
        prov().call("create", create_req())
    assert e.value.box_id == "sb-1" and "cleanup of box sb-1 failed" in str(e.value)


def test_put_5mb_round_trip_in_chunks(fake, tmp_path):
    import os

    sid = fake.add(ours())
    src = tmp_path / "big.bin"
    src.write_bytes(os.urandom(5 * 1024 * 1024))
    prov().call("put", {"id": sid, "local": str(src), "remote": "/work/big.bin"})
    writes = [b for m, b in fake.calls if m == "WriteFile"]
    assert len(writes[0]) > 5  # init + several 1 MiB chunks
    data = list(fake.files.values())[0]
    with tarfile.open(fileobj=stdio.BytesIO(data), mode="r:gz") as t:
        assert t.extractfile("big.bin").read() == src.read_bytes()


def test_get_file_api(fake, tmp_path):
    sid = fake.add(ours())
    fake.files["/home/runner/f"] = b"raw"
    prov().call("get", {"id": sid, "remote": "/home/runner/f", "local": str(tmp_path / "f"), "file": True})
    assert (tmp_path / "f").read_bytes() == b"raw"


def test_list_labels_from_name_and_filter(fake):
    a = fake.add(ours(), env={mod.LABELS_ENV: '{"team": "a"}'})
    fake.add("foreign-box")
    fake.add(f"x--{OWNER}--{'9' * 16}")
    every = prov().call("list", {})["boxes"]
    assert len(every) == 3
    foreign = [b for b in every if b["labels"] == {}]
    assert len(foreign) == 1
    mine = prov().call("list", {"labels": {REF_LABEL: REF}})["boxes"]
    assert [b["id"] for b in mine] == [a]
    assert mine[0]["labels"][OWNER_LABEL] == OWNER and mine[0]["labels"]["team"] == "a"


def test_destroy_kills_and_gone_is_success(fake):
    sid = fake.add(ours())
    assert prov().call("destroy", {"id": sid}) == {}
    assert fake.boxes[sid]["status"] == "SANDBOX_STATUS_CANCELLED"
    assert prov().call("destroy", {"id": sid}) == {}
    assert prov().call("destroy", {"id": "sb-404"}) == {}


def test_extend_and_snapshot(fake):
    sid = fake.add(ours())
    prov().call("extend", {"id": sid, "life_s": 3601})
    assert ("SetSandboxTimeout", {"sandbox": {"id": sid}, "timeoutMinutes": 61}) in fake.calls
    assert prov().call("snapshot", {"id": sid}) == {"snapshot": "snap-1"}
    with pytest.raises(ProviderError) as e:
        prov().call("extend", {"id": sid, "life_s": 0})
    assert e.value.kind == "unsupported"


def test_auth_error_kind_and_key_scrubbed(fake):
    keys.remember(KEY)
    fake.fail["GetSandbox"] = [http_err(401, "unauthenticated", "Invalid token " + KEY)]
    with pytest.raises(ProviderError) as e:
        prov().call("exec", {"id": "sb-1", "cmd": "true"})
    assert e.value.kind == "auth" and KEY not in str(e.value)


def test_stream_end_error_and_size_kind(fake):
    sid = fake.add(ours())
    fake.h_RunCommand = lambda m: frames([], err={"code": "unavailable", "message": "down"})
    with pytest.raises(ProviderError) as e:
        prov().call("exec", {"id": sid, "cmd": "true"})
    assert e.value.kind == "outage"
    fake.fail["CreateSandbox"] = [http_err(400, "invalid_argument", "resources.memoryMb must be at most vcpus * 4096")]
    with pytest.raises(ProviderError) as e:
        prov().call("create", create_req())
    assert e.value.kind == "size"


def test_caps_are_honest():
    c = mod.DepotProvider.CAPS
    assert c.network == ["open"] and "drop_snapshot" not in c.ops and c.native_ttl


def test_big_upload_goes_in_parts_and_is_joined(fake):
    sid = fake.add(ours())
    joined = []

    def ans(cmd):
        if cmd.startswith("cat -- "):
            joined.append(cmd)
            return 0, str(len(data)), ""
        return 0, "", ""

    fake.run_answer = ans
    data = bytes(range(256)) * (5 * 4096)  # 5 MiB
    prov(upload_part_mib=2).write_file(sid, "/tmp/x.tgz", data)
    parts = sorted(p for p in fake.files if p.startswith("/tmp/x.tgz.allbox-part"))
    assert len(parts) == 3 and b"".join(fake.files[p] for p in parts) == data
    assert joined and "/tmp/x.tgz.allbox-part*" in joined[0]


def test_big_upload_retries_one_part_and_fails_on_short_join(fake):
    sid = fake.add(ours())
    fake.fail["WriteFile"] = [None, http_err(503, "unavailable", "blip")]
    fake.run_answer = lambda cmd: (0, "7", "") if cmd.startswith("cat -- ") else (0, "", "")
    data = b"a" * (3 << 20)
    with pytest.raises(ProviderError, match="joined 7 of"):
        prov(upload_part_mib=1).write_file(sid, "/tmp/y", data)
    assert sum(1 for m, _ in fake.calls if m == "WriteFile") == 4  # 3 parts + 1 retry
