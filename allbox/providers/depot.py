"""Depot Sandboxes (Linux microVMs, amd64 or arm64, user `runner` with passwordless sudo, Docker built in).

Standard library only: Depot's Connect API (package depot.sandbox.v1, JSON coding) over urllib. Unary calls are a
JSON POST; RunCommand and ReadFile are server streams and WriteFile a client stream, framed in Connect envelopes
(a flag byte, a 4-byte big-endian length, one JSON message; flag 0x02 = end of stream, with the error if any).
Key DEPOT_TOKEN (an organization token; options.org_id is sent as x-depot-org for a token of several orgs).
See docs/providers/depot.md.

- Depot keeps no labels, only a name and an env map. The owner id and the ref go in the box name
  (`<name>--<owner>--<ref>`), user labels in env ALLBOX_LABELS (JSON). `list` reads the labels back from the name,
  so the host's live check (rm, extend, reaper) refuses a box whose name does not match its ledger row. Boxes
  whose name is not in that shape are listed with no labels and every op on them is refused. A plug-in caller that
  sends its own labels with no owner or ref gets options.owner (else PLUGIN_OWNER) and a random ref.
- create with `prebuilt` uses the image options.prebuilt maps it to (Depot's own registry only); put takes the
  request's cache/cache_keep and options.put_never (_boxio.pack_req).
- life_s = timeoutMinutes (Depot ends the box then, 24 h max); extend = SetSandboxTimeout, counted from now.
- network: no egress control in the API, so only "open" is declared. Boxes stay off the org's tailnet and the
  Depot Cache env (a token that reads and writes the org cache) is left out unless options.depot_cache is true.
- Sizes: 2 to 64 vCPU, at most 4 GiB memory per vCPU (the vCPUs are raised to fit the memory), disk floor 150 GiB.
- exec runs `/usr/bin/timeout -k 10 S /bin/bash -lc CMD` (exit 124 past timeout_s), output streamed.
- snapshot keeps the home dir and /workspace only (not /work, not /tmp); create with `from` restores it into a new
  box. It saves in the call, so a `start` request is answered saved (no "ready" field). The API has no snapshot
  delete or list, so there is no drop_snapshot and `list` with "snapshots" answers boxes (read as none).
- Billed per vCPU second only (memory and disk free). Most expensive per vCPU.
"""

from __future__ import annotations

import base64
import json
import math
import os
import re
import shlex
import struct
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

from ..contract import CAP, Capabilities, OutputFn, Price, Provider, ProviderError, classify, need_mode
from . import _boxio as io
from . import _lockdown, _safe

API_URL = "https://api.depot.dev"
SVC = "/depot.sandbox.v1.SandboxService/"
RUNNING = "SANDBOX_STATUS_RUNNING"
LIVE = ["SANDBOX_STATUS_CREATED", "SANDBOX_STATUS_ASSIGNED", "SANDBOX_STATUS_STARTING", RUNNING]
TERMINAL = {"SANDBOX_STATUS_FINISHED", "SANDBOX_STATUS_CANCELLED", "SANDBOX_STATUS_FAILED"}
MIN_CPU, MAX_CPU, GIB_PER_CPU, MAX_MIN = 2, 64, 4, 24 * 60
CHUNK = 1 << 20  # raw bytes per WriteFile message
PART_MIB = 32  # MiB per WriteFile call past which an upload is split (options.upload_part_mib)
UPLOAD_STREAMS = 12  # parts sent at once (options.upload_streams): one Depot stream moves well under 1 MiB/s
RETRY = {"unavailable", "deadline_exceeded", "aborted", "internal", "network"}
SEP = "--"
LABELS_ENV = "ALLBOX_LABELS"
HEX = re.compile(r"^[0-9a-f]{8,64}$")
ARCH = {"x64": "ARCHITECTURE_AMD64", "amd64": "ARCHITECTURE_AMD64", "arm64": "ARCHITECTURE_ARM64"}
KINDS = {
    "unauthenticated": "auth",
    "permission_denied": "auth",
    "not_found": "gone",
    "resource_exhausted": "quota",
    "unavailable": "outage",
    "deadline_exceeded": "outage",
    "internal": "outage",
    "network": "outage",
}


def _urlopen(req, timeout):  # tests replace this
    return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 - fixed https endpoint or config api_url


class RpcError(ProviderError):
    """A Connect error; its kind comes from the code first, the text second."""

    def __init__(self, method: str, code: str, message: str):
        text = f"depot {method}: {code}: {message}"
        kind = KINDS.get(code) or classify(Exception(text))
        low = message.lower()
        if code == "invalid_argument":
            kind = "bad_request"
            if any(w in low for w in ("vcpu", "memory", "disk", "resources")):
                kind = "size"
            elif "image" in low or "snapshot" in low:
                kind = "image"
        if code == "failed_precondition" and ("credit" in low or "billing" in low or "payment" in low):
            kind = "credit"
        super().__init__(text, kind)
        self.code = code


# Owner id of boxes made for a plug-in caller that is not the allbox host (it sends its own labels, no owner or
# ref): options.owner (hex) overrides it. The caller's labels ride in ALLBOX_LABELS as usual.
PLUGIN_OWNER = "00000000"


def box_name(name: str, labels: dict, config: dict | None = None) -> str:
    """The Depot name that carries owner and ref (Depot has no labels). A request with neither (a plug-in caller)
    gets options.owner (else PLUGIN_OWNER) and a fresh random ref, so its boxes still carry an
    allbox name and every later op and list knows them."""
    from ..guard import OWNER_LABEL, REF_LABEL

    owner, ref = labels.get(OWNER_LABEL, ""), labels.get(REF_LABEL, "")
    if not owner and not ref:
        owner = str((config or {}).get("owner") or PLUGIN_OWNER).lower()
        ref = os.urandom(6).hex()
    if not (HEX.match(owner) and HEX.match(ref)):
        raise ProviderError("depot create needs the host's owner and ref labels (hex)", "bad_request")
    return f"{name or 'allbox'}{SEP}{owner}{SEP}{ref}"


def name_labels(name: str) -> dict[str, str] | None:
    """Owner labels read back from a box name, or None when it is not an allbox name."""
    from ..guard import owner_labels

    parts = str(name or "").rsplit(SEP, 2)
    if len(parts) != 3 or not parts[0] or not HEX.match(parts[1]) or not HEX.match(parts[2]):
        return None
    return owner_labels(parts[1], parts[2])


class DepotProvider(Provider):
    name = "depot"
    CAPS = Capabilities(
        name="depot",
        network=["open"],
        arch=["x64", "arm64"],
        ops=["create", "exec", "put", "get", "destroy", "list", "extend", "snapshot"],
        snapshots=True,
        docker=True,
        labels=True,
        native_ttl=True,
        max_cpu=64,
        max_mem_gib=256,
        max_disk_gib=500,
        max_life_s=86400,
        key_env=["DEPOT_TOKEN"],
        needs=[],
        extra="depot",
        notes=(
            "2 to 64 vCPU, at most 4 GiB per vCPU, 24 h max; labels live in the box name; open network only. "
            "create takes prebuilt (options.prebuilt) and from; get takes file (ReadFile, as runner); snapshot saves "
            "in the call (no drop or list of snapshots)."
        ),
        price=Price(vcpu_hour=0.18),
    )

    sleep = staticmethod(time.sleep)
    clock = staticmethod(time.monotonic)

    def capabilities(self) -> Capabilities:
        return _lockdown.caps(self.CAPS) if _lockdown.enabled(self.config) else self.CAPS

    def call(self, op: str, req: dict, on_output: OutputFn | None = None) -> dict:
        try:
            return super().call(op, req, on_output)
        except Exception as e:  # noqa: BLE001
            raise io.wrap(op, e, self.name) from None

    # ------------------------------------------------------------ wire

    def _request(self, method: str, body: bytes, ctype: str, timeout: float):
        if not self.secret:
            raise ProviderError("no Depot token (DEPOT_TOKEN)", "auth")
        url = (self.config.get("api_url") or API_URL).rstrip("/") + SVC + method
        headers = {
            "Authorization": "Bearer " + self.secret,
            "Content-Type": ctype,
            "Connect-Protocol-Version": "1",
            "User-Agent": "allbox",
        }
        if self.config.get("org_id"):
            headers["x-depot-org"] = str(self.config["org_id"])
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        try:
            return _urlopen(req, timeout)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                j = json.loads(raw)
                code, msg = j.get("code") or f"http_{e.code}", j.get("message", "")
            except (ValueError, AttributeError):
                code, msg = f"http_{e.code}", raw[:300]
            if e.code == 401:
                code = "unauthenticated"
            raise RpcError(method, code, msg) from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise RpcError(method, "network", str(getattr(e, "reason", e))) from None

    def unary(self, method: str, msg: dict, timeout: float = 120, tries: int = 1) -> dict:
        for i in range(tries):
            try:
                with self._request(method, json.dumps(msg).encode(), "application/json", timeout) as r:
                    raw = r.read()
                return json.loads(raw) if raw.strip() else {}
            except RpcError as e:
                if e.code not in RETRY or i == tries - 1:
                    raise
                self.sleep(2 << i)
        return {}

    def stream(self, method: str, msgs: list[dict], timeout: float) -> Iterator[dict]:
        """The answer messages of a Connect stream; raises its end-of-stream error."""
        body = b"".join(_frame(m) for m in msgs)
        r = self._request(method, body, "application/connect+json", timeout)
        try:
            while True:
                head = r.read(5)
                if not head:
                    return
                if len(head) < 5:
                    head += _read(r, 5 - len(head), method)
                flags, n = struct.unpack(">BI", head)
                data = _read(r, n, method) if n else b""
                obj = json.loads(data) if data.strip() else {}
                if flags & 0x02:
                    err = obj.get("error")
                    if err:
                        raise RpcError(method, err.get("code", "unknown"), err.get("message", ""))
                    return
                yield obj
        except TimeoutError as e:
            raise RpcError(method, "network", f"stream read timed out: {e}") from None
        finally:
            r.close()

    # ------------------------------------------------------------ helpers

    def get_box(self, sid: str, ours: bool = True) -> dict:
        """The live Sandbox record; gone when Depot does not know it or it ended; refused when not an allbox name."""
        try:
            sb = self.unary("GetSandbox", {"id": sid}, 60, 3).get("sandbox") or {}
        except RpcError as e:
            if e.code == "not_found":
                raise ProviderError(f"box {sid} is gone", "gone") from None
            raise
        if sb.get("status") in TERMINAL:
            raise ProviderError(f"box {sid} is gone ({_status(sb)})", "gone")
        if ours and name_labels(sb.get("name", "")) is None:
            raise ProviderError(f"box {sid} does not carry an allbox name: not touched", "bad_request")
        return sb

    def list_live(self) -> list[dict]:
        out, token = [], ""
        for _ in range(1000):
            msg: dict = {"pageSize": 100, "filter": {"states": LIVE}}
            if token:
                msg["pageToken"] = token
            page = self.unary("ListSandboxes", msg, 60, 3)
            out += [s for s in page.get("sandboxes") or [] if s.get("sandboxId") and s.get("status") not in TERMINAL]
            nxt = page.get("nextPageToken") or ""
            if not nxt or nxt == token:
                return out
            token = nxt
        raise ProviderError("depot list: too many pages", "other")

    def kill(self, sid: str, wait_s: float = 30) -> None:
        try:
            self.unary("KillSandbox", {"sandbox": {"id": sid}}, 60, 3)
        except RpcError as e:
            if e.code not in ("not_found", "failed_precondition"):  # already ended or never was
                raise
        end = self.clock() + wait_s
        while self.clock() < end:
            try:
                self.get_box(sid, ours=False)
            except ProviderError as e:
                if e.kind == "gone":
                    return
                raise
            self.sleep(1)

    def run(self, sid: str, cmd: str, timeout_s: float, on_output: OutputFn | None = None) -> tuple[int, str, str]:
        """One RunCommand stream: (exit, stdout, stderr). Past timeout_s the box's `timeout` gives 124."""
        return self._command(
            sid, ["/bin/bash", "-lc", (" " + cmd) if cmd.startswith("-") else cmd], timeout_s, on_output
        )

    def run_argv(self, sid: str, argv: list[str], timeout_s: float) -> tuple[int, str, str]:
        """RunCommand of a plain argv (no shell, no login files): what lockdown runs, so runner's home runs nothing."""
        return self._command(sid, argv, timeout_s, None)

    def _command(self, sid: str, argv: list[str], timeout_s: float, on_output: OutputFn | None) -> tuple[int, str, str]:
        secs = max(1, int(math.ceil(timeout_s))) if timeout_s else MAX_MIN * 60
        msg = {"sandbox": {"id": sid}, "cmd": "/usr/bin/timeout", "args": ["-k", "10", str(secs), *argv]}
        col = io.Collector(on_output)
        code = None
        for ev in self.stream("RunCommand", [msg], secs + 120):
            if "stdout" in ev:
                col.add("stdout", base64.b64decode((ev["stdout"] or {}).get("data") or ""))
            elif "stderr" in ev:
                col.add("stderr", base64.b64decode((ev["stderr"] or {}).get("data") or ""))
            elif "error" in ev:
                col.add("stderr", f"\n[depot stream: {(ev['error'] or {}).get('reason')}]\n")
            elif "evicted" in ev:
                col.add("stderr", f"\n[depot dropped output: {json.dumps(ev['evicted'])}]\n")
            elif "finished" in ev:
                code = int((ev["finished"] or {}).get("exitCode") or 0)
                break
        if code is None:
            raise RpcError("RunCommand", "network", "stream ended with no exit code")
        err = col.text("stderr")
        if code == 124 and timeout_s:
            err += f"\n[timed out after {timeout_s}s]"
        return code, col.text("stdout"), err

    def write_file(self, sid: str, path: str, data: bytes) -> None:
        """Upload data to path. Past PART bytes it goes as PART-sized WriteFile calls (each retried on its own) that
        the box joins: Depot drops one long stream (a repo of a few hundred MB never finished in one call)."""
        part = int(self.config.get("upload_part_mib") or PART_MIB) << 20
        if len(data) <= part:
            self._write_one(sid, path, data)
            return
        q = shlex.quote(path)
        try:
            jobs = [(data[i : i + part], f"{path}.allbox-part{n:06d}") for n, i in enumerate(range(0, len(data), part))]

            def send(job):
                piece, dest = job
                io.retry(lambda: self._write_one(sid, dest, piece), waits=(2, 6, 15), sleep=self.sleep)

            width = max(1, int(self.config.get("upload_streams") or UPLOAD_STREAMS))
            with ThreadPoolExecutor(max_workers=min(width, len(jobs))) as pool:
                for f in [pool.submit(send, j) for j in jobs]:
                    f.result()  # the first failure raises; the rest still finish before the pool closes
            join = f"cat -- {q}.allbox-part* > {q} && rm -f -- {q}.allbox-part* && stat -c %s -- {q}"
            code, out, err = self.run(sid, join, 600)
        except BaseException:
            self._rm_parts(sid, q)
            raise
        if code or out.strip() != str(len(data)):
            self._rm_parts(sid, q)
            raise ProviderError(
                f"depot upload {path}: joined {out.strip() or '?'} of {len(data)} bytes: {err[-200:]}", "transfer"
            )

    def _rm_parts(self, sid: str, quoted: str) -> None:
        try:
            self.run(sid, f"rm -f -- {quoted}.allbox-part*", 60)
        except Exception:  # noqa: BLE001 - cleanup only
            pass

    def _write_one(self, sid: str, path: str, data: bytes) -> None:
        msgs = [{"init": {"sandbox": {"id": sid}, "path": path, "createDirectories": True}}]
        msgs += [{"data": base64.b64encode(data[i : i + CHUNK]).decode()} for i in range(0, len(data), CHUNK)]
        written = None
        for m in self.stream("WriteFile", msgs, 600):
            written = int(m.get("bytesWritten") or 0)
        if written != len(data):
            raise ProviderError(f"depot upload {path}: wrote {written} of {len(data)} bytes", "transfer")

    def read_file(self, sid: str, path: str) -> bytes:
        msgs = [{"sandbox": {"id": sid}, "path": path}]
        return b"".join(base64.b64decode(m.get("data") or "") for m in self.stream("ReadFile", msgs, 600))

    def find_named(self, name: str) -> dict | None:
        for s in self.list_live():
            if s.get("name") == name:
                return s
        return None

    # ------------------------------------------------------------ ops

    def op_create(self, req: dict) -> dict:
        mode = req.get("network") or "open"
        need_mode(self.capabilities(), mode)
        harg = _lockdown.hosts_arg(_lockdown.package_hosts(self.config, req)) if mode == "package" else "-"
        locked = _lockdown.enabled(self.config)
        labels = io.labels_of(req)
        name = box_name(str(req.get("name") or ""), labels, self.config)
        from ..guard import MARK_LABEL, OWNER_LABEL, REF_LABEL

        user = {k: v for k, v in labels.items() if k not in (MARK_LABEL, OWNER_LABEL, REF_LABEL)}
        mem = max(1, math.ceil(float(req.get("mem_gib") or 1)))
        cpu = max(MIN_CPU, math.ceil(float(req.get("cpu") or 1)), math.ceil(mem / GIB_PER_CPU))
        if cpu > MAX_CPU:
            raise ProviderError(f"{cpu} vCPU (memory needs 1 vCPU per 4 GiB) is over depot's {MAX_CPU}", "size")
        arch = str(req.get("arch") or self.config.get("arch") or "x64")
        if arch not in ARCH:
            raise ProviderError(f"depot arch {arch!r}: want x64 or arm64", "unsupported")
        body: dict = {
            "name": name,
            "env": {LABELS_ENV: json.dumps(user, sort_keys=True)},
            "timeoutMinutes": min(MAX_MIN, max(1, math.ceil(int(req.get("life_s") or 3600) / 60))),
            "disableTailnet": not self.config.get("tailnet", False),
            "resources": {"vcpus": cpu, "memoryMb": mem * 1024},
        }
        if req.get("disk_gib"):
            body["resources"]["diskGb"] = math.ceil(float(req["disk_gib"]))
        if not self.config.get("depot_cache"):
            body["disableDepotCache"] = True
        if req.get("from"):
            body["snapshot"] = {"id": str(req["from"])}  # runtime and arch default to the snapshot's
            if req.get("arch"):
                body["architecture"] = ARCH[arch]
        else:
            body["architecture"] = ARCH[arch]
            image = req.get("image") or io.prebuilt_ref(self.config, req) or self.config.get("image")
            if image:  # options.prebuilt maps a create's `prebuilt` name to a Depot image
                body["runtime"] = {"imageRef": image}
        sb = self._create(body, name)
        sid = sb["sandboxId"]
        try:
            end = self.clock() + float(self.config.get("ready_wait_s") or 180)
            while sb.get("status") != RUNNING:
                if sb.get("status") in TERMINAL:
                    raise ProviderError(
                        f"box {sid} ended before it ran ({_status(sb)}): {sb.get('errorMessage', '')}", "outage"
                    )
                if self.clock() > end:
                    raise ProviderError(f"box {sid} not running in time ({_status(sb)})", "outage")
                self.sleep(1)
                sb = self.unary("GetSandbox", {"id": sid}, 60, 3).get("sandbox") or sb
            if locked:  # first thing in the box, before any shell runs; setup makes /work
                self._lock(sid, mode, harg)
            else:
                code, _, err = self.run(sid, io.MKWORK, 60)
                if code:
                    raise ProviderError("mkdir /work failed: " + err[-300:], "other")
        except BaseException as e:  # never leave a half made box billing
            _safe.cleanup_or_raise(e, sid, lambda: self.kill(sid, 0))
            raise
        res = sb.get("resources") or {}
        mb = int(res.get("memoryMb") or mem * 1024)
        return {
            "id": sid,
            "cpu": int(res.get("vcpus") or cpu),
            "mem_gib": mb // 1024 if mb % 1024 == 0 else mb / 1024,
            "disk_gib": int(res.get("diskGb") or body["resources"].get("diskGb") or 0),
        }

    def _create(self, body: dict, name: str) -> dict:
        """CreateSandbox; a lost answer is looked up by the box's unique name (for up to options.create_find_s,
        default 60 s, as ListSandboxes lags) before CreateSandbox is sent again, and a twin made by a resend
        anyway is killed."""
        find_s = float(self.config.get("create_find_s") or 60)
        for i in range(3):
            try:
                sb = self.unary("CreateSandbox", body, 300).get("sandbox") or {}
                if not sb.get("sandboxId"):
                    raise RpcError("CreateSandbox", "internal", "answer has no sandboxId")
                if i:
                    self._kill_twins(name, sb["sandboxId"])
                return sb
            except RpcError as e:
                if e.code not in RETRY:
                    raise
                found = self._wait_named(name, find_s)
                if found:
                    return found
                if i == 2:
                    raise RpcError(
                        "CreateSandbox", e.code, f"{e}; no box named {name} turned up in {int(find_s)} s"
                    ) from None
                self.sleep(2 << i)
        raise ProviderError("depot create: no box", "other")  # pragma: no cover

    def _wait_named(self, name: str, wait_s: float) -> dict | None:
        end = self.clock() + wait_s
        while True:
            try:
                found = self.find_named(name)
            except ProviderError:
                found = None
            if found or self.clock() >= end:
                return found
            self.sleep(5)

    def _kill_twins(self, name: str, keep: str) -> None:
        """A resent CreateSandbox may have made a second box of this name: end every other one."""
        try:
            twins = [s["sandboxId"] for s in self.list_live() if s.get("name") == name and s["sandboxId"] != keep]
        except ProviderError:
            return
        for t in twins:
            try:
                self.kill(t, 0)
            except ProviderError:
                pass  # it ends at its timeoutMinutes anyway

    def op_exec(self, req: dict, on_output: OutputFn | None = None) -> dict:
        sid = str(req["id"])
        self.get_box(sid)
        env = _safe.check_env(req.get("env"))
        env_dir = None
        if env:  # values go through a 0700 file, never the RunCommand args (see _safe)
            code, out, err = self.run(sid, _safe.MKENVDIR, 60)
            if code:
                raise ProviderError("could not make the env dir: " + err[-300:], "other")
            env_dir = _safe.env_dir_of(out)
            try:
                self.write_file(sid, env_dir + "/env", _safe.env_file(env))
            except BaseException:
                self._rm(sid, env_dir)
                raise
        cmd = _safe.sourced(str(req["cmd"]), req.get("cwd"), env_dir)
        try:
            code, out, err = self.run(sid, cmd, req.get("timeout_s") or 0, on_output)
        except BaseException:
            if env_dir:  # the command may never have run (and removed it)
                self._rm(sid, env_dir)
            raise
        return {"exit": code, "stdout": out[-CAP:], "stderr": err[-CAP:]}

    def op_put(self, req: dict) -> dict:
        sid = str(req["id"])
        self.get_box(sid)
        data, is_dir = io.pack_req(req, self.config)
        tgz = io.tmp_name()
        name = str(req["local"]).rstrip("/").rsplit("/", 1)[-1]
        try:
            io.retry(lambda: self.write_file(sid, tgz, data), sleep=self.sleep)
            code, _, err = self.run(sid, io.unpack_remote_cmd(tgz, str(req["remote"]), is_dir, name), 600)
        except BaseException:
            self._rm(sid, tgz)
            raise
        if code:
            self._rm(sid, tgz)
            raise ProviderError(f"unpack into {req['remote']} failed: {err[-300:]}", "transfer")
        return {}

    def op_get(self, req: dict) -> dict:
        sid = str(req["id"])
        self.get_box(sid)
        remote = str(req["remote"])
        if req.get("file"):  # one file through Depot's file API (runs as runner)
            try:
                data = self.read_file(sid, remote)
            except RpcError as e:
                if e.code == "not_found":
                    raise ProviderError(f"no such path in the box: {remote}", "bad_request") from None
                raise
            io.write_file(data, str(req["local"]))
            return {}
        tgz = io.tmp_name()
        code, out, err = self.run(sid, _safe.pack_cmd(io.pack_remote_cmd, remote, tgz), 600)
        if code == 3:
            raise ProviderError(f"no such path in the box: {remote}", "bad_request")
        if code:
            self._rm(sid, tgz)
            raise ProviderError(f"tar of {remote} failed: {err[-300:]}", "transfer")
        try:
            data = self.read_file(sid, tgz)
        finally:
            self._rm(sid, tgz)
        name = remote.rstrip("/").rsplit("/", 1)[-1]
        io.unpack_local(data, str(req["local"]), out.strip().endswith("DIR"), name)
        return {}

    def _rm(self, sid: str, path: str) -> None:
        try:
            self.run(sid, f"rm -rf {shlex.quote(path)}", 60)
        except Exception:  # noqa: BLE001 - cleanup only
            pass

    def op_destroy(self, req: dict) -> dict:
        sid = str(req["id"])
        try:
            self.get_box(sid)
        except ProviderError as e:
            if e.kind == "gone":
                _lockdown.forget(self.name, sid)
                return {}
            raise
        self.kill(sid)
        _lockdown.forget(self.name, sid)
        return {}

    # ------------------------------------------------------------ lockdown (options.lockdown)

    def _lock(self, sid: str, mode: str, harg: str) -> None:
        """Lock a fresh box (before any caller code runs): root setup through runner's sudo, which it removes,
        checked by the helper's signed ack, then the probe as runner. All of it is plain argv (no shell, no login
        files). Any failure raises, and create kills the box."""
        key = _lockdown.new_key()
        _lockdown.save(self.name, sid, key, 0)
        bundle = "/tmp/.allbox-lockdown-" + os.urandom(8).hex()
        for fname, data in _lockdown.setup_files(sid, key).items():
            self.write_file(sid, f"{bundle}/{fname}", data)
        code, out, err = self.run_argv(sid, _lockdown.setup_argv(bundle, mode, harg), 600)
        if code:
            raise ProviderError(f"lockdown setup failed (exit {code}): " + err[-400:], "other")
        _lockdown.check_ack(key, sid, mode, 0, out)
        self._probe(sid, mode)

    def _probe(self, sid: str, mode: str) -> None:
        code, out, err = self.run_argv(sid, _lockdown.probe_argv(mode), 120)
        if code:
            raise ProviderError(f"lockdown probe failed (exit {code}): " + err[-300:], "other")
        _lockdown.check_probe(mode, out)

    def op_network(self, req: dict) -> dict:
        """Set a locked box's mode through its signed helper, then probe it as runner: {} only once it holds."""
        if not _lockdown.enabled(self.config):
            raise ProviderError("depot: network op needs options.lockdown", "unsupported")
        mode = req.get("network") or "open"
        need_mode(self.capabilities(), mode)
        sid = str(req["id"])
        self.get_box(sid)
        st = _lockdown.load(self.name, sid)
        if not st:
            raise ProviderError(f"box {sid} has no lockdown key here (not made locked by this host)", "unsupported")
        harg = _lockdown.hosts_arg(_lockdown.package_hosts(self.config, req)) if mode == "package" else "-"
        ctr = int(st.get("ctr") or 0) + 1
        _lockdown.save(self.name, sid, st["key"], ctr)  # spent before use: a lost answer never reuses a counter
        code, out, err = self.run_argv(sid, _lockdown.set_argv(sid, st["key"], mode, ctr, harg), 120)
        if code:
            raise ProviderError(f"box {sid} did not take network {mode!r}: " + err[-300:], "other")
        _lockdown.check_ack(st["key"], sid, mode, ctr, out)
        self._probe(sid, mode)
        return {}

    def op_list(self, req: dict) -> dict:
        want = io.labels_of(req)
        boxes = []
        for s in self.list_live():
            labels = name_labels(s.get("name", ""))
            if labels is not None:
                try:
                    user = json.loads((s.get("env") or {}).get(LABELS_ENV) or "{}")
                except ValueError:
                    user = {}
                labels = {**{str(k): str(v) for k, v in user.items()}, **labels}
            if want and (labels is None or not io.matches(labels, want)):
                continue
            if labels is not None:  # ours or another allbox's: ListSandboxes lags a kill, GetSandbox is the truth
                try:
                    self.get_box(s["sandboxId"], ours=False)
                except ProviderError as e:
                    if e.kind == "gone":
                        continue
                    raise
            boxes.append(
                {"id": s["sandboxId"], "labels": labels or {}, "created": s.get("createdAt", ""), "state": _status(s)}
            )
        return {"boxes": boxes}

    def op_extend(self, req: dict) -> dict:
        life = int(req.get("life_s") or 0)
        if life <= 0:
            raise ProviderError("depot boxes end after at most 24 h: extend needs a life_s", "unsupported")
        sid = str(req["id"])
        self.get_box(sid)
        self.unary("SetSandboxTimeout", {"sandbox": {"id": sid}, "timeoutMinutes": math.ceil(life / 60)}, 60, 3)
        return {}

    def op_snapshot(self, req: dict) -> dict:
        sid = str(req["id"])
        self.get_box(sid)
        s = self.unary("SnapshotSandbox", {"sandbox": {"id": sid}}, 900).get("snapshot") or {}
        if not s.get("snapshotId"):
            raise ProviderError("depot snapshot answered no id", "other")
        return {"snapshot": s["snapshotId"]}


def _status(sb: dict) -> str:
    return str(sb.get("status") or "").removeprefix("SANDBOX_STATUS_").lower()


def _frame(msg: dict) -> bytes:
    b = json.dumps(msg).encode()
    return struct.pack(">BI", 0, len(b)) + b


def _read(r, n: int, method: str) -> bytes:
    buf = b""
    while len(buf) < n:
        c = r.read(n - len(buf))
        if not c:
            raise RpcError(method, "network", "stream ended mid-frame")
        buf += c
    return buf
