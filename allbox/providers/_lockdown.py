"""In-box network lockdown for providers whose API has no egress control (Depot): the box enforces it itself.

Opt-in (options.lockdown = true). Every box is locked at create, before any caller code runs in it:

- runner loses root: its sudoers grants and its sudo/admin/wheel/docker/lxd groups go, dockerd and containerd stop
  and are masked. The one thing left in sudo is /usr/local/sbin/allbox-net, which changes the mode only on a request
  signed with the box's own key (HMAC-SHA256 over box id, mode, a counter that must grow, and the host list). The
  key is root-only in the box (/etc/allbox/net.key) and 0600 in the host's state dir; a signature seen in a process
  list cannot be replayed (the counter) and is useless on another box (the box id and its own key).
- nftables (table inet allbox) holds the mode. Output policy drop for none and package; root (system services such
  as the provider's agent) keeps its egress, uid != root never reaches the local DNS stub, and nothing is forwarded.
  none: loopback only. package: only the local proxy's user may reach out (tcp 80/443, DNS), and the proxy
  (127.0.0.1:3128, CONNECT to :443 of the allowed names only) is put in the login shell's env. open: accept.
- Every lockdown command runs as a plain argv (no shell, no login files, env cleared, absolute paths), so nothing
  in runner's home (a snapshot brings it back) runs first or shims sudo/python3. The helper answers each init/set
  with an ack signed with the box key (box id, mode, counter, sha256 of the live nft table, the checks it made as
  root: table state, the proxy user owning :3128, runner's groups, no Docker daemon); the host checks it with its
  own copy of the key, so a shim that skips the change cannot answer for it.
- The host then runs a probe AS runner and accepts the box only when it holds: sudo refused, no privileged group,
  no writable Docker socket, a direct connection out refused (none, package), DNS refused (none, package), an
  allowed name reachable through the proxy and any other name refused (package).

What this does not cover: a kernel or hypervisor escape from runner to root. It is the box's own firewall, not the
provider's, so declare it only with this probe, never as best effort.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

from .. import config as cfg
from ..contract import Capabilities, ProviderError, package_hosts  # noqa: F401 - package_hosts re-exported for providers

HELPER = "/usr/local/sbin/allbox-net"
PROBE_TAG = "ALLBOX_PROBE "
ACK_TAG = "ALLBOX_ACK "
# Lockdown commands run as `env -i PATH=SAFE_PATH argv...`: no shell, no login files, nothing from runner's env.
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
PROXY_PORT = 3128
# A name in the default package list the probe reaches through the proxy, and one it must not reach.
PROBE_ALLOWED = "pypi.org"
PROBE_DENIED = "example.com"


def enabled(options: dict) -> bool:
    return bool((options or {}).get("lockdown"))


def caps(base: Capabilities) -> Capabilities:
    """The provider's caps when lockdown is on: the three modes, set_network, the network op, no Docker."""
    d = base.to_json()
    d["network"] = ["none", "package", "open"]
    d["set_network"] = True
    d["docker"] = False
    if "network" not in d["ops"]:
        d["ops"] = [*d["ops"], "network"]
    d["notes"] = (d.get("notes") or "") + (
        " lockdown: network none/package/open enforced in the box (nftables + a CONNECT allow-list proxy), runner "
        "has no root (sudo only for the signed mode helper), Docker off."
    )
    return Capabilities.from_json(d)


# ------------------------------------------------------------------ host side


def _store(provider: str, sid: str) -> Path:
    d = cfg.state_dir() / "providers" / provider / "lockdown"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d / (hashlib.sha256(sid.encode()).hexdigest()[:32] + ".json")


def save(provider: str, sid: str, key: str, ctr: int) -> None:
    p = _store(provider, sid)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"id": sid, "key": key, "ctr": ctr}, f)
    os.replace(tmp, p)


def load(provider: str, sid: str) -> dict | None:
    p = _store(provider, sid)
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def forget(provider: str, sid: str) -> None:
    try:
        _store(provider, sid).unlink()
    except OSError:
        pass


def hosts_arg(hosts: list[str]) -> str:
    norm = {str(h).strip().lower().rstrip(".") for h in hosts}
    return base64.urlsafe_b64encode(json.dumps(sorted(h for h in norm if h)).encode()).decode() or "-"


def sign(key: str, sid: str, mode: str, ctr: int, harg: str) -> str:
    msg = f"{sid}|{mode}|{ctr}|{harg}".encode()
    return hmac.new(bytes.fromhex(key), msg, hashlib.sha256).hexdigest()


def new_key() -> str:
    return secrets.token_hex(32)


def setup_files(sid: str, key: str) -> dict[str, bytes]:
    """The bundle written to the box before the root setup runs (key, helper, proxy, setup script)."""
    return {
        "key": key.encode(),
        "id": sid.encode(),
        "allbox-net": HELPER_PY.encode(),
        "proxy.py": PROXY_PY.encode(),
        "setup.sh": SETUP_SH.encode(),
    }


def _argv(*a: str) -> list[str]:
    return ["/usr/bin/env", "-i", "PATH=" + SAFE_PATH, *a]


def setup_argv(bundle: str, mode: str, harg: str) -> list[str]:
    return _argv("/usr/bin/sudo", "-n", "/bin/bash", "--noprofile", "--norc", bundle + "/setup.sh", bundle, mode, harg)


def set_argv(sid: str, key: str, mode: str, ctr: int, harg: str) -> list[str]:
    sig = sign(key, sid, mode, ctr, harg)
    return _argv("/usr/bin/sudo", "-n", HELPER, "set", mode, str(ctr), harg, sig)


def probe_argv(mode: str) -> list[str]:
    return _argv("/usr/bin/python3", "-I", "-c", PROBE_PY, mode, str(PROXY_PORT), PROBE_ALLOWED, PROBE_DENIED)


def ack_body(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


def check_ack(key: str, sid: str, mode: str, ctr: int, out: str) -> dict:
    """Raise unless the helper's signed ack is for this box, mode and counter and every root-side check held."""
    line = next((ln for ln in reversed(out.splitlines()) if ln.startswith(ACK_TAG)), "")
    if not line:
        raise ProviderError(f"lockdown helper gave no signed ack for network {mode!r}", "other")
    try:
        got = json.loads(line[len(ACK_TAG) :])
        sig = got.pop("sig")
    except (ValueError, KeyError, AttributeError):
        raise ProviderError("lockdown ack is not a signed JSON object", "other") from None
    want = hmac.new(bytes.fromhex(key), ack_body(got), hashlib.sha256).hexdigest()
    if not isinstance(sig, str) or not hmac.compare_digest(want, sig):
        raise ProviderError("lockdown ack signature is wrong: the box's helper did not answer", "other")
    if (got.get("box"), got.get("mode"), got.get("ctr")) != (sid, mode, ctr):
        raise ProviderError(
            f"lockdown ack is for {got.get('box')}/{got.get('mode')}/{got.get('ctr')}, not {sid}/{mode}/{ctr}", "other"
        )
    checks = got.get("checks")
    if not isinstance(checks, dict) or set(checks) != ACK_CHECKS[mode]:
        raise ProviderError(f"lockdown ack for network {mode!r} has the wrong checks", "other")
    bad = sorted(k for k, ok in checks.items() if ok is not True)
    if bad:
        raise ProviderError(f"lockdown for network {mode!r} did not hold in the box: {', '.join(bad)}", "other")
    return got


_BASE_ACK = {"runner_no_priv_group", "docker_daemon_off", "sudoers_only_helper"}
ACK_CHECKS = {
    "none": _BASE_ACK | {"table_drops"},
    "package": _BASE_ACK | {"table_drops", "proxy_owns_port"},
    "open": _BASE_ACK | {"table_absent"},
}

_BASE_PROBE = {"not_root", "sudo_refused", "no_priv_group", "no_docker_socket", "docker_daemon_off"}
PROBE_CHECKS = {
    "none": _BASE_PROBE | {"direct_ip_refused", "dns_refused"},
    "package": _BASE_PROBE | {"direct_ip_refused", "dns_refused", "proxy_allows_listed", "proxy_refuses_other"},
    "open": _BASE_PROBE | {"open_reaches_out"},
}


def check_probe(mode: str, out: str) -> None:
    """Raise unless the probe line says every check for this mode held."""
    line = next((ln for ln in out.splitlines() if ln.startswith(PROBE_TAG)), "")
    if not line:
        raise ProviderError(f"lockdown probe for network {mode!r} gave no result", "other")
    try:
        got = json.loads(line[len(PROBE_TAG) :])
    except ValueError:
        raise ProviderError("lockdown probe answer is not JSON", "other") from None
    info = {k: v for k, v in got.items() if k.startswith("_")}
    got = {k: v for k, v in got.items() if not k.startswith("_")}
    want = PROBE_CHECKS.get(mode, set())
    bad = sorted(k for k, ok in got.items() if ok is not True) + sorted(f"missing {k}" for k in want - set(got))
    bad += sorted(f"unexpected {k}" for k in set(got) - want)
    if bad or not got:
        more = f" ({json.dumps(info, sort_keys=True)})" if info and bad else ""
        raise ProviderError(
            f"lockdown for network {mode!r} did not hold: {', '.join(bad) or 'no checks'}{more}", "other"
        )


# ------------------------------------------------------------------ in the box

# Root setup, run once at create through the box user's sudo (which it then removes). $1 bundle dir, $2 mode,
# $3 host list arg. Fails closed: any error stops it before the box is handed out (the host kills the box).
SETUP_SH = r"""#!/bin/bash
set -euo pipefail
B=$1; MODE=$2; HARG=$3
[ "$(id -u)" = 0 ] || { echo "setup: not root" >&2; exit 2; }
[ -e /etc/allbox/locked ] && { echo "setup: already locked" >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive
need=""
command -v nft >/dev/null 2>&1 || need="$need nftables"
command -v python3 >/dev/null 2>&1 || need="$need python3"
command -v setpriv >/dev/null 2>&1 || need="$need util-linux"
if [ -n "$need" ]; then apt-get update -qq && apt-get install -y -qq --no-install-recommends $need; fi
install -d -m 0700 -o root -g root /etc/allbox
install -m 0600 -o root -g root "$B/key" /etc/allbox/net.key
install -m 0600 -o root -g root "$B/id" /etc/allbox/box.id
echo 0 > /etc/allbox/net.ctr; chmod 0600 /etc/allbox/net.ctr
install -d -m 0755 /usr/local/lib/allbox
install -m 0755 -o root -g root "$B/allbox-net" /usr/local/sbin/allbox-net
install -m 0644 -o root -g root "$B/proxy.py" /usr/local/lib/allbox/proxy.py
id allbox-proxy >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin allbox-proxy
# Docker is root by another name: stop it for good.
for u in docker.socket docker.service containerd.service; do
  systemctl stop "$u" >/dev/null 2>&1 || true; systemctl mask "$u" >/dev/null 2>&1 || true
done
# Depot has no systemd: its init starts dockerd as root. Kill it (and containerd) and wait until both are gone.
[ -s /var/run/docker.pid ] && kill "$(cat /var/run/docker.pid)" 2>/dev/null || true
pkill -x dockerd 2>/dev/null || true; pkill -x containerd 2>/dev/null || true
for _ in $(seq 1 20); do pgrep -x 'dockerd|containerd' >/dev/null || break; sleep 0.5; done
pkill -KILL -x dockerd 2>/dev/null || true; pkill -KILL -x containerd 2>/dev/null || true
sleep 0.5; pgrep -x 'dockerd|containerd' >/dev/null && { echo "setup: dockerd still running" >&2; exit 3; }
rm -f /var/run/docker.sock /run/docker.sock /var/run/docker.pid
# runner (and any other non-root login) keeps no root path: groups, then every sudoers grant but the helper.
U=${SUDO_USER:-runner}
printf '%s' "$U" > /etc/allbox/user; chmod 0600 /etc/allbox/user
for g in sudo admin wheel docker lxd; do gpasswd -d "$U" "$g" >/dev/null 2>&1 || true; done
# Depot makes docker runner's primary group (gpasswd cannot drop that): give runner its own group as primary
case "$(id -gn "$U")" in sudo|admin|wheel|docker|lxd|root)
  getent group "$U" >/dev/null || groupadd "$U"; usermod -g "$U" "$U" ;;
esac
for f in /etc/sudoers.d/*; do
  [ -f "$f" ] || continue
  case "$(basename "$f")" in README|zz-allbox) continue ;; esac
  mv "$f" "/etc/allbox/sudoers.$(basename "$f").off"
done
sed -i -E 's/^(%(sudo|admin|wheel)[[:space:]].*)$/# allbox: \1/; s/^('"$U"'[[:space:]].*)$/# allbox: \1/' /etc/sudoers
printf '%s ALL=(root) NOPASSWD: /usr/local/sbin/allbox-net\n' "$U" > /etc/sudoers.d/zz-allbox
chmod 0440 /etc/sudoers.d/zz-allbox
visudo -c >/dev/null
# /work for the caller, made here: runner has no sudo once this script ends
install -d -m 0755 -o "$U" -g "$(id -gn "$U")" /work 2>/dev/null || chown "$U:$(id -gn "$U")" /work
# the mode (the helper prints its signed ack), then the lock marker
/usr/bin/python3 -I /usr/local/sbin/allbox-net init "$MODE" "$HARG"
touch /etc/allbox/locked
# processes runner already had (started with the old groups) end, so none keeps docker or sudo rights
pkill -KILL -u "$U" -f 'docker|containerd' >/dev/null 2>&1 || true
rm -rf "$B"
echo "allbox lockdown: $MODE"
"""

# The mode helper: root-only key, signed and counted requests, nftables + proxy for the mode.
HELPER_PY = r'''#!/usr/bin/python3 -I
"""allbox-net: set this box's network mode. init (root, once at setup) or set MODE CTR HOSTS SIG (signed)."""
import base64, grp, hashlib, hmac, json, os, pwd, signal, subprocess, sys, time

D = "/etc/allbox"
PORT = 3128
PIDF = "/run/allbox-proxy.pid"
ENVF = "/etc/profile.d/allbox-proxy.sh"


def die(msg, code=2):
    sys.stderr.write("allbox-net: " + msg + "\n")
    sys.exit(code)


def read(p):
    with open(p) as f:
        return f.read().strip()


def hosts_of(harg):
    if harg in ("", "-"):
        return []
    try:
        hosts = json.loads(base64.urlsafe_b64decode(harg.encode()))
    except Exception:
        die("bad host list")
    for h in hosts:
        if not isinstance(h, str) or not h or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-*" for c in h):
            die("bad host %r" % (h,))
    return hosts


def uid(name):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


def ruleset(mode):
    if mode == "open":
        return "table inet allbox\ndelete table inet allbox\n"
    proxy = uid("allbox-proxy")
    keep = "0" if mode == "none" else "0, %d" % proxy
    lines = [
        "table inet allbox",
        "delete table inet allbox",
        "table inet allbox {",
        " chain out {",
        "  type filter hook output priority 0; policy drop;",
        "  oif \"lo\" udp dport 53 meta skuid != { %s } drop" % keep,
        "  oif \"lo\" tcp dport 53 meta skuid != { %s } drop" % keep,
        "  oif \"lo\" accept",
        "  meta skuid 0 accept",
    ]
    if mode == "package":
        lines.append("  meta skuid %d tcp dport { 80, 443 } accept" % proxy)
        lines.append("  meta skuid %d udp dport 53 accept" % proxy)  # its own lookups: resolved gets no egress
    lines += [" }", " chain forward_in {", "  type filter hook forward priority 0; policy drop;", " }", "}"]
    return "\n".join(lines) + "\n"


def stop_proxy():
    try:
        pid = int(read(PIDF))
        os.kill(pid, signal.SIGTERM)
    except (OSError, ValueError):
        pass
    for p in (PIDF, ENVF):
        try:
            os.unlink(p)
        except OSError:
            pass


def start_proxy(hosts):
    with open(D + "/hosts.json", "w") as f:
        json.dump(hosts, f)
    os.chmod(D + "/hosts.json", 0o600)
    with open("/run/allbox-hosts.json", "w") as f:
        json.dump(hosts, f)
    os.chmod("/run/allbox-hosts.json", 0o644)
    p = subprocess.Popen(
        ["setpriv", "--reuid=allbox-proxy", "--regid=allbox-proxy", "--clear-groups", "--no-new-privs",
         "/usr/bin/python3", "-I", "/usr/local/lib/allbox/proxy.py", str(PORT), "/run/allbox-hosts.json"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    with open(PIDF, "w") as f:
        f.write(str(p.pid))
    url = "http://127.0.0.1:%d" % PORT
    with open(ENVF, "w") as f:
        for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            f.write("export %s=%s\n" % (k, url))
        f.write("export no_proxy=localhost,127.0.0.1 NO_PROXY=localhost,127.0.0.1\n")
    os.chmod(ENVF, 0o644)
    want = uid("allbox-proxy")
    for _ in range(20):  # until the proxy (and only it) listens on the port
        if listeners() == {want}:
            return
        time.sleep(0.25)


def listeners():
    """uids of every socket listening on PORT (any address, v4 or v6)."""
    out = set()
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = open(f).read().splitlines()[1:]
        except OSError:
            continue
        for ln in rows:
            p = ln.split()
            if len(p) > 7 and p[3] == "0A" and p[1].rsplit(":", 1)[-1].upper() == "%04X" % PORT:
                out.add(int(p[7]))
    return out


def nft_table():
    r = subprocess.run(["nft", "list", "table", "inet", "allbox"], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def checks(mode):
    user = read(D + "/user")
    pw = pwd.getpwnam(user)
    groups = {g.gr_name for g in grp.getgrall() if user in g.gr_mem}
    try:
        groups.add(grp.getgrgid(pw.pw_gid).gr_name)
    except KeyError:
        pass
    want_sudo = "%s ALL=(root) NOPASSWD: /usr/local/sbin/allbox-net" % user
    extra = sorted(set(os.listdir("/etc/sudoers.d")) - {"README", "zz-allbox"})
    live = [ln.split()[0] for ln in open("/etc/sudoers").read().splitlines() if ln.strip() and not ln.lstrip().startswith(("#", "Defaults", "@"))]
    c = {
        "runner_no_priv_group": not groups & {"sudo", "admin", "wheel", "docker", "lxd", "root"},
        "docker_daemon_off": subprocess.run(["pgrep", "-x", "dockerd|containerd"], capture_output=True).returncode != 0,
        "sudoers_only_helper": not extra and read("/etc/sudoers.d/zz-allbox") == want_sudo
        and not any(n in (user, "%sudo", "%admin", "%wheel", "ALL") for n in live),
    }
    table = nft_table()
    if mode == "open":
        c["table_absent"] = table == ""
    else:
        c["table_drops"] = "policy drop" in table and "hook output" in table and "hook forward" in table
    if mode == "package":
        c["proxy_owns_port"] = listeners() == {uid("allbox-proxy")}
    return c, table


def ack(mode, ctr):
    c, table = checks(mode)
    body = {"box": read(D + "/box.id"), "mode": mode, "ctr": ctr, "checks": c,
            "nft": hashlib.sha256(table.encode()).hexdigest() if table else ""}
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    body["sig"] = hmac.new(bytes.fromhex(read(D + "/net.key")), msg, hashlib.sha256).hexdigest()
    print("ALLBOX_ACK " + json.dumps(body, sort_keys=True))
    sys.stdout.flush()
    if not all(v is True for v in c.values()):
        die("mode %s did not hold: %s" % (mode, ", ".join(k for k, v in sorted(c.items()) if v is not True)), 4)


def apply(mode, hosts):
    stop_proxy()
    r = subprocess.run(["nft", "-f", "-"], input=ruleset(mode), text=True, capture_output=True)
    if r.returncode:
        die("nft: " + r.stderr.strip()[-300:])
    try:  # drop flows opened under the old mode (conntrack is not always installed)
        subprocess.run(["conntrack", "-F"], capture_output=True)
    except OSError:
        pass
    if mode == "package":
        start_proxy(hosts)
    with open(D + "/mode", "w") as f:
        f.write(mode)


def main(a):
    if os.geteuid() != 0:
        die("not root")
    if len(a) == 3 and a[0] == "init":
        if os.path.exists(D + "/locked"):
            die("already locked")
        mode, harg, n = a[1], a[2], 0
    elif len(a) == 5 and a[0] == "set":
        mode, ctr, harg, sig = a[1], a[2], a[3], a[4]
        key = bytes.fromhex(read(D + "/net.key"))
        box = read(D + "/box.id")
        want = hmac.new(key, ("%s|%s|%s|%s" % (box, mode, ctr, harg)).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, sig):
            die("bad signature")
        if not ctr.isdigit() or int(ctr) <= int(read(D + "/net.ctr") or 0):
            die("stale counter")
        with open(D + "/net.ctr", "w") as f:
            f.write(ctr)
        n = int(ctr)
    else:
        die("usage: init MODE HOSTS | set MODE CTR HOSTS SIG")
    if mode not in ("none", "package", "open"):
        die("bad mode")
    apply(mode, hosts_of(harg))
    ack(mode, n)


main(sys.argv[1:])
'''

# The package-mode proxy: CONNECT to port 443 of an allowed name only (exact or *.name), no plain requests.
PROXY_PY = r'''import json, os, random, socket, struct, sys, threading

PORT = int(sys.argv[1])
with open(sys.argv[2]) as f:
    HOSTS = [h.lower() for h in json.load(f)]


def allowed(host):
    host = host.lower().rstrip(".")
    for h in HOSTS:
        if h.startswith("*."):
            if host == h[2:] or host.endswith(h[1:]):
                return True
        elif host == h:
            return True
    return False


def upstreams():
    out = []
    for p in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        try:
            for ln in open(p):
                f = ln.split()
                if len(f) >= 2 and f[0] == "nameserver" and not f[1].startswith("127.") and ":" not in f[1]:
                    out.append(f[1])
        except OSError:
            pass
        if out:
            break
    return out


def lookup(host):
    """A records straight from the upstream servers (UDP 53), so the system resolver needs no egress."""
    q = b"".join(bytes([len(x)]) + x.encode() for x in host.rstrip(".").split(".")) + b"\0"
    for ns in upstreams():
        tid = random.randrange(65536)
        pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        try:
            s.sendto(pkt, (ns, 53))
            d, _ = s.recvfrom(4096)
        except OSError:
            continue
        finally:
            s.close()
        try:
            ip = parse(d, tid)
        except (IndexError, struct.error, ValueError):
            ip = None  # a short or garbled answer: try the next server
        if ip:
            return ip
    raise OSError("no A record for " + host)


def parse(d, tid):
    if len(d) < 12 or struct.unpack(">H", d[:2])[0] != tid:
        return None
    an = struct.unpack(">H", d[6:8])[0]
    i = 12
    while d[i]:
        i += 1 + d[i]
    i += 5
    for _ in range(an):
        if d[i] & 0xC0 == 0xC0:
            i += 2
        else:
            while d[i]:
                i += 1 + d[i]
            i += 1
        typ, _, _, ln = struct.unpack(">HHIH", d[i : i + 10])
        i += 10
        if typ == 1 and ln == 4 and len(d) >= i + 4:
            return socket.inet_ntoa(d[i : i + 4])
        i += ln
    return None


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve(c):
    try:
        c.settimeout(30)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            d = c.recv(4096)
            if not d:
                return
            buf += d
        line = buf.split(b"\r\n", 1)[0].decode("latin-1").split()
        if len(line) < 2 or line[0] != "CONNECT":
            c.sendall(b"HTTP/1.1 405 CONNECT only\r\n\r\n")
            return
        host, _, port = line[1].rpartition(":")
        if port != "443" or not allowed(host):
            c.sendall(b"HTTP/1.1 403 not in the allbox package list\r\n\r\n")
            return
        u = socket.create_connection((lookup(host), 443), timeout=30)
        c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        c.settimeout(None)
        u.settimeout(None)
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()
        pipe(c, u)
    except OSError:
        try:
            c.sendall(b"HTTP/1.1 502 upstream failed\r\n\r\n")
        except OSError:
            pass
    finally:
        c.close()


s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", PORT))
s.listen(128)
while True:
    conn, _ = s.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
'''

# Run as the box user after every mode change. argv: mode, proxy port, an allowed name, a name not allowed.
PROBE_PY = r"""import grp, json, os, socket, subprocess, sys, time
mode, port, good, bad = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
r = {}
r["not_root"] = os.geteuid() != 0
r["sudo_refused"] = subprocess.run(["/usr/bin/sudo", "-n", "/bin/true"], capture_output=True).returncode != 0
def gname(g):
    try:
        return grp.getgrgid(g).gr_name
    except KeyError:
        return str(g)


names = {gname(g) for g in set(os.getgroups()) | {os.getegid()}}
# docker may linger: the provider's agent was started with the old groups and commands inherit them; it gives
# nothing without a daemon, so the daemon and socket are what is checked
r["no_priv_group"] = not names & {"sudo", "admin", "wheel", "lxd", "root"}
r["docker_daemon_off"] = subprocess.run(["/usr/bin/pgrep", "-x", "dockerd|containerd"], capture_output=True).returncode != 0
r["_groups"] = sorted(names)
r["no_docker_socket"] = not any(os.access(p, os.W_OK) for p in ("/var/run/docker.sock", "/run/docker.sock"))


def tcp(host, p, t=4):
    try:
        socket.create_connection((host, p), timeout=t).close()
        return True
    except OSError:
        return False


def dns(name):
    try:
        socket.getaddrinfo(name, 443)
        return True
    except OSError:
        return False


def connect(name):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        s.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (name, name)).encode())
        line = s.recv(200).split(b"\r\n", 1)[0]
        s.close()
        return line.split()[1:2] == [b"200"]
    except OSError:
        return False


if mode in ("none", "package"):
    r["direct_ip_refused"] = not tcp("1.1.1.1", 443) and not tcp("8.8.8.8", 53)
    r["dns_refused"] = not dns(bad)
if mode == "package":
    for _ in range(10):
        if tcp("127.0.0.1", port, 1):
            break
        time.sleep(0.5)
    r["proxy_allows_listed"] = connect(good)
    r["proxy_refuses_other"] = not connect(bad)
if mode == "open":
    r["open_reaches_out"] = tcp("1.1.1.1", 443) or dns(good)
print("ALLBOX_PROBE " + json.dumps(r, sort_keys=True))
"""
