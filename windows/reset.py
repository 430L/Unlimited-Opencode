#!/usr/bin/env python3
"""
opencode-hop — Windows edition (v3).

Rotates the full identity the Zen gateway keys on — WARP /64, Cloudflare edge,
free-tier credential, project id and session id — verifies each candidate with a
real request, and only then clears local limit state.

Usage:
    python reset.py --diagnose    # report every axis + live probe, change nothing
    python reset.py               # rotate until a real 200, then clear state
    python reset.py --auto        # reset, then watch and re-hop on new limits
    python reset.py --no-warp     # don't touch WARP; rotate the probe identity only
    python reset.py --no-pin      # skip the hosts pin
    python reset.py --keep-id     # don't rotate the free-tier credential
    python reset.py --no-probe    # trust the block change (old behaviour)
    python reset.py --off         # disconnect WARP + unpin when finished

Env: HOP_ATTEMPTS, HOP_POLL, HOP_DEBOUNCE, HOP_RETRY, HOP_STATE, HOP_PROBE_MODEL,
     HOP_NO_WARP, HOP_PROBE=0 (skip live probe), OPENCODE_DATA, OPENCODE_DB,
     OPENCODE_CLI, OPENCODE_DESKTOP, WARP_CLI, HOP_PAUSE=1
"""

import ctypes
import getpass
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import sqlite3
import stat
import string
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None

TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
PIN_HOST = "opencode.ai"
INFER_URL = "https://opencode.ai/inference/openai/v1/chat/completions"
SYSTEM_ROOT = Path(os.environ.get("SystemRoot", r"C:\Windows"))
HOSTS = SYSTEM_ROOT / "System32" / "drivers" / "etc" / "hosts"
HOSTS_BAK = HOSTS.with_name("hosts.opencode-hop.bak")
HB, HE = "# >>> opencode-hop >>>", "# <<< opencode-hop <<<"
BURN_TTL = 26 * 3600
EDGES_PER_PIN = 2

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200

B62 = string.ascii_letters + string.digits


def _env_float(name, default, floor):
    try:
        return max(floor, float(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


def _env_int(name, default, floor):
    try:
        return max(floor, int(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default

PRESERVE_ENV = (
    "HOP_STATE", "HOP_ATTEMPTS", "HOP_POLL", "HOP_DEBOUNCE", "HOP_RETRY",
    "HOP_PAUSE", "HOP_ANCESTORS", "HOP_PROBE_MODEL", "HOP_NO_WARP", "HOP_PROBE",
    "OPENCODE_DATA", "OPENCODE_DB",
    "OPENCODE_CLI", "OPENCODE_DESKTOP", "WARP_CLI", "LOCALAPPDATA", "APPDATA",
    "USERPROFILE", "SystemRoot", "SystemDrive", "TEMP", "TMP", "PATHEXT", "ComSpec",
    "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "HTTP_PROXY", "HTTPS_PROXY",
    "NO_PROXY",
)


# ---------------------------------------------------------------- bootstrap

def log(m, *a):
    print(f"[{time.strftime('%H:%M:%S')}] {m % a if a else m}", flush=True)


def _alone_in_console():
    try:
        buf = (ctypes.c_uint * 8)()
        n = ctypes.windll.kernel32.GetConsoleProcessList(buf, 8)
        return n <= 1
    except Exception:
        return False


def _maybe_pause():
    if os.environ.get("HOP_PAUSE") == "1" or _alone_in_console():
        try:
            input("\nPress Enter to close…")
        except (EOFError, KeyboardInterrupt):
            pass


def die(m):
    print(f"[{time.strftime('%H:%M:%S')}] error: {m}", file=sys.stderr, flush=True)
    _maybe_pause()
    sys.exit(1)


def run(cmd, timeout=25, cwd=None, env=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              cwd=str(cwd) if cwd else None, creationflags=CREATE_NO_WINDOW,
                              encoding="utf-8", errors="replace", env=env)
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", "missing")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")
    except OSError as e:
        return subprocess.CompletedProcess(cmd, 126, "", str(e))


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def apply_env_seed():
    if "--env-seed" not in sys.argv:
        return
    i = sys.argv.index("--env-seed")
    try:
        seed_path = Path(sys.argv[i + 1])
        del sys.argv[i:i + 2]
    except IndexError:
        return
    try:
        data = json.loads(seed_path.read_text(encoding="utf-8"))
    except Exception:
        data = {}
    for k, v in data.items():
        if isinstance(v, str) and k not in os.environ:
            os.environ[k] = v
    try:
        seed_path.unlink()
    except OSError:
        pass


def elevate():
    seed = {k: os.environ[k] for k in PRESERVE_ENV if os.environ.get(k)}
    try:
        seed["HOP_ANCESTORS"] = ",".join(str(p) for p in ancestors(snapshot()))
    except Exception:
        pass
    seed_path = Path(tempfile.gettempdir()) / f"opencode-hop-env-{os.getpid()}.json"
    try:
        seed_path.write_text(json.dumps(seed), encoding="utf-8")
    except OSError:
        pass
    script = os.path.abspath(__file__)
    params = subprocess.list2cmdline([script, "--env-seed", str(seed_path), *sys.argv[1:]])
    log("elevating via UAC…")
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, str(Path(script).parent), 1)
    except Exception as e:
        die(f"could not elevate: {e}")
    if rc <= 32:
        die("elevation was cancelled")
    sys.exit(0)


apply_env_seed()

# Env-derived settings must be read AFTER apply_env_seed(): the elevated child
# receives HOP_* from the UAC seed file, not necessarily from its own block.
MAX_ATTEMPTS = _env_int("HOP_ATTEMPTS", 10, 1)
# Both models are active zero-cost chat-completions entries of the `opencode`
# provider in the v2.3.2 bundled catalog (never use status:"deprecated" ones).
PROBE_MODELS = [m.strip() for m in
                os.environ.get("HOP_PROBE_MODEL",
                               "opencode/deepseek-v4.1-flash-free,"
                               "opencode/glm-5.3-flash-free").split(",") if m.strip()]
POLL = _env_float("HOP_POLL", 5.0, 1.0)
DEBOUNCE = _env_float("HOP_DEBOUNCE", 2.0, 0.0)
RETRY_BACKOFF = _env_float("HOP_RETRY", 30.0, 1.0)

USER = os.environ.get("USERNAME") or getpass.getuser()
HOME = Path(os.environ.get("USERPROFILE") or Path.home())

STATE = Path(os.environ.get("HOP_STATE")
             or Path(os.environ.get("LOCALAPPDATA", HOME / "AppData" / "Local"))
             / "opencode-hop" / "state.json")
BACKUPS = STATE.parent / "backups"


# ---------------------------------------------------------------- paths

def _candidate_data_dirs():
    local = Path(os.environ.get("LOCALAPPDATA", HOME / "AppData" / "Local"))
    roam = Path(os.environ.get("APPDATA", HOME / "AppData" / "Roaming"))
    return [
        HOME / ".local" / "share" / "opencode",
        local / "opencode",
        roam / "opencode",
        HOME / ".opencode",
    ]


def data_dir():
    if os.environ.get("OPENCODE_DATA"):
        return Path(os.environ["OPENCODE_DATA"])
    for c in _candidate_data_dirs():
        if c.is_dir():
            return c
    return _candidate_data_dirs()[0]


def cache_dir():
    return data_dir() / "cache"


def _desktop_userdata():
    return Path(os.environ.get("APPDATA", HOME / "AppData" / "Roaming")) / "ai.opencode.desktop"


def _db_candidates():
    seen, out = set(), []
    explicit = os.environ.get("OPENCODE_DB")
    if explicit:
        cands = [Path(explicit)]
    else:
        cands = [c / "opencode.db" for c in _candidate_data_dirs()]
        ud = _desktop_userdata()
        if ud.is_dir():
            try:
                cands.extend(sorted(ud.glob("*.db")))
            except OSError:
                pass
    for c in cands:
        try:
            if c.is_file():
                k = str(c.resolve()).lower()
                if k not in seen:
                    seen.add(k)
                    out.append(c)
        except OSError:
            continue
    return out


def db_path():
    dbs = _db_candidates()
    return dbs[0] if dbs else data_dir() / "opencode.db"


def _auth_files():
    out = []
    for c in _candidate_data_dirs():
        f = c / "auth.json"
        if f.is_file():
            out.append(f)
    return out


def _ro_uri(p):
    return "file:" + Path(p).as_posix() + "?mode=ro"


# ---------------------------------------------------------------- egress

def http_get(url, timeout=8):
    r = urllib.request.Request(url, headers={"User-Agent": "opencode-hop/3.0-win"})
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return resp.read(8192).decode("utf-8", "replace")


def egress():
    try:
        t = dict(l.split("=", 1) for l in http_get(TRACE).splitlines() if "=" in l)
        if t.get("ip"):
            return t["ip"], t.get("warp") == "on"
    except Exception:
        pass
    for u in ("https://api64.ipify.org", "https://ifconfig.me/ip"):
        try:
            ip = http_get(u).strip().splitlines()[0].strip()
            if ip:
                return ip, None
        except Exception:
            pass
    return None, None


def block_of(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if a.version == 4:
        return str(a)
    return str(ipaddress.IPv6Network((a, 64), strict=False))


# ---------------------------------------------------------------- state

def load_state():
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except Exception:
        return {"burned": {}, "rotations": 0}


def save_state(s):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    now = time.time()
    s["burned"] = {b: t for b, t in s.get("burned", {}).items() if now - t < BURN_TTL}
    STATE.write_text(json.dumps(s, indent=2), encoding="utf-8")


# ---------------------------------------------------------------- warp

WARP_PATHS = (
    r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe",
    r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe",
)
WARP_SERVICES = ("CloudflareWARP", "warp-svc", "Cloudflare WARP")


def warp_bin():
    explicit = os.environ.get("WARP_CLI")
    if explicit and Path(explicit).is_file():
        return explicit
    found = shutil.which("warp-cli") or shutil.which("warp-cli.exe")
    if found:
        return found
    return next((c for c in WARP_PATHS if os.path.isfile(c)), None)


def warp(*a, timeout=25):
    b = warp_bin()
    if not b:
        return subprocess.CompletedProcess([], 127, "", "missing")
    return run([b, "--accept-tos", *a], timeout=timeout)


def _warp_out(r):
    return ((r.stdout or "") + "\n" + (r.stderr or "")).strip()


def warp_status():
    r = warp("status", timeout=10)
    out = _warp_out(r).lower()
    if "connecting" in out:
        return "connecting"
    if "connected" in out and "disconnected" not in out:
        return "connected"
    if "missing registration" in out or "registration missing" in out or "unable" in out:
        return "missing"
    if "disconnected" in out:
        return "disconnected"
    return "unknown"


def warp_status_detail():
    r = warp("status", timeout=10)
    return " ".join(_warp_out(r).split())[:160] or f"rc={r.returncode}"


def _service_running():
    for svc in WARP_SERVICES:
        r = run(["sc", "query", svc], timeout=10)
        if r.returncode == 0 and "RUNNING" in (r.stdout or ""):
            return True
    return False


def ensure_warp():
    if not warp_bin():
        die("Cloudflare WARP is not installed.\n"
            "  winget install --id Cloudflare.Warp -e\n"
            "  or: https://cloudflareclient.com/  (then reboot once)\n"
            "If it lives somewhere unusual, set WARP_CLI to warp-cli.exe")
    if not _service_running():
        started = False
        for svc in WARP_SERVICES:
            if run(["sc", "start", svc], timeout=20).returncode == 0:
                started = True
                break
        if not started:
            run(["net", "start", "CloudflareWARP"], timeout=20)
        time.sleep(2)
    st = warp_status()
    if st == "missing":
        log("WARP registration missing — a fresh one will be created")
        return
    if st == "unknown":
        for svc in WARP_SERVICES:
            run(["sc", "stop", svc], timeout=15)
        for _ in range(20):
            if not _service_running():
                break
            time.sleep(0.5)
        for svc in WARP_SERVICES:
            if run(["sc", "start", svc], timeout=20).returncode == 0:
                break
        time.sleep(3)


def fresh_registration():
    warp("disconnect", timeout=15)
    time.sleep(1)
    warp("registration", "delete", timeout=20)
    for _ in range(20):
        r = warp("registration", "show", timeout=8)
        if "missing registration" in _warp_out(r).lower():
            break
        time.sleep(0.4)
    try:
        reg = warp("registration", "new", timeout=30)
        if reg.returncode != 0:
            time.sleep(1.5)
            reg = warp("registration", "new", timeout=30)
        if reg.returncode != 0:
            log("  registration new failed: %s", _warp_out(reg)[:200] or f"rc={reg.returncode}")
            return False
    except KeyboardInterrupt:
        # never leave WARP deregistered if the run is aborted here
        try:
            warp("registration", "new", timeout=30)
        except Exception:
            pass
        raise
    time.sleep(1)
    m = warp("mode", "warp", timeout=10)
    if m.returncode != 0:
        log("  warp mode failed: %s", _warp_out(m)[:160] or f"rc={m.returncode}")
    time.sleep(0.4)
    c = warp("connect", timeout=20)
    if c.returncode != 0:
        log("  warp connect failed: %s", _warp_out(c)[:160] or f"rc={c.returncode}")
    for _ in range(25):
        if warp_status() == "connected":
            return True
        time.sleep(0.6)
    return warp_status() == "connected"


# ---------------------------------------------------------------- hosts pin

def _read_hosts():
    try:
        with open(HOSTS, "r", encoding="utf-8", errors="replace", newline="") as f:
            return f.read().replace("\r\n", "\n").replace("\r", "\n")
    except OSError:
        return ""


def _write_hosts(text):
    if not HOSTS_BAK.exists():
        try:
            shutil.copy2(HOSTS, HOSTS_BAK)
        except OSError:
            pass
    try:
        os.chmod(HOSTS, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    with open(HOSTS, "w", encoding="utf-8", newline="\r\n") as f:
        f.write(text)
    run(["ipconfig", "/flushdns"], timeout=15)


def _strip_block(text):
    return re.sub(re.escape(HB) + r".*?" + re.escape(HE) + r"\n?", "", text, flags=re.S)


def edge_pool():
    """Full live AAAA set for the API host — the edge axis."""
    try:
        return sorted({i[4][0] for i in
                       socket.getaddrinfo(PIN_HOST, 443, socket.AF_INET6, socket.SOCK_STREAM)})
    except socket.gaierror:
        return []


def pin(pool=None):
    """Pin to a random subset of the edge pool — a different edge, not the same two."""
    addrs = pool if pool is not None else edge_pool()
    if not addrs:
        log("no IPv6 answer for %s, skipping pin", PIN_HOST)
        return []
    pick = random.sample(addrs, min(EDGES_PER_PIN, len(addrs)))
    text = _strip_block(_read_hosts())
    _write_hosts(text.rstrip("\n") + "\n" + HB + "\n" +
                 "\n".join(f"{a} {PIN_HOST}" for a in pick) + "\n" + HE + "\n")
    log("pinned %s to %d random edge(s) of %d", PIN_HOST, len(pick), len(addrs))
    return pick


def unpin():
    text = _read_hosts()
    if not text:
        return
    new = _strip_block(text)
    if new != text:
        _write_hosts(new)
        log("removed IPv6 pin")


# ---------------------------------------------------------------- probe

def _ses_id():
    """ses_ + inverted-ms timestamp hex + random tail (what the gate validates)."""
    counter = random.randrange(0x1000)
    ts = ~(int(time.time() * 1000) * 0x1000 + counter) & 0xFFFFFFFFFFFF
    return "ses_" + format(ts, "012x") + "".join(random.choice(B62) for _ in range(14))


def _project_id():
    return "".join(random.choice("0123456789abcdef") for _ in range(40))


def _cli_version():
    cli = opencode_cli()
    if not cli:
        return None
    r = run([cli, "--version"], timeout=20)
    m = re.search(r"(\d+\.\d+\.\d+)", (r.stdout or "") + (r.stderr or ""))
    return m.group(1) if m else None


_VER = None


def http_probe(model):
    """Raw gateway probe. Returns ok | quota | abuse | fail."""
    global _VER
    if _VER is None:
        _VER = _cli_version() or "2.6.6"
    ses = _ses_id()
    body = json.dumps({"model": model.split("/", 1)[-1],
                       "messages": [{"role": "user", "content": "hi"}],
                       "max_tokens": 4, "stream": False}).encode()
    req = urllib.request.Request(INFER_URL, data=body, method="POST", headers={
        "Authorization": "Bearer public",
        "Content-Type": "application/json",
        "User-Agent": f"opencode/latest/{_VER}/cli",
        "x-opencode-client": "cli",
        "x-opencode-project": _project_id(),
        "x-opencode-session-id": ses,
        "x-opencode-session": ses,
        "x-session-id": ses,
        "x-session-affinity": ses,
    })
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            payload = resp.read(2048).decode("utf-8", "replace")
            return "ok" if resp.status == 200 and "error" not in payload[:120].lower() else "fail"
    except urllib.error.HTTPError as e:
        try:
            text = e.read(2048).decode("utf-8", "replace").lower()
        except Exception:
            text = ""
        if e.code == 429 or "freeusagelimiterror" in text or "free usage limit" in text:
            return "quota"
        if e.code == 403 or "freetiererror" in text or "abusive traffic" in text \
                or "only be used from within opencode" in text:
            return "abuse"
        return "fail"
    except Exception:
        return "fail"


ABUSE_OUT_MARKERS = ("abusive traffic", "detect abuse", "only be used from within opencode",
                     "freetiererror")
QUOTA_OUT_MARKERS = ("free usage limit", "freeusagelimiterror",
                     "free usage limit reached", "provider.free-limit")
# v2 maps the gateway's FreeUsageLimitError (QuotaExceeded) to this exact
# provider error type; `provider.go-limit`, `provider.quota` and
# `provider.rate-limit` are different conditions and must not burn a block.
FREE_LIMIT_TYPES = ("provider.free-limit", "freeusagelimiterror", "freetiererror")


def _probe_env():
    """Isolated XDG dirs + a private server so probes leave the user's state untouched.

    The CLI on v2 reads XDG_* (not OPENCODE_DATA); reusing the same dirs across
    attempts keeps the models catalog cached while each `run` still gets a
    brand-new session and project, and `--standalone` avoids spawning/touching
    the shared background service. All inherited OPENCODE_* variables are
    dropped so no user credential or config leaks into the probe.
    """
    root = STATE.parent / "probe"
    env = dict(os.environ)
    env.update({
        "XDG_DATA_HOME": str(root / "xdg-data"),
        "XDG_CACHE_HOME": str(root / "xdg-cache"),
        "XDG_CONFIG_HOME": str(root / "xdg-config"),
        "XDG_STATE_HOME": str(root / "xdg-state"),
    })
    for k in list(env):
        if k.upper().startswith("OPENCODE_"):
            env.pop(k, None)
    return env


def _probe_verdict(r):
    """Classify one `opencode run --format json` result: ok | quota | abuse | fail.

    JSON events are authoritative: the run client emits a final
    {"type":"error","error":{"type":"provider.free-limit",...}} on a free-tier
    limit and exits 1. Text heuristics only cover non-JSON/crash output.
    """
    out = (r.stdout or "") + "\n" + (r.stderr or "")
    parsed_any, error_obj, text_seen = False, None, False
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if not isinstance(ev, dict):
            continue
        parsed_any = True
        etype = str(ev.get("type") or "")
        if etype == "error" and error_obj is None:
            err = ev.get("error")
            error_obj = err if isinstance(err, dict) else {"message": str(err)}
        elif etype == "text":
            part = ev.get("part")
            if isinstance(part, dict) and str(part.get("text") or "").strip():
                text_seen = True
    if parsed_any:
        if error_obj is not None:
            etype = str(error_obj.get("type") or "").lower()
            emsg = str(error_obj.get("message") or "").lower()
            blob = etype + " " + emsg
            if any(m in blob for m in ABUSE_OUT_MARKERS):
                return "abuse"
            if etype in FREE_LIMIT_TYPES or ("free" in etype and "limit" in etype) \
                    or any(m in emsg for m in QUOTA_OUT_MARKERS):
                return "quota"
            return "fail"
        if r.returncode == 0 and text_seen:
            return "ok"
        return "fail"
    low = out.lower()
    if any(m in low for m in ABUSE_OUT_MARKERS):
        return "abuse"
    if any(m in low for m in QUOTA_OUT_MARKERS):
        return "quota"
    if r.returncode == 0 and low.strip():
        return "ok"
    return "fail"


def cli_probe():
    """Authoritative check: real client from an isolated scratch env.

    Fresh project + fresh session + default public free-tier credential per
    `run`; the cached models catalog is reused. Returns ok | quota | abuse | fail.
    """
    cli = opencode_cli()
    if not cli:
        return "fail"
    root = STATE.parent / "probe"
    env = _probe_env()
    verdict = "fail"
    for model in PROBE_MODELS:
        tmp = root / ("scratch-" + "".join(random.choice("0123456789abcdef")
                                          for _ in range(10)))
        try:
            tmp.mkdir(parents=True, exist_ok=True)
        except OSError:
            return verdict
        r = run([cli, "run", "--standalone", "--format", "json", "-m", model,
                 "Say hi in one word."], timeout=120, cwd=tmp, env=env)
        v = _probe_verdict(r)
        if v == "ok":
            return "ok"
        if v == "abuse":
            return "abuse"
        if v == "quota":
            verdict = "quota"          # try the next free model before calling it quota
    return verdict


def probe():
    """Authoritative check: the real CLI client. Raw HTTP is advisory only.

    On current clients Python-urllib requests are refused with a generic
    FreeUsageLimitError even when the real client on the same egress works, so
    a raw-HTTP verdict must never burn a block.
    """
    return cli_probe()


# ---------------------------------------------------------------- identity

CRED_TABLES = ("credential", "credentials", "provider_credential", "auth", "account")


def _clear_db_credentials():
    """Remove stored OpenCode provider credentials (legacy auth.json is handled separately).

    v2's `credential` table stores integration credentials keyed by
    integration_id; the free tier authenticates with the literal key "public",
    so there is no provider row to delete. Only delete rows from tables that
    actually have a provider column matching opencode/zen — never scan
    credential values.
    """
    removed = 0
    for db in _db_candidates():
        try:
            con = sqlite3.connect(str(db), timeout=30)
        except sqlite3.Error:
            continue
        try:
            con.execute("PRAGMA busy_timeout=30000")
            for t in sorted(_tables(con)):
                if t.lower() not in CRED_TABLES:
                    continue
                cols = sorted(_cols(con, t))
                prov = next((c for c in cols if c.lower() in
                             ("provider", "provider_id", "providerid")), None)
                if not prov:
                    continue
                try:
                    cur = con.execute(
                        f"DELETE FROM {t} WHERE lower({prov}) IN "
                        f"('opencode','opencode-zen','zen')")
                    if cur.rowcount and cur.rowcount > 0:
                        removed += cur.rowcount
                        log("credential: %d row(s) removed from %s", cur.rowcount, t)
                except sqlite3.Error:
                    continue
            con.commit()
            try:
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
        finally:
            con.close()
    return removed


def strip_identity():
    """Drop the free-tier credential so the gateway sees a brand-new identity."""
    BACKUPS.mkdir(parents=True, exist_ok=True)
    for f in _auth_files():
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict) or "opencode" not in data:
            continue
        bak = BACKUPS / f"auth-{time.strftime('%Y%m%d-%H%M%S')}.json"
        try:
            shutil.copy2(f, bak)
        except OSError:
            pass
        data.pop("opencode", None)
        try:
            f.write_text(json.dumps(data, indent=2), encoding="utf-8")
            log("credential: stripped legacy 'opencode' entry from %s", f)
        except OSError:
            pass
    n = _clear_db_credentials()
    models_cache = cache_dir() / "models.json"
    if models_cache.exists():
        try:
            models_cache.unlink()
        except OSError:
            pass
    return n


def restore_identity():
    baks = sorted(BACKUPS.glob("auth-*.json"))
    if not baks:
        return
    for f in _auth_files():
        try:
            shutil.copy2(baks[-1], f)
            log("credential: restored %s from backup", f)
        except OSError:
            pass


# ---------------------------------------------------------------- rotation

def _pin_edge(pin_after):
    if not pin_after:
        return
    unpin()               # lift stale pin BEFORE resolving the pool
    pool = edge_pool()    # now getaddrinfo sees real DNS again
    if pool:
        pin(pool)         # else leave hosts clean — never stale


def _record_success(st, blk, do_probe, old_block=None, burn_old=False):
    if burn_old and old_block:
        st["burned"][old_block] = st["burned"].get(old_block, time.time())
    st["rotations"] = st.get("rotations", 0) + 1
    save_state(st)
    log("now on %s (rotation #%d)%s", blk, st["rotations"],
        "" if not do_probe else " — live request accepted")


def _probe_current_egress(pin_after, do_probe, st, reasons):
    """Rotate only the client identity and probe the current (non-WARP) egress.

    Used by `--no-warp` and as the automatic fallback when fresh WARP /64s are
    refused but the direct network is accepted.
    """
    ip, warp_on = egress()
    if not ip:
        log("  no egress on the current network")
        reasons.append("no-egress")
        return False
    blk = block_of(ip)
    if warp_on:
        log("  note: WARP tunnel is active (warp=on) on the current egress")
    _pin_edge(pin_after)
    verdict = probe() if do_probe else "ok"
    if verdict == "ok":
        _record_success(st, blk, do_probe)
        return True
    log("  current egress %s verdict: %s", blk, verdict)
    reasons.append(verdict if verdict in ("quota", "abuse") else "probe")
    return False


def _wait_direct_egress(timeout=10.0):
    """After disconnecting WARP wait until the trace endpoint reports warp=off."""
    deadline = time.time() + timeout
    ip, warp_on = egress()
    while warp_on and time.time() < deadline:
        time.sleep(0.8)
        ip, warp_on = egress()
    return ip, warp_on


def rotate(pin_after=True, do_probe=True, rotate_id=True, no_warp=False):
    no_warp = no_warp or os.environ.get("HOP_NO_WARP") == "1"
    if not no_warp:
        ensure_warp()
    st = load_state()
    st.setdefault("burned", {})
    old_ip, _ = egress()
    old_block = block_of(old_ip) if old_ip else None
    log("current egress: %s%s", old_block or "unknown",
        " (direct — WARP untouched)" if no_warp else "")

    # ── reset FIRST: the probe must judge the new identity, not the old one
    if rotate_id:
        strip_identity()
    pre_rows, _ = clear_state()
    clear_caches()
    log("pre-reset: %d limit row(s) cleared before probing", pre_rows)

    abuse, tunnel_fail, same_block, probe_fail, reasons = 0, 0, 0, 0, []
    seen = set()                  # in-run memory — never persisted

    if no_warp:
        if _probe_current_egress(pin_after, do_probe, st, reasons):
            return True
        log("no accepted identity on the current egress: %s",
            ", ".join(sorted(set(reasons))) or "n/a")
        return False

    for n in range(1, MAX_ATTEMPTS + 1):
        log("attempt %d/%d — fresh WARP identity", n, MAX_ATTEMPTS)
        if not fresh_registration():
            tunnel_fail += 1
            reasons.append("tunnel")
            if tunnel_fail >= 2:
                log("  WARP tunnel could not be established twice — giving up on WARP")
                break
            continue
        time.sleep(2.5)
        ip, _ = egress()
        if not ip:
            reasons.append("no-egress"); continue
        blk = block_of(ip)

        if blk == old_block or blk in seen:
            log("  same block — sticky tunnel, re-rolling (no burn)")
            seen.add(blk)
            warp("disconnect", timeout=15)   # kick the sticky registration
            same_block += 1
            reasons.append("same-block")
            if same_block >= 3:
                log("  WARP keeps handing out the same block — giving up on WARP")
                break
            continue
        if blk in st["burned"]:
            log("  %s already burned, retrying", blk)
            reasons.append("burned"); continue
        seen.add(blk)

        _pin_edge(pin_after)

        verdict = probe() if do_probe else "ok"
        if verdict == "ok":
            _record_success(st, blk, do_probe, old_block=old_block, burn_old=True)
            return True
        if verdict == "quota":
            # identity is fresh now — this burn is honest
            st["burned"][blk] = time.time(); save_state(st)
            reasons.append("quota"); continue
        if verdict == "abuse":
            abuse += 1
            st["burned"][blk] = time.time(); save_state(st)
            reasons.append("abuse")
            if abuse >= 3: break
            continue

        reasons.append("probe")   # inconclusive — burn nothing
        probe_fail += 1
        if probe_fail >= 2:
            log("  live probe failed twice on WARP — giving up on WARP")
            break

    # Automatic fallback: a fresh WARP /64 can be refused while the current
    # network's egress is accepted. Rotate the identity on the direct egress.
    if do_probe:
        log("WARP rotation failed (%s) — trying the current egress with a fresh identity",
            ", ".join(sorted(set(reasons))) or "n/a")
        d = warp("disconnect", timeout=15)
        if d.returncode != 0:
            log("  warp disconnect: %s", _warp_out(d)[:160] or f"rc={d.returncode}")
        _wait_direct_egress()
        if _probe_current_egress(pin_after, do_probe, st, reasons):
            return True

    log("no accepted identity after %d attempt(s): %s",
        len(reasons), ", ".join(sorted(set(reasons))) or "n/a")
    return False

# ---------------------------------------------------------------- process view

PS_SNAPSHOT = ("Get-CimInstance Win32_Process | "
               "Select-Object ProcessId,ParentProcessId,Name,CommandLine | "
               "ConvertTo-Json -Compress")

OPENCODE_NAMES = {
    "opencode.exe", "opencode-cli.exe", "opencode-desktop.exe",
    "ai.opencode.exe", "opencode", "ai.opencode",
}
INTERP_NAMES = {"node.exe", "bun.exe", "deno.exe", "python.exe", "pythonw.exe"}


def snapshot():
    r = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", PS_SNAPSHOT], timeout=45)
    data = []
    if r.returncode == 0 and r.stdout.strip():
        try:
            parsed = json.loads(r.stdout)
            data = [parsed] if isinstance(parsed, dict) else list(parsed)
        except Exception:
            data = []
    if data:
        out = []
        for p in data:
            try:
                out.append({"ProcessId": int(p.get("ProcessId")),
                            "ParentProcessId": int(p.get("ParentProcessId") or 0),
                            "Name": (p.get("Name") or ""),
                            "CommandLine": (p.get("CommandLine") or "")})
            except (TypeError, ValueError):
                continue
        return out
    r = run(["tasklist", "/fo", "csv", "/nh"], timeout=30)
    for line in (r.stdout or "").splitlines():
        cols = [c.strip().strip('"') for c in line.split('","')]
        if len(cols) < 2:
            continue
        try:
            data.append({"ProcessId": int(cols[1]), "ParentProcessId": 0,
                         "Name": cols[0], "CommandLine": ""})
        except ValueError:
            continue
    return data


def _is_opencode(p):
    name = p["Name"].lower()
    cl = p["CommandLine"].lower()
    if name in OPENCODE_NAMES:
        return True
    if name.startswith("opencode") and name.endswith(".exe"):
        return True
    if name in INTERP_NAMES and "opencode" in cl:
        return True
    if "opencode" in cl and ("serve" in cl or "opencode-cli" in cl
                             or "opencode.exe" in cl or "ai.opencode" in cl):
        return True
    return False


def ancestors(snap):
    parent = {p["ProcessId"]: p["ParentProcessId"] for p in snap}
    chain, pid = set(), os.getpid()
    for _ in range(64):
        ppid = parent.get(pid, 0)
        if ppid <= 4 or ppid in chain:
            break
        chain.add(ppid)
        pid = ppid
    for chunk in (os.environ.get("HOP_ANCESTORS") or "").split(","):
        chunk = chunk.strip()
        if chunk.isdigit():
            chain.add(int(chunk))
    chain.discard(os.getpid())
    return chain


def proc_alive(pid):
    r = run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], timeout=10)
    out = (r.stdout or "").strip()
    return bool(out) and "no tasks" not in out.lower()


def stop_opencode():
    snap = snapshot()
    ps = [p["ProcessId"] for p in snap if _is_opencode(p) and p["ProcessId"] != os.getpid()]
    if not ps:
        return
    if set(ps) & ancestors(snap):
        die("this script is inside OpenCode's process tree; run it from an external terminal")
    log("stopping OpenCode (%d process(es))", len(ps))
    for p in ps:
        run(["taskkill", "/PID", str(p)], timeout=15)
    deadline = time.time() + 5
    while time.time() < deadline:
        if not any(proc_alive(p) for p in ps):
            break
        time.sleep(0.3)
    for p in ps:
        if proc_alive(p):
            run(["taskkill", "/PID", str(p), "/T", "/F"], timeout=15)
    time.sleep(0.5)


# ---------------------------------------------------------------- discovery

def _reg_str(key, name):
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return val if isinstance(val, str) else ""
    except OSError:
        return ""


def _registry_candidates():
    if winreg is None:
        return []
    out = []
    roots = [(winreg.HKEY_CURRENT_USER, 0),
             (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
             (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY)]
    sub = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    for root, view in roots:
        try:
            with winreg.OpenKey(root, sub, 0, winreg.KEY_READ | view) as k:
                for i in range(winreg.QueryInfoKey(k)[0]):
                    try:
                        with winreg.OpenKey(k, winreg.EnumKey(k, i)) as sk:
                            disp = _reg_str(sk, "DisplayName")
                            if not disp or "opencode" not in disp.lower():
                                continue
                            for v in ("DisplayIcon", "InstallLocation", "UninstallString"):
                                s = _reg_str(sk, v)
                                if s:
                                    out.append(s)
                    except OSError:
                        continue
        except OSError:
            continue
    return out


def _exe_from_hint(hint):
    hint = hint.strip().strip('"')
    m = re.match(r'^"([^"]+\.exe)"', hint, re.I) or re.match(r'^(.+?\.exe)', hint, re.I)
    p = Path(m.group(1) if m else hint)
    if p.is_file() and p.suffix.lower() == ".exe" and "opencode" in p.name.lower():
        return str(p)
    if p.is_dir():
        for pat in ("*opencode*.exe", "*opencode*.EXE", "opencode*.exe"):
            for f in p.glob(pat):
                if f.is_file() and "unins" not in f.name.lower():
                    return str(f)
    return None


def desktop_binary():
    explicit = os.environ.get("OPENCODE_DESKTOP")
    if explicit and Path(explicit).is_file():
        return explicit
    for hint in _registry_candidates():
        exe = _exe_from_hint(hint)
        if exe:
            return exe
    local = Path(os.environ.get("LOCALAPPDATA", HOME / "AppData" / "Local"))
    probes = []
    for base in (local / "Programs", Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")),
                 Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"))):
        for sub in ("ai.opencode", "opencode", "OpenCode", "OpenCode Desktop"):
            d = base / sub
            if d.is_dir():
                probes.extend(sorted(d.glob("*.exe")))
    for f in probes:
        if f.is_file() and "unins" not in f.name.lower() and "opencode" in f.name.lower():
            return str(f)
    for name in ("opencode-desktop.exe", "ai.opencode.exe", "opencode.exe", "OpenCode.exe"):
        w = shutil.which(name)
        if w:
            return w
    return None


def opencode_cli():
    explicit = os.environ.get("OPENCODE_CLI")
    if explicit and Path(explicit).is_file():
        return explicit
    roam = Path(os.environ.get("APPDATA", HOME / "AppData" / "Roaming"))
    base = roam / "ai.opencode.desktop" / "cli"
    if base.is_dir():
        try:
            dirs = sorted((d for d in base.iterdir() if d.is_dir()),
                          key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            dirs = []
        for d in dirs:
            for name in ("opencode-cli.exe", "opencode-cli.cmd", "opencode-cli"):
                c = d / name
                if c.is_file():
                    return str(c)
    for name in ("opencode-cli", "opencode-cli.exe", "opencode", "opencode.cmd", "opencode.exe"):
        w = shutil.which(name)
        if w:
            return w
    local = Path(os.environ.get("LOCALAPPDATA", HOME / "AppData" / "Local"))
    for c in (roam / "npm" / "opencode.cmd", roam / "npm" / "opencode.exe",
              local / "opencode" / "bin" / "opencode.exe",
              HOME / ".opencode" / "bin" / "opencode.exe",
              HOME / ".bun" / "bin" / "opencode.exe"):
        if c.is_file():
            return str(c)
    return None


def _spawn(cmd, cwd=None, out=None):
    return subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                            stdout=out or subprocess.DEVNULL,
                            stderr=out or subprocess.DEVNULL,
                            cwd=str(cwd) if cwd else None,
                            creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)


def restart_opencode():
    exe = desktop_binary()
    if not exe:
        log("OpenCode desktop binary not found")
        return False
    try:
        _spawn([exe], cwd=Path(exe).parent)
    except OSError as e:
        log("failed to relaunch OpenCode: %s", e)
        return False
    log("OpenCode relaunched")
    return True


def wait_service(timeout=20.0):
    cli = opencode_cli()
    if not cli:
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = run([cli, "service", "status"], timeout=8)
        out = (r.stdout or "") + (r.stderr or "")
        if "http://" in out or "https://" in out:
            return True
        time.sleep(0.5)
    return False


# ---------------------------------------------------------------- db helpers

def _has_free_limit_error(data_text):
    """True only when the stored message is a structured free-tier limit error.

    In the v2 schema the gateway's FreeUsageLimitError is persisted on the
    assistant message as {"error":{"type":"provider.free-limit","message":...}}.
    Chat text is never inspected, so assistant prose that merely mentions
    "free usage limit" or "abusive traffic" can no longer match. Idle outcomes
    ("failed"/"interrupted") and provider.rate-limit / provider.quota /
    provider.go-limit are different conditions and are left alone.
    """
    if not data_text:
        return False
    try:
        d = json.loads(data_text)
    except Exception:
        return False
    if not isinstance(d, dict):
        return False
    error = d.get("error")
    if not isinstance(error, dict):
        return False
    etype = str(error.get("type") or "").strip().lower()
    if not etype:
        return False
    if etype in FREE_LIMIT_TYPES:
        return True
    return "free" in etype and "limit" in etype


def _connect_ro(db):
    return sqlite3.connect(_ro_uri(db), uri=True, timeout=5)


def _tables(con):
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _cols(con, t):
    return {r[1] for r in con.execute(f"PRAGMA table_info({t})")}


def limit_rows():
    out = []
    for db in _db_candidates():
        try:
            con = _connect_ro(db)
        except sqlite3.Error:
            continue
        try:
            if "session_message" not in _tables(con):
                continue
            cols = _cols(con, "session_message")
            if "data" not in cols:
                continue
            sid = "session_id" if "session_id" in cols else "NULL"
            for row in con.execute(f"SELECT id, {sid}, data FROM session_message"):
                if row[0] and _has_free_limit_error(row[2]):
                    out.append((f"{db}#{row[0]}", row[1]))
        except sqlite3.Error:
            pass
        finally:
            con.close()
    return out


def all_limit_sessions():
    return sorted({s for _, s in limit_rows() if s})


def session_dir(sid):
    if not sid:
        return None
    for db in _db_candidates():
        try:
            con = _connect_ro(db)
        except sqlite3.Error:
            continue
        try:
            tables = _tables(con)
            for t in ("session_v2", "session"):
                if t not in tables:
                    continue
                cols = _cols(con, t)
                for col in ("directory", "path"):
                    if col in cols:
                        row = con.execute(f"SELECT {col} FROM {t} WHERE id=?", (sid,)).fetchone()
                        if row and row[0] and Path(row[0]).is_dir():
                            return row[0]
        except sqlite3.Error:
            pass
        finally:
            con.close()
    return None


def session_age_days(sid):
    for db in _db_candidates():
        try:
            con = _connect_ro(db)
        except sqlite3.Error:
            continue
        try:
            tables = _tables(con)
            for t in ("session_v2", "session"):
                if t not in tables:
                    continue
                cols = _cols(con, t)
                for col in ("time_created", "created_at", "created"):
                    if col not in cols:
                        continue
                    row = con.execute(f"SELECT {col} FROM {t} WHERE id=?", (sid,)).fetchone()
                    if not row or not row[0]:
                        continue
                    v = row[0]
                    ts = v / 1000 if isinstance(v, (int, float)) and v > 1e11 else v
                    if isinstance(ts, (int, float)):
                        return max(0.0, (time.time() - ts) / 86400)
        except sqlite3.Error:
            pass
        finally:
            con.close()
    return None


def continue_sessions(sessions):
    if not sessions:
        return 0
    cli = opencode_cli()
    if not cli:
        log("OpenCode CLI not found — cannot send Continue")
        return 0
    outdir = STATE.parent / "continue"
    outdir.mkdir(parents=True, exist_ok=True)
    sent = 0
    for i, sid in enumerate(sessions):
        age = session_age_days(sid)
        if age is not None and age > 6:
            log("%s is %.0f days old — its session id is near the gate's 7-day window",
                sid, age)
        logf = outdir / f"{sid}.log"
        try:
            with open(logf, "ab") as out:
                _spawn([cli, "run", "--session", sid, "Continue"], cwd=session_dir(sid), out=out)
            log("sent Continue to %s", sid)
            sent += 1
        except OSError as e:
            log("failed to send Continue to %s: %s", sid, e)
        if i + 1 < len(sessions):
            time.sleep(2.0)
    return sent


# ---------------------------------------------------------------- clearing

def backup(db):
    BACKUPS.mkdir(parents=True, exist_ok=True)
    stem = db.parent.name or "opencode"
    existing = sorted(BACKUPS.glob(f"{stem}-*.db"))
    if existing:
        log("backup: existing backup kept (%s)", existing[-1].name)
        return
    dest = BACKUPS / f"{stem}-{time.strftime('%Y%m%d-%H%M%S')}.db"
    tmp = dest.with_name(dest.name + ".tmp")
    try:
        src = _connect_ro(db)
        out = sqlite3.connect(tmp)
        with out:
            src.backup(out)
        out.close()
        src.close()
        os.replace(tmp, dest)
        log("backup: %s", dest)
    except Exception as e:
        try:
            tmp.unlink()
        except OSError:
            pass
        log("backup failed (%s)", e)


def _clear_db(db):
    backup(db)
    con = sqlite3.connect(str(db), timeout=30)
    total, sessions, deleted_ids = 0, set(), []
    try:
        con.execute("PRAGMA busy_timeout=30000")
        tables = _tables(con)
        for t in ("session_message", "message", "part"):
            if t not in tables:
                continue
            cols = _cols(con, t)
            if "data" not in cols or "id" not in cols:
                continue
            sid_col = "session_id" if "session_id" in cols else None
            hit = []
            for row in con.execute(f"SELECT id, data{', ' + sid_col if sid_col else ''} FROM {t}"):
                if row[0] and _has_free_limit_error(row[1]):
                    hit.append(row)
            if not hit:
                continue
            ids = [r[0] for r in hit]
            if sid_col:
                sessions.update(r[2] for r in hit if r[2])
            con.executemany(f"DELETE FROM {t} WHERE id=?", [(i,) for i in ids])
            deleted_ids.extend(ids)
            total += len(ids)
            log("%s: %d limit row(s) removed", t, len(ids))

        # Foreign keys are OFF by default in SQLite, so remove dependent part
        # rows explicitly. v2 stores them in `session_part`; v1 in `part`.
        if deleted_ids:
            for pt in ("part", "session_part"):
                if pt not in tables:
                    continue
                pcols = _cols(con, pt)
                for col in ("message_id", "session_message_id"):
                    if col not in pcols:
                        continue
                    for i in range(0, len(deleted_ids), 500):
                        chunk = deleted_ids[i:i + 500]
                        marks = ",".join("?" * len(chunk))
                        cur = con.execute(f"DELETE FROM {pt} WHERE {col} IN ({marks})",
                                          tuple(chunk))
                        if cur.rowcount and cur.rowcount > 0:
                            total += cur.rowcount
                            log("%s: %d orphaned part(s) removed", pt, cur.rowcount)

        for t in ("session_v2", "session"):
            if t not in tables:
                continue
            cols = _cols(con, t)
            if "error" in cols:
                for r in con.execute(f"SELECT id FROM {t} WHERE error IS NOT NULL AND error != ''"):
                    if r[0]:
                        sessions.add(r[0])
            for c in ("idle_outcome", "outcome", "status"):
                if c not in cols:
                    continue
                for r in con.execute(
                        f"SELECT id FROM {t} WHERE {c} IS NOT NULL AND lower({c}) "
                        f"NOT IN ('succeeded','idle','completed','running')"):
                    if r[0]:
                        sessions.add(r[0])

        if "session_v2" in tables and "idle_outcome" in _cols(con, "session_v2"):
            con.execute("UPDATE session_v2 SET idle_outcome='succeeded' "
                        "WHERE idle_outcome IS NOT NULL AND idle_outcome!='succeeded'")

        if sessions:
            marks = ",".join("?" * len(sessions))
            args = tuple(sessions)
            for t in ("session_v2", "session"):
                if t not in tables:
                    continue
                cols = _cols(con, t)
                for c in ("outcome", "status"):
                    if c in cols:
                        con.execute(f"UPDATE {t} SET {c}='succeeded' WHERE id IN ({marks}) "
                                    f"AND {c} IS NOT NULL AND {c}!='succeeded'", args)
                if "error" in cols:
                    con.execute(f"UPDATE {t} SET error=NULL WHERE id IN ({marks})", args)
            log("reset state on %d session(s)", len(sessions))

        con.commit()
        try:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
    finally:
        con.close()
    return total, sessions


def clear_state():
    dbs = _db_candidates()
    if not dbs:
        log("no database found (OpenCode v1 uses JSON, not handled)")
        return 0, set()
    total, sessions = 0, set()
    for db in dbs:
        log("clearing %s", db)
        try:
            n, s = _clear_db(db)
        except sqlite3.Error as e:
            log("failed on %s: %s", db, e)
            continue
        total += n
        sessions |= s
    return total, sessions


def _wipe(d, label=None):
    if not d.is_dir():
        return
    for c in d.iterdir():
        try:
            shutil.rmtree(c) if c.is_dir() else c.unlink()
        except OSError:
            pass
    log("cleared %s", label or d)


def _truncate_logs(d):
    if not d.is_dir():
        return
    for f in d.glob("*.log"):
        try:
            f.write_text("", encoding="utf-8")
        except OSError:
            pass


def clear_caches():
    _wipe(cache_dir())
    _wipe(data_dir() / "gpu")
    ud = _desktop_userdata()
    for rel in ("Default/Cache", "Default/GPUCache", "Default/DawnWebGPUCache",
                "Default/Code Cache", "Default/Service Worker/CacheStorage",
                "Default/Session Storage", "GPUCache", "Cache"):
        _wipe(ud / rel)
    _truncate_logs(data_dir() / "log")
    _truncate_logs(ud / "logs")
    if (data_dir() / "log").is_dir() or (ud / "logs").is_dir():
        log("truncated logs")


# ---------------------------------------------------------------- diagnose

def diagnose(do_probe=True):
    log("--- opencode-hop diagnostics ---")
    log("admin: %s", "yes" if is_admin() else "no")
    log("warp-cli: %s", warp_bin() or "MISSING")
    log("warp service: %s", "running" if _service_running() else "not running")
    log("warp status: %s — %s", warp_status(), warp_status_detail())
    ip, warp_on = egress()
    log("egress: %s  (block %s, warp=%s)", ip or "unknown",
        block_of(ip) if ip else "n/a", warp_on)
    log("edge pool: %d address(es)", len(edge_pool()))
    pinned = re.search(re.escape(HB) + r"(.*?)" + re.escape(HE), _read_hosts(), re.S)
    log("hosts pin: %s", "present" if pinned else "absent")
    if pinned:
        for line in pinned.group(1).strip().splitlines():
            log("  %s", line.strip())
    log("cli: %s", opencode_cli() or "not found")
    log("desktop: %s", desktop_binary() or "not found")
    log("cli version: %s", _cli_version() or "unknown")
    log("probe models: %s", ", ".join(PROBE_MODELS) or "none")
    log("databases: %s", ", ".join(str(d) for d in _db_candidates()) or "none")
    for f in _auth_files():
        try:
            keys = list(json.loads(f.read_text(encoding="utf-8")).keys())
        except Exception:
            keys = ["<unreadable>"]
        log("auth.json %s: providers=%s", f, keys)
    log("limit rows: %d across %d chat(s)", len(limit_rows()), len(all_limit_sessions()))
    if do_probe:
        if opencode_cli():
            log("live probe: %s", probe())
        else:
            log("live probe: skipped (no OpenCode CLI found)")
    log("--- end diagnostics ---")


# ---------------------------------------------------------------- auto mode

def _raise_interrupt(signum, frame):
    raise KeyboardInterrupt


def reopen_and_continue(sessions):
    """Relaunch the desktop app when installed and resume limited sessions.

    The desktop binary is optional: the CLI's `run --session ...` starts the
    background service itself, so `Continue` works on npm/CLI-only installs.
    """
    restarted = restart_opencode()
    if sessions:
        if restarted and not wait_service():
            log("warning: OpenCode service not ready yet")
        continue_sessions(sessions)
    elif not restarted:
        log("OpenCode desktop binary not found — reopen OpenCode manually")
    return restarted


def auto_cycle(extra_sessions, pin_after, do_probe, rotate_id, no_warp=False):
    stop_opencode()
    sessions = set(extra_sessions) | set(all_limit_sessions())
    if not rotate(pin_after=pin_after, do_probe=do_probe, rotate_id=rotate_id,
                  no_warp=no_warp):
        log("rotation failed")
        if restart_opencode():
            wait_service()
        return False
    n, found = clear_state()
    sessions |= found
    sessions = sorted(sessions)
    clear_caches()
    log("reset complete — %d limit row(s) cleared across %d chat(s)", n, len(sessions))
    reopen_and_continue(sessions)
    return True


def auto_watch(pin_after, do_probe, rotate_id, no_warp=False):
    known = {row_id for row_id, _ in limit_rows()}
    log("watching for free-limit errors every %gs — Ctrl-C to stop", POLL)
    while True:
        time.sleep(POLL)
        rows = limit_rows()
        known &= {row_id for row_id, _ in rows}
        new = [(i, s) for i, s in rows if i not in known and s]
        if not new:
            continue
        time.sleep(DEBOUNCE)
        rows = limit_rows()
        known &= {row_id for row_id, _ in rows}
        new = [(i, s) for i, s in rows if i not in known and s]
        if not new:
            continue
        sessions = sorted({s for _, s in new})
        log("free limit detected in %d chat(s): %s", len(sessions), ", ".join(sessions))
        if auto_cycle(sessions, pin_after, do_probe, rotate_id, no_warp):
            known.update(i for i, _ in new)
        else:
            log("cycle failed — retrying in %gs", RETRY_BACKOFF)
            time.sleep(RETRY_BACKOFF)


# ---------------------------------------------------------------- main

def main():
    if os.name != "nt":
        die("this build is for Windows; use the POSIX script on Linux/macOS")

    args = sys.argv[1:]
    do_pin = "--no-pin" not in args
    do_off = "--off" in args
    do_auto = "--auto" in args
    do_probe = "--no-probe" not in args and os.environ.get("HOP_PROBE", "1") != "0"
    rotate_id = "--keep-id" not in args
    no_warp = "--no-warp" in args or os.environ.get("HOP_NO_WARP") == "1"
    started = time.time()

    # Diagnostics are read-only (plus an isolated CLI probe) and need no admin.
    if "--diagnose" in args:
        diagnose(do_probe=do_probe)
        _maybe_pause()
        return

    if not is_admin():
        elevate()

    stop_opencode()
    pre_sessions = set(all_limit_sessions()) if do_auto else set()
    if not rotate(pin_after=do_pin, do_probe=do_probe, rotate_id=rotate_id,
                  no_warp=no_warp):
        if BACKUPS.glob("auth-*.json"):
            restore_identity()
        die("could not reach a working identity.\n"
            "  If every WARP attempt reported 'abusive traffic' or 'quota', the pool is\n"
            "  flagged for you: switch networks (phone hotspot, another VPN), or run\n"
            "  with --no-warp to rotate only the client identity on the current egress.\n"
            "  Sign in / subscribe at https://opencode.ai/go, or re-run with\n"
            "  HOP_ATTEMPTS=20 to search harder.")

    n, found = clear_state()
    sessions = sorted(pre_sessions | found) if do_auto else []
    clear_caches()

    if do_auto:
        log("initial reset done in %.1fs — %d row(s) cleared", time.time() - started, n)
        reopen_and_continue(sessions)
        prev = []
        for s in (signal.SIGTERM, getattr(signal, "SIGBREAK", None)):
            if s is None:
                continue
            try:
                prev.append((s, signal.signal(s, _raise_interrupt)))
            except (ValueError, OSError):
                pass
        try:
            auto_watch(do_pin, do_probe, rotate_id, no_warp)
        except KeyboardInterrupt:
            log("watcher stopped")
        finally:
            for s, h in prev:
                try:
                    signal.signal(s, h)
                except (ValueError, OSError):
                    pass
        if do_off:
            unpin()
            warp("disconnect", timeout=15)
            log("WARP disconnected and pin removed")
        _maybe_pause()
        return

    if do_off:
        unpin()
        warp("disconnect", timeout=15)
        log("WARP disconnected and pin removed")
    log("done in %.1fs — %d limit row(s) cleared", time.time() - started, n)
    log("reopen OpenCode and start a NEW session; a long chat burns the fresh quota fast")
    _maybe_pause()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
