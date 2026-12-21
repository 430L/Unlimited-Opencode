#!/usr/bin/env python3
"""
opencode-hop — Windows edition.

Rotates the Cloudflare WARP identity, pins opencode.ai to fresh IPv6 edges,
purges free-limit rows from OpenCode's SQLite state, restarts OpenCode and
re-sends "Continue" to the affected chats.

Handles BOTH the desktop app and the CLI build.

Usage:
    python opencode_hop.py            # one-shot reset
    python opencode_hop.py --auto     # reset, then watch for new limits
    python opencode_hop.py --no-pin   # skip the hosts pin
    python opencode_hop.py --off      # disconnect WARP + unpin after work

Env: HOP_ATTEMPTS, HOP_POLL, HOP_DEBOUNCE, HOP_RETRY, HOP_STATE,
     OPENCODE_DATA, OPENCODE_DB, OPENCODE_CLI, OPENCODE_DESKTOP,
     WARP_CLI, HOP_PAUSE=1
"""

import ctypes
import getpass
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None

TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
PIN_HOST = "opencode.ai"
SYSTEM_ROOT = Path(os.environ.get("SystemRoot", r"C:\Windows"))
HOSTS = SYSTEM_ROOT / "System32" / "drivers" / "etc" / "hosts"
HOSTS_BAK = HOSTS.with_name("hosts.opencode-hop.bak")
HB, HE = "# >>> opencode-hop >>>", "# <<< opencode-hop <<<"
MAX_ATTEMPTS = int(os.environ.get("HOP_ATTEMPTS", "12"))
BURN_TTL = 26 * 3600

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200


def _env_float(name, default, floor):
    try:
        return max(floor, float(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


POLL = _env_float("HOP_POLL", 5.0, 1.0)
DEBOUNCE = _env_float("HOP_DEBOUNCE", 2.0, 0.0)
RETRY_BACKOFF = _env_float("HOP_RETRY", 30.0, 1.0)

PRESERVE_ENV = (
    "HOP_STATE", "HOP_ATTEMPTS", "HOP_POLL", "HOP_DEBOUNCE", "HOP_RETRY",
    "HOP_PAUSE", "OPENCODE_DATA", "OPENCODE_DB", "OPENCODE_CLI",
    "OPENCODE_DESKTOP", "WARP_CLI", "LOCALAPPDATA", "APPDATA", "USERPROFILE",
    "SystemRoot", "SystemDrive", "TEMP", "TMP", "PATHEXT", "ComSpec",
    "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "HTTP_PROXY", "HTTPS_PROXY",
    "NO_PROXY",
)


# ---------------------------------------------------------------- bootstrap

def log(m, *a):
    print(f"[{time.strftime('%H:%M:%S')}] {m % a if a else m}", flush=True)


def _alone_in_console():
    """True when this process owns a console nobody else is attached to."""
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


def run(cmd, timeout=25):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              creationflags=CREATE_NO_WINDOW,
                              encoding="utf-8", errors="replace")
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
    """Re-hydrate environment passed across the UAC boundary, then drop it."""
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
        local / "opencode",
        roam / "opencode",
        HOME / ".local" / "share" / "opencode",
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


def db_path():
    if os.environ.get("OPENCODE_DB"):
        return Path(os.environ["OPENCODE_DB"])
    for c in _candidate_data_dirs():
        db = c / "opencode.db"
        if db.is_file():
            return db
    return data_dir() / "opencode.db"


def _ro_uri(p):
    return "file:" + Path(p).as_posix() + "?mode=ro"


# ---------------------------------------------------------------- egress

def http_get(url, timeout=8):
    r = urllib.request.Request(url, headers={"User-Agent": "opencode-hop/2.0-win"})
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
    return str(a) if a.version == 4 else ":".join(str(a).split(":")[:4]) + "::/64"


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
    r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli",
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


def warp_status():
    r = warp("status", timeout=10)
    out = (r.stdout + "\n" + r.stderr).lower()
    if "connecting" in out:
        return "connecting"
    if "connected" in out and "disconnected" not in out:
        return "connected"
    if "disconnected" in out:
        return "disconnected"
    return "unknown"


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
    if warp_status() == "unknown":
        for svc in WARP_SERVICES:
            run(["sc", "stop", svc], timeout=15)
        time.sleep(1.5)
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
        if "missing registration" in (r.stdout + r.stderr).lower():
            break
        time.sleep(0.4)
    if warp("registration", "new", timeout=30).returncode != 0:
        time.sleep(1.5)
        warp("registration", "new", timeout=30)
    time.sleep(1)
    warp("mode", "warp", timeout=10)
    time.sleep(0.4)
    warp("connect", timeout=20)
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


def pin():
    try:
        addrs = sorted({i[4][0] for i in
                        socket.getaddrinfo(PIN_HOST, 443, socket.AF_INET6, socket.SOCK_STREAM)})[:8]
    except socket.gaierror:
        log("no IPv6 answer for %s, skipping pin", PIN_HOST)
        return
    if not addrs:
        return
    text = _strip_block(_read_hosts())
    _write_hosts(text.rstrip("\n") + "\n" + HB + "\n" +
                 "\n".join(f"{a} {PIN_HOST}" for a in addrs) + "\n" + HE + "\n")
    log("pinned %s to %d IPv6 edge address(es)", PIN_HOST, len(addrs))


def unpin():
    text = _read_hosts()
    if not text:
        return
    new = _strip_block(text)
    if new != text:
        _write_hosts(new)
        log("removed IPv6 pin")


# ---------------------------------------------------------------- rotation

def rotate(pin_after=True):
    ensure_warp()
    st = load_state()
    old_ip, _ = egress()
    old_block = block_of(old_ip) if old_ip else None
    log("current egress: %s", old_block or "unknown")

    for n in range(1, MAX_ATTEMPTS + 1):
        log("attempt %d/%d — new WARP identity", n, MAX_ATTEMPTS)
        if not fresh_registration():
            log("  tunnel did not come up")
            continue
        time.sleep(2.5)
        ip, warp_on = egress()
        if not ip:
            log("  no egress address")
            continue
        if warp_on is False:
            log("  warning: warp=off, traffic may not be tunnelled")
        blk = block_of(ip)
        if blk == old_block:
            log("  same block, retrying")
            st["burned"][blk] = time.time()
            save_state(st)
            continue
        if blk in st["burned"]:
            log("  %s already burned, retrying", blk)
            continue
        if old_block:
            st["burned"][old_block] = time.time()
        st["rotations"] = st.get("rotations", 0) + 1
        save_state(st)
        if pin_after:
            pin()
        log("now on %s (rotation #%d)", blk, st["rotations"])
        return True
    log("no fresh block after %d attempts", MAX_ATTEMPTS)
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
    """[{ProcessId, ParentProcessId, Name, CommandLine}] via CIM."""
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
                out.append({
                    "ProcessId": int(p.get("ProcessId")),
                    "ParentProcessId": int(p.get("ParentProcessId") or 0),
                    "Name": (p.get("Name") or ""),
                    "CommandLine": (p.get("CommandLine") or ""),
                })
            except (TypeError, ValueError):
                continue
        return out
    # fallback: names only, no tree
    r = run(["tasklist", "/fo", "csv", "/nh"], timeout=30)
    for line in (r.stdout or "").splitlines():
        cols = [c.strip('"') for c in line.split('","')]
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
    return chain


def proc_alive(pid, snap=None):
    snap = snap if snap is not None else snapshot()
    return any(p["ProcessId"] == pid for p in snap)


def stop_opencode():
    snap = snapshot()
    ps = [p["ProcessId"] for p in snap if _is_opencode(p) and p["ProcessId"] != os.getpid()]
    if not ps:
        return
    if set(ps) & ancestors(snap):
        die("this script is inside OpenCode's process tree; run it from an external terminal "
            "(PowerShell, cmd, or Windows Terminal)")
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
    roots = [
        (winreg.HKEY_CURRENT_USER, 0),
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
    ]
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
    path = m.group(1) if m else hint
    p = Path(path)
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
    for c in (roam / "npm" / "opencode.cmd",
              roam / "npm" / "opencode.exe",
              local / "opencode" / "bin" / "opencode.exe",
              HOME / ".opencode" / "bin" / "opencode.exe",
              HOME / ".bun" / "bin" / "opencode.exe"):
        if c.is_file():
            return str(c)
    return None


def _spawn(cmd, cwd=None, out=None):
    kwargs = dict(stdin=subprocess.DEVNULL,
                  stdout=out or subprocess.DEVNULL,
                  stderr=out or subprocess.DEVNULL,
                  cwd=str(cwd) if cwd else None,
                  creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
    return subprocess.Popen(cmd, **kwargs)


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

FREE_MARKERS = ("provider.free-limit", "freeusageimiterror", "free usage limit reached",
                "free_limit_exceeded", "free-limit")


def _has_free_limit_error(data_text):
    if not data_text:
        return False
    lower = data_text.lower()
    if any(m in lower for m in FREE_MARKERS):
        return True
    try:
        d = json.loads(data_text)
    except Exception:
        return False
    if not isinstance(d, dict):
        return False
    error = d.get("error")
    if isinstance(error, dict):
        etype = str(error.get("type", "")).lower()
        if "free" in etype and "limit" in etype:
            return True
    top = str(d.get("type", "")).lower()
    if "free" in top and "limit" in top:
        return True
    if str(d.get("outcome", "")).lower() == "failed":
        return True
    return False


def _connect_ro(db):
    return sqlite3.connect(_ro_uri(db), uri=True, timeout=5)


def _tables(con):
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _cols(con, t):
    return {r[1] for r in con.execute(f"PRAGMA table_info({t})")}


def limit_rows():
    db = db_path()
    if not db.is_file():
        return []
    try:
        con = _connect_ro(db)
    except sqlite3.Error:
        return []
    try:
        if "session_message" not in _tables(con):
            return []
        cols = _cols(con, "session_message")
        if "data" not in cols:
            return []
        sid = "session_id" if "session_id" in cols else "NULL"
        out = []
        for row in con.execute(f"SELECT id, {sid}, data FROM session_message"):
            if row[0] and _has_free_limit_error(row[2]):
                out.append((row[0], row[1]))
        return out
    except sqlite3.Error:
        return []
    finally:
        con.close()


def all_limit_sessions():
    return sorted({s for _, s in limit_rows() if s})


def session_dir(sid):
    db = db_path()
    if not db.is_file() or not sid:
        return None
    try:
        con = _connect_ro(db)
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
        finally:
            con.close()
    except sqlite3.Error:
        pass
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
        logf = outdir / f"{sid}.log"
        try:
            with open(logf, "ab") as out:
                _spawn([cli, "run", "--session", sid, "Continue"],
                       cwd=session_dir(sid), out=out)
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
    existing = sorted(BACKUPS.glob("opencode-*.db"))
    if existing:
        log("backup: existing backup kept (%s)", existing[-1].name)
        return
    dest = BACKUPS / f"opencode-{time.strftime('%Y%m%d-%H%M%S')}.db"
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


def clear_state():
    db = db_path()
    if not db.is_file():
        log("no database at %s (OpenCode v1 uses JSON, not handled)", db)
        return 0
    backup(db)
    con = sqlite3.connect(db, timeout=30)
    total, sessions = 0, set()
    try:
        tables = _tables(con)
        for t in ("session_message", "message", "part"):
            if t not in tables:
                continue
            cols = _cols(con, t)
            if "data" not in cols or "id" not in cols:
                continue
            hit = []
            for row in con.execute(f"SELECT id, data FROM {t}"):
                if row[0] and _has_free_limit_error(row[1]):
                    hit.append(row[0])
            if not hit:
                continue
            con.execute(f"DELETE FROM {t} WHERE id IN ({','.join('?' * len(hit))})", tuple(hit))
            total += len(hit)
            log("%s: %d limit row(s) removed", t, len(hit))
        if "session_message" in tables:
            cols = _cols(con, "session_message")
            if "session_id" in cols:
                for row in con.execute(
                        "SELECT DISTINCT session_id FROM session_message WHERE session_id IS NOT NULL"):
                    pass
        # collect affected sessions from the session tables themselves
        for t in ("session_v2", "session"):
            if t not in tables:
                continue
            cols = _cols(con, t)
            if "idle_outcome" in cols:
                sessions.update(r[0] for r in con.execute(
                    f"SELECT id FROM {t} WHERE idle_outcome='failed'"))
        if "session_v2" in tables and "idle_outcome" in _cols(con, "session_v2"):
            con.execute("UPDATE session_v2 SET idle_outcome='succeeded' WHERE idle_outcome='failed'")
            log("cleared session_v2 idle_outcome failed -> succeeded")
        if sessions:
            m = ",".join("?" * len(sessions))
            args = tuple(sessions)
            for t in ("session_v2", "session"):
                if t not in tables:
                    continue
                cols = _cols(con, t)
                for c in ("outcome", "status"):
                    if c in cols:
                        con.execute(f"UPDATE {t} SET {c}='succeeded' WHERE id IN ({m}) "
                                    f"AND {c} IS NOT NULL AND {c}!='succeeded'", args)
                if "error" in cols:
                    con.execute(f"UPDATE {t} SET error=NULL WHERE id IN ({m})", args)
        con.commit()
    finally:
        con.close()
    return total


def _wipe(d, label=None):
    if not d.is_dir():
        return
    for c in d.iterdir():
        try:
            shutil.rmtree(c) if c.is_dir() else c.unlink()
        except OSError:
            pass
    log("cleared %s", label or d)


def clear_caches():
    _wipe(cache_dir())
    _wipe(data_dir() / "cache")
    _wipe(data_dir() / "gpu")

    ud = Path(os.environ.get("APPDATA", HOME / "AppData" / "Roaming")) / "ai.opencode.desktop"
    for rel in ("Default/Cache", "Default/GPUCache", "Default/DawnWebGPUCache",
                "Default/Code Cache", "Default/Service Worker/CacheStorage",
                "GPUCache", "Cache"):
        _wipe(ud / rel)

    logs = data_dir() / "log"
    if logs.is_dir():
        for f in logs.glob("*.log"):
            try:
                f.write_text("", encoding="utf-8")
            except OSError:
                pass
        log("truncated logs")

    for old in (ud / "logs"):
        if old.is_dir():
            for f in old.glob("*.log"):
                try:
                    f.write_text("", encoding="utf-8")
                except OSError:
                    pass


def clear_hop_state():
    if STATE.exists():
        STATE.write_text(json.dumps({"burned": {}, "rotations": 0}, indent=2), encoding="utf-8")
        log("cleared hop state: %s", STATE)


# ---------------------------------------------------------------- auto mode

def _raise_interrupt(signum, frame):
    raise KeyboardInterrupt


def auto_cycle(extra_sessions, pin_after):
    stop_opencode()
    sessions = sorted(set(extra_sessions) | set(all_limit_sessions()))
    if not rotate(pin_after=pin_after):
        log("rotation failed")
        if restart_opencode():
            wait_service()
        return False
    n = clear_state()
    clear_caches()
    clear_hop_state()
    log("reset complete — %d limit row(s) cleared", n)
    if restart_opencode():
        if sessions and not wait_service():
            log("warning: OpenCode service not ready yet")
        continue_sessions(sessions)
    return True


def auto_watch(pin_after):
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
        if auto_cycle(sessions, pin_after):
            known.update(i for i, _ in new)
        else:
            log("cycle failed — retrying in %gs", RETRY_BACKOFF)
            time.sleep(RETRY_BACKOFF)


# ---------------------------------------------------------------- main

def main():
    if os.name != "nt":
        die("this build is for Windows; use the POSIX script on Linux/macOS")
    if not is_admin():
        elevate()

    args = sys.argv[1:]
    do_pin = "--no-pin" not in args
    do_off = "--off" in args
    do_auto = "--auto" in args
    started = time.time()

    stop_opencode()
    if not rotate(pin_after=do_pin):
        die("rotation failed — nothing cleared. Try again, or set HOP_ATTEMPTS=20 and rerun.")
    sessions = all_limit_sessions() if do_auto else []
    n = clear_state()
    clear_caches()
    clear_hop_state()

    if do_auto:
        log("initial reset done in %.1fs — %d row(s) cleared", time.time() - started, n)
        if restart_opencode():
            if sessions and not wait_service():
                log("warning: OpenCode service not ready yet")
            continue_sessions(sessions)
        prev = []
        for s in (signal.SIGTERM, getattr(signal, "SIGBREAK", None)):
            if s is None:
                continue
            try:
                prev.append((s, signal.signal(s, _raise_interrupt)))
            except (ValueError, OSError):
                pass
        try:
            auto_watch(do_pin)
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
