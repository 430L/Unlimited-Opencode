#!/usr/bin/env python3
# opencode_hop.py — OpenCode free-limit reset for Linux
#
#   python3 opencode_hop.py            # rotate WARP, clear client state, exit
#   python3 opencode_hop.py --auto     # watch and auto-reset on the next limit
#   python3 opencode_hop.py --no-pin   # skip the /etc/hosts IPv6 pin
#   python3 opencode_hop.py --off      # unpin + disconnect WARP when done
#
# Deletes the Cloudflare WARP registration to get a fresh IPv6 /64, verifies
# the block actually changed, blacklists burned blocks, then stops OpenCode,
# removes provider.free-limit rows from opencode.db, and drops caches.
# With --auto it stays attached in the foreground, watches the DB for the
# next limit, resets again, relaunches OpenCode, and sends "Continue" to
# every chat that was stopped.
#
# Needs python3 + cloudflare-warp. Prompts for sudo once and re-execs itself.

import ipaddress
import json
import os
import pwd
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
PIN_HOST = "opencode.ai"
HOSTS = Path("/etc/hosts")
HB, HE = "# >>> opencode-hop >>>", "# <<< opencode-hop <<<"
MAX_ATTEMPTS = int(os.environ.get("HOP_ATTEMPTS", "12"))
BURN_TTL = 26 * 3600


def _env_float(name, default, floor):
    try:
        return max(floor, float(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


POLL = _env_float("HOP_POLL", 5.0, 1.0)
DEBOUNCE = _env_float("HOP_DEBOUNCE", 2.0, 0.0)
RETRY_BACKOFF = _env_float("HOP_RETRY", 30.0, 1.0)

PRESERVE_ENV = (
    "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
    "XAUTHORITY", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION",
    "LANG", "LC_ALL", "LC_CTYPE", "HOP_STATE", "HOP_ATTEMPTS", "HOP_POLL",
    "HOP_DEBOUNCE", "HOP_RETRY", "OPENCODE_DATA", "OPENCODE_DB",
    "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME",
)


# ---------------------------------------------------------------- bootstrap

def real_user():
    if os.geteuid() != 0:
        return pwd.getpwuid(os.getuid()).pw_name, Path.home(), os.getuid()
    n = os.environ.get("SUDO_USER")
    if n:
        p = pwd.getpwnam(n)
        return n, Path(p.pw_dir), p.pw_uid
    return "root", Path("/root"), 0


USER, HOME, UID = real_user()
STATE = Path(os.environ.get("HOP_STATE", HOME / ".local/share/opencode-hop/state.json"))
BACKUPS = STATE.parent / "backups"


def log(m, *a):
    print(f"[{time.strftime('%H:%M:%S')}] {m % a if a else m}", flush=True)


def die(m):
    print(f"[{time.strftime('%H:%M:%S')}] error: {m}", file=sys.stderr, flush=True)
    sys.exit(1)


def run(cmd, timeout=25):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", "missing")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")


def elevate():
    env_args = [f"{k}={os.environ[k]}" for k in PRESERVE_ENV if os.environ.get(k)]
    log("elevating with sudo…")
    argv = ["sudo", "env", *env_args, sys.executable, os.path.abspath(__file__), *sys.argv[1:]]
    os.execvp("sudo", argv)


# ---------------------------------------------------------------- paths

def data_dir():
    return Path(os.environ.get("OPENCODE_DATA") or
                Path(os.environ.get("XDG_DATA_HOME", HOME / ".local/share")) / "opencode")


def cache_dir():
    return Path(os.environ.get("XDG_CACHE_HOME", HOME / ".cache")) / "opencode"


def db_path():
    return Path(os.environ.get("OPENCODE_DB") or data_dir() / "opencode.db")


# ---------------------------------------------------------------- egress

def http_get(url, timeout=8):
    r = urllib.request.Request(url, headers={"User-Agent": "opencode-hop/2.0"})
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
        return json.loads(STATE.read_text())
    except Exception:
        return {"burned": {}, "rotations": 0}


def save_state(s):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    now = time.time()
    s["burned"] = {b: t for b, t in s.get("burned", {}).items() if now - t < BURN_TTL}
    STATE.write_text(json.dumps(s, indent=2))


# ---------------------------------------------------------------- warp

def warp_bin():
    return shutil.which("warp-cli") or next(
        (c for c in ("/usr/bin/warp-cli", "/usr/local/bin/warp-cli",
                     "/opt/cloudflare-warp/bin/warp-cli") if os.path.exists(c)), None)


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


def ensure_warp():
    if not warp_bin():
        die("cloudflare-warp is not installed. Debian/Ubuntu:\n"
            "  curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | sudo gpg --dearmor -o /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg\n"
            "  echo \"deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $(. /etc/os-release && echo $VERSION_CODENAME) main\" | sudo tee /etc/apt/sources.list.d/cloudflare-client.list\n"
            "  sudo apt update && sudo apt install -y cloudflare-warp\n"
            "Arch: yay -S cloudflare-warp-bin")
    run(["systemctl", "enable", "--now", "warp-svc"])
    if warp_status() == "unknown":
        run(["systemctl", "restart", "warp-svc"])
        time.sleep(2)


def fresh_registration():
    warp("disconnect", timeout=15)
    time.sleep(1)
    warp("registration", "delete", timeout=20)
    for _ in range(20):
        r = warp("registration", "show", timeout=8)
        if "missing registration" in (r.stdout + r.stderr).lower():
            break
        time.sleep(0.4)
    if warp("registration", "new", timeout=25).returncode != 0:
        time.sleep(1.5)
        warp("registration", "new", timeout=25)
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

def pin():
    try:
        addrs = sorted({i[4][0] for i in
                        socket.getaddrinfo(PIN_HOST, 443, socket.AF_INET6, socket.SOCK_STREAM)})[:8]
    except socket.gaierror:
        log("no IPv6 answer for %s, skipping pin", PIN_HOST)
        return
    if not addrs:
        return
    text = re.sub(re.escape(HB) + r".*?" + re.escape(HE) + r"\n?", "", HOSTS.read_text(), flags=re.S)
    HOSTS.write_text(text.rstrip("\n") + "\n" + HB + "\n" +
                     "\n".join(f"{a} {PIN_HOST}" for a in addrs) + "\n" + HE + "\n")
    log("pinned %s to %d IPv6 edge address(es)", PIN_HOST, len(addrs))


def unpin():
    try:
        text = HOSTS.read_text()
    except OSError:
        return
    new = re.sub(re.escape(HB) + r".*?" + re.escape(HE) + r"\n?", "", text, flags=re.S)
    if new != text:
        HOSTS.write_text(new)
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


# ---------------------------------------------------------------- clearing

FREE = ("data LIKE '%provider.free-limit%' OR data LIKE '%FreeUsageLimitError%' "
        "OR data LIKE '%Free usage limit reached%' OR data LIKE '%free_limit_exceeded%'")


def _has_free_limit_error(data_text):
    """Check if data contains a free-limit error, including nested JSON structures.

    Matches both literal strings and JSON-nested error.type fields like:
    {"error": {"type": "provider.free-limit", "message": "Free usage limit reached..."}}
    """
    if not data_text:
        return False
    lower = data_text.lower()
    # Fall back to LIKE pattern matching
    if ("provider.free-limit" in lower or
        "freeusageimiterror" in lower or
        "free usage limit reached" in lower):
        return True
    # Try JSON parsing for nested error structures
    try:
        d = json.loads(data_text)
        if isinstance(d, dict):
            # Check nested error.type
            error = d.get("error", {})
            if isinstance(error, dict):
                etype = error.get("type", "").lower()
                if "free" in etype and "limit" in etype:
                    return True
            # Check top-level type
            if d.get("type", "").lower().find("free") >= 0 and d.get("type", "").find("limit") >= 0:
                return True
            # Check outcome
            if d.get("outcome", "").lower() == "failed":
                return True
    except (json.JSONDecodeError, Exception):
        pass
    return False


OPENCODE_NAMES = {"opencode", "opencode-desktop", "ai.opencode", "opencode-cli", "opencode-pty"}


def pids():
    me, out = os.getpid(), []
    for e in Path("/proc").iterdir():
        if not e.name.isdigit() or int(e.name) == me:
            continue
        try:
            raw = (e / "cmdline").read_bytes()
        except OSError:
            continue
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        if not argv:
            continue
        base = os.path.basename(argv[0])
        joined = " ".join(argv)
        if (base in OPENCODE_NAMES
                or base.startswith("opencode-")
                or "/opt/OpenCode/" in argv[0]
                or "opencode serve" in joined
                or "opencode-cli serve" in joined):
            out.append(int(e.name))
    return out


def ancestors():
    chain, pid = set(), os.getpid()
    for _ in range(64):
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
        if ppid <= 1 or ppid in chain:
            break
        chain.add(ppid)
        pid = ppid
    return chain


def proc_alive(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        state = stat.rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return False
    return state != "Z"


def stop_opencode():
    ps = pids()
    if not ps:
        return
    if set(ps) & ancestors():
        die("this script is inside OpenCode's process tree; run it from an external terminal")
    log("stopping OpenCode (%d process(es))", len(ps))
    for p in ps:
        try:
            os.kill(p, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.time() + 5
    while time.time() < deadline and any(proc_alive(p) for p in ps):
        time.sleep(0.2)
    for p in ps:
        if proc_alive(p):
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass
    time.sleep(0.4)


# ---------------------------------------------------------------- desktop control

def user_env():
    path_parts = [str(HOME / ".local" / "bin"), str(HOME / "bin"),
                  "/usr/local/bin", "/usr/bin", "/bin", "/usr/local/sbin",
                  "/usr/sbin", "/sbin", os.environ.get("PATH", "")]
    env = {
        "HOME": str(HOME),
        "USER": USER,
        "LOGNAME": USER,
        "SHELL": os.environ.get("SHELL", "/bin/sh"),
        "PATH": ":".join(p for p in path_parts if p),
    }
    for k in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
              "XAUTHORITY", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION",
              "LANG", "LC_ALL", "LC_CTYPE", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
              "XDG_DATA_HOME", "XDG_STATE_HOME"):
        v = os.environ.get(k)
        if v:
            env[k] = v
    if "XDG_RUNTIME_DIR" not in env and Path(f"/run/user/{UID}").is_dir():
        env["XDG_RUNTIME_DIR"] = f"/run/user/{UID}"
    return env


def as_user_argv(cmd):
    if os.geteuid() != 0 or USER == "root":
        return list(cmd)
    e = user_env()
    env_cmd = ["env", *[f"{k}={v}" for k, v in e.items()], *cmd]
    ru = shutil.which("runuser")
    if ru:
        return [ru, "-u", USER, "--", *env_cmd]
    return ["sudo", "-u", USER, "--", *env_cmd]


def opencode_cli():
    base = HOME / ".config" / "ai.opencode.desktop" / "cli"
    if base.is_dir():
        try:
            dirs = sorted((d for d in base.iterdir() if d.is_dir()),
                          key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            dirs = []
        for d in dirs:
            c = d / "opencode-cli"
            if c.is_file() and os.access(c, os.X_OK):
                return str(c)
    for name in ("opencode-cli", "opencode"):
        w = shutil.which(name)
        if w:
            return w
    for c in (HOME / ".opencode" / "bin" / "opencode", "/usr/local/bin/opencode-cli",
              "/usr/bin/opencode-cli"):
        p = Path(c)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


def desktop_binary():
    for base in (Path("/usr/share/applications"), Path("/usr/local/share/applications"),
                 HOME / ".local" / "share" / "applications"):
        if not base.is_dir():
            continue
        try:
            files = sorted(base.glob("*.desktop"))
        except OSError:
            continue
        for f in files:
            if "opencode" not in f.name.lower():
                continue
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                if line.startswith("Exec="):
                    exe = line[5:].strip().split()[0].strip('"')
                    if exe and Path(exe).is_file() and os.access(exe, os.X_OK):
                        return exe
    for c in ("/opt/OpenCode/ai.opencode", "/opt/opencode/ai.opencode"):
        if Path(c).is_file() and os.access(c, os.X_OK):
            return c
    for name in ("opencode-desktop", "ai.opencode"):
        w = shutil.which(name)
        if w:
            return w
    return None


def restart_opencode():
    exe = desktop_binary()
    if not exe:
        log("OpenCode desktop binary not found")
        return False
    try:
        subprocess.Popen(as_user_argv([exe]), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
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
        r = run(as_user_argv([cli, "service", "status"]), timeout=5)
        out = (r.stdout or "") + (r.stderr or "")
        if "http://" in out or "https://" in out:
            return True
        time.sleep(0.5)
    return False


def limit_rows():
    db = db_path()
    if not db.exists():
        return []
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return []
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "session_message" not in tables:
            return []
        cols = {r[1] for r in con.execute("PRAGMA table_info(session_message)")}
        if "data" not in cols:
            return []
        sid = "session_id" if "session_id" in cols else "NULL"
        return [(r[0], r[1]) for r in con.execute(
            f"SELECT id, {sid} FROM session_message WHERE {FREE}") if r[0]]
    except sqlite3.Error:
        return []
    finally:
        con.close()


def all_limit_sessions():
    return sorted({s for _, s in limit_rows() if s})


def session_dir(sid):
    db = db_path()
    if not db.exists() or not sid:
        return None
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for t in ("session_v2", "session"):
                if t not in tables:
                    continue
                cols = {r[1] for r in con.execute(f"PRAGMA table_info({t})")}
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
                subprocess.Popen(as_user_argv([cli, "run", "--session", sid, "Continue"]),
                                 stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                                 cwd=session_dir(sid), start_new_session=True)
            log("sent Continue to %s", sid)
            sent += 1
        except OSError as e:
            log("failed to send Continue to %s: %s", sid, e)
        if i + 1 < len(sessions):
            time.sleep(2.0)
    return sent


def backup(db):
    BACKUPS.mkdir(parents=True, exist_ok=True)
    existing = sorted(BACKUPS.glob("opencode-*.db"))
    if existing:
        log("backup: existing backup kept (%s)", existing[-1].name)
        return
    dest = BACKUPS / f"opencode-{time.strftime('%Y%m%d-%H%M%S')}.db"
    tmp = dest.with_name(dest.name + ".tmp")
    try:
        src = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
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
    if not db.exists():
        log("no database at %s (OpenCode v1 uses JSON, not handled)", db)
        return 0
    backup(db)
    con = sqlite3.connect(db, timeout=20)
    total, sessions = 0, set()
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for t in ("session_message", "message", "part"):
            if t not in tables:
                continue
            cols = {r[1] for r in con.execute(f"PRAGMA table_info({t})")}
            if "data" not in cols:
                continue
            where = FREE
            if "type" in cols:
                where = f"({where}) AND (type LIKE '%error%' OR data LIKE '%provider.free-limit%')"
            rows = list(con.execute(
                f"SELECT id{', session_id' if 'session_id' in cols else ''} FROM {t} WHERE {where}"))
            if not rows:
                continue
            if "session_id" in cols:
                sessions.update(r[1] for r in rows)
            con.execute(f"DELETE FROM {t} WHERE {where}")
            total += len(rows)
            log("%s: %d limit row(s) removed", t, len(rows))
        # Post-process: find rows where _has_free_limit_error(data) is True
        # but the LIKE patterns missed them (these are typically JSON-nested errors)
        missed_rows = []
        for t in ("session_message", "message", "part"):
            if t not in tables:
                continue
            cols = {r[1] for r in con.execute(f"PRAGMA table_info({t})")}
            if "data" not in cols or "id" not in cols:
                continue
            # Get all rows with data column
            all_rows = con.execute(
                f"SELECT id, data FROM {t}").fetchall()
            for row_id, data_text in all_rows:
                if row_id not in sessions and _has_free_limit_error(data_text):
                    missed_rows.append(row_id)
        if missed_rows:
            con.execute(f"DELETE FROM session_message WHERE id IN ({','.join('?' * len(missed_rows))})",
                       tuple(missed_rows))
            total += len(missed_rows)
            log("session_message: %d previously-missed limit row(s) removed (JSON-nested)", len(missed_rows))

        # Clear session_v2 idle_outcome='failed' -> 'succeeded'
        if "session_v2" in tables:
            cols = {r[1] for r in con.execute("PRAGMA table_info(session_v2)")}
            if "idle_outcome" in cols:
                con.execute("UPDATE session_v2 SET idle_outcome='succeeded' WHERE idle_outcome='failed'")
                log("Cleared session_v2 idle_outcome failed -> succeeded")

        if sessions:
            m = ",".join("?" * len(sessions))
            for t in ("session_v2", "session"):
                if t not in tables:
                    continue
                cols = {r[1] for r in con.execute(f"PRAGMA table_info({t})")}
                for c in ("outcome", "status"):
                    if c in cols:
                        con.execute(f"UPDATE {t} SET {c}='succeeded' WHERE id IN ({m}) "
                                    f"AND {c} IS NOT NULL AND {c}!='succeeded'", tuple(sessions))
                if "error" in cols:
                    con.execute(f"UPDATE {t} SET error=NULL WHERE id IN ({m})", tuple(sessions))
        con.commit()
    finally:
        con.close()
    return total


def clear_caches():
    """Clear all OpenCode cache and state directories."""
    # Original directories
    for d in (cache_dir(), data_dir() / "cache"):
        if d.is_dir():
            for c in d.iterdir():
                try:
                    shutil.rmtree(c) if c.is_dir() else c.unlink()
                except OSError:
                    pass
            log("cleared %s", d)

    # Additional Electron/OpenCode cache locations
    additional_dirs = [
        data_dir() / "cache" / "v8",
        data_dir() / "gpu",
        HOME / ".config" / "ai.opencode.desktop" / "Default" / "Cache",
        HOME / ".config" / "ai.opencode.desktop" / "Default" / "GPUCache",
        HOME / ".config" / "ai.opencode.desktop" / "Default" / "DawnWebGPUCache",
    ]
    for d in additional_dirs:
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)
            log("cleared %s", d)

    # Truncate log files
    logs = data_dir() / "log"
    if logs.is_dir():
        for f in logs.glob("*.log"):
            try:
                f.write_text("")
            except OSError:
                pass
        log("truncated logs")


def clear_hop_state():
    """Clear the opencode-hop state file to prevent burned block reuse."""
    if STATE.exists():
        STATE.write_text(json.dumps({"burned": {}, "rotations": 0}, indent=2))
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
    if os.geteuid() != 0:
        elevate()

    args = sys.argv[1:]
    do_pin = "--no-pin" not in args
    do_off = "--off" in args
    do_auto = "--auto" in args
    started = time.time()

    stop_opencode()
    if not rotate(pin_after=do_pin):
        die("rotation failed — nothing cleared. Try again, or `HOP_ATTEMPTS=20 python3 opencode_hop.py`.")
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
        try:
            prev = signal.signal(signal.SIGTERM, _raise_interrupt)
            try:
                auto_watch(do_pin)
            finally:
                signal.signal(signal.SIGTERM, prev)
        except KeyboardInterrupt:
            log("watcher stopped")
        if do_off:
            unpin()
            warp("disconnect", timeout=15)
            log("WARP disconnected and pin removed")
        return

    if do_off:
        unpin()
        warp("disconnect", timeout=15)
        log("WARP disconnected and pin removed")
    log("done in %.1fs — %d limit row(s) cleared", time.time() - started, n)
    log("reopen OpenCode and start a NEW session; a long chat burns the fresh quota fast")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
