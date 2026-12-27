#!/usr/bin/env python3
"""Local switch for an existing node. Example: python3 migrate.py plan node.json"""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

RELEASE = "mp51"
BACKUPS = Path("/root/rustdesk/backups")
BIN = Path("/opt/rustdeskrev/mp51")
UNITS = Path("/etc/systemd/system")
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
OPTIONS = {
    "hbbs": dict.fromkeys(("MP_SECONDARY_PROBE", "MP_RESEEK", "MP_FRAME_STREAMS",
                          "MP_INITIAL_PROBE", "MP_PREDICTABLE_NAT", "MP_BACKUP_CONTROL",
                          "MP_RELAY_CANDIDATES", "MP_QUIC_RELAY", "DISABLE_UPDATE_CHECK"), "Y")
            | {"MP_CONGESTION": "bbr"},
    "hbbr": {"MP_QUIC_RELAY": "Y"},
    "api": {"REV_DIAGNOSTICS": "1", "REV_EXPECT_EXISTING_ACCOUNTS": "1"},
}


class Refused(Exception):
    pass


def check(ok, msg):
    if not ok:
        raise Refused(msg)


def run(*argv, stdin=None, timeout=90):
    # Never inherit remote Docker contexts, systemd buses or caller overrides.
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
           "LANG": "C.UTF-8", "SYSTEMD_PAGER": ""}
    try:
        p = subprocess.run(argv, input=stdin or b"", capture_output=True,
                           timeout=timeout, env=env, cwd="/", check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Refused("local command unavailable or timed out: " + argv[0]) from None
    check(p.returncode == 0, "local command failed: " + argv[0] + " (output withheld)")
    return p.stdout.decode().strip()


def path(name, *, trusted=False, new=False):
    p = Path(name)
    check(p.is_absolute() and re.fullmatch(r"/[A-Za-z0-9._+/-]+", str(p)) and
          ".." not in p.parts and len(p.parts) >= 3, "unsafe absolute path")
    for q in [*reversed(p.parents), p]:
        if not q.exists() and not q.is_symlink():
            check(new, "missing required path: " + str(q))
            continue
        st = q.lstat()
        check(not stat.S_ISLNK(st.st_mode), "symlink refused: " + str(q))
        if trusted:
            check(st.st_uid == 0 and not st.st_mode & 0o022, "root ownership/mode: " + str(q))
    return p


def make_dir(p, mode=0o700):
    path(p, trusted=True, new=True)
    p.mkdir(parents=True, exist_ok=True, mode=mode)
    return path(p, trusted=True)


def sync_dir(p):
    fd = os.open(p, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(p, data, mode=0o600, *, replace=False):
    with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            if replace:
                tmp.replace(p)
            else:
                os.link(tmp, p)
        finally:
            tmp.unlink(missing_ok=True)
    sync_dir(p.parent)


def digest(p):
    value = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def as_json(obj):
    return (json.dumps(obj, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode()


def snapshot(db, target):
    stop = time.monotonic() + 90

    def progress(*_):
        check(time.monotonic() < stop, "database busy")

    src = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=4)
    dst = sqlite3.connect(target)
    try:
        src.backup(dst, pages=512, progress=progress, sleep=0.1)
        check(dst.execute("PRAGMA quick_check").fetchall() == [("ok",)], "bad database")
    finally:
        src.close()
        dst.close()


def inputs(c):
    files = set()
    for f in c["preserve"]:
        p = path(f)
        for x in p.rglob("*") if p.is_dir() else [p]:
            check(not x.is_symlink(), "symlink in backup")
            if not x.is_dir():
                files.add(path(x))
    if c["role"] == "hbbs":
        for name in ("id_ed25519", "id_ed25519.pub"):
            key = path(Path(c["identity"]) / name)
            check(key.is_file() and key.stat().st_size > 0, "missing server identity")
            files.add(key)
    if c["driver"] == "compose":
        check(c["files"], "missing compose files")
        adjacent = Path(c["files"][0]).parent / ".env"
        if adjacent.exists() and not c.get("env_files"):
            files.add(path(adjacent, trusted=True))
        files.update(path(f, trusted=True) for f in c["files"] + c.get("env_files", []))
    else:
        files.add(path(c["installed"], trusted=True))
        unit = c["service"]
        unit_files = run("systemctl", "show", unit, "-p", "FragmentPath", "--value").split()
        unit_files += run("systemctl", "show", unit, "-p", "DropInPaths", "--value").split()
        check(unit_files, "no systemd unit")
        files.update(path(f, trusted=True) for f in unit_files)
    for p in files:
        check(p.is_file() and p.stat().st_size < (1 << 31), "unsupported backup input")
        check(not re.search(r"(\.db|\.sqlite3?)(-wal|-shm|-journal)?$", p.name, re.I),
              "list database separately, keep only config in preserve")
    return {str(p): digest(p) for p in sorted(files)}


def backup(c, files, root):
    databases = {path(x) for x in c.get("databases", [])}
    if c["role"] in ("api", "hbbs"):
        check(databases, "a consistent database backup is required")
    meta = {}
    for p in sorted(set(map(Path, files)) | databases):
        dest = root / "snapshot" / p.relative_to("/")
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = p.stat()
        check(stat.S_ISREG(st.st_mode), "not a regular file")
        if p in databases:
            snapshot(p, dest)
        else:
            shutil.copyfile(p, dest)
            check(digest(dest) == files[str(p)], "backup input drifted")
        dest.chmod(0o600)
        with dest.open("rb") as f:
            os.fsync(f.fileno())
        sync_dir(dest.parent)
        meta[str(p)] = [st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), digest(dest)]
    write(root / "snapshot.json", as_json(meta))


def bound_state(pid, c):
    # Match the actual working directory and open database inode, including
    # bind mounts and Docker named volumes. Never trust a stale backup path.
    if c["role"] == "hbbs":
        check(os.path.samefile(f"/proc/{pid}/cwd", c["identity"]),
              "identity directory differs from live process")
    if c["role"] in ("hbbs", "api"):
        current = path(c["databases"][0])
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                if os.path.samefile(fd, current):
                    return
            except FileNotFoundError:
                continue
        raise Refused("first database is not the one opened by the live service")


def ports(pid, c, upgraded):
    role, port = c["role"], c["port"]
    need = {("tcp", port)}
    if role == "hbbs":
        need.update({("tcp", port-1), ("udp", port)})
    if upgraded and role != "api":
        need.add(("udp", port-1 if role == "hbbs" else port))
    proc = Path("/proc") / str(pid)
    sockets = set()
    for f in (proc / "fd").iterdir():
        try:
            sockets.add(os.readlink(f))
        except FileNotFoundError:
            pass
    for table in ("tcp", "tcp6", "udp", "udp6"):
        f = proc / "net" / table
        if not f.exists():
            continue
        for row in f.read_text().splitlines()[1:]:
            col = row.split()
            if ("socket:[" + col[9] + "]") not in sockets:
                continue
            if col[3] == ("0A" if table.startswith("tcp") else "07"):
                need.discard((table[:3], int(col[1].split(":")[1], 16)))
    return not need


def compose(c, args, *, override=None, data=None):
    cmd = DOCKER + ["compose", "-p", c["project"]]
    for env in c.get("env_files", []):
        cmd += ["--env-file", env]
    for file in c["files"]:
        cmd += ["-f", file]
    if override:
        cmd += ["-f", str(override)]
    return run(*cmd, *args, stdin=data, timeout=150)


def inspect_image(img):
    return run(*DOCKER, "image", "inspect", img, "--format", "{{.Id}}")


def get_unit(c):
    return int(run("systemctl", "show", "-p", "MainPID", "--value", c["service"]))


def container(c, override=None):
    ids = compose(c, ["ps", "-q", c["service"]], override=override).split()
    check(len(ids) == 1 and re.fullmatch("[a-f0-9]{12,64}", ids[0]), "expected one live container")
    return json.loads(run(*DOCKER, "inspect", ids[0]))[0]


def observe(c, old, upgraded, target):
    if c["driver"] == "systemd":
        pid = get_unit(c)
        if pid > 1:
            bound_state(pid, c)
        return (pid > 1 and ports(pid, c, upgraded) and
                digest(Path(f"/proc/{pid}/exe")) == (c["sha256"] if upgraded else old["binary"]))
    live = container(c, target if upgraded else None)
    state = live["State"]
    if (not state["Running"] or state.get("Health", {}).get("Status", "healthy") != "healthy"
            or live["Image"] != (old["next_image"] if upgraded else old["image"])):
        return False
    # docker top lists host PIDs, including the child of tini or the launcher.
    for row in run(*DOCKER, "top", live["Id"], "-eo", "pid").splitlines()[1:]:
        pid = int(row.strip())
        if ports(pid, c, upgraded):
            bound_state(pid, c)
            if c["role"] == "api":
                return True
            return digest(Path(f"/proc/{pid}/exe")) == (c["sha256"] if upgraded else old["binary"])
    return False


def wait_ready(c, old, upgraded, target):
    consecutive = 0
    for _ in range(35):
        try:
            ok = observe(c, old, upgraded, target)
        except (Refused, FileNotFoundError, ProcessLookupError):
            ok = False
        consecutive = consecutive + 1 if ok else 0
        if consecutive >= 3:
            return
        time.sleep(1)
    raise Refused("readiness or binary identity check failed")

def service_base(c):
    if c["driver"] == "systemd":
        return {}
    data = json.loads(compose(c, ["config", "--format", "json"]))
    s = data["services"][c["service"]]
    check("image" in s, "missing local image")
    return s


def process_for(c, live):
    for row in run(*DOCKER, "top", live["Id"], "-eo", "pid").splitlines()[1:]:
        pid = int(row.strip())
        if ports(pid, c, False):
            return pid
    raise Refused("cannot identify the existing process")


def compose_spec(c, binary, opts):
    name = c["service"]
    spec = service_base(c)
    live = container(c)
    old_image = inspect_image(spec["image"])
    check(old_image == live["Image"], "old image tag drifted, pin the running image first")
    # Refuse replacing a container started from a different project or directory.
    labels = live["Config"]["Labels"]
    check(labels["com.docker.compose.project"] == c["project"] and
          labels["com.docker.compose.service"] == name and
          labels.get("com.docker.compose.project.config_files", "").split(",") == c["files"],
          "compose project/file list does not match live service")
    if c["role"] != "api":
        check(spec.get("network_mode") == "host", "signaling/relay needs host mode")
    env = dict(x.split("=", 1) for x in live["Config"]["Env"] if "=" in x)
    for key, val in spec.get("environment", {}).items():
        check(env.get(key) == val, "environment drift; check compose .env")
    fields = {"environment": opts}
    rid = old_image
    pid = process_for(c, live)
    bound_state(pid, c)
    old = {"tag": spec["image"], "image": old_image, "binary": digest(Path(f"/proc/{pid}/exe")),
           "base": hashlib.sha256(as_json(spec)).hexdigest()}
    if c["role"] == "api":
        rid = inspect_image(c["image"])
        check(rid == "sha256:" + c["sha256"], "API image ID mismatch")
        fields.update({"image": c["image"], "pull_policy": "never"})
        check(any(m["Destination"] == "/app/data" and m["RW"] for m in live["Mounts"]),
              "API has no persistent data")
        check(not any(m["Destination"] in ("/app", "/app/apimain", "/app/resources")
                      or m["Destination"].startswith("/app/resources/admin") for m in live["Mounts"]),
              "API binary or admin assets shadowed")
    else:
        dst = c["installed"]
        check(re.fullmatch(r"/[A-Za-z0-9_./-]+", dst) and ".." not in dst and
              Path(dst).name == c["role"], "bad executable path")
        check(os.readlink("/proc/" + str(pid) + "/exe") == dst, "container executable differs")
        check(not any(m["Destination"] == dst for m in live["Mounts"]), "already mounted binary")
        fields["volumes"] = [{"type": "bind", "source": str(binary), "target": dst,
                              "read_only": True, "bind": {"create_host_path": False}}]
    old["next_image"] = rid
    overlay = as_json({"services": {name: fields}})
    after = json.loads(compose(c, ["config", "--format", "json"], override="-", data=overlay))
    updated = after["services"][name]
    before_env = spec.get("environment", {})
    check(updated["environment"] == {**before_env, **opts}, "unexpected environment change")
    for k in set(spec) | set(updated):
        if k in fields:
            continue
        check(updated.get(k) == spec.get(k), "unexpected compose change: " + k)
    if "volumes" in fields:
        mounts = updated["volumes"]
        extras = [m for m in mounts if m["target"] == dst]
        check(len(extras) == 1 and extras[0].get("read_only") and extras[0]["source"] == str(binary)
              and [v for v in mounts if v not in extras] == spec.get("volumes", []),
              "mount drift or substitution")
    else:
        check(updated["image"] == c["image"], "image substitution")
    return overlay, old, env


def prepare(c):
    role, svc = c["role"], c["service"]
    check(role in OPTIONS and c["driver"] in ("compose", "systemd"), "bad role/driver")
    check(1025 <= c["port"] <= 65532 and re.fullmatch("[a-f0-9]{64}", c["sha256"]),
          "bad port or missing SHA256")
    check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}", svc), "invalid service name")
    check(isinstance(c["preserve"], list) and c["preserve"], "list configuration paths to preserve")
    if role == "api":
        check(re.fullmatch(r"[a-z0-9][a-z0-9._/-]*:[a-zA-Z0-9_][a-zA-Z0-9._-]*", c["image"]),
              "require an explicit local image tag")
    if c["driver"] == "compose":
        check(c["files"] and re.fullmatch("[a-z0-9][a-z0-9_-]{0,60}", c["project"]),
              "bad project or missing files")
        target = Path(c["files"][0]).parent / f"compose.rev-{svc}.json"
    else:
        check(svc.endswith(".service") and role != "api", "systemd requires an existing .service")
        target = UNITS / (svc + ".d") / "90-rustdeskrev.conf"
    path(target, trusted=True, new=True)
    check(not target.exists(), "migration already present")
    files = inputs(c)
    for db in c.get("databases", []):
        check(path(db).is_file(), "database required")
    if role != "hbbr":
        check(c.get("databases"), "list the existing database")
    binary = None
    if role != "api":
        source = path(c["binary"], trusted=True)
        check(source.is_file() and source.name == role and digest(source) == c["sha256"],
              "unverified artifact")
        binary = path(BIN / (role + "-" + c["sha256"][:16]), trusted=True, new=True)
    opts = OPTIONS[role]
    # hbbs and hbbr can load an additional .env from their working directory.
    # Do not rewrite operator policy or allow the .env to defeat the overlay.
    if role != "api":
        for f in files:
            if Path(f).name != ".env":
                continue
            for line in Path(f).read_text().splitlines():
                k, _, v = line.partition("=")
                k, v = k.strip(), v.strip().strip("'\"")
                if k in opts:
                    check(v == opts[k], "MP policy in .env conflicts with release")
                elif k in ("DISABLE_MULTIPATH", "ALWAYS_USE_RELAY"):
                    check(v.upper() != "Y", "routing restriction in .env")
    if c["driver"] == "systemd":
        pid = get_unit(c)
        check(pid > 1 and os.path.samefile(f"/proc/{pid}/exe", c["installed"]),
              "old executable mismatch")
        bound_state(pid, c)
        old = {"binary": digest(Path(c["installed"]))}
        env = dict(item.decode(errors="ignore").split("=", 1)
                   for item in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0") if b"=" in item)
        body = "[Service]\nBindReadOnlyPaths=" + str(binary) + ":" + c["installed"] + "\n"
        body += "".join(f"Environment={k}={v}\n" for k, v in opts.items())
        overlay = body.encode()
    else:
        overlay, old, env = compose_spec(c, binary, opts)
    check(all(env.get(k, v) == v for k, v in opts.items()), "existing MP options conflict")
    if role != "api":
        check(not any(env.get(k, "").upper() == "Y" for k in
                      ("ALWAYS_USE_RELAY", "DISABLE_MULTIPATH")), "existing routing policy conflict")
    check(observe(c, old, False, target), "existing service unhealthy")
    return {"config": c, "old": old, "files": files, "target": str(target),
            "overlay": overlay.decode(), "binary": str(binary or ""), "format": RELEASE}


def stage(plan):
    c = plan["config"]
    if c["role"] == "api":
        return
    binary = Path(plan["binary"])
    make_dir(binary.parent, 0o755)
    if not binary.exists():
        data = path(c["binary"], trusted=True).read_bytes()
        check(hashlib.sha256(data).hexdigest() == c["sha256"], "artifact changed")
        write(binary, data, 0o555)
    check(digest(binary) == c["sha256"], "staged file drift")
    try:
        if c["driver"] == "systemd":
            run(str(binary), "--version")
        else:
            run(*DOCKER, "run", "--pull=never", "--rm", "--network=none", "--read-only",
                "--cap-drop=ALL", "--security-opt=no-new-privileges", "-v",
                str(binary) + ":" + c["installed"] + ":ro", "--entrypoint", c["installed"],
                plan["old"]["image"], "--version")
    except Refused as exc:
        raise Refused("binary preview failed before switch; verify architecture, mounts "
                      "and bin-static for minimal hosts or images") from exc


def check_baseline(plan):
    c = plan["config"]
    for f, expected in plan["files"].items():
        check(digest(path(f)) == expected, "configuration or identity drift: " + f)
    if c["driver"] == "compose":
        old = plan["old"]
        check(inspect_image(old["tag"]) == old["image"], "restore the previous image tag")
        check(hashlib.sha256(as_json(service_base(c))).hexdigest() == old["base"],
              "base compose settings changed")


def restart(plan, upgraded):
    c = plan["config"]
    if c["driver"] == "systemd":
        run("systemctl", "daemon-reload")
        run("systemctl", "restart", c["service"])
    else:
        compose(c, ["up", "-d", "--no-deps", "--no-build", "--force-recreate",
                    "--pull", "never", c["service"]], override=plan["target"] if upgraded else None)
    wait_ready(c, plan["old"], upgraded, plan["target"])
    check_baseline(plan)


def mark(root, status):
    write(root / "status", (status + "\n").encode(), replace=True)


def rollback(root):
    root = path(root, trusted=True)
    check(root.parent.parent == BACKUPS and (root / "status").read_text().strip()
          in ("switching", "active", "restoring"), "no pending or active switch")
    plan = json.loads((root / "receipt.json").read_text())
    check(plan["format"] == RELEASE, "unknown receipt format")
    check_baseline(plan)
    target = path(plan["target"], trusted=True, new=True)
    mark(root, "restoring")
    if target.exists():
        check(target.read_text() == plan["overlay"], "override edited; manual review required")
        target.unlink()
        sync_dir(target.parent)
    restart(plan, False)
    mark(root, "restored")


def apply(plan):
    now = dt.datetime.now(dt.timezone.utc)
    base = make_dir(BACKUPS / now.strftime("%Y-%m"))
    root = Path(tempfile.mkdtemp(prefix=now.strftime("%Y%m%d_%H%M%S_") +
                                 plan["config"]["service"] + "_", dir=base))
    print("Recovery:", root, flush=True)
    write(root / "receipt.json", as_json(plan))
    mark(root, "preparing")
    backup(plan["config"], plan["files"], root)
    stage(plan)
    check(prepare(plan["config"]) == plan, "preflight drift")
    target = Path(plan["target"])
    make_dir(target.parent, 0o755)
    mark(root, "switching")
    try:
        write(target, plan["overlay"].encode(), 0o644)
        restart(plan, True)
        mark(root, "active")
    except BaseException:
        print("Switch failed; attempting local rollback.", file=sys.stderr)
        rollback(root)
        print("Previous service restored.", file=sys.stderr)
        raise
    print("Active override:", target)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=["plan", "apply", "rollback"])
    cli.add_argument("input", type=Path, help="node file or rollback directory")
    cli.add_argument("--approve", default="", help="plan digest or exact recovery directory name")
    args = cli.parse_args()
    check(os.geteuid() == 0, "run locally as root")
    os.umask(0o077)
    # A lock on the local filesystem directory also protects dry runs without
    # creating lock files. No writable global directory is used for artifacts.
    fd = os.open("/root", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == "rollback":
            check(args.approve == args.input.name, "use --approve with archive directory name")
            rollback(args.input)
            print("Previous service restored; live data retained.")
            return
        c = json.loads(path(args.input, trusted=True).read_text())
        plan = prepare(c)
        fingerprint = hashlib.sha256(as_json(plan)).hexdigest()
        print(c["service"], c["role"], c["port"], "protected files:", len(plan["files"]))
        if args.action == "plan":
            print("Plan SHA256:", fingerprint)
            return
        check(args.approve == fingerprint, "approval missing or stale; repeat plan")
        apply(plan)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except Refused as exc:
        sys.exit(str(exc))
    except (Exception, KeyboardInterrupt) as exc:
        sys.exit("Stopped: " + type(exc).__name__ + " (details withheld; inspect recovery status)")
