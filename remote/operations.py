#!/usr/bin/python3 -I
"""Forced SSH command. Only the server owner defines paths and argv."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

POLICY = Path("/etc/ha-ai-gateway/policy.json")
LIMIT = 4096


class Refused(Exception):
    pass


def require(condition, reason="DENIED"):
    if not condition:
        raise Refused(reason)


def validate(text):
    require(isinstance(text, str) and len(text.encode()) <= LIMIT and
            all(c in "\t\n" or (c.isprintable() and c not in "\u2028\u2029") for c in text),
            "INVALID_TEXT")
    return text


def read(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == os.geteuid() and info.st_size <= LIMIT, "UNSAFE_FILE")
    with path.open("rb") as stream:
        return validate(stream.read(LIMIT+1).decode())


def write(path, text):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".haig-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def process(policy, req):
    kind, name = req["kind"], req["name"]
    require(req["phase"] in ("preview", "execute"))
    require(isinstance(name, str) and kind in ("command", "replace", "rollback", "read"))
    if kind == "command":
        argv = policy.get("commands", {}).get(name)
        require(isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)
                and os.path.isabs(argv[0]))
        preview = {"detail": json.dumps(argv, ensure_ascii=False)}
    else:
        raw = policy.get("files", {}).get(name)
        require(isinstance(raw, str) and os.path.isabs(raw))
        path = Path(raw)
        require(path.resolve() == path and not path.name.endswith(".previous"))
        previous = path.with_name(path.name+".previous")
        old = read(path)
        if kind == "read":
            require(req["phase"] == "preview")
            return {"detail": raw, "text": old}
        new = validate(req["text"]) if kind == "replace" else read(previous)
        require(old != new, "NO_CHANGE")
        preview = {"detail": raw, "old": old, "text": new}
    fingerprint = hashlib.sha256(json.dumps([kind, name, preview], sort_keys=True).encode()).hexdigest()
    if req["phase"] == "preview":
        return {**preview, "digest": fingerprint}
    require(req["digest"] == fingerprint, "STALE")
    if kind == "command":
        result = subprocess.run(argv, shell=False, timeout=10, cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        require(result.returncode == 0, "COMMAND_FAILED")
    else:
        require(read(path) == old, "STALE")
        write(previous, old)
        write(path, new)
        require(read(path) == new, "VERIFY_FAILED")
    return {"applied": True}


def main():
    import fcntl
    os.umask(0o077)
    # The forced-key entry point always checks the original SSH command.
    original = os.environ.get("SSH_ORIGINAL_COMMAND")
    forced = len(sys.argv) == 1 and original == "haig-v1"
    direct = sys.argv[1:] == ["--stdio"] and original is None and bool(os.environ.get("SSH_CONNECTION"))
    require((forced or direct) and os.geteuid() != 0)
    with POLICY.open() as config:
        # Serialize preview/commit pairs at the point of mutation, across all SSH sessions.
        fcntl.flock(config, fcntl.LOCK_EX)
        return process(json.load(config), json.loads(sys.stdin.buffer.read(32769)))


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except Refused as exc:
        print(json.dumps({"error": str(exc)}))
    except FileNotFoundError:
        print('{"error":"MISSING_FILE"}')
    except Exception:
        print('{"error":"UNKNOWN"}')
