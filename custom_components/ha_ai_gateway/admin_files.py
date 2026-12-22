"""Bounded configuration edits. All disk access runs in the executor."""

from contextlib import contextmanager
import hashlib
import os
import stat
from uuid import uuid4

MAX_FILE = 2 * 1024 * 1024
EXTENSIONS = (".yaml", ".yml", ".py", ".json", ".jinja", ".j2")
PRIVATE = {"secrets.yaml", "secrets.yml", "ha_ai_gateway", "backups", "backup",
           "deps", "tts", "ssl", "__pycache__", "node_modules", "storage"}


class Rejected(Exception):
    """Only fixed, non-sensitive error codes may cross the bridge."""


def require(ok, reason="invalid_arguments"):
    if not ok:
        raise Rejected(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def allowed(part):
    low = part.lower()
    return (part and len(part) <= 255 and not part.startswith(".") and low not in PRIVATE
            and not any(x in low for x in ("credential", "secret", "password", "token", "private_key"))
            and not any(ord(c) < 32 or c in "/\\:" for c in part))


@contextmanager
def directory(root, parts):
    """Pin each ancestor. A symlink or renamed path cannot redirect the final open."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def load(fd, name):
    try:
        src = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None
    with os.fdopen(src, "rb") as stream:
        st = os.fstat(src)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "unsafe_file")
        data = stream.read(MAX_FILE + 1)
        require(len(data) <= MAX_FILE, "file_too_large")
        return data


def replace(fd, name, previous, data):
    require(len(data) <= MAX_FILE, "file_too_large")
    tmp = ".haig-" + uuid4().hex
    out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    try:
        with os.fdopen(out, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        require(load(fd, name) == previous, "conflict")
        if previous is None:
            os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        else:
            old = os.stat(name, dir_fd=fd, follow_symlinks=False)
            os.chmod(tmp, old.st_mode & 0o777, dir_fd=fd)
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        try:
            os.unlink(tmp, dir_fd=fd)
        except FileNotFoundError:
            pass


def files(root, op, args):
    path = args.get("path", "")
    parts = path.split("/") if path else []
    require(len(parts) <= 24 and all(allowed(p) for p in parts), "unsafe_path")
    if op == "list":
        with directory(root, parts) as fd:
            names = []
            for name in sorted(os.listdir(fd)):
                if not allowed(name):
                    continue
                mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    names.append(name + "/")
                elif stat.S_ISREG(mode) and name.endswith(EXTENSIONS):
                    names.append(name)
            offset = args.get("offset", 0)
            return {"items": names[offset:offset + 40], "total": len(names)}
    require(parts and parts[-1].endswith(EXTENSIONS), "unsupported_file")
    name = parts.pop()
    with directory(root, parts) as fd:
        before = load(fd, name)
        sha = digest(before) if before is not None else "new"
        text = before.decode("utf-8") if before is not None else ""
        if op == "read":
            require(before is not None, "not_found")
            start = args.get("offset", 0)
            chunk = text[start:start + 3000]
            return {"path": path, "sha256": sha, "text": chunk,
                    "next_offset": start + len(chunk) if start + len(chunk) < len(text) else None}
        require(args["sha256"] == sha, "conflict")
        if op == "replace":
            require(args["old"] and text.count(args["old"]) == 1, "expected_one_match")
            text = text.replace(args["old"], args["text"], 1)
        else:
            text = args["text"]
        require("\x00" not in text)
        if name.endswith(".py"):
            compile(text, name, "exec", dont_inherit=True)
        if name.endswith(".json"):
            import json
            json.loads(text)
        data = text.encode()
        replace(fd, name, before, data)
        return {"path": path, "sha256": digest(data), "bytes": len(data)}


def automation_store(root, op, args):
    """Edit UI automations only. Never expand HA includes or secret tags."""
    from homeassistant.util.yaml import dump, parse_yaml

    with directory(root, []) as fd:
        name = "automations.yaml"
        raw = load(fd, name)
        require(raw is not None, "automations_yaml_missing")
        text = raw.decode()
        require(not any(tag in text for tag in ("!secret", "!include", "!input", "!env_var")),
                "use_files_for_tagged_yaml")
        rows = parse_yaml(text)
        require(isinstance(rows, list) and all(isinstance(r, dict) for r in rows), "expected_automation_list")
        key = args["id"]
        matches = [i for i, row in enumerate(rows) if row.get("id") is not None and str(row["id"]) == key]
        require(len(matches) <= 1, "duplicate_id")
        old = rows[matches[0]] if matches else None
        if op == "get":
            return {"config": old, "sha256": digest(raw), "exists": old is not None}
        require(args["sha256"] == digest(raw), "conflict")
        if op == "delete":
            require(old is not None, "not_found")
            rows.pop(matches[0])
        else:
            item = {"id": key, **args["config"]}
            if matches:
                rows[matches[0]] = item
            else:
                rows.append(item)
        data = dump(rows).encode()
        replace(fd, name, raw, data)
        return {"id": key, "sha256": digest(data), "saved": True}
