"""Build the clean-install ZIP strictly from committed or staged source files."""
import ast
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile


def git(*args):
    return subprocess.check_output(["git", *args])


def require(ok, message):
    if not ok:
        raise ValueError(message)


def package(destination, ref):
    source = "custom_components/ha_ai_gateway/"
    files = git("ls-tree", "-r", "--name-only", ref, "--", "ai_gateway", source, "remote", "INSTALL.md",
                "DEVICES.md", "MCP.md", "GUIDE.md").decode().splitlines()
    output = {}
    for name in files:
        require(name.endswith((".png", ".html", ".mjs", ".md", ".py", ".json", ".yaml", "/Dockerfile")), name)
        require(not name.endswith(("targets.json", "devices.json", "pair.json", "ssh-history.json")), name)
        data = git("show", ref + ":" + name)
        require(not re.search(rb"-----BEGIN [^-]*PRIVATE KEY-----", data), name)
        if name.endswith(".json"):
            json.loads(data)
        if name.endswith(".py"):
            ast.parse(data.decode("utf8"))
        prefix = "config/" if name.startswith(source) else "addons/" if name.startswith("ai_gateway/") else ""
        output[prefix + name] = data
    version = json.loads(output["config/" + source + "manifest.json"])["version"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), version)
    require(f'version: "{version}"' in output["addons/ai_gateway/config.yaml"].decode(), "Version mismatch")
    for line in output["addons/ai_gateway/Dockerfile"].decode().splitlines():
        if line.startswith("COPY "):
            for name in line.split()[1:-1]:
                require("addons/ai_gateway/" + name in output, name)
    require("INSTALL.md" in output and "config/" + source + "pairing.py" in output, "Incomplete package")
    destination.mkdir(parents=True, exist_ok=True)
    file = destination / f"ha-ai-gateway-{version}.zip"
    with zipfile.ZipFile(file, "w") as archive:
        for name, data in sorted(output.items()):
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(file) as archive:
        require(archive.testzip() is None and len(archive.namelist()) == len(output), "Bad ZIP")
    digest = hashlib.sha256(file.read_bytes()).hexdigest()
    file.with_suffix(".zip.sha256").write_text(f"{digest}  {file.name}\n", encoding="ascii")
    print(file.name, len(output), digest)


if __name__ == "__main__":
    package(Path(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "HEAD")
