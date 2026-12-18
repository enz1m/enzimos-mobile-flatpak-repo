"""Signed release transport. No build or signing key runs on the delivery server."""
import base64
import hashlib
import http.client
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
import time
import urllib.parse
import subprocess

PUBLIC_DIRS = {"objects", "refs", "deltas", "delta-indexes", "summaries", "extensions", "media"}
PUBLIC_FILES = {"config", "summary", "summary.sig", "catalog.json", "enzim-mobile.flatpakrepo", "enzimos-mobile.flatpakrepo"}
OBJECT = re.compile(r"objects/[0-9a-f]{2}/[0-9a-f]{62}\.(?:commit|commitmeta2?|dirtree|dirmeta|filez)")
COMMIT = re.compile(r"[0-9a-f]{64}")


def approved_runtime_refs(approvals):
    refs = approvals.get("runtimes", [])
    if not isinstance(refs, list) or any(
        not isinstance(ref, str) or not re.fullmatch(
            r"runtime/[A-Za-z0-9_.-]+/[A-Za-z0-9_]+/[A-Za-z0-9_.-]+", ref
        ) for ref in refs
    ):
        raise ValueError("approvals must name full runtime refs")
    return set(refs)


def public_path(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        return False
    if path.parts[0] == "media":
        return re.fullmatch(r"media/[A-Za-z0-9_.-]+/(?:icon\.png|screenshots/[A-Za-z0-9_.-]+\.(?:png|jpg|jpeg|webp))", name) is not None
    return (path.parts[0] in PUBLIC_DIRS or
            len(path.parts) == 1 and (name in PUBLIC_FILES or re.fullmatch(r"[A-Za-z0-9_.-]+\.flatpakref", name)))


def file_digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def delta_target(relative):
    """The target commit of a static delta file or delta index, or None."""
    parts = PurePosixPath(relative).parts
    if len(parts) >= 4 and parts[0] == "deltas":
        name = parts[1] + parts[2]
    elif len(parts) == 3 and parts[0] == "delta-indexes" and parts[2].endswith(".index"):
        name = parts[1] + parts[2].removesuffix(".index")
    else:
        return None
    encoded = name.rsplit("-", 1)[-1]
    if len(encoded) != 43:
        return None
    try:
        return base64.b64decode(encoded.replace("_", "/") + "=", validate=True).hex()
    except ValueError:
        return None


def inventory_path(relative):
    """A public, non-object path that an incremental release inventory may name."""
    if not public_path(relative) or relative.startswith("objects/") or relative == "objects":
        return False
    return not relative.startswith("refs/") or re.fullmatch(r"refs/heads/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", relative) is not None


def public_bytes(repo, relative):
    data = (repo / relative).read_bytes()
    if relative == "config":
        # A builder repository reads its base objects through core.parent; that path is local.
        data = b"".join(line for line in data.splitlines(keepends=True) if not line.startswith(b"parent="))
    return data


def ref_commits(repo):
    heads = repo / "refs/heads"
    commits = {}
    for path in sorted(heads.rglob("*")):
        if path.is_file():
            value = path.read_text().strip()
            if not COMMIT.fullmatch(value):
                raise ValueError(f"invalid ref {path.relative_to(heads)}")
            commits[path.relative_to(heads).as_posix()] = value
    return commits


def make_incremental_bundle(repo, base_objects, base, output):
    """Sign-ready release holding only content the active release lacks.

    `base` is the verified active release state: its id, sequence, commits and
    file inventory. Objects already in `base_objects` (the verified closure of
    the active commits) are omitted; the receiver keeps every other public
    file the inventory names from the active release."""
    if output.exists() or Path(str(output) + ".asc").exists():
        raise ValueError("release output already exists")
    if not (repo / "summary.sig").is_file():
        raise ValueError("repository must have a signed published summary")
    commits = ref_commits(repo)
    current = set(commits.values())
    files = {}
    for path in sorted(repo.rglob("*")):
        relative = path.relative_to(repo).as_posix()
        if path.is_symlink():
            raise ValueError(f"symlinks are forbidden in public content: {relative}")
        if path.is_file() and inventory_path(relative):
            files[relative] = hashlib.sha256(public_bytes(repo, relative)).hexdigest()
    for relative, digest in base["files"].items():
        if relative not in files and delta_target(relative) in current:
            files[relative] = digest
    objects = []
    for path in sorted((repo / "objects").rglob("*")):
        relative = path.relative_to(repo).as_posix()
        if path.is_file() and not (base_objects / relative.removeprefix("objects/")).exists():
            if not OBJECT.fullmatch(relative):
                raise ValueError(f"unexpected object path: {relative}")
            objects.append(relative)
    metadata = {"schema": 2, "kind": "incremental", "sequence": max(time.time_ns(), base["sequence"] + 1),
                "parent": base["id"], "refs": sorted(commits), "commits": commits, "files": files}
    encoded = json.dumps(metadata, sort_keys=True).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    changed = [relative for relative, digest in files.items() if base["files"].get(relative) != digest]
    with tarfile.open(output, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("release.json")
        info.size, info.mode = len(encoded), 0o644
        archive.addfile(info, io.BytesIO(encoded))
        for relative in changed:
            data = public_bytes(repo, relative)
            info = tarfile.TarInfo("repo/" + relative)
            info.size, info.mode = len(data), 0o644
            archive.addfile(info, io.BytesIO(data))
        for relative in objects:
            archive.add(repo / relative, arcname="repo/" + relative, recursive=False)
    return {"files": len(files), "changed_files": len(changed), "objects": len(objects),
            "bytes": output.stat().st_size}


def make_bundle(repo, output, refs, parent=None):
    if output.exists() or Path(str(output) + ".asc").exists():
        raise ValueError("release output already exists")
    if not (repo / "summary.sig").is_file():
        raise ValueError("repository must have a signed published summary")
    commits = {ref: subprocess.check_output(["ostree", f"--repo={repo}", "rev-parse", ref], text=True).strip() for ref in refs}
    metadata = {"schema": 1, "sequence": time.time_ns(), "refs": sorted(refs), "commits": commits}
    if parent is not None:
        metadata["parent"] = parent
    metadata = json.dumps(metadata, sort_keys=True).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("release.json")
        info.size, info.mode = len(metadata), 0o644
        archive.addfile(info, io.BytesIO(metadata))
        for path in sorted(repo.rglob("*")):
            relative = path.relative_to(repo).as_posix()
            if not public_path(relative):
                continue
            if path.is_symlink():
                raise ValueError(f"symlinks are forbidden in public content: {relative}")
            if path.is_file():
                archive.add(path, arcname="repo/" + relative, recursive=False)


def upload(bundle, url, token_file):
    target = urllib.parse.urlsplit(url)
    if target.scheme != "https" or target.username or target.password or target.query or target.fragment:
        raise ValueError("publishing requires a plain HTTPS endpoint")
    signature = Path(str(bundle) + ".asc").read_bytes()
    if len(signature) > 4096:
        raise ValueError("signature is too large")
    token = token_file.read_text().strip()
    if not token or "\n" in token or "\r" in token:
        raise ValueError("invalid upload credential")
    connection = http.client.HTTPSConnection(target.hostname, target.port or 443, timeout=600)
    try:
        connection.putrequest("POST", target.path or "/")
        connection.putheader("Authorization", "Bearer " + token)
        connection.putheader("X-Release-Signature", base64.b64encode(signature).decode())
        connection.putheader("Content-Type", "application/gzip")
        connection.putheader("Content-Length", str(bundle.stat().st_size))
        connection.endheaders()
        with bundle.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                connection.send(chunk)
        response = connection.getresponse()
        body = response.read(8192).decode(errors="replace")
        if response.status != 200:
            raise ValueError(f"publishing rejected ({response.status}): {body}")
        print(body)
    finally:
        connection.close()
