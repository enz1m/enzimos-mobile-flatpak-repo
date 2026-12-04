#!/usr/bin/python3
"""Receive releases using bearer authorization and a pinned signature."""
import base64
import fcntl
import hmac
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release_tools import COMMIT, OBJECT, approved_runtime_refs, file_digest, inventory_path, public_path

ROOT = Path(os.environ.get("ENZFLAT_ROOT", "/srv/enzimos-mobile-flatpak"))
KEYRING = Path(os.environ.get("ENZFLAT_KEYRING", "/etc/enzimos-mobile-flatpak/release-key.gpg"))
TOKEN_FILE = Path(os.environ.get("ENZFLAT_TOKEN_FILE", "/etc/enzimos-mobile-flatpak/upload-token"))
APPROVALS = Path(os.environ.get("ENZFLAT_APPROVALS", "/etc/enzimos-mobile-flatpak/approved-apps.json"))
MAX_UPLOAD = 2 * 1024**3
MAX_EXPANDED = 8 * 1024**3


RESERVE = 3 * 1024**3
KEEP_RELEASES = int(os.environ.get("ENZFLAT_KEEP_RELEASES", "4"))
KEEP_SECONDS = int(os.environ.get("ENZFLAT_KEEP_SECONDS", "3600"))


def release_sequence(release):
    try:
        return json.loads((release / "release.json").read_text())["sequence"]
    except (OSError, ValueError, KeyError):
        return 0


def object_view(path, objects=None, parent=None):
    """An archive repository whose objects are the shared store or a staged set."""
    for directory in ("refs/heads", "refs/remotes", "refs/mirrors", "tmp", "state", "extensions"):
        (path / directory).mkdir(parents=True, exist_ok=True)
    if objects is not None:
        (path / "objects").symlink_to(objects)
    else:
        (path / "objects").mkdir()
    config = "[core]\nrepo_version=1\nmode=archive-z2\n"
    if parent is not None:
        config += f"parent={parent}\n"
    (path / "config").write_text(config)
    return path


def check_refs(refs, commits):
    approvals = json.loads(APPROVALS.read_text())
    allowed = set(approvals["apps"])
    runtimes = approved_runtime_refs(approvals)
    if sorted(commits) != sorted(refs) or any(not COMMIT.fullmatch(commit) for commit in commits.values()):
        raise ValueError("signed commit inventory differs from its ref inventory")
    for ref in refs:
        parts = ref.split("/")
        if parts[0] == "app":
            if len(parts) != 4 or parts[1] not in allowed or parts[3] != "alpha":
                raise ValueError("unapproved app or branch")
        elif parts[0] == "runtime":
            if ref not in runtimes:
                raise ValueError("unapproved runtime ref")
        elif len(parts) != 2 or parts[0] not in ("appstream", "appstream2"):
            raise ValueError("unexpected repository ref")


def verified_objects(stage, commits):
    """Copy the new objects of `commits` out of the upload, checking every checksum.

    Objects already in the shared store are read from it, so a missing object
    in either place rejects the release."""
    (stage / "repo/objects").mkdir(parents=True, exist_ok=True)
    store = object_view(stage / "store", ROOT / "objects")
    upload = object_view(stage / "upload", stage / "repo/objects", store)
    verified = object_view(stage / "verified", parent=store)
    subprocess.run(["ostree", f"--repo={verified}", "pull-local", "--untrusted", str(upload),
                    *sorted(set(commits.values()))],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return verified / "objects"


def materialize(stage, metadata, active):
    """Lay out the release's public files: uploaded ones, the rest linked from the active release."""
    files = metadata.get("files")
    if not isinstance(files, dict) or not {"config", "summary", "summary.sig"} <= files.keys():
        raise ValueError("an incremental release needs a complete file inventory")
    uploaded = stage / "repo"
    for path in uploaded.rglob("*"):
        relative = path.relative_to(uploaded).as_posix()
        if path.is_file() and not relative.startswith("objects/") and relative not in files:
            raise ValueError("uploaded file missing from the signed inventory")
    tree = stage / "release/repo"
    reused = 0
    for relative, digest in files.items():
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) or not inventory_path(relative):
            raise ValueError("invalid inventory entry")
        source = uploaded / relative
        if not source.is_file():
            source = active / "repo" / relative
            reused += 1
        if source.is_symlink() or not source.is_file() or file_digest(source) != digest:
            raise ValueError("a release file differs from its signed digest")
        target = tree / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        os.link(source, target)
    heads = {}
    for relative in files:
        if relative.startswith("refs/heads/"):
            heads[relative.removeprefix("refs/heads/")] = (tree / relative).read_text()
    if heads != {ref: commit + "\n" for ref, commit in metadata["commits"].items()}:
        raise ValueError("signed refs differ from the release's ref files")
    return reused


def extract(bundle, stage):
    total, seen = 0, set()
    with tarfile.open(bundle, "r:gz") as archive:
        for member in archive:
            name = member.name
            if name in seen or len(seen) >= 200000:
                raise ValueError("duplicate or excessive archive members")
            seen.add(name)
            if name != "release.json" and (not name.startswith("repo/") or not public_path(name[5:])):
                raise ValueError("unexpected archive path")
            if name.startswith("repo/objects/") and not OBJECT.fullmatch(name[5:]):
                raise ValueError("unexpected object path")
            if not member.isfile() or member.size > MAX_UPLOAD or member.size < 0:
                raise ValueError("only bounded regular files are accepted")
            total += member.size
            if total > MAX_EXPANDED or shutil.disk_usage(ROOT).free < member.size + RESERVE:
                raise ValueError("insufficient space or oversized release")
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, path.open("xb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
            path.chmod(0o644)
    return total


def promote(bundle, signature):
    # Verify the archive against the root-owned keyring before parsing it.
    subprocess.run(["gpgv", "--keyring", str(KEYRING), str(signature), str(bundle)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    digest = file_digest(bundle)
    with (ROOT / "publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        destination = ROOT / "releases" / digest
        active = ROOT / "current"
        if active.is_symlink() and active.resolve() == destination:
            return {"release": digest, "unchanged": True}
        if destination.exists():
            raise ValueError("release already exists; sign a fresh release to roll back")
        free_before = shutil.disk_usage(ROOT).free
        with tempfile.TemporaryDirectory(prefix="extract-", dir=ROOT / "incoming") as scratch:
            stage = Path(scratch)
            expanded = extract(bundle, stage)
            metadata = json.loads((stage / "release.json").read_text())
            schema = metadata.get("schema")
            if schema not in (1, 2) or type(metadata.get("sequence")) is not int:
                raise ValueError("invalid release metadata")
            current = active.resolve() if active.is_symlink() else None
            if schema == 2 or "parent" in metadata:
                if metadata.get("parent") != (current.name if current else ""):
                    raise ValueError("the active release changed; prepare a new release against it")
            if current and metadata["sequence"] <= release_sequence(current):
                raise ValueError("older release refused; sign a new bundle for an intentional rollback")
            refs = metadata.get("refs")
            if not isinstance(refs, list) or not isinstance(metadata.get("commits"), dict):
                raise ValueError("invalid release metadata")
            check_refs(refs, metadata["commits"])
            if schema == 2:
                if current is None:
                    raise ValueError("an incremental release needs an active release")
                reused = materialize(stage, metadata, current)
                objects = verified_objects(stage, metadata["commits"])
                tree = stage / "release"
                shutil.move(stage / "release.json", tree / "release.json")
            else:
                reused = 0
                objects, tree = legacy_snapshot(stage, metadata)
            new_objects = new_bytes = 0
            # Objects are immutable and kept for every retained release, so a
            # client reading the previous summary can finish its download.
            for path in objects.rglob("*"):
                if path.is_file():
                    target = ROOT / "objects" / path.relative_to(objects)
                    if not target.exists():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        os.link(path, target)
                        new_objects += 1
                        new_bytes += path.stat().st_size
            if schema == 1:
                # The store serves every object, so the record keeps no second link that would outlive pruning.
                shutil.rmtree(objects)
            if shutil.disk_usage(ROOT).free < bundle.stat().st_size + RESERVE:
                raise ValueError("insufficient space to retain the approved release")
            shutil.copyfile(bundle, tree / "bundle.tar.gz")
            shutil.copyfile(signature, tree / "bundle.tar.gz.asc")
            record = {"kind": metadata.get("kind", "full"), "sequence": metadata["sequence"],
                      "parent": metadata.get("parent"), "upload_bytes": bundle.stat().st_size,
                      "expanded_bytes": expanded, "new_objects": new_objects,
                      "new_object_bytes": new_bytes, "reused_files": reused, "reserve_bytes": RESERVE,
                      "free_before": free_before, "free_after": shutil.disk_usage(ROOT).free,
                      "promoted": time.time()}
            (tree / "promotion.json").write_text(json.dumps(record, indent=2) + "\n")
            tree.chmod(0o755)
            tree.rename(destination)
            # The public summary and its matching signature switch together.
            temporary = ROOT / "current.new"
            temporary.unlink(missing_ok=True)
            temporary.symlink_to(Path("releases") / digest)
            temporary.replace(ROOT / "current")
            directory = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        try:
            collect()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"retention skipped: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        return {"release": digest, "refs": refs, "kind": record["kind"], "new_objects": new_objects}


def legacy_snapshot(stage, metadata):
    """Check a full snapshot (schema 1): the whole repository is in the upload."""
    repo = stage / "repo"
    if not (repo / "summary").is_file() or not (repo / "summary.sig").is_file():
        raise ValueError("a release needs a signed summary")
    for directory in ("objects", "refs/heads", "refs/remotes", "refs/mirrors", "tmp", "state", "extensions"):
        (repo / directory).mkdir(parents=True, exist_ok=True)
    refs = subprocess.check_output(["ostree", f"--repo={repo}", "refs"], text=True).split()
    if sorted(refs) != metadata.get("refs"):
        raise ValueError("release ref inventory differs from repository")
    commits = {ref: subprocess.check_output(["ostree", f"--repo={repo}", "rev-parse", ref], text=True).strip() for ref in refs}
    if commits != metadata.get("commits"):
        raise ValueError("signed commit inventory differs from repository")
    subprocess.run(["ostree", f"--repo={repo}", "fsck"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return repo / "objects", stage


def remove_tree(path):
    """Delete a release directory, or its objects, without following links or leaving its filesystem."""
    record = path.parent.parent if path.name == "objects" and path.parent.name == "repo" else path
    if path.is_symlink() or record.parent != ROOT / "releases" or record.is_symlink():
        raise ValueError(f"refusing to remove {path}")
    device = path.lstat().st_dev
    for _, directories, files, fd in os.fwalk(path, topdown=False, follow_symlinks=False):
        if os.fstat(fd).st_dev != device:
            raise ValueError(f"{path} crosses a filesystem boundary")
        for name in files:
            os.unlink(name, dir_fd=fd)
        for name in directories:
            if stat.S_ISLNK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                os.unlink(name, dir_fd=fd)
            else:
                os.rmdir(name, dir_fd=fd)
    os.rmdir(path)


def collect(dry_run=False):
    """Apply the retention policy; the caller holds the publish lock.

    Keeps the active release, the newest KEEP_RELEASES records and any record
    younger than KEEP_SECONDS; removes full-snapshot bundles other than the
    active one and the object links full snapshots keep beside the store; and
    prunes objects that no kept release references."""
    active = (ROOT / "current").resolve() if (ROOT / "current").is_symlink() else None
    releases = sorted((path for path in (ROOT / "releases").iterdir()
                       if path.is_dir() and not path.is_symlink()), key=release_sequence, reverse=True)
    now = time.time()
    kept = [path for index, path in enumerate(releases)
            if path == active or index < KEEP_RELEASES or now - path.stat().st_mtime < KEEP_SECONDS]
    report = {"kept": [path.name for path in kept], "removed": [], "bundles_removed": [], "record_objects_removed": []}
    for path in releases:
        if path not in kept:
            report["removed"].append(path.name)
            if not dry_run:
                remove_tree(path)
        elif json.loads((path / "release.json").read_text()).get("schema") == 1:
            if (path / "repo/objects").is_dir():
                report["record_objects_removed"].append(path.name)
                if not dry_run:
                    remove_tree(path / "repo/objects")
            for name in ("bundle.tar.gz", "bundle.tar.gz.asc"):
                if path != active and (path / name).is_file():
                    report["bundles_removed"].append(path.name + "/" + name)
                    if not dry_run:
                        (path / name).unlink()
    commits = set()
    for path in kept:
        commits.update(json.loads((path / "release.json").read_text())["commits"].values())
    if not commits:
        return report
    with tempfile.TemporaryDirectory(prefix="gc-", dir=ROOT / "incoming") as scratch:
        view = object_view(Path(scratch) / "store", ROOT / "objects")
        for index, commit in enumerate(sorted(commits)):
            (view / "refs/heads" / f"retained{index}").write_text(commit + "\n")
        result = subprocess.run(["ostree", f"--repo={view}", "prune", "--refs-only", "--depth=0",
                                 *(["--no-prune"] if dry_run else [])],
                                check=True, capture_output=True, text=True)
    report["prune"] = result.stdout.strip().splitlines()[-1:]
    return report


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(600)

    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_POST(self):
        if self.path != "/api/v1/publish":
            self.reply(404, {"error": "not found"})
            return
        expected = "Bearer " + TOKEN_FILE.read_text().strip()
        if not hmac.compare_digest(self.headers.get("Authorization", ""), expected):
            self.reply(401, {"error": "unauthorized"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_UPLOAD or self.headers.get("Transfer-Encoding"):
                raise ValueError("invalid upload size")
            signature = base64.b64decode(self.headers.get("X-Release-Signature", ""), validate=True)
            if not 0 < len(signature) <= 4096:
                raise ValueError("invalid signature size")
            if shutil.disk_usage(ROOT).free < size * 2 + RESERVE:
                raise ValueError("insufficient disk space")
            with tempfile.TemporaryDirectory(prefix="upload-", dir=ROOT / "incoming") as scratch:
                bundle = Path(scratch) / "release.tar.gz"
                sig = Path(scratch) / "release.asc"
                sig.write_bytes(signature)
                with bundle.open("wb") as stream:
                    remaining = size
                    while remaining:
                        chunk = self.rfile.read(min(remaining, 1024 * 1024))
                        if not chunk:
                            raise ValueError("incomplete upload")
                        stream.write(chunk)
                        remaining -= len(chunk)
                result = promote(bundle, sig)
            self.reply(200, result)
        except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError, KeyError) as error:
            print(f"release rejected: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
            self.reply(400, {"error": "release rejected; check signature, approval, sequence and space"})


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    for directory in ("incoming", "releases", "objects"):
        (ROOT / directory).mkdir(exist_ok=True)
    if sys.argv[1:2] == ["gc"]:
        if sys.argv[2:] not in ([], ["--dry-run"]):
            sys.exit("usage: publisher.py gc [--dry-run]")
        with (ROOT / "publish.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            print(json.dumps(collect(dry_run=sys.argv[2:] == ["--dry-run"]), indent=2))
        return
    http.server.HTTPServer(("127.0.0.1", int(os.environ.get("ENZFLAT_PORT", "8191"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
