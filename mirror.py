#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Mirror a signed Flatpak release to the storage backends in deploy/delivery.json.

`publish` takes the signed bundle the receiver takes. Objects are stored at
their public paths; every other public file (summary, refs, descriptors,
delta indexes, listings) is published under the release's index prefix and
switched in one step. Static deltas are immutable files named by their
commits. Each commit's object closure is recorded so retention can delete
objects no kept release references.

`import` stores an existing repository: a local OSTree archive mirror plus
the active release's signed-state file, to bootstrap or resynchronise a
backend.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import delivery
from release_tools import COMMIT, OBJECT, approved_runtime_refs, file_digest, inventory_path, public_path

HERE = Path(__file__).resolve().parent
MAX_UPLOAD = 2 * 1024**3
MAX_EXPANDED = 8 * 1024**3
# The Caddy site also serves these two repository files at the site root.
ALIASES = {"enzim-mobile.flatpakrepo": "enzim-mobile.flatpakrepo", "enzimos-mobile.flatpakrepo": "enzimos-mobile.flatpakrepo",
           "catalog.json": "catalog.json"}


# OSTree object closure ------------------------------------------------------

def _offset_size(length):
    return 1 if length <= 0xFF else 2 if length <= 0xFFFF else 4 if length <= 0xFFFFFFFF else 8


def _tuple(data, members):
    """Split a serialized GVariant tuple. `members` lists (alignment, fixed size or None)."""
    size, width = len(data), _offset_size(len(data))
    used, position, parts = 0, 0, []
    for index, (alignment, fixed) in enumerate(members):
        position = (position + alignment - 1) & -alignment
        if fixed is not None:
            end = position + fixed
        elif index == len(members) - 1:
            end = size - used * width
        else:
            used += 1
            end = int.from_bytes(data[size - used * width:size - (used - 1) * width], "little")
        if not position <= end <= size:
            raise ValueError("malformed OSTree metadata object")
        parts.append(data[position:end])
        position = end
    return parts


def _array(data):
    """Split a serialized GVariant array of variable-size, byte-aligned elements."""
    if not data:
        return []
    size, width = len(data), _offset_size(len(data))
    last = int.from_bytes(data[size - width:], "little")
    if last > size or (size - last) % width:
        raise ValueError("malformed OSTree metadata array")
    items, start = [], 0
    for index in range((size - last) // width):
        end = int.from_bytes(data[last + index * width:last + (index + 1) * width], "little")
        if not start <= end <= last:
            raise ValueError("malformed OSTree metadata array")
        items.append(data[start:end])
        start = end
    return items


def _checksum(data):
    if len(data) != 32:
        raise ValueError("malformed OSTree checksum")
    return data.hex()


def commit_root(data):
    """Root tree and metadata checksums of a commit, (a{sv}aya(say)sstayay)."""
    parts = _tuple(data, [(8, None), (1, None), (1, None), (1, None), (1, None), (8, 8), (1, None), (1, None)])
    return _checksum(parts[6]), _checksum(parts[7])


def dirtree_children(data):
    """Files and subdirectories of a dirtree, (a(say)a(sayay))."""
    files, dirs = _tuple(data, [(1, None), (1, None)])
    names = []
    for item in _array(files):
        _name, checksum = _tuple(item, [(1, None), (1, None)])
        names.append(("filez", _checksum(checksum)))
    for item in _array(dirs):
        _name, tree, meta = _tuple(item, [(1, None), (1, None), (1, None)])
        names.append(("dirtree", _checksum(tree)))
        names.append(("dirmeta", _checksum(meta)))
    return names


def object_key(checksum, kind):
    return f"repo/objects/{checksum[:2]}/{checksum[2:]}.{kind}"


def closure(commit, read, exists):
    """Every object path the commit needs. `read(key)` returns metadata
    object bytes; `exists(key)` reports optional objects."""
    keys = {object_key(commit, "commit")}
    if exists(object_key(commit, "commitmeta")):
        keys.add(object_key(commit, "commitmeta"))
    tree, meta = commit_root(read(object_key(commit, "commit")))
    pending = [tree]
    keys.update((object_key(tree, "dirtree"), object_key(meta, "dirmeta")))
    seen = set()
    while pending:
        tree = pending.pop()
        if tree in seen:
            continue
        seen.add(tree)
        for kind, checksum in dirtree_children(read(object_key(tree, "dirtree"))):
            keys.add(object_key(checksum, kind))
            if kind == "dirtree":
                pending.append(checksum)
    return keys


# Release plan ---------------------------------------------------------------

def check_refs(refs, commits, approvals=None):
    """Ref shapes, and approval when an allowlist is given. The receiver's
    root-owned allowlist is the authority; the copy in this repository can lag
    behind apps admitted through the developer dashboard."""
    allowed = set(approvals["apps"]) if approvals else None
    runtimes = approved_runtime_refs(approvals) if approvals else None
    if sorted(commits) != sorted(refs) or any(not COMMIT.fullmatch(commit) for commit in commits.values()):
        raise ValueError("signed commit inventory differs from its ref inventory")
    for ref in refs:
        parts = ref.split("/")
        if parts[0] == "app":
            if len(parts) != 4 or (allowed is not None and parts[1] not in allowed) or parts[3] != "alpha":
                raise ValueError(f"unapproved app or branch: {ref}")
        elif parts[0] == "runtime":
            if len(parts) != 4 or (runtimes is not None and ref not in runtimes):
                raise ValueError(f"unapproved runtime ref: {ref}")
        elif len(parts) != 2 or parts[0] not in ("appstream", "appstream2"):
            raise ValueError(f"unexpected repository ref: {ref}")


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
            if not member.isfile() or not 0 <= member.size <= MAX_UPLOAD:
                raise ValueError("only bounded regular files are accepted")
            total += member.size
            if total > MAX_EXPANDED:
                raise ValueError("oversized release")
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, path.open("xb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
    return json.loads((stage / "release.json").read_text())


def inventory(repo):
    """Inventory of a complete tree (a full snapshot or an import)."""
    files = {}
    for path in sorted(repo.rglob("*")):
        relative = path.relative_to(repo).as_posix()
        if path.is_symlink():
            raise ValueError(f"symlinks are forbidden in public content: {relative}")
        if path.is_file() and inventory_path(relative):
            files[relative] = file_digest(path)
    return files


def plan(repo, files, commits, backends):
    """Public paths of a release whose bundle files are under `repo` and whose
    complete file inventory is `files`."""
    objects, indexes = {}, {}
    for relative, digest in files.items():
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) or not inventory_path(relative):
            raise ValueError("invalid inventory entry")
        source = repo / relative
        if source.is_file():
            if source.is_symlink() or file_digest(source) != digest:
                raise ValueError(f"{relative} differs from its signed digest")
            item = {"sha256": digest, "size": source.stat().st_size, "source": source}
        else:
            item = {"sha256": digest, "size": None, "source": None}
        target = objects if relative.startswith("deltas/") else indexes
        target["repo/" + relative] = item
        if relative in ALIASES:
            indexes[ALIASES[relative]] = dict(item)
    for path in repo.rglob("*"):
        relative = path.relative_to(repo).as_posix()
        if path.is_file() and not relative.startswith("objects/") and relative not in files:
            raise ValueError(f"{relative} is missing from the signed inventory")
    heads = {relative.removeprefix("refs/heads/"): relative for relative in files if relative.startswith("refs/heads/")}
    if sorted(heads) != sorted(commits):
        raise ValueError("signed refs differ from the release's ref files")
    for ref, relative in heads.items():
        item = indexes["repo/" + relative]
        data = (repo / relative).read_bytes() if item["source"] else None
        if data is not None and data != (commits[ref] + "\n").encode():
            raise ValueError("signed refs differ from the release's ref files")
    for path in (repo / "objects").rglob("*") if (repo / "objects").is_dir() else ():
        if path.is_file():
            relative = path.relative_to(repo).as_posix()
            if not OBJECT.fullmatch(relative):
                raise ValueError(f"unexpected object path {relative}")
            objects["repo/" + relative] = {"sha256": None, "size": path.stat().st_size, "source": path}
    # Closures: computed once per commit, from the bundle and the first backend.
    sets = {}
    first = backends[0]
    for commit in sorted(set(commits.values())):
        name = f"ostree-commit-{commit}"
        if all(backend.head(delivery.SETS + name + ".json") for backend in backends):
            sets[name] = delivery.load_set(first, name)
            continue

        def read(key):
            local = repo / key.removeprefix("repo/")
            if local.is_file():
                return local.read_bytes()
            data = first.get(key)
            if data is None:
                raise ValueError(f"{key} is neither in the release nor stored")
            return data

        def exists(key):
            return (repo / key.removeprefix("repo/")).is_file() or first.head(key) is not None
        sets[name] = sorted(closure(commit, read, exists))
    return objects, indexes, sets


def fetch(url, target):
    request = urllib.request.Request(url, headers={"User-Agent": "enzim-delivery/1"})
    with urllib.request.urlopen(request, timeout=600) as response, target.open("xb") as output:
        shutil.copyfileobj(response, output, 1024 * 1024)


def resync(config, source, keyring, scratch):
    """Store the receiver's active release: its signed bundle names every
    public file's digest and every ref's commit; ostree pulls the commits by
    checksum, which verifies each object."""
    source = source.rstrip("/")
    with tempfile.TemporaryDirectory(prefix="flatpak-resync-", dir=scratch) as temporary:
        work = Path(temporary)
        bundle = work / "bundle.tar.gz"
        fetch(source + "/api/v1/current/bundle.tar.gz", bundle)
        fetch(source + "/api/v1/current/bundle.tar.gz.asc", Path(str(bundle) + ".asc"))
        subprocess.run(["gpgv", "--keyring", str(keyring), str(bundle) + ".asc", str(bundle)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        release_id = file_digest(bundle)
        with tarfile.open(bundle, "r:gz") as archive:
            metadata = json.load(archive.extractfile("release.json"))
        if metadata.get("schema") != 2:
            # A full snapshot carries everything; store it as it is.
            stage = work / "stage"
            stage.mkdir()
            metadata = extract(bundle, stage)
            backends = [delivery.backend_from_config(entry) for entry in config["backends"]]
            objects, indexes, sets = plan(stage / "repo", inventory(stage / "repo"), metadata["commits"], backends)
            return delivery.publish(config, delivery.Release(release_id, metadata["sequence"], "bootstrap",
                                                             objects, indexes, "import", sets))
        check_refs(metadata["refs"], metadata["commits"])
        mirror = work / "mirror"
        subprocess.run(["ostree", "init", "--mode=archive-z2", f"--repo={mirror}"], check=True)
        subprocess.run(["ostree", f"--repo={mirror}", "remote", "add", "--no-gpg-verify", "source", source + "/repo/"],
                       check=True)
        if metadata["commits"]:
            subprocess.run(["ostree", f"--repo={mirror}", "pull", "--mirror", "source",
                            *sorted(set(metadata["commits"].values()))], check=True, stdout=subprocess.DEVNULL)
        tree = work / "tree"
        for relative, digest in metadata["files"].items():
            if not inventory_path(relative):
                raise ValueError("invalid inventory entry")
            target = tree / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            fetch(source + "/repo/" + urllib.parse.quote(relative, safe="/+"), target)
            if file_digest(target) != digest:
                raise ValueError(f"{relative} differs from the signed inventory")
        shutil.copytree(mirror / "objects", tree / "objects", copy_function=os.link)
        args = argparse.Namespace(config=None, approvals=None, state=None, release=release_id, repository=tree,
                                  verify_all=False)
        return import_release(config, metadata, args)


def publish(args):
    config = delivery.load_config(args.config)
    approvals = json.loads(Path(args.approvals).read_text()) if args.approvals else None
    subprocess.run(["gpgv", "--keyring", str(args.keyring), str(args.bundle) + ".asc", str(args.bundle)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    release_id = file_digest(args.bundle)
    backends = [delivery.backend_from_config(entry) for entry in config["backends"]]
    with tempfile.TemporaryDirectory(prefix="flatpak-mirror-", dir=args.scratch) as temporary:
        stage = Path(temporary)
        metadata = extract(args.bundle, stage)
        schema = metadata.get("schema")
        if schema not in (1, 2) or type(metadata.get("sequence")) is not int:
            raise ValueError("invalid release metadata")
        check_refs(metadata.get("refs"), metadata.get("commits"), approvals)
        repo = stage / "repo"
        repo.mkdir(exist_ok=True)
        heads = {(delivery.load_json(backend, delivery.STATE) or delivery.empty_state())["head"]
                 for backend in backends}
        if heads - {metadata.get("parent") or "bootstrap", release_id, None}:
            if not args.resync_from:
                raise delivery.DeliveryError(f"release parent {metadata.get('parent')} is not the stored head "
                                             f"of every backend; publish with --resync-from")
            delivery.log("a backend missed a release; storing the receiver's active release instead")
            return resync(config, args.resync_from, args.keyring, args.scratch)
        if schema == 2:
            files, kind = metadata["files"], "incremental"
            if not isinstance(files, dict) or not {"config", "summary", "summary.sig"} <= files.keys():
                raise ValueError("an incremental release needs a complete file inventory")
        else:
            files, kind = inventory(repo), "full"
        objects, indexes, sets = plan(repo, files, metadata["commits"], backends)
        parent = metadata.get("parent") or "bootstrap"
        release = delivery.Release(release_id, metadata["sequence"], parent, objects, indexes, kind, sets)
        return delivery.publish(config, release)


def import_tree(args):
    """Store a complete repository: an OSTree archive mirror holding the
    release's commits, and its public files checked against the signed state."""
    config = delivery.load_config(args.config)
    return import_release(config, json.loads(Path(args.state).read_text()), args)


def import_release(config, state, args):
    approvals = json.loads(Path(args.approvals).read_text()) if args.approvals else None
    if not re.fullmatch(r"[0-9a-f]{64}", args.release):
        raise ValueError("name the release by its bundle digest")
    check_refs(state["refs"], state["commits"], approvals)
    repo = Path(args.repository).resolve()
    files = state.get("files") or inventory(repo)
    backends = [delivery.backend_from_config(entry) for entry in config["backends"]]
    objects, indexes, sets = plan(repo, files, state["commits"], backends)
    # Only the commits' closures are published from the mirror.
    needed = set().union(*map(set, sets.values()))
    objects = {key: item for key, item in objects.items() if not key.startswith("repo/objects/") or key in needed}
    release = delivery.Release(args.release, state["sequence"], state.get("parent") or "bootstrap",
                               objects, indexes, "import", sets)
    return delivery.publish(config, release, verify_all=args.verify_all)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    mirror = commands.add_parser("publish", help="store a signed release on every backend and switch to it")
    mirror.add_argument("--bundle", type=Path, required=True)
    mirror.add_argument("--resync-from", help="receiver to copy the active release from when a backend missed one")
    mirror.set_defaults(operation=publish)
    copy = commands.add_parser("import", help="store an existing repository on every backend")
    copy.add_argument("--repository", required=True, help="archive repository holding the release's objects and public files")
    copy.add_argument("--state", required=True, help="the active release's release.json")
    copy.add_argument("--release", required=True, help="the active release's bundle digest")
    copy.add_argument("--verify-all", action="store_true")
    copy.set_defaults(operation=import_tree)
    for command in (mirror, copy):
        command.add_argument("--config", type=Path, default=HERE / "deploy/delivery.json")
        command.add_argument("--keyring", type=Path, default=HERE / "deploy/release-key.gpg")
        command.add_argument("--approvals", type=Path, help="app allowlist to enforce (the receiver's copy)")
        command.add_argument("--scratch", type=Path, default=None)
    args = parser.parse_args()
    # gpgv looks up a bare keyring name in its home directory.
    args.keyring = args.keyring.resolve()
    try:
        print(json.dumps(args.operation(args), indent=1))
    except (ValueError, KeyError, OSError, tarfile.TarError, subprocess.SubprocessError, delivery.DeliveryError) as error:
        parser.exit(1, f"Flatpak mirror failed: {error}\n")


if __name__ == "__main__":
    main()
