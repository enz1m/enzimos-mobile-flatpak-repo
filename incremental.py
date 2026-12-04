"""Prepare an incremental release on top of the verified active release.

The active release's signed bundle supplies the published state. Its objects
come from a private mirror that pulls them with checksum and commit-signature
verification, so nothing the builder signs is read from unverified storage.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import urllib.parse
import urllib.request

from release_tools import COMMIT, file_digest, inventory_path

LISTING = re.compile(r"catalog\.json|media/.+")
MAX_LISTING_FILE = 16 * 1024**2
APP_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_-]*){2,}")


def read_base(bundle, signature, keyring, extract):
    """Verify the active release bundle and return its complete public state.

    Listing files (catalog.json and media) present in the bundle are written to
    `extract`. A full snapshot's inventory is computed from its members."""
    subprocess.run(["gpgv", "--keyring", str(keyring), str(signature), str(bundle)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    files, metadata = {}, None
    with tarfile.open(bundle, "r:gz") as archive:
        for member in archive:
            if not member.isfile():
                raise ValueError("the active release contains a non-file member")
            if member.name == "release.json":
                with archive.extractfile(member) as stream:
                    metadata = json.loads(stream.read(MAX_LISTING_FILE))
                continue
            relative = member.name.removeprefix("repo/")
            if relative == member.name or not inventory_path(relative):
                continue
            with archive.extractfile(member) as stream:
                if LISTING.fullmatch(relative):
                    if member.size > MAX_LISTING_FILE:
                        raise ValueError("an active listing file is too large")
                    target = extract / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(stream.read())
                    files[relative] = file_digest(target)
                else:
                    files[relative] = hashlib.file_digest(stream, "sha256").hexdigest()
    if not isinstance(metadata, dict) or metadata.get("schema") not in (1, 2):
        raise ValueError("the active release has no recognised metadata")
    if metadata["schema"] == 2:
        if any(metadata["files"].get(relative) != digest for relative, digest in files.items()):
            raise ValueError("the active release's files differ from its inventory")
        files = metadata["files"]
    commits = metadata.get("commits")
    if (not isinstance(commits, dict) or sorted(commits) != metadata.get("refs")
            or not all(COMMIT.fullmatch(commit) for commit in commits.values())
            or not all(inventory_path(relative) for relative in files)):
        raise ValueError("the active release metadata is invalid")
    return {"id": file_digest(bundle), "sequence": metadata["sequence"], "commits": commits, "files": files}


def fetch_listing_files(base, extract, url):
    """Download listing files that an incremental base did not carry, checked against its inventory."""
    for relative, digest in base["files"].items():
        if not LISTING.fullmatch(relative):
            continue
        target = extract / relative
        if not target.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            with urllib.request.urlopen(url + urllib.parse.quote(relative), timeout=120) as response:
                data = response.read(MAX_LISTING_FILE + 1)
            if len(data) > MAX_LISTING_FILE:
                raise ValueError("a published listing file is too large")
            target.write_bytes(data)
        if file_digest(target) != digest:
            raise ValueError("a published listing file differs from the active release")


def sync_mirror(mirror, commits, url, keyring):
    """Hold exactly the verified closure of `commits` in a private archive repository."""
    ostree = ["ostree", f"--repo={mirror}"]
    if not (mirror / "config").is_file():
        mirror.mkdir(mode=0o700, parents=True, exist_ok=True)
        subprocess.run([*ostree, "init", "--mode=archive-z2"], check=True)
    subprocess.run([*ostree, "remote", "delete", "--if-exists", "active"], check=True)
    subprocess.run([*ostree, "remote", "add", "--set=gpg-verify=true", "--set=gpg-verify-summary=true",
                    f"--gpg-import={keyring}", "active", url], check=True, stdout=subprocess.DEVNULL)
    if commits:
        subprocess.run([*ostree, "pull", "--depth=0", "active", *sorted(set(commits.values()))],
                       check=True, stdout=subprocess.DEVNULL)
    heads = mirror / "refs/heads"
    shutil.rmtree(heads)
    heads.mkdir()
    for ref, commit in commits.items():
        (heads / ref).parent.mkdir(parents=True, exist_ok=True)
        (heads / ref).write_text(commit + "\n")
    # Objects outside the active closure may since have been pruned from the
    # store, so they must not count as already published.
    subprocess.run([*ostree, "prune", "--refs-only", "--depth=0"], check=True, stdout=subprocess.DEVNULL)


def default_mirror():
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "enzimos-mobile-flatpak/mirror"


@contextmanager
def mirror_lock(mirror):
    """Serialize builders that share a mirror from rebase until their bundle is written."""
    mirror.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (mirror.parent / (mirror.name + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def retained_listings(work, repo, *, replacing=()):
    """Catalog entries of the active release, with listing images as reviewed files."""
    app_catalog = repo / "catalog.json"
    published = json.loads(app_catalog.read_text())["apps"] if app_catalog.exists() else []
    retained = []
    for app in published:
        if not APP_ID.fullmatch(app.get("id", "")):
            raise ValueError("The active release contains an invalid application ID.")
        if app["id"] in replacing:
            continue
        if app.get("icon"):
            media = repo / "media" / app["id"]
            copied = work / "retained" / app["id"]
            shutil.copytree(media, copied)
            prefix = "/repo/media/" + app["id"] + "/"
            app["listing_root"] = str(copied)
            app["icon"] = app["icon"].removeprefix(prefix)
            app["screenshots"] = [{"file": shot["url"].removeprefix(prefix), "caption": shot["caption"]}
                                  for shot in app["screenshots"]]
        retained.append(app)
    return retained


def rebase(work, enzflat, bundle, signature, keyring, url, mirror):
    """A workspace repository whose refs and listings are the active release.

    Returns the repository and a state file for `enzflat publish/bundle --base-state`.
    Hold `mirror_lock(mirror)` until the bundle is written."""
    extract = work / "active-files"
    extract.mkdir()
    base = read_base(bundle, signature, keyring, extract)
    fetch_listing_files(base, extract, url)
    sync_mirror(mirror, base["commits"], url, keyring)
    repo = work / "repository"
    subprocess.run([enzflat, "init", "--repository", repo], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["ostree", f"--repo={repo}", "config", "set", "core.parent", str(mirror)], check=True)
    for ref, commit in base["commits"].items():
        (repo / "refs/heads" / ref).parent.mkdir(parents=True, exist_ok=True)
        (repo / "refs/heads" / ref).write_text(commit + "\n")
    for path in extract.rglob("*"):
        if path.is_file():
            target = repo / path.relative_to(extract)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    state = work / "active-release.json"
    state.write_text(json.dumps({**base, "objects": str(mirror / "objects")}))
    return repo, state
