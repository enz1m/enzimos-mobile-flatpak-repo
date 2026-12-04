#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Publish a verified repository release to interchangeable storage backends.

Immutable paths (packages, signatures, OSTree objects, static deltas) are
stored once at their public key. Mutable paths (Pacman databases, OSTree
summaries, refs, descriptors) are stored under `_index/<release>/`; one edge
rule update rewrites the public paths to the new prefix, so a database and
its signature switch together. Plain copies at the public keys serve
backends reached without the edge rule.

Order: upload immutable files and the release's index copies, read them back
publicly, record the release, switch the edge, purge and confirm the index
URLs, then apply retention. Clients see nothing new before the switch, so an
interrupted run leaves the previous release served; rerunning completes it.

Backends: S3-compatible storage (Cloudflare R2, AWS S3, MinIO) and a plain
directory for any static web server.
"""
import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

STATE = "_delivery/state.json"
RECORDS = "_delivery/releases/"
INDEX = "_index/"
RELEASE = re.compile(r"[0-9a-f]{16,64}")
IMMUTABLE = "public, max-age=31536000, immutable"
REVALIDATE = "no-cache"
SAFE_KEY = re.compile(r"[A-Za-z0-9@_.+~:=-][A-Za-z0-9@_.+~:=/-]{0,1000}")
TYPES = {".db": "application/octet-stream", ".files": "application/octet-stream",
         ".sig": "application/pgp-signature", ".zst": "application/zstd", ".json": "application/json",
         ".flatpakrepo": "application/vnd.flatpak.repo", ".flatpakref": "application/vnd.flatpak.ref",
         ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp",
         ".svg": "image/svg+xml", ".gz": "application/gzip", ".asc": "application/pgp-signature"}


class DeliveryError(Exception):
    pass


def log(message):
    print(f"delivery: {message}", file=sys.stderr, flush=True)


def checked_key(key):
    if not SAFE_KEY.fullmatch(key) or ".." in PurePosixPath(key).parts or "//" in key:
        raise DeliveryError(f"unsafe storage key {key!r}")
    return key


def content_type(key):
    return TYPES.get(PurePosixPath(key).suffix, "application/octet-stream")


def file_sha256(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def retry(operation, attempts=6):
    for attempt in range(attempts):
        try:
            return operation()
        except (OSError, http.client.HTTPException, TransientError) as error:
            if attempt == attempts - 1:
                raise DeliveryError(f"{error}") from error
            time.sleep(min(30, 2 ** attempt))


class TransientError(Exception):
    pass


# Storage backends ----------------------------------------------------------

class S3Backend:
    """Minimal S3 client (AWS Signature Version 4) using only the standard library."""

    def __init__(self, name, endpoint, bucket, access_key, secret_key, region="auto", public_url=None):
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/"):
            raise DeliveryError("the S3 endpoint must be a plain HTTPS origin")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
            raise DeliveryError("invalid bucket name")
        self.name, self.bucket, self.region = name, bucket, region
        self.host, self.port = parsed.hostname, parsed.port or 443
        self.access_key, self.secret_key = access_key, secret_key
        self.public_url = public_url
        self.local = threading.local()

    def connection(self, fresh=False):
        if fresh or getattr(self.local, "connection", None) is None:
            self.local.connection = http.client.HTTPSConnection(self.host, self.port, timeout=300)
        return self.local.connection

    def request(self, method, key="", query=None, headers=None, body=b"", payload_sha=None, expect=(200,)):
        query = query or {}
        path = "/" + self.bucket + ("/" + urllib.parse.quote(key, safe="/-_.~") if key else "")
        now = datetime.datetime.now(datetime.timezone.utc)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        if payload_sha is None:
            payload_sha = hashlib.sha256(body if isinstance(body, bytes) else b"").hexdigest()
        signed = {k.lower(): str(v).strip() for k, v in (headers or {}).items()}
        signed.update({"host": self.host if self.port == 443 else f"{self.host}:{self.port}",
                       "x-amz-date": stamp, "x-amz-content-sha256": payload_sha})
        names = ";".join(sorted(signed))
        canonical_query = "&".join(
            f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}"
            for k, v in sorted(query.items()))
        canonical = "\n".join([method, path, canonical_query,
                               "".join(f"{k}:{signed[k]}\n" for k in sorted(signed)), names, payload_sha])
        scope = f"{day}/{self.region}/s3/aws4_request"
        to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        secret = ("AWS4" + self.secret_key).encode()
        for part in (day, self.region, "s3", "aws4_request"):
            secret = hmac.new(secret, part.encode(), hashlib.sha256).digest()
        signature = hmac.new(secret, to_sign.encode(), hashlib.sha256).hexdigest()
        signed["authorization"] = (f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
                                   f"SignedHeaders={names}, Signature={signature}")
        target = path + ("?" + canonical_query if canonical_query else "")

        def attempt():
            connection = self.connection()
            try:
                if hasattr(body, "seek"):
                    body.seek(0)
                connection.request(method, target, body=body, headers=signed)
                response = connection.getresponse()
                data = response.read()
            except (OSError, http.client.HTTPException):
                self.connection(fresh=True)
                raise
            if response.status >= 500 or response.status == 429:
                raise TransientError(f"{method} {key or self.bucket}: HTTP {response.status}")
            if response.status not in expect:
                raise DeliveryError(f"{self.name}: {method} {key or self.bucket} returned HTTP {response.status}: "
                                    f"{data[:300].decode(errors='replace')}")
            return response, data
        return retry(attempt)

    def head(self, key):
        response, _ = self.request("HEAD", checked_key(key), expect=(200, 404))
        if response.status == 404:
            return None
        return {"size": int(response.getheader("Content-Length")),
                "sha256": response.getheader("x-amz-meta-sha256"),
                "cache_control": response.getheader("Cache-Control")}

    def get(self, key):
        response, data = self.request("GET", checked_key(key), expect=(200, 404))
        return None if response.status == 404 else data

    def put(self, key, source, sha256, cache_control, overwrite=True):
        """Store `source` (bytes or a file path). Returns False when an
        immutable key already exists (the caller checks its digest)."""
        headers = {"Content-Type": content_type(key), "Cache-Control": cache_control,
                   "x-amz-meta-sha256": sha256}
        if not overwrite:
            headers["If-None-Match"] = "*"
        if isinstance(source, (bytes, bytearray)):
            headers["Content-Length"] = len(source)
            response, _ = self.request("PUT", checked_key(key), headers=headers, body=bytes(source),
                                       payload_sha=sha256, expect=(200, 412))
        else:
            headers["Content-Length"] = os.stat(source).st_size
            with open(source, "rb") as stream:
                response, _ = self.request("PUT", checked_key(key), headers=headers, body=stream,
                                           payload_sha=sha256, expect=(200, 412))
        return response.status == 200

    def copy(self, source_key, key, sha256, cache_control):
        headers = {"x-amz-copy-source": "/" + self.bucket + "/" + urllib.parse.quote(checked_key(source_key), safe="/-_.~"),
                   "x-amz-metadata-directive": "REPLACE", "Content-Type": content_type(key),
                   "Cache-Control": cache_control, "x-amz-meta-sha256": sha256}
        self.request("PUT", checked_key(key), headers=headers)

    def delete(self, keys):
        keys = list(keys)
        for start in range(0, len(keys), 1000):
            body = ("<Delete><Quiet>true</Quiet>" + "".join(
                f"<Object><Key>{xml_escape(checked_key(key))}</Key></Object>" for key in keys[start:start + 1000])
                + "</Delete>").encode()
            md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
            _, data = self.request("POST", query={"delete": ""}, body=body,
                                   headers={"Content-MD5": md5, "Content-Type": "application/xml"})
            if b"<Error>" in data:
                raise DeliveryError(f"{self.name}: some deletions failed")

    def list(self, prefix=""):
        token = None
        namespace = "{http://s3.amazonaws.com/doc/2006-03-01/}"
        while True:
            query = {"list-type": "2", "prefix": prefix, "max-keys": "1000"}
            if token:
                query["continuation-token"] = token
            _, data = self.request("GET", query=query)
            root = ET.fromstring(data)
            for item in root.iter(namespace + "Contents"):
                modified = item.findtext(namespace + "LastModified")
                stamp = datetime.datetime.fromisoformat(modified.replace("Z", "+00:00")).timestamp()
                yield item.findtext(namespace + "Key"), int(item.findtext(namespace + "Size")), stamp
            if root.findtext(namespace + "IsTruncated") != "true":
                return
            token = root.findtext(namespace + "NextContinuationToken")


def xml_escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class FilesystemBackend:
    """A directory with the public layout; any static file server can serve it."""

    def __init__(self, name, root, public_url=None):
        self.name, self.root, self.public_url = name, Path(root).resolve(), public_url
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, key):
        path = self.root / checked_key(key)
        if self.root not in path.parents:
            raise DeliveryError(f"key escapes the backend root: {key}")
        return path

    def head(self, key):
        path = self.path(key)
        if not path.is_file() or path.is_symlink():
            return None
        return {"size": path.stat().st_size, "sha256": file_sha256(path), "cache_control": None}

    def get(self, key):
        path = self.path(key)
        return path.read_bytes() if path.is_file() and not path.is_symlink() else None

    def put(self, key, source, sha256, cache_control, overwrite=True):
        path = self.path(key)
        if not overwrite and path.exists():
            return False
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".incoming.", delete=False) as stream:
            try:
                if isinstance(source, (bytes, bytearray)):
                    stream.write(source)
                else:
                    with open(source, "rb") as origin:
                        shutil.copyfileobj(origin, stream, 1024 * 1024)
                stream.flush()
                os.fsync(stream.fileno())
                os.chmod(stream.name, 0o644)
                if file_sha256(stream.name) != sha256:
                    raise DeliveryError(f"{key}: written bytes differ from the expected digest")
                os.replace(stream.name, path)
            except BaseException:
                os.unlink(stream.name)
                raise
        return True

    def copy(self, source_key, key, sha256, cache_control):
        self.put(key, self.path(source_key), sha256, cache_control)

    def delete(self, keys):
        for key in keys:
            path = self.path(key)
            if path.is_file() and not path.is_symlink():
                path.unlink()
            parent = path.parent
            while parent != self.root:
                try:
                    parent.rmdir()
                except OSError:
                    break
                parent = parent.parent

    def list(self, prefix=""):
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and not path.is_symlink() and not path.name.startswith(".incoming."):
                key = path.relative_to(self.root).as_posix()
                if key.startswith(prefix):
                    info = path.stat()
                    yield key, info.st_size, info.st_mtime


def backend_from_config(entry):
    def value(field):
        if field + "_env" in entry:
            result = os.environ.get(entry[field + "_env"], "")
            if not result:
                raise DeliveryError(f"backend {entry['name']}: set {entry[field + '_env']}")
            return result
        return entry.get(field)
    if entry["type"] == "s3":
        return S3Backend(entry["name"], value("endpoint"), entry["bucket"], value("access_key"),
                         value("secret_key"), entry.get("region", "auto"), entry.get("public_url"))
    if entry["type"] == "filesystem":
        return FilesystemBackend(entry["name"], value("root"), entry.get("public_url"))
    raise DeliveryError(f"unknown backend type {entry['type']}")


# Edge ----------------------------------------------------------------------

class CloudflareEdge:
    """Owns one URL rewrite rule per hostname and purges the public index URLs."""

    API = "https://api.cloudflare.com/client/v4"

    def __init__(self, zone, token, host, public_url, match=None):
        self.zone, self.token, self.host, self.public_url = zone, token, host, public_url.rstrip("/") + "/"
        # Optional prefix match for hosts with many index files; a rule
        # expression must stay within a few kilobytes.
        self.match = match
        self.ref = "enzim_delivery_" + re.sub(r"[^a-z0-9]", "_", host.lower())

    def call(self, method, path, payload=None, allow=()):
        request = urllib.request.Request(
            self.API + path, method=method,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})

        def attempt():
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    return response.status, json.loads(response.read())
            except urllib.error.HTTPError as error:
                body = json.loads(error.read() or b"{}")
                if error.code >= 500 or error.code == 429:
                    raise TransientError(f"Cloudflare {method} {path}: HTTP {error.code}")
                return error.code, body
        status, body = retry(attempt)
        if status in allow:
            return None
        if status >= 400 or not body.get("success"):
            codes = [str(item.get("code")) for item in body.get("errors", [])]
            raise DeliveryError(f"Cloudflare {method} {path} failed: HTTP {status} codes {','.join(codes)}")
        return body.get("result")

    def index_expression(self, paths):
        if not self.match:
            listed = " ".join(json.dumps(path) for path in sorted(paths))
            return f'(http.host eq "{self.host}" and http.request.uri.path in {{{listed}}})'
        tests = [f'(starts_with(http.request.uri.path, "{prefix}")'
                 + "".join(f' and not starts_with(http.request.uri.path, "{skip}")' for skip in self.match.get("exclude", []))
                 + ")" for prefix in self.match.get("prefixes", [])]
        if self.match.get("paths"):
            tests.append("http.request.uri.path in {" + " ".join(json.dumps(path) for path in self.match["paths"]) + "}")
        return f'(http.host eq "{self.host}" and ({" or ".join(tests)}))'

    def rule(self, release, paths):
        return {"ref": self.ref, "description": f"enzim delivery index for {self.host}",
                "expression": self.index_expression(paths),
                "action": "rewrite", "enabled": True,
                "action_parameters": {"uri": {"path": {
                    "expression": f'concat("/{INDEX}{release}", http.request.uri.path)'}}}}

    def switch(self, release, paths):
        if self.match:
            # Every index path must fall under the prefix match, and nothing else may.
            for path in paths:
                if not self.covers(path):
                    raise DeliveryError(f"{path} is outside the edge's index match")
        elif len(paths) > 40:
            raise DeliveryError("too many index paths for an exact rewrite rule; configure index_match")
        phase = f"/zones/{self.zone}/rulesets/phases/http_request_transform/entrypoint"
        ruleset = self.call("GET", phase, allow=(404,))
        rule = self.rule(release, paths)
        if ruleset is None:
            self.call("PUT", phase, {"rules": [rule]})
            return
        existing = next((item for item in ruleset.get("rules", []) if item.get("ref") == self.ref), None)
        if existing is not None:
            rule["enabled"] = existing.get("enabled", True)
        if existing is None:
            self.call("POST", f"/zones/{self.zone}/rulesets/{ruleset['id']}/rules", rule)
        else:
            self.call("PATCH", f"/zones/{self.zone}/rulesets/{ruleset['id']}/rules/{existing['id']}", rule)

    def covers(self, path):
        match = self.match
        if path in match.get("paths", []):
            return True
        return any(path.startswith(prefix) and not any(path.startswith(skip) for skip in match.get("exclude", []))
                   for prefix in match.get("prefixes", []))

    def active(self):
        """The release the rewrite rule currently serves, or None."""
        ruleset = self.call("GET", f"/zones/{self.zone}/rulesets/phases/http_request_transform/entrypoint",
                            allow=(404,))
        for item in (ruleset or {}).get("rules", []):
            if item.get("ref") == self.ref:
                match = re.search(r'"/_index/([0-9a-f]+)"', item["action_parameters"]["uri"]["path"]["expression"])
                return match[1] if match else None
        return None

    def proxied(self):
        """Whether the public hostname reaches this edge yet (it may still
        resolve directly to an origin before the cutover)."""
        request = urllib.request.Request(self.public_url, method="HEAD", headers={"User-Agent": "enzim-delivery/1"})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                server = response.getheader("Server", "")
        except urllib.error.HTTPError as error:
            server = error.headers.get("Server", "")
        except OSError:
            return False
        return server.lower() == "cloudflare"

    def purge(self, paths):
        urls = [self.public_url + urllib.parse.quote(path.lstrip("/"), safe="/-_.~+:@") for path in sorted(paths)]
        for start in range(0, len(urls), 30):
            self.call("POST", f"/zones/{self.zone}/purge_cache", {"files": urls[start:start + 30]})


def edge_from_config(entry):
    if not entry:
        return None
    if entry["type"] != "cloudflare":
        raise DeliveryError("only the Cloudflare edge is implemented")
    token = os.environ.get(entry["token_env"], "")
    if not token:
        raise DeliveryError(f"set {entry['token_env']} for the edge switch")
    return CloudflareEdge(entry["zone"], token, entry["host"], entry["public_url"], entry.get("index_match"))


# Public reads ---------------------------------------------------------------

def public_digest(base, key, nonce=True):
    """SHA-256 and size of a public URL, bypassing cached copies with a query."""
    url = base.rstrip("/") + "/" + urllib.parse.quote(key, safe="/-_.~+:@")
    if nonce:
        url += "?delivery-check=" + secrets.token_hex(8)

    def attempt():
        request = urllib.request.Request(url, headers={"User-Agent": "enzim-delivery/1", "Cache-Control": "no-cache"})
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                digest, size = hashlib.sha256(), 0
                while chunk := response.read(1024 * 1024):
                    digest.update(chunk)
                    size += len(chunk)
                return digest.hexdigest(), size
        except urllib.error.HTTPError as error:
            if error.code in (404, 403):
                return None, 0
            raise TransientError(f"GET {url}: HTTP {error.code}")
    return retry(attempt, attempts=4)


# Release model ------------------------------------------------------------

class Release:
    """`objects` and `indexes` map public paths (no leading slash) to
    {"sha256", "size", "source"}: source is a local file path, or None when a
    retained release already stored the bytes. A sha256 of None marks a
    content-addressed path (an OSTree object): any stored copy is valid.

    `sets` names lists of content-addressed paths the release references,
    such as the object closure of one OSTree commit. They are stored once
    under `_delivery/sets/` and shared by every release that names them."""

    def __init__(self, release_id, sequence, parent, objects, indexes, kind, sets=None):
        if not RELEASE.fullmatch(release_id):
            raise DeliveryError("release ids are lowercase hex digests")
        self.id, self.sequence, self.parent, self.kind = release_id, sequence, parent, kind
        self.objects, self.indexes, self.sets = objects, indexes, sets or {}
        for name in self.sets:
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
                raise DeliveryError(f"invalid set name {name}")
        for key in list(objects) + list(indexes):
            checked_key(key)
            if key.startswith(("_delivery/", INDEX)):
                raise DeliveryError(f"reserved public path {key}")
        if set(objects) & set(indexes):
            raise DeliveryError("a path cannot be both immutable and an index")

    def record(self, published):
        strip = lambda files: {key: {"sha256": item["sha256"], "size": item["size"]} for key, item in sorted(files.items())
                               if item["sha256"] is not None or not any(key in keys for keys in self.sets.values())}
        return {"schema": 1, "id": self.id, "kind": self.kind, "sequence": self.sequence, "parent": self.parent,
                "published": published, "objects": strip(self.objects), "indexes": strip(self.indexes),
                "sets": sorted(self.sets)}


def load_json(backend, key):
    data = backend.get(key)
    return None if data is None else json.loads(data)


def store_json(backend, key, value):
    data = (json.dumps(value, indent=1, sort_keys=True) + "\n").encode()
    backend.put(key, data, hashlib.sha256(data).hexdigest(), "no-store")


def empty_state():
    return {"schema": 1, "head": None, "serving": None, "retained": []}


def retained_records(backend, state):
    records = {}
    for entry in state["retained"]:
        record = load_json(backend, RECORDS + entry["id"] + ".json")
        if record is None:
            raise DeliveryError(f"{backend.name}: retained release {entry['id']} has no record")
        records[entry["id"]] = record
    return records


SETS = "_delivery/sets/"


def load_set(backend, name, cache={}):
    key = (id(backend), name)
    if key not in cache:
        value = load_json(backend, SETS + name + ".json")
        if value is None:
            raise DeliveryError(f"{backend.name}: object set {name} is missing")
        cache[key] = value
    return cache[key]


def stored_digests(backend, records):
    """Every path a retained release holds, with its digest (None for
    content-addressed paths), for reuse checks."""
    known = {}
    for record in records.values():
        for name in record.get("sets", []):
            known.update(dict.fromkeys(load_set(backend, name)))
        for key, item in record["objects"].items():
            known[key] = item["sha256"]
    return known


def parallel(function, items, workers=16):
    items = list(items)
    if not items:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(function, items))


def upload_release(backend, release, known, previous, replaced):
    """Store the release on one backend. Returns the immutable paths written and adds
    those whose earlier bytes it replaced to `replaced`."""
    by_digest = {digest: key for key, digest in known.items() if digest}

    def immutable(item):
        key, info = item
        addressed = info["sha256"] is None
        if key in known and (addressed or known[key] == info["sha256"]):
            return None
        current = backend.head(key)
        if current is not None:
            if addressed or ((current["sha256"] or "") == info["sha256"] and current["size"] == info["size"]):
                return None
            if "deltas/" not in key:
                raise DeliveryError(f"{backend.name}: {key} exists with different bytes; bump the file name")
        if info["source"] is None:
            twin = by_digest.get(info["sha256"]) if info["sha256"] else None
            if twin is None:
                raise DeliveryError(f"{backend.name}: {key} is neither uploaded nor stored by a retained release")
            backend.copy(twin, key, info["sha256"], IMMUTABLE)
            return key, info
        digest = file_sha256(info["source"])
        if not addressed and digest != info["sha256"]:
            raise DeliveryError(f"{key}: local bytes differ from the signed digest")
        backend.put(key, info["source"], digest, IMMUTABLE, overwrite=current is not None)
        if current is not None:
            replaced.add(key)
        return key, {"sha256": digest, "size": os.stat(info["source"]).st_size}

    # Paths with local bytes first, so a second path with the same bytes
    # (a package in both repositories) becomes a server-side copy.
    local = [item for item in release.objects.items() if item[1]["source"] is not None]
    reused = [item for item in release.objects.items() if item[1]["source"] is None]
    written = dict(item for item in parallel(immutable, local, workers=32) if item)
    by_digest.update({info["sha256"]: key for key, info in local if info["sha256"]})
    written.update(item for item in parallel(immutable, reused, workers=32) if item)
    log(f"{backend.name}: stored {len(written)} new immutable files, reused {len(release.objects) - len(written)}")

    def index(item):
        key, info = item
        target = f"{INDEX}{release.id}/{key}"
        existing = backend.head(target)
        if existing is not None and existing["size"] == info["size"] and (existing["sha256"] or "") == info["sha256"]:
            return
        if info["source"] is None:
            source, digest = previous.get(key, (None, None))
            if source is None or digest != info["sha256"]:
                raise DeliveryError(f"{backend.name}: index file {key} is not in the bundle or the previous release")
            backend.copy(source, target, info["sha256"], REVALIDATE)
        else:
            backend.put(target, info["source"], info["sha256"], REVALIDATE)
    parallel(index, release.indexes.items())
    return written


def verify_public(base, keys_with_digests, label, settle=0):
    """Read each path back through a public base URL. `settle` allows that
    many seconds for an edge rule change to reach every location."""
    def check(item):
        key, info = item
        deadline = time.monotonic() + settle
        while True:
            digest, size = public_digest(base, key)
            if digest == info["sha256"] and size == info["size"]:
                return
            if time.monotonic() > deadline:
                raise DeliveryError(f"{label}: {key} is not readable with the expected bytes")
            time.sleep(3)
    parallel(check, keys_with_digests.items(), workers=32)
    log(f"{label}: {len(keys_with_digests)} public reads match")


def publish(config, release, verify_all=False):
    backends = [backend_from_config(entry) for entry in config["backends"]]
    edge = edge_from_config(config.get("edge"))
    retention = config.get("retention", {"releases": 3, "days": 14})
    now = time.time()
    replaced = set()
    for backend in backends:
        state = load_json(backend, STATE) or empty_state()
        records = retained_records(backend, state)
        if state["head"] == release.id:
            log(f"{backend.name}: release {release.id[:16]} is already the head; finishing its switch")
        elif release.kind == "import":
            log(f"{backend.name}: importing release {release.id[:16]} over head {str(state['head'])[:16]}")
        elif state["head"] is not None and release.parent != state["head"]:
            raise DeliveryError(f"{backend.name}: release parent {release.parent} is not the stored head "
                                f"{state['head']}; resynchronise the backend first")
        elif state["head"] is None and release.parent not in (None, "bootstrap"):
            raise DeliveryError(f"{backend.name}: empty backend; import the active release first")
        known = stored_digests(backend, records)
        sizes = {}
        for record in records.values():
            for group in ("objects", "indexes"):
                sizes.update({key: item["size"] for key, item in record[group].items()})
        for group in (release.objects, release.indexes):
            for key, item in group.items():
                if item["size"] is None and item["source"] is None:
                    item["size"] = sizes.get(key)
        previous = {}
        if state["head"] in records:
            previous = {key: (f"{INDEX}{state['head']}/{key}", item["sha256"])
                        for key, item in records[state["head"]]["indexes"].items()}
        written = upload_release(backend, release, known, previous, replaced)
        for name, keys in release.sets.items():
            if backend.head(SETS + name + ".json") is None:
                missing = [key for key in keys if key not in known and key not in release.objects]
                if missing:
                    raise DeliveryError(f"{backend.name}: set {name} names {len(missing)} unstored paths, e.g. {missing[0]}")
                store_json(backend, SETS + name + ".json", sorted(keys))
        if backend.public_url:
            fresh = dict(written)
            if verify_all:
                fresh.update({key: info for key, info in release.objects.items() if info["sha256"]})
            fresh.update({f"{INDEX}{release.id}/{key}": info for key, info in release.indexes.items()})
            verify_public(backend.public_url, fresh, backend.name)
        # The record lists everything the release references, so retention
        # never deletes a path a kept release can still name.
        if load_json(backend, RECORDS + release.id + ".json") is None:
            store_json(backend, RECORDS + release.id + ".json", release.record(now))
        records[release.id] = release.record(now)
        retained = [entry for entry in state["retained"] if entry["id"] != release.id]
        retained.append({"id": release.id, "sequence": release.sequence, "published": now})
        state.update({"head": release.id, "retained": retained, "staged": release.id})
        store_json(backend, STATE, state)
    # Switch: the edge serves the new release's index prefix from every backend.
    if edge is not None:
        # Cached copies of replaced bytes (a regenerated static delta) must go first.
        edge.purge(["/" + key for key in replaced])
        edge.switch(release.id, ["/" + key for key in release.indexes])
        log(f"edge: {edge.host} now serves release {release.id[:16]}")
    for backend in backends:
        state = load_json(backend, STATE)
        # Plain copies for backends served without the edge rule.
        sources = {key: f"{INDEX}{release.id}/{key}" for key in release.indexes}

        def plain(item):
            key, info = item
            existing = backend.head(key)
            if existing is None or (existing["sha256"] or "") != info["sha256"]:
                backend.copy(sources[key], key, info["sha256"], REVALIDATE)
        parallel(plain, sorted(release.indexes.items(), key=lambda item: item[0].endswith(".sig")))
        state["serving"] = release.id
        state.pop("staged", None)
        state.pop("serving_prefix", None)
        store_json(backend, STATE, state)
    if edge is not None:
        edge.purge(["/" + key for key in release.indexes])
        if edge.proxied():
            indexes = {key: info for key, info in release.indexes.items()}
            verify_public(edge.public_url, indexes, f"edge {edge.host}", settle=120)
    for backend in backends:
        collect(backend, retention, now, prefixes=config.get("managed", DEFAULT_MANAGED), edge=edge)
    return {"release": release.id, "backends": [backend.name for backend in backends],
            "edge": edge.host if edge else None}


def keep(state, retention, now):
    entries = sorted(state["retained"], key=lambda entry: entry["sequence"], reverse=True)
    window = retention.get("days", 14) * 86400
    kept = [entry for position, entry in enumerate(entries)
            if position < retention.get("releases", 3) or now - entry["published"] < window
            or entry["id"] in (state.get("head"), state.get("serving"))]
    return kept


DEFAULT_MANAGED = ("enzimos-mobile/", "repo/", "enzimos-mobile.flatpakrepo", "catalog.json")


def collect(backend, retention, now, dry_run=False, orphan_age=86400, prefixes=DEFAULT_MANAGED, edge=None):
    """Delete paths that no kept release references.

    The state shrinks to the kept releases before anything is deleted, so an
    interrupted run only leaves unreferenced files for the next run."""
    state = load_json(backend, STATE)
    if state is None:
        return {}
    kept = keep(state, retention, now)
    dropped = [entry["id"] for entry in state["retained"] if entry not in kept]
    released = set()
    for record in retained_records(backend, {"retained": [{"id": name} for name in dropped]}).values():
        released.update(record["objects"])
        released.update(f"{INDEX}{record['id']}/{key}" for key in record["indexes"])
        released.add(RECORDS + record["id"] + ".json")
        for name in record.get("sets", []):
            released.update(load_set(backend, name))
            released.add(SETS + name + ".json")
    if not dry_run and dropped:
        state["retained"] = kept
        store_json(backend, STATE, state)
    records = retained_records(backend, {"retained": kept})
    referenced = set()
    for record in records.values():
        for name in record.get("sets", []):
            referenced.update(load_set(backend, name))
            referenced.add(SETS + name + ".json")
        referenced.update(record["objects"])
        referenced.update(record["indexes"])
        referenced.update(f"{INDEX}{record['id']}/{key}" for key in record["indexes"])
        referenced.add(RECORDS + record["id"] + ".json")
    referenced.add(STATE)
    if state.get("serving_prefix") and state.get("serving") in records:
        referenced.update(f"{INDEX}{state['serving_prefix']}/{key}" for key in records[state["serving"]]["indexes"])
    removable, young = [], 0
    for key, _size, modified in backend.list():
        if key in referenced:
            continue
        managed = key.startswith((RECORDS, INDEX, SETS, *prefixes))
        if not managed:
            continue
        # Files of a release still being uploaded have no record yet.
        if key not in released and now - modified < orphan_age:
            young += 1
            continue
        removable.append(key)
    report = {"kept": [entry["id"] for entry in kept], "dropped": dropped,
              "deleted": len(removable), "young_unreferenced": young}
    if not dry_run and removable:
        backend.delete(removable)
        if edge is not None:
            # A deleted name could be published again with other bytes; OSTree
            # objects are named by their content and release prefixes are unique.
            edge.purge(["/" + key for key in removable
                        if not key.startswith((INDEX, RECORDS, SETS)) and "/objects/" not in key])
    log(f"{backend.name}: retention kept {len(kept)} releases, dropped {len(dropped)}, deleted {len(removable)} files")
    return report


def switch_only(config, release_id):
    """Serve an already stored, retained release (an emergency rollback)."""
    backends = [backend_from_config(entry) for entry in config["backends"]]
    edge = edge_from_config(config.get("edge"))
    record = None
    for backend in backends:
        state = load_json(backend, STATE) or empty_state()
        if release_id not in [entry["id"] for entry in state["retained"]]:
            raise DeliveryError(f"{backend.name}: {release_id} is not retained")
        record = load_json(backend, RECORDS + release_id + ".json")
    # Fresh copies under a new prefix: clients that send If-Modified-Since
    # with a newer database date must still receive the older release.
    prefix = hashlib.sha256(f"{release_id}:{time.time_ns()}".encode()).hexdigest()
    for backend in backends:
        state = load_json(backend, STATE)
        for key, info in record["indexes"].items():
            backend.copy(f"{INDEX}{release_id}/{key}", f"{INDEX}{prefix}/{key}", info["sha256"], REVALIDATE)
        state["serving"], state["serving_prefix"] = release_id, prefix
        store_json(backend, STATE, state)
    if edge is not None:
        edge.switch(prefix, ["/" + key for key in record["indexes"]])
    for backend in backends:
        for key, info in sorted(record["indexes"].items(), key=lambda item: item[0].endswith(".sig")):
            backend.copy(f"{INDEX}{prefix}/{key}", key, info["sha256"], REVALIDATE)
    if edge is not None:
        edge.purge(["/" + key for key in record["indexes"]])
    return {"serving": release_id}


# One-time edge setup -----------------------------------------------------------
#
# The public hostname stays an A record for the origin server. Proxied through
# Cloudflare, its repository paths reach the bucket through a Cloud Connector
# rule; every other path (receivers, website, dashboard) still reaches the
# origin. Uploads use a separate DNS-only hostname, because a proxied request
# body is limited to 100 MB.

class EdgeAdmin:
    def __init__(self, config):
        self.config, self.edge = config, config["edge"]
        token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
        account = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
        if not token or not re.fullmatch(r"[0-9a-f]{32}", account):
            raise DeliveryError("set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID for edge administration")
        self.api = CloudflareEdge(self.edge["zone"], token, self.edge["host"], self.edge["public_url"],
                                  self.edge.get("index_match"))
        self.account, self.zone, self.host = account, self.edge["zone"], self.edge["host"]
        self.tag = "enzim delivery " + self.host

    def expression(self):
        routes = self.edge["routes"]
        tests = [f'starts_with(http.request.uri.path, "{prefix}")' for prefix in routes.get("prefixes", [])]
        if routes.get("paths"):
            tests.append("http.request.uri.path in {" + " ".join(json.dumps(path) for path in routes["paths"]) + "}")
        return f'(http.host eq "{self.host}" and ({" or ".join(tests)}))'

    def record(self, name):
        found = self.api.call("GET", f"/zones/{self.zone}/dns_records?type=A&name={name}")
        if len(found) > 1:
            raise DeliveryError(f"{name} has several A records")
        return found[0] if found else None

    def bucket_domain(self):
        bucket, domain = self.edge["bucket"], self.edge["bucket_domain"]
        base = f"/accounts/{self.account}/r2/buckets"
        if self.api.call("GET", f"{base}/{bucket}", allow=(404,)) is None:
            self.api.call("POST", base, {"name": bucket})
        if self.api.call("GET", f"{base}/{bucket}/domains/custom/{domain}", allow=(404,)) is None:
            self.api.call("POST", f"{base}/{bucket}/domains/custom",
                          {"domain": domain, "zoneId": self.zone, "enabled": True, "minTLS": "1.2"})

    def connector(self, enabled=None):
        """Create or update this host's Cloud Connector rule; returns its state."""
        rules = self.api.call("GET", f"/zones/{self.zone}/cloud_connector/rules") or []
        mine = [rule for rule in rules if rule.get("description") == self.tag]
        if len(mine) > 1:
            raise DeliveryError(f"several Cloud Connector rules match {self.host}")
        previous = mine[0] if mine else {}
        rule = {**previous, "enabled": previous.get("enabled", True) if enabled is None else enabled,
                "expression": self.expression(), "provider": self.edge.get("provider", "cloudflare_r2"),
                "description": self.tag, "parameters": {"host": self.edge["bucket_domain"]}}
        if rule != previous:
            updated = [rule if item == previous else item for item in rules] if mine else [*rules, rule]
            result = self.api.call("PUT", f"/zones/{self.zone}/cloud_connector/rules", updated)
            if [item for item in result if item.get("description") != self.tag] != [
                    item for item in rules if item.get("description") != self.tag]:
                raise DeliveryError("Cloudflare changed another Cloud Connector rule")
        return rule["enabled"]

    def phase_rule(self, phase, ref, rule):
        path = f"/zones/{self.zone}/rulesets/phases/{phase}/entrypoint"
        ruleset = self.api.call("GET", path, allow=(404,))
        rule = {**rule, "ref": ref}
        if ruleset is None:
            self.api.call("PUT", path, {"rules": [rule]})
            return
        existing = next((item for item in ruleset.get("rules", []) if item.get("ref") == ref), None)
        if existing is None:
            self.api.call("POST", f"/zones/{self.zone}/rulesets/{ruleset['id']}/rules", rule)
        else:
            self.api.call("PATCH", f"/zones/{self.zone}/rulesets/{ruleset['id']}/rules/{existing['id']}", rule)

    def rewrite_enabled(self, enabled):
        ruleset = self.api.call("GET", f"/zones/{self.zone}/rulesets/phases/http_request_transform/entrypoint",
                                allow=(404,))
        for item in (ruleset or {}).get("rules", []):
            if item.get("ref") == self.api.ref:
                item = {key: value for key, value in item.items()
                        if key in ("ref", "description", "expression", "action", "action_parameters")}
                self.api.call("PATCH", f"/zones/{self.zone}/rulesets/{ruleset['id']}/rules/"
                              f"{next(rule['id'] for rule in ruleset['rules'] if rule.get('ref') == self.api.ref)}",
                              {**item, "enabled": enabled})
                return True
        return False

    def prepare(self):
        if self.edge.get("provider", "cloudflare_r2") == "cloudflare_r2":
            self.bucket_domain()
        upload = self.edge["upload_host"]
        if self.record(upload) is None:
            self.api.call("POST", f"/zones/{self.zone}/dns_records",
                          {"type": "A", "name": upload, "content": self.edge["origin_ip"], "proxied": False,
                           "ttl": 300, "comment": "release uploads; DNS-only because proxied bodies are limited"})
        self.connector()
        prefix = re.sub(r"[^a-z0-9]", "_", self.host)
        self.phase_rule("http_request_cache_settings", f"enzim_delivery_cache_{prefix}", {
            "description": f"{self.tag}: cache immutable files, revalidate indexes, never cache errors",
            "expression": self.expression(), "action": "set_cache_settings", "enabled": True,
            "action_parameters": {"cache": True, "browser_ttl": {"mode": "respect_origin"},
                                  "edge_ttl": {"mode": "respect_origin", "status_code_ttl": [
                                      {"status_code_range": {"from": 400, "to": 599}, "value": -1}]}}})
        # Package managers and update clients are automated: no browser checks
        # or reputation challenges on this hostname, as before the CDN.
        self.phase_rule("http_config_settings", f"enzim_delivery_clients_{prefix}", {
            "description": f"{self.tag}: machine clients", "expression": f'(http.host eq "{self.host}")',
            "action": "set_config", "enabled": True,
            "action_parameters": {"bic": False, "security_level": "essentially_off"}})
        self.phase_rule("http_response_headers_transform", f"enzim_delivery_headers_{prefix}", {
            "description": f"{self.tag}: response headers", "expression": self.expression(),
            "action": "rewrite", "enabled": True, "action_parameters": {"headers": {
                "X-Content-Type-Options": {"operation": "set", "value": "nosniff"},
                "Strict-Transport-Security": {"operation": "set", "value": "max-age=31536000"},
                "Referrer-Policy": {"operation": "set", "value": "no-referrer"}}}})
        return self.status()

    def storage_ready(self):
        """The bucket must hold the index prefix the rewrite rule serves."""
        active = self.api.active()
        url = f"https://{self.edge['bucket_domain']}/{STATE}?check={secrets.token_hex(4)}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "enzim-delivery/1"}),
                                        timeout=30) as response:
                state = json.loads(response.read())
        except (OSError, ValueError) as error:
            raise DeliveryError(f"cannot read the bucket's delivery state: {error}") from error
        served = state.get("serving_prefix") or state.get("serving")
        if active is not None and served != active:
            raise DeliveryError(f"the bucket serves {str(served)[:16]} but the edge rewrites to {active[:16]}; "
                                f"publish or serve a release with this bucket configured first")

    def proxied(self, value):
        record = self.record(self.host)
        if record is None or record["content"] != self.edge["origin_ip"]:
            raise DeliveryError(f"{self.host} is not an A record for the configured origin")
        self.api.call("PATCH", f"/zones/{self.zone}/dns_records/{record['id']}", {"proxied": value})

    def status(self):
        record, upload = self.record(self.host), self.record(self.edge["upload_host"])
        rules = self.api.call("GET", f"/zones/{self.zone}/cloud_connector/rules") or []
        mine = [rule for rule in rules if rule.get("description") == self.tag]
        return {"host": self.host, "proxied": bool(record and record["proxied"]),
                "upload_host": bool(upload) and not upload["proxied"],
                "connector": mine[0]["enabled"] if mine else None,
                "rewrite_release": self.api.active()}


def edge_command(config, action):
    admin = EdgeAdmin(config)
    if action == "prepare":
        return admin.prepare()
    if action == "cutover":
        admin.proxied(True)
    elif action == "backend-origin":
        admin.connector(False)
        admin.rewrite_enabled(False)
    elif action == "backend-storage":
        # Also applies a changed bucket_domain or provider from the configuration.
        admin.storage_ready()
        admin.rewrite_enabled(True)
        admin.connector(True)
    elif action == "rollback":
        admin.connector(False)
        admin.rewrite_enabled(False)
        admin.proxied(False)
    return admin.status()


def load_config(path):
    config = json.loads(Path(path).read_text())
    if not isinstance(config.get("backends"), list) or not config["backends"]:
        raise DeliveryError("the delivery configuration names no backends")
    selected = os.environ.get("DELIVERY_BACKENDS")
    if selected:
        names = set(selected.split(","))
        config["backends"] = [entry for entry in config["backends"] if entry["name"] in names]
    return config


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    status = sub.add_parser("status", help="show each backend's head, served and retained releases")
    status.add_argument("--config", required=True)
    rollback = sub.add_parser("serve", help="serve a retained release again (emergency rollback)")
    rollback.add_argument("--config", required=True)
    rollback.add_argument("release")
    edge = sub.add_parser("edge", help="one-time edge setup, cutover, backend switch and rollback")
    edge.add_argument("--config", required=True)
    edge.add_argument("action", choices=["status", "prepare", "cutover", "backend-origin", "backend-storage", "rollback"])
    gc = sub.add_parser("gc", help="apply retention")
    gc.add_argument("--config", required=True)
    gc.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        if args.command == "status":
            for entry in config["backends"]:
                backend = backend_from_config(entry)
                print(json.dumps({"backend": backend.name, **(load_json(backend, STATE) or empty_state())}, indent=1))
        elif args.command == "serve":
            print(json.dumps(switch_only(config, args.release)))
        elif args.command == "edge":
            print(json.dumps(edge_command(config, args.action), indent=1))
        elif args.command == "gc":
            for entry in config["backends"]:
                backend = backend_from_config(entry)
                print(json.dumps(collect(backend, config.get("retention", {}), time.time(), args.dry_run,
                                         prefixes=config.get("managed", DEFAULT_MANAGED))))
    except DeliveryError as error:
        parser.exit(1, f"delivery failed: {error}\n")


if __name__ == "__main__":
    main()
