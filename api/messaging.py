"""Signed messages, inbox challenges, and profile updates for Theta Organism.

Protocols (UTF-8, fields separated by ``\\n``, no extra trailing newline beyond
empty fields that ``str.join`` already produces):

theta-message-v1
    header lines: protocol, sender, recipient, timestamp, msg_id, topic, visibility
    the body is everything after that seventh line and may contain newlines

theta-inbox-v1
    protocol, node_id, timestamp, nonce

theta-profile-v1
    protocol, node_id, timestamp, nonce, name, about, repo

Storage uses the same private-blob layout as the node registry, with an
in-memory fallback when no Blob credentials are configured. Direct message
bodies stay in the recipient inbox. Only ``visibility=public`` records are
copied to the public feed, and that copy omits the signature and public key.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from collections import defaultdict
from typing import Dict, List, Optional

log = logging.getLogger("theta")

MESSAGE_PROTOCOL = "theta-message-v1"
INBOX_PROTOCOL = "theta-inbox-v1"
PROFILE_PROTOCOL = "theta-profile-v1"

MESSAGE_MAX_BODY_BYTES = 2048
PUBLIC_SCAN_LIMIT = 200

_NODE_ID = re.compile(r"^[0-9a-f]{16}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_PURPOSES = ("inbox", "profile")

# Public feed records. Signature and sender_public_key are intentionally absent.
PUBLIC_FIELDS = (
    "msg_id",
    "sender",
    "recipient",
    "topic",
    "timestamp",
    "visibility",
    "body",
    "stored_at",
)


class StorageUnavailable(Exception):
    pass


def build_message_envelope(
    sender: str,
    recipient: str,
    timestamp: int,
    msg_id: str,
    topic: str,
    visibility: str,
    body: str,
) -> bytes:
    header = "\n".join(
        [
            MESSAGE_PROTOCOL,
            sender,
            recipient,
            str(int(timestamp)),
            msg_id,
            topic,
            visibility,
        ]
    )
    return (header + "\n" + body).encode("utf-8")


def build_inbox_message(node_id: str, timestamp: int, nonce: str) -> bytes:
    return "\n".join([INBOX_PROTOCOL, node_id, str(int(timestamp)), nonce]).encode("utf-8")


def build_profile_message(
    node_id: str, timestamp: int, nonce: str, name: str, about: str, repo: str
) -> bytes:
    return "\n".join(
        [PROFILE_PROTOCOL, node_id, str(int(timestamp)), nonce, name, about, repo]
    ).encode("utf-8")


def public_view(record: dict) -> dict:
    """Fields safe to show on the public signal feed."""
    return {key: record[key] for key in PUBLIC_FIELDS}


def _require_node(value: str) -> str:
    if not _NODE_ID.fullmatch(value or ""):
        raise ValueError("invalid node id")
    return value


def _require_hex32(value: str) -> str:
    if not _HEX32.fullmatch(value or ""):
        raise ValueError("invalid id")
    return value


def _check_message(record: dict) -> None:
    _require_node(record["sender"])
    _require_hex32(record["msg_id"])
    recipient = record["recipient"]
    if recipient != "*" and not _NODE_ID.fullmatch(recipient or ""):
        raise ValueError("invalid recipient")
    if record["visibility"] not in ("direct", "public"):
        raise ValueError("invalid visibility")


class MemoryMailbox:
    """Process-local mailbox used when Blob storage is not configured."""

    kind = "memory"

    def __init__(self):
        self._lock = threading.Lock()
        self._ids = set()
        self._inbox: Dict[str, List[dict]] = defaultdict(list)
        self._public: List[dict] = []
        self._nonces = set()

    def put_message(self, record: dict) -> str:
        _check_message(record)
        key = (record["sender"], record["msg_id"])
        with self._lock:
            if key in self._ids:
                return "replay"
            self._ids.add(key)
            stored = dict(record)
            if stored["recipient"] != "*":
                box = self._inbox[stored["recipient"]]
                box.append(stored)
                if len(box) > 500:
                    del box[:-500]
            if stored["visibility"] == "public":
                self._public.append(public_view(stored))
                if len(self._public) > 500:
                    del self._public[:-500]
        return "stored"

    def inbox(self, recipient: str, limit: int = 50) -> List[dict]:
        _require_node(recipient)
        with self._lock:
            rows = [dict(item) for item in self._inbox.get(recipient, ())]
        rows.sort(key=lambda item: (int(item["timestamp"]), item["msg_id"]), reverse=True)
        return rows[:limit]

    def public_signals(self, topic: str = "", limit: int = 20) -> List[dict]:
        with self._lock:
            rows = [dict(item) for item in self._public]
        if topic:
            rows = [item for item in rows if item.get("topic") == topic]
        rows.sort(key=lambda item: (int(item["timestamp"]), item["msg_id"]), reverse=True)
        return rows[:limit]

    def use_nonce(self, purpose: str, node_id: str, nonce: str) -> bool:
        if purpose not in _PURPOSES:
            raise ValueError("invalid nonce purpose")
        _require_node(node_id)
        _require_hex32(nonce)
        key = (purpose, node_id, nonce)
        with self._lock:
            if key in self._nonces:
                return False
            self._nonces.add(key)
            return True


def _blob_error_types():
    try:
        from vercel.blob.errors import BlobNotFoundError, BlobPreconditionFailedError
    except Exception:
        return (), ()
    return BlobNotFoundError, BlobPreconditionFailedError


def _is_not_found(exc: BaseException) -> bool:
    not_found, _ = _blob_error_types()
    if not_found and isinstance(exc, not_found):
        return True
    status = getattr(exc, "status_code", None)
    code = getattr(exc, "code", None)
    return status == 404 or code in ("blob_not_found", "not_found")


def _is_conflict(exc: BaseException) -> bool:
    _, conflict = _blob_error_types()
    if conflict and isinstance(exc, conflict):
        return True
    status = getattr(exc, "status_code", None)
    code = getattr(exc, "code", None)
    if status in (409, 412) or code in ("precondition_failed", "already_exists", "blob_already_exists"):
        return True
    text = str(exc).lower()
    return "already exists" in text


class BlobMailbox:
    """Persistent mailbox on the private Vercel Blob store.

    Layout (all private):
      theta/mail/id/{sender}.{msg_id}                         single-use id marker
      theta/mail/in/{recipient}/{timestamp}.{sender}.{msg_id}.json
      theta/mail/pub/{timestamp}.{sender}.{msg_id}.json       public projection
      theta/mail/nonce/{purpose}.{node_id}.{nonce}            single-use auth nonce
    """

    kind = "vercel-blob"

    def __init__(self, blob_module=None):
        if blob_module is None:
            from vercel.blob import sync as blob_module
        self.b = blob_module

    def _put_new(self, path: str, data: bytes) -> bool:
        """Write a blob once. Return False when that path is already taken."""
        try:
            self.b.put_blob(
                path,
                data,
                access="private",
                content_type="application/json",
                allow_overwrite=False,
            )
            return True
        except Exception as exc:
            if _is_conflict(exc):
                return False
            try:
                self.b.get_blob(path, access="private")
                return False
            except Exception as lookup_error:
                if _is_not_found(lookup_error):
                    log.exception("blob put failed")
                    raise StorageUnavailable("blob put failed") from None
                log.exception("blob put failed")
                raise StorageUnavailable("blob put failed") from None

    def _read_json(self, path: str) -> Optional[dict]:
        try:
            raw = self.b.get_blob(path, access="private").body
        except Exception as exc:
            if _is_not_found(exc):
                return None
            log.exception("blob get failed")
            raise StorageUnavailable("blob get failed") from None
        return json.loads(raw)

    def _paths(self, prefix: str) -> List[str]:
        try:
            paths = [item.pathname for item in self.b.query_blobs(prefix=prefix)]
        except Exception as exc:
            if _is_not_found(exc):
                return []
            log.exception("blob list failed")
            raise StorageUnavailable("blob list failed") from None
        paths.sort(reverse=True)
        return paths

    def put_message(self, record: dict) -> str:
        _check_message(record)
        sender = record["sender"]
        msg_id = record["msg_id"]
        marker = f"theta/mail/id/{sender}.{msg_id}"
        if not self._put_new(marker, b"{}"):
            return "replay"
        stamp = f"{int(record['timestamp']):010d}"
        if record["recipient"] == "*":
            path = f"theta/mail/pub/{stamp}.{sender}.{msg_id}.json"
            payload = json.dumps(public_view(record)).encode("utf-8")
            if not self._put_new(path, payload):
                raise StorageUnavailable("public message path already used")
            return "stored"
        inbox_path = f"theta/mail/in/{record['recipient']}/{stamp}.{sender}.{msg_id}.json"
        if not self._put_new(inbox_path, json.dumps(record).encode("utf-8")):
            raise StorageUnavailable("inbox path already used")
        if record["visibility"] == "public":
            pub_path = f"theta/mail/pub/{stamp}.{sender}.{msg_id}.json"
            if not self._put_new(pub_path, json.dumps(public_view(record)).encode("utf-8")):
                raise StorageUnavailable("public message path already used")
        return "stored"

    def inbox(self, recipient: str, limit: int = 50) -> List[dict]:
        _require_node(recipient)
        paths = self._paths(f"theta/mail/in/{recipient}/")
        out: List[dict] = []
        for path in paths[:limit]:
            record = self._read_json(path)
            if record:
                out.append(record)
        return out

    def public_signals(self, topic: str = "", limit: int = 20) -> List[dict]:
        paths = self._paths("theta/mail/pub/")[:PUBLIC_SCAN_LIMIT]
        out: List[dict] = []
        for path in paths:
            record = self._read_json(path)
            if not record:
                continue
            if topic and record.get("topic") != topic:
                continue
            # Re-project so a stored blob cannot add private fields to the feed.
            if all(key in record for key in PUBLIC_FIELDS):
                out.append(public_view(record))
            if len(out) >= limit:
                break
        return out

    def use_nonce(self, purpose: str, node_id: str, nonce: str) -> bool:
        if purpose not in _PURPOSES:
            raise ValueError("invalid nonce purpose")
        _require_node(node_id)
        _require_hex32(nonce)
        path = f"theta/mail/nonce/{purpose}.{node_id}.{nonce}"
        return self._put_new(path, b"{}")
