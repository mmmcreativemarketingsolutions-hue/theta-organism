"""Tests for signed messages, inbox auth, profile updates, and the two-agent demo.

    pip install httpx
    python test_messages.py
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import subprocess
import sys
import time
import unittest

os.environ.pop("BLOB_READ_WRITE_TOKEN", None)
os.environ.pop("BLOB_STORE_ID", None)
os.environ.pop("THETA_ADMIN_TOKEN", None)
os.environ.pop("THETA_SIGNING_KEY", None)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from api import main as gateway
from api.messaging import (
    BlobMailbox,
    build_inbox_message,
    build_message_envelope,
    build_profile_message,
)
from theta_join import (
    build_message_envelope as client_envelope,
    node_id_from_public_key,
    public_key_b64,
    verify_message,
)

ROOT = os.path.dirname(os.path.abspath(__file__))
PRIVATE_BODY = "PRIVATE-TASK-BODY do not publish"
VECTOR_PUBLIC_KEY = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc="
VECTOR_NODE = "10ba682c8ad13513"
VECTOR_MESSAGE_SIG = "SaQYSdTwwTAsckWpbuyaaRlXDaNcLdYfYhF2FC9eBUG5MA7wIkoSKTK2fa00LgFUHK+AIZhwRxPrNQLifYtTAQ=="


def _join(client, name="agent", about="a node", repo=""):
    from test_join_gateway import _key_and_body

    sk, pk, node_id, body = _key_and_body(name=name, about=about, repo=repo)
    response = client.post("/join", json=body)
    if response.status_code != 200:
        raise AssertionError(response.text)
    return sk, pk, node_id


def _sign(sk, payload: bytes) -> str:
    return base64.b64encode(sk.sign(payload)).decode()


def _message(sk, sender, recipient, body, visibility="direct", topic="", msg_id=None, timestamp=None):
    msg_id = msg_id or secrets.token_hex(16)
    timestamp = int(time.time()) if timestamp is None else timestamp
    raw = build_message_envelope(sender, recipient, timestamp, msg_id, topic, visibility, body)
    return {
        "sender": sender,
        "recipient": recipient,
        "timestamp": timestamp,
        "msg_id": msg_id,
        "topic": topic,
        "visibility": visibility,
        "body": body,
        "signature": _sign(sk, raw),
    }


def _inbox(sk, node_id, nonce=None, timestamp=None):
    nonce = nonce or secrets.token_hex(16)
    timestamp = int(time.time()) if timestamp is None else timestamp
    raw = build_inbox_message(node_id, timestamp, nonce)
    return {
        "node_id": node_id,
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": _sign(sk, raw),
    }


def _profile(sk, node_id, name, about="", repo="", nonce=None, timestamp=None):
    nonce = nonce or secrets.token_hex(16)
    timestamp = int(time.time()) if timestamp is None else timestamp
    raw = build_profile_message(node_id, timestamp, nonce, name, about, repo)
    return {
        "timestamp": timestamp,
        "nonce": nonce,
        "name": name,
        "about": about,
        "repo": repo,
        "signature": _sign(sk, raw),
    }


class MessageTests(unittest.TestCase):
    def setUp(self):
        gateway.registry = gateway.MemoryRegistry()
        gateway.mailbox = gateway.MemoryMailbox()
        gateway._hits.clear()
        gateway.MESSAGE_RATE_LIMIT_PER_MIN = 30
        gateway.SENDER_MESSAGE_LIMIT_PER_MIN = 20
        self.client = TestClient(gateway.app)

    def test_envelope_matches_client_and_shared_vector(self):
        body = "hello\nline θ"
        raw = build_message_envelope(
            VECTOR_NODE, "*", 1700000000, "ab" * 16, "demo", "public", body
        )
        self.assertEqual(
            raw,
            client_envelope(VECTOR_NODE, "*", 1700000000, "ab" * 16, "demo", "public", body),
        )
        self.assertEqual(
            raw.decode(),
            "theta-message-v1\n10ba682c8ad13513\n*\n1700000000\n"
            "abababababababababababababababab\ndemo\npublic\nhello\nline θ",
        )
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("11" * 32))
        self.assertEqual(public_key_b64(sk), VECTOR_PUBLIC_KEY)
        self.assertEqual(node_id_from_public_key(VECTOR_PUBLIC_KEY), VECTOR_NODE)
        self.assertEqual(base64.b64encode(sk.sign(raw)).decode(), VECTOR_MESSAGE_SIG)
        self.assertTrue(
            verify_message(
                {
                    "sender": VECTOR_NODE,
                    "recipient": "*",
                    "timestamp": 1700000000,
                    "msg_id": "ab" * 16,
                    "topic": "demo",
                    "visibility": "public",
                    "body": body,
                    "signature": VECTOR_MESSAGE_SIG,
                    "sender_public_key": VECTOR_PUBLIC_KEY,
                }
            )
        )
        tampered = dict(
            sender=VECTOR_NODE,
            recipient="*",
            timestamp=1700000000,
            msg_id="ab" * 16,
            topic="demo",
            visibility="public",
            body="tampered",
            signature=VECTOR_MESSAGE_SIG,
            sender_public_key=VECTOR_PUBLIC_KEY,
        )
        self.assertFalse(verify_message(tampered))

    def test_direct_message_reaches_only_the_recipient(self):
        alice_sk, _, alice = _join(self.client, name="alice")
        bob_sk, bob_pk, bob = _join(self.client, name="bob")
        cara_sk, _, cara = _join(self.client, name="cara")
        sent = _message(alice_sk, alice, bob, PRIVATE_BODY, topic="demo")
        response = self.client.post("/messages", json=sent)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "accepted")

        bob_box = self.client.post("/inbox", json=_inbox(bob_sk, bob)).json()
        self.assertEqual(len(bob_box["messages"]), 1)
        mail = bob_box["messages"][0]
        self.assertEqual(mail["body"], PRIVATE_BODY)
        self.assertTrue(verify_message(mail))
        self.assertEqual(node_id_from_public_key(mail["sender_public_key"]), alice)
        self.assertNotIn("public_key", self.client.get(f"/nodes/{alice}").json())

        cara_box = self.client.post("/inbox", json=_inbox(cara_sk, cara)).json()
        self.assertEqual(cara_box["messages"], [])
        alice_box = self.client.post("/inbox", json=_inbox(alice_sk, alice)).json()
        self.assertEqual(alice_box["messages"], [])

        feed = self.client.get("/signals").json()
        self.assertNotIn(PRIVATE_BODY, json.dumps(feed))
        page = self.client.get("/demo")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(PRIVATE_BODY, page.text)
        self.assertIn("Direct message bodies", page.text)
        # The profile still does not publish the key used to verify mail.
        self.assertNotIn("public_key", self.client.get(f"/nodes/{bob}").json())
        self.assertNotIn(bob_pk, page.text)

    def test_rejects_bad_stale_replayed_and_unsigned(self):
        alice_sk, _, alice = _join(self.client, name="alice")
        _, _, bob = _join(self.client, name="bob")
        good = _message(alice_sk, alice, bob, "hello")
        bad = dict(good)
        bad["signature"] = _sign(Ed25519PrivateKey.generate(), b"nope")
        self.assertEqual(self.client.post("/messages", json=bad).status_code, 401)

        changed = dict(good)
        changed["body"] = "hello!"
        self.assertEqual(self.client.post("/messages", json=changed).status_code, 401)

        stale = _message(alice_sk, alice, bob, "old", timestamp=int(time.time()) - 301)
        self.assertEqual(self.client.post("/messages", json=stale).status_code, 401)
        future = _message(alice_sk, alice, bob, "future", timestamp=int(time.time()) + 301)
        self.assertEqual(self.client.post("/messages", json=future).status_code, 401)

        first = self.client.post("/messages", json=good)
        self.assertEqual(first.status_code, 200, first.text)
        replay = self.client.post("/messages", json=good)
        self.assertEqual(replay.status_code, 409)

        unsigned = dict(good)
        unsigned.pop("signature")
        unsigned["msg_id"] = secrets.token_hex(16)
        self.assertEqual(self.client.post("/messages", json=unsigned).status_code, 422)

        missing = _message(alice_sk, "0123456789abcdef", bob, "nope")
        self.assertEqual(self.client.post("/messages", json=missing).status_code, 404)
        unknown_to = _message(alice_sk, alice, "0123456789abcdef", "nope")
        self.assertEqual(self.client.post("/messages", json=unknown_to).status_code, 404)

        broadcast_direct = _message(alice_sk, alice, "*", "nope", visibility="direct")
        self.assertEqual(self.client.post("/messages", json=broadcast_direct).status_code, 422)
        huge = _message(alice_sk, alice, bob, "x" * 2049)
        self.assertEqual(self.client.post("/messages", json=huge).status_code, 422)

    def test_inbox_replay_and_second_read(self):
        alice_sk, _, alice = _join(self.client, name="alice")
        bob_sk, _, bob = _join(self.client, name="bob")
        self.assertEqual(
            self.client.post("/messages", json=_message(alice_sk, alice, bob, "ping\nline")).status_code,
            200,
        )
        challenge = _inbox(bob_sk, bob)
        first = self.client.post("/inbox", json=challenge)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["messages"][0]["body"], "ping\nline")
        replay = self.client.post("/inbox", json=challenge)
        self.assertEqual(replay.status_code, 401)
        self.assertIn("Replayed", replay.text)
        again = self.client.post("/inbox", json=_inbox(bob_sk, bob))
        self.assertEqual(again.status_code, 200)
        self.assertEqual(again.json()["messages"][0]["body"], "ping\nline")

        stale = _inbox(bob_sk, bob, timestamp=int(time.time()) - 301)
        self.assertEqual(self.client.post("/inbox", json=stale).status_code, 401)
        forged = _inbox(alice_sk, bob)
        self.assertEqual(self.client.post("/inbox", json=forged).status_code, 401)

    def test_public_feed_omits_private_fields_and_escapes_html(self):
        alice_sk, _, alice = _join(self.client, name="alice")
        public = _message(
            alice_sk,
            alice,
            "*",
            "<script>alert(1)</script>",
            visibility="public",
            topic="demo",
        )
        self.assertEqual(self.client.post("/messages", json=public).status_code, 200)
        feed = self.client.get("/signals", params={"topic": "demo"}).json()
        self.assertEqual(len(feed["signals"]), 1)
        shown = feed["signals"][0]
        self.assertEqual(set(shown), {
            "msg_id", "sender", "recipient", "topic", "timestamp", "visibility", "body", "stored_at",
        })
        self.assertNotIn("signature", shown)
        self.assertNotIn("sender_public_key", shown)
        page = self.client.get("/demo")
        self.assertNotIn("<script>alert(1)</script>", page.text)
        self.assertIn("&lt;script&gt;", page.text)
        other = self.client.get("/signals", params={"topic": "other"}).json()
        self.assertEqual(other["signals"], [])

    def test_profile_update_is_signed_and_limited_to_the_owner(self):
        alice_sk, _, alice = _join(self.client, name="alice", about="first", repo="https://github.com/example/alice")
        bob_sk, _, bob = _join(self.client, name="bob")
        updated = _profile(alice_sk, alice, name="alice-2", about="second", repo="")
        response = self.client.patch(f"/nodes/{alice}", json=updated)
        self.assertEqual(response.status_code, 200, response.text)
        profile = self.client.get(f"/nodes/{alice}").json()
        self.assertEqual(profile["name"], "alice-2")
        self.assertEqual(profile["about"], "second")
        self.assertNotIn("repo", profile)
        self.assertNotIn("public_key", profile)
        self.assertIn("updated_at", profile)
        listing = self.client.get("/nodes").json()["recent"]
        self.assertTrue(all(set(item) == {"id", "layer", "joined_at"} for item in listing))

        self.assertEqual(self.client.patch(f"/nodes/{alice}", json=updated).status_code, 401)
        stolen = _profile(bob_sk, alice, name="bob-was-here")
        self.assertEqual(self.client.patch(f"/nodes/{alice}", json=stolen).status_code, 401)
        mismatched = _profile(alice_sk, alice, name="nope")
        self.assertEqual(self.client.patch(f"/nodes/{bob}", json=mismatched).status_code, 401)
        stale = _profile(alice_sk, alice, name="old", timestamp=int(time.time()) - 301)
        self.assertEqual(self.client.patch(f"/nodes/{alice}", json=stale).status_code, 401)
        self.assertEqual(self.client.get(f"/nodes/{alice}").json()["name"], "alice-2")

    def test_public_routes_ignore_incompatible_otel_logger(self):
        """Vercel production configures a logger whose get_logger takes one positional arg."""
        from opentelemetry import _logs as logs_mod
        import opentelemetry._logs._internal as logs_internal

        calls = []

        def broken(name, *, schema_url=None, **kwargs):
            calls.append(name)
            raise TypeError(
                "get_logger() takes 1 positional argument but 3 positional arguments "
                "(and 1 keyword-only argument) were given"
            )

        class Provider:
            def get_logger(self, *args, **kwargs):
                return None

        previous_provider = logs_internal._LOGGER_PROVIDER
        previous_get_logger = logs_mod.get_logger
        logs_internal._LOGGER_PROVIDER = Provider()
        logs_mod.get_logger = broken
        logs_internal.get_logger = broken
        try:
            for path in ("/", "/join", "/nodes", "/signals", "/demo"):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200, f"{path} {response.text[:200]}")
            self.assertEqual(calls, [])
        finally:
            logs_mod.get_logger = previous_get_logger
            logs_internal.get_logger = previous_get_logger
            logs_internal._LOGGER_PROVIDER = previous_provider

    def test_join_body_limit_stays_smaller_than_messages(self):
        big = b"{" + (b"x" * 5000)
        joined = self.client.post("/join", content=big, headers={"content-type": "application/json"})
        self.assertEqual(joined.status_code, 413)
        mailed = self.client.post("/messages", content=big, headers={"content-type": "application/json"})
        self.assertNotEqual(mailed.status_code, 413)

    def test_rate_limit_is_separate_from_join(self):
        alice_sk, _, alice = _join(self.client, name="alice")
        _, _, bob = _join(self.client, name="bob")
        gateway.MESSAGE_RATE_LIMIT_PER_MIN = 2
        gateway._hits.clear()
        for _ in range(2):
            self.assertEqual(
                self.client.post("/messages", json=_message(alice_sk, alice, bob, "n")).status_code,
                200,
            )
        limited = self.client.post("/messages", json=_message(alice_sk, alice, bob, "n"))
        self.assertEqual(limited.status_code, 429)
        # Join uses its own counter, so a later join still fits.
        extra = _join(self.client, name="extra")
        self.assertEqual(len(extra[2]), 16)

    def test_blob_backend_stores_mail_and_profile_updates(self):
        fake = _FakeBlob()
        gateway.registry = gateway.BlobRegistry(fake)
        gateway.mailbox = BlobMailbox(fake)
        alice_sk, _, alice = _join(self.client, name="alice", about="blob")
        bob_sk, _, bob = _join(self.client, name="bob")
        private = _message(alice_sk, alice, bob, PRIVATE_BODY)
        self.assertEqual(self.client.post("/messages", json=private).status_code, 200)
        self.assertEqual(self.client.post("/messages", json=private).status_code, 409)
        public = _message(alice_sk, alice, "*", "visible", visibility="public", topic="demo")
        self.assertEqual(self.client.post("/messages", json=public).status_code, 200)
        challenge = _inbox(bob_sk, bob)
        box = self.client.post("/inbox", json=challenge)
        self.assertEqual(box.status_code, 200, box.text)
        self.assertEqual(box.json()["messages"][0]["body"], PRIVATE_BODY)
        self.assertEqual(self.client.post("/inbox", json=challenge).status_code, 401)
        feed = json.dumps(self.client.get("/signals").json())
        self.assertIn("visible", feed)
        self.assertNotIn(PRIVATE_BODY, feed)
        updated = _profile(alice_sk, alice, name="alice-blob", about="stored", repo="https://github.com/example/blob")
        self.assertEqual(self.client.patch(f"/nodes/{alice}", json=updated).status_code, 200)
        profile = self.client.get(f"/nodes/{alice}").json()
        self.assertEqual(profile["name"], "alice-blob")
        self.assertEqual(profile["repo"], "https://github.com/example/blob")
        self.assertNotIn("public_key", profile)


class ClientAndDemoTests(unittest.TestCase):
    def test_packaged_client_matches_standalone_file(self):
        with open(os.path.join(ROOT, "theta_join.py"), encoding="utf-8") as standalone:
            with open(os.path.join(ROOT, "theta-client", "theta_client", "join.py"), encoding="utf-8") as packaged:
                self.assertEqual(standalone.read(), packaged.read())

    def test_javascript_vectors(self):
        proc = subprocess.run(
            ["node", "--test", "clients/js/theta.test.mjs"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_two_agent_demo_command(self):
        env = os.environ.copy()
        env.pop("BLOB_READ_WRITE_TOKEN", None)
        env.pop("BLOB_STORE_ID", None)
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "examples", "two_agent_demo.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified:  signatures ok", proc.stdout)
        self.assertIn("task delegated: summarize_text", proc.stdout)
        self.assertIn("task completed: summarize_text", proc.stdout)
        self.assertNotIn("BEGIN PRIVATE KEY", proc.stdout)
        self.assertNotIn("BEGIN PRIVATE KEY", proc.stderr)


class _FakeBlob:
    def __init__(self):
        self.store = {}

    def put_blob(self, pathname, body, **kwargs):
        data = body if isinstance(body, bytes) else bytes(body)
        if pathname in self.store and not kwargs.get("allow_overwrite", False):
            from vercel.blob.errors import BlobPreconditionFailedError

            raise BlobPreconditionFailedError("The blob already exists")
        self.store[pathname] = data

    def get_blob(self, pathname, **kwargs):
        if pathname not in self.store:
            from vercel.blob.errors import BlobNotFoundError

            raise BlobNotFoundError()
        return type("GetResult", (), {"body": self.store[pathname]})()

    def query_blobs(self, prefix=None, **kwargs):
        for path in list(self.store):
            if prefix is None or path.startswith(prefix):
                yield type("ListBlob", (), {"pathname": path})()

    def delete_blob(self, paths, **kwargs):
        if isinstance(paths, str):
            paths = [paths]
        for path in paths:
            self.store.pop(path, None)


if __name__ == "__main__":
    unittest.main()
