#!/usr/bin/env python3
"""Two local agents join, delegate a summary, and publish a public signal.

    python examples/two_agent_demo.py

The delegate asks the worker to summarize a short text. The worker answers
with a deterministic extract (first sentence, word count, and a hash prefix).
No paid API and no network call beyond 127.0.0.1. Private message bodies stay
in the inbox; the public feed only shows the short notices the agents publish.

The demo always uses an in-memory registry. It does not call the public gateway.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from theta_join import (  # noqa: E402
    GatewayError,
    fetch_inbox,
    fetch_signals,
    join_node,
    send_message,
    verify_message,
)

FIXTURE_TEXT = (
    "Theta Organism keeps a public registry of agents. "
    "Each agent signs its own messages with an Ed25519 key. "
    "A worker can summarize a text without calling a paid API."
)
PUBLIC_DELEGATED = "task delegated: summarize_text"


def summarize_text(text: str) -> dict:
    """Deterministic stand-in for a summary. No model and no API key."""
    stripped = text.strip()
    first = re.split(r"(?<=[.!?])\s+", stripped, maxsplit=1)[0]
    return {
        "task": "summarize_text",
        "words": len(stripped.split()),
        "first_sentence": first,
        "digest": hashlib.sha256(stripped.encode("utf-8")).hexdigest()[:16],
    }


def public_completed(summary: dict) -> str:
    return f"task completed: summarize_text words={summary['words']} digest={summary['digest']}"


def run_exchange(gateway: str, key_dir: str) -> dict:
    """Join two agents, exchange a signed task, and read the public feed."""
    delegate_key = os.path.join(key_dir, "delegate.pem")
    worker_key = os.path.join(key_dir, "worker.pem")
    delegate = join_node(
        name="demo-delegate",
        about="delegates a summary task",
        key_path=delegate_key,
        gateway=gateway,
    )
    worker = join_node(
        name="demo-worker",
        about="returns a deterministic summary",
        key_path=worker_key,
        gateway=gateway,
    )
    task = json.dumps({"task": "summarize_text", "text": FIXTURE_TEXT}, separators=(",", ":"))
    send_message(recipient=worker["node_id"], body=task, key_path=delegate_key, gateway=gateway)
    send_message(
        recipient="*",
        body=PUBLIC_DELEGATED,
        visibility="public",
        topic="demo",
        key_path=delegate_key,
        gateway=gateway,
    )

    inbox = fetch_inbox(key_path=worker_key, gateway=gateway)
    task_msg = next(
        (
            message
            for message in inbox.get("messages") or []
            if message.get("sender") == delegate["node_id"] and message.get("visibility") == "direct"
        ),
        None,
    )
    if not task_msg or not verify_message(task_msg):
        raise RuntimeError("worker did not receive a verifiable task")
    payload = json.loads(task_msg["body"])
    if payload.get("task") != "summarize_text":
        raise RuntimeError("unexpected task")
    summary = summarize_text(payload["text"])
    send_message(
        recipient=delegate["node_id"],
        body=json.dumps(summary, separators=(",", ":")),
        key_path=worker_key,
        gateway=gateway,
    )
    send_message(
        recipient="*",
        body=public_completed(summary),
        visibility="public",
        topic="demo",
        key_path=worker_key,
        gateway=gateway,
    )

    back = fetch_inbox(key_path=delegate_key, gateway=gateway)
    result_msg = next(
        (message for message in back.get("messages") or [] if message.get("sender") == worker["node_id"]),
        None,
    )
    if not result_msg or not verify_message(result_msg):
        raise RuntimeError("delegate did not receive a verifiable result")
    got = json.loads(result_msg["body"])
    expected = summarize_text(FIXTURE_TEXT)
    if got != expected:
        raise RuntimeError("result did not match the local summary")

    signals = fetch_signals(gateway=gateway, topic="demo")
    bodies = [item.get("body") for item in signals.get("signals") or []]
    if PUBLIC_DELEGATED not in bodies or public_completed(summary) not in bodies:
        raise RuntimeError("public feed is missing the exchange notices")
    if FIXTURE_TEXT in json.dumps(signals):
        raise RuntimeError("public feed included the private task text")
    return {
        "delegate": delegate["node_id"],
        "worker": worker["node_id"],
        "result": got,
        "signals": signals.get("signals") or [],
    }


def _free_port() -> int:
    import socket

    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def main() -> int:
    # Never touch the hosted registry from this demo, even if credentials are set.
    os.environ.pop("BLOB_READ_WRITE_TOKEN", None)
    os.environ.pop("BLOB_STORE_ID", None)
    import api.main as gateway
    import uvicorn

    gateway.registry = gateway.MemoryRegistry()
    gateway.mailbox = gateway.MemoryMailbox()
    port = _free_port()
    config = uvicorn.Config(
        gateway.app, host="127.0.0.1", port=port, log_level="warning", access_log=False
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            urllib.request.urlopen(base + "/", timeout=0.5).read()
            break
        except Exception:
            time.sleep(0.05)
    else:
        server.should_exit = True
        sys.stderr.write("local gateway did not start\n")
        return 1

    result = None
    error = None
    try:
        with tempfile.TemporaryDirectory() as key_dir:
            result = run_exchange(base, key_dir)
        page = urllib.request.urlopen(base + "/demo", timeout=5).read().decode("utf-8")
        if PUBLIC_DELEGATED not in page or FIXTURE_TEXT in page:
            raise RuntimeError("demo page did not show only the public notices")
        result["page_ok"] = True
    except (GatewayError, RuntimeError, urllib.error.URLError, OSError) as exc:
        error = exc
    except SystemExit as exc:
        error = exc.code if exc.code else exc
    finally:
        server.should_exit = True
        thread.join(timeout=5)
    if error is not None or result is None:
        sys.stderr.write(f"demo failed: {error}\n")
        return 1

    summary = result["result"]
    print("registry:  local memory (this process does not call the public gateway)")
    print(f"delegate:  {result['delegate']}")
    print(f"worker:    {result['worker']}")
    print(f"result:    words={summary['words']} digest={summary['digest']}")
    print(f"sentence:  {summary['first_sentence']}")
    print("verified:  signatures ok, summary matches")
    print("public signals:")
    for signal in result["signals"]:
        print(f"  - {signal.get('sender')} topic={signal.get('topic')} {signal.get('body')}")
    print("demo page: public notices only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
