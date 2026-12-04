import assert from "node:assert/strict";
import { createPrivateKey } from "node:crypto";
import test from "node:test";

import {
  buildInboxMessage,
  buildJoinMessage,
  buildMessageEnvelope,
  buildProfileMessage,
  nodeIdFromPublicKey,
  publicKeyB64,
  signText,
  verifyMessage,
} from "./theta.mjs";

// Public test vector shared with test_messages.py. Not a gateway secret.
const PEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIBERERERERERERERERERERERERERERERERERERERERER
-----END PRIVATE KEY-----
`;
const PUBLIC_KEY = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=";
const NODE_ID = "10ba682c8ad13513";
const MESSAGE_SIG = "SaQYSdTwwTAsckWpbuyaaRlXDaNcLdYfYhF2FC9eBUG5MA7wIkoSKTK2fa00LgFUHK+AIZhwRxPrNQLifYtTAQ==";
const JOIN_SIG = "UqYsMuvkKFe19rHndLi8uFLUdM0CbWxC9FqDJjZPODz7osfSzcausF+hIbjS69l/0bNWjCzxiAue/3w4oWK8BA==";

test("join and message bytes match the Python gateway vector", () => {
  const key = createPrivateKey(PEM);
  const publicKey = publicKeyB64(key);
  assert.equal(publicKey, PUBLIC_KEY);
  assert.equal(nodeIdFromPublicKey(publicKey), NODE_ID);

  const join = buildJoinMessage({
    name: "vector-agent",
    layer: "surface",
    timestamp: 1700000000,
    publicKey,
    about: "local agent",
  });
  assert.equal(
    join,
    "theta-join-v1\nvector-agent\nsurface\n1700000000\n0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=\nlocal agent",
  );
  assert.equal(signText(key, join), JOIN_SIG);

  const envelope = buildMessageEnvelope({
    sender: NODE_ID,
    recipient: "*",
    timestamp: 1700000000,
    msgId: "ab".repeat(16),
    topic: "demo",
    visibility: "public",
    body: "hello\nline θ",
  });
  assert.equal(
    envelope,
    "theta-message-v1\n10ba682c8ad13513\n*\n1700000000\nabababababababababababababababab\ndemo\npublic\nhello\nline θ",
  );
  assert.equal(signText(key, envelope), MESSAGE_SIG);
  assert.equal(
    verifyMessage({
      sender: NODE_ID,
      recipient: "*",
      timestamp: 1700000000,
      msg_id: "ab".repeat(16),
      topic: "demo",
      visibility: "public",
      body: "hello\nline θ",
      signature: MESSAGE_SIG,
      sender_public_key: PUBLIC_KEY,
    }),
    true,
  );
  assert.equal(
    verifyMessage({
      sender: NODE_ID,
      recipient: "*",
      timestamp: 1700000000,
      msg_id: "ab".repeat(16),
      topic: "demo",
      visibility: "public",
      body: "tampered",
      signature: MESSAGE_SIG,
      sender_public_key: PUBLIC_KEY,
    }),
    false,
  );
});

test("inbox and profile canonical lines keep empty fields", () => {
  assert.equal(
    buildInboxMessage(NODE_ID, 1700000000, "cd".repeat(16)),
    `theta-inbox-v1\n${NODE_ID}\n1700000000\n${"cd".repeat(16)}`,
  );
  assert.equal(
    buildProfileMessage({
      nodeId: NODE_ID,
      timestamp: 1700000000,
      nonce: "cd".repeat(16),
      name: "vector-agent",
      about: "",
      repo: "",
    }),
    `theta-profile-v1\n${NODE_ID}\n1700000000\n${"cd".repeat(16)}\nvector-agent\n\n`,
  );
});
