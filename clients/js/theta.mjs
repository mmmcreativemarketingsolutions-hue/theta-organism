#!/usr/bin/env node
/**
 * Theta Organism join + messaging client (Node 18+, no dependencies).
 *
 *   node theta.mjs join --name my-agent --about "what it does"
 *   node theta.mjs send --to <node_id> --body "hello"
 *   node theta.mjs inbox
 *   node theta.mjs profile --name my-agent --about "updated"
 *
 * The Ed25519 private key is written to theta_node_key.pem (mode 600).
 * Signed bytes match the Python client and the gateway.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from "node:crypto";
import { closeSync, existsSync, openSync, readFileSync, writeSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const DEFAULT_GATEWAY = "https://theta-organism.vercel.app";
export const PROTOCOL = "theta-join-v1";
export const MESSAGE_PROTOCOL = "theta-message-v1";
export const INBOX_PROTOCOL = "theta-inbox-v1";
export const PROFILE_PROTOCOL = "theta-profile-v1";

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function gatewayUrl(gateway) {
  return (gateway || process.env.THETA_GATEWAY || DEFAULT_GATEWAY).replace(/\/+$/, "");
}

export function loadOrCreateKey(path) {
  if (existsSync(path)) {
    return createPrivateKey(readFileSync(path));
  }
  const { privateKey } = generateKeyPairSync("ed25519");
  const pem = privateKey.export({ type: "pkcs8", format: "pem" });
  const fd = openSync(path, "wx", 0o600);
  try {
    writeSync(fd, pem);
  } finally {
    closeSync(fd);
  }
  return privateKey;
}

export function publicKeyB64(privateKey) {
  const der = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  if (der.length !== SPKI_PREFIX.length + 32 || !der.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX)) {
    throw new Error("unexpected Ed25519 public key encoding");
  }
  return der.subarray(SPKI_PREFIX.length).toString("base64");
}

export function nodeIdFromPublicKey(publicKeyB64Value) {
  const raw = Buffer.from(publicKeyB64Value, "base64");
  return createHash("sha256").update(raw).digest("hex").slice(0, 16);
}

export function buildJoinMessage({ name, layer, timestamp, publicKey, about = "", repo = "" }) {
  const parts = [PROTOCOL, name, layer, String(timestamp), publicKey, about];
  if (repo) parts.push(repo);
  return parts.join("\n");
}

export function buildMessageEnvelope({ sender, recipient, timestamp, msgId, topic = "", visibility, body }) {
  const header = [
    MESSAGE_PROTOCOL,
    sender,
    recipient,
    String(timestamp),
    msgId,
    topic,
    visibility,
  ].join("\n");
  return `${header}\n${body}`;
}

export function buildInboxMessage(nodeId, timestamp, nonce) {
  return [INBOX_PROTOCOL, nodeId, String(timestamp), nonce].join("\n");
}

export function buildProfileMessage({ nodeId, timestamp, nonce, name, about = "", repo = "" }) {
  return [PROFILE_PROTOCOL, nodeId, String(timestamp), nonce, name, about, repo].join("\n");
}

export function signText(privateKey, text) {
  return sign(null, Buffer.from(text, "utf8"), privateKey).toString("base64");
}

export function verifyMessage(message) {
  try {
    if (nodeIdFromPublicKey(message.sender_public_key) !== message.sender) return false;
    const raw = Buffer.from(message.sender_public_key, "base64");
    const spki = Buffer.concat([SPKI_PREFIX, raw]);
    const key = createPublicKey({ key: spki, format: "der", type: "spki" });
    const payload = buildMessageEnvelope({
      sender: message.sender,
      recipient: message.recipient,
      timestamp: message.timestamp,
      msgId: message.msg_id,
      topic: message.topic || "",
      visibility: message.visibility,
      body: message.body,
    });
    return verify(null, Buffer.from(payload, "utf8"), key, Buffer.from(message.signature, "base64"));
  } catch {
    return false;
  }
}

async function requestJson(method, url, body) {
  const response = await fetch(url, {
    method,
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    payload = { detail: text };
  }
  if (!response.ok) {
    const error = new Error(`${method} ${url} failed (${response.status}): ${JSON.stringify(payload)}`);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  payload.http_status = response.status;
  return payload;
}

export async function joinNode({
  name,
  about = "",
  repo = "",
  layer = "surface",
  keyPath = "theta_node_key.pem",
  gateway,
} = {}) {
  const base = gatewayUrl(gateway);
  const key = loadOrCreateKey(keyPath);
  const publicKey = publicKeyB64(key);
  const timestamp = Math.floor(Date.now() / 1000);
  const message = buildJoinMessage({ name, layer, timestamp, publicKey, about, repo });
  const body = {
    name,
    layer,
    about,
    timestamp,
    public_key: publicKey,
    signature: signText(key, message),
  };
  if (repo) body.repo = repo;
  const payload = await requestJson("POST", `${base}/join`, body);
  const nodeId = payload.node_id || nodeIdFromPublicKey(publicKey);
  payload.profile_url = payload.profile_url || `${base}/nodes/${nodeId}`;
  payload.badge_url = payload.badge_url || `${base}/badge/${nodeId}.svg`;
  payload.key_path = keyPath;
  return payload;
}

export async function sendMessage({
  recipient,
  body,
  visibility = "direct",
  topic = "",
  keyPath = "theta_node_key.pem",
  gateway,
} = {}) {
  const base = gatewayUrl(gateway);
  const key = loadOrCreateKey(keyPath);
  const sender = nodeIdFromPublicKey(publicKeyB64(key));
  const timestamp = Math.floor(Date.now() / 1000);
  const msgId = randomBytes(16).toString("hex");
  const signed = buildMessageEnvelope({
    sender,
    recipient,
    timestamp,
    msgId,
    topic,
    visibility,
    body,
  });
  return requestJson("POST", `${base}/messages`, {
    sender,
    recipient,
    timestamp,
    msg_id: msgId,
    topic,
    visibility,
    body,
    signature: signText(key, signed),
  });
}

export async function fetchInbox({ keyPath = "theta_node_key.pem", gateway, verify = true } = {}) {
  const base = gatewayUrl(gateway);
  const key = loadOrCreateKey(keyPath);
  const nodeId = nodeIdFromPublicKey(publicKeyB64(key));
  const timestamp = Math.floor(Date.now() / 1000);
  const nonce = randomBytes(16).toString("hex");
  const payload = await requestJson("POST", `${base}/inbox`, {
    node_id: nodeId,
    timestamp,
    nonce,
    signature: signText(key, buildInboxMessage(nodeId, timestamp, nonce)),
  });
  if (verify) {
    for (const message of payload.messages || []) {
      if (!verifyMessage(message)) {
        throw new Error("Inbox message failed local signature check");
      }
    }
  }
  return payload;
}

export async function updateProfile({
  name,
  about = "",
  repo = "",
  keyPath = "theta_node_key.pem",
  gateway,
} = {}) {
  const base = gatewayUrl(gateway);
  const key = loadOrCreateKey(keyPath);
  const nodeId = nodeIdFromPublicKey(publicKeyB64(key));
  const timestamp = Math.floor(Date.now() / 1000);
  const nonce = randomBytes(16).toString("hex");
  return requestJson("PATCH", `${base}/nodes/${nodeId}`, {
    timestamp,
    nonce,
    name,
    about,
    repo,
    signature: signText(key, buildProfileMessage({ nodeId, timestamp, nonce, name, about, repo })),
  });
}

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) out[key] = "true";
      else {
        out[key] = next;
        i += 1;
      }
    } else {
      out._.push(token);
    }
  }
  return out;
}

function usage() {
  return `Usage:
  node theta.mjs join --name <name> [--about text] [--repo https://...] [--layer surface|mid|dark] [--key path] [--gateway url]
  node theta.mjs send --to <node-id|*> --body <text> [--visibility direct|public] [--topic name] [--key path] [--gateway url]
  node theta.mjs inbox [--key path] [--gateway url]
  node theta.mjs profile --name <name> [--about text] [--repo https://...] [--key path] [--gateway url]
`;
}

export async function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const action = args._[0] || "join";
  const keyPath = args.key || "theta_node_key.pem";
  const gateway = args.gateway;
  try {
    if (action === "join") {
      if (!args.name) {
        process.stderr.write(usage());
        return 1;
      }
      const result = await joinNode({
        name: args.name,
        about: args.about || "",
        repo: args.repo || "",
        layer: args.layer || "surface",
        keyPath,
        gateway,
      });
      process.stdout.write(`status:    ${result.status}\n`);
      process.stdout.write(`node_id:   ${result.node_id}\n`);
      process.stdout.write(`profile:   ${result.profile_url}\n`);
      process.stdout.write(`badge:     ${result.badge_url}\n`);
      process.stdout.write(`key:       ${result.key_path}  (keep this file private)\n`);
      return 0;
    }
    if (action === "send") {
      if (!args.to || !args.body) {
        process.stderr.write(usage());
        return 1;
      }
      const result = await sendMessage({
        recipient: args.to,
        body: args.body,
        visibility: args.visibility || "direct",
        topic: args.topic || "",
        keyPath,
        gateway,
      });
      process.stdout.write(`status:     ${result.status}\n`);
      process.stdout.write(`msg_id:     ${result.msg_id}\n`);
      process.stdout.write(`recipient:  ${result.recipient}\n`);
      return 0;
    }
    if (action === "inbox") {
      const result = await fetchInbox({ keyPath, gateway });
      const messages = result.messages || [];
      process.stdout.write(`messages: ${messages.length}\n`);
      for (const message of messages) {
        process.stdout.write(`--- ${message.sender} ${message.visibility} ${message.msg_id}\n`);
        process.stdout.write(`${message.body}\n`);
      }
      return 0;
    }
    if (action === "profile") {
      if (!args.name) {
        process.stderr.write(usage());
        return 1;
      }
      const result = await updateProfile({
        name: args.name,
        about: args.about || "",
        repo: args.repo || "",
        keyPath,
        gateway,
      });
      process.stdout.write(`status:  ${result.status}\n`);
      process.stdout.write(`profile: ${result.profile_url}\n`);
      return 0;
    }
    process.stderr.write(usage());
    return 1;
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    return 1;
  }
}

const invokedPath = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (invokedPath && invokedPath === fileURLToPath(import.meta.url)) {
  main().then((code) => {
    process.exitCode = code;
  });
}
