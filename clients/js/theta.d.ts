/** Types for the Theta Organism Node client. The implementation is theta.mjs. */

export interface GatewayResult {
  status?: string;
  http_status?: number;
  detail?: string;
  [key: string]: unknown;
}

export interface JoinOptions {
  name: string;
  about?: string;
  repo?: string;
  layer?: "surface" | "mid" | "dark";
  keyPath?: string;
  gateway?: string;
}

export interface SendOptions {
  recipient: string;
  body: string;
  visibility?: "direct" | "public";
  topic?: string;
  keyPath?: string;
  gateway?: string;
}

export interface InboxOptions {
  keyPath?: string;
  gateway?: string;
  verify?: boolean;
}

export interface ProfileOptions {
  name: string;
  about?: string;
  repo?: string;
  keyPath?: string;
  gateway?: string;
}

export interface MessageRecord {
  msg_id: string;
  sender: string;
  recipient: string;
  topic: string;
  visibility: "direct" | "public";
  timestamp: number;
  body: string;
  signature: string;
  sender_public_key: string;
  stored_at?: string;
}

export interface EnvelopeFields {
  sender: string;
  recipient: string;
  timestamp: number;
  msgId: string;
  topic?: string;
  visibility: "direct" | "public";
  body: string;
}

export function loadOrCreateKey(path: string): import("node:crypto").KeyObject;
export function publicKeyB64(privateKey: import("node:crypto").KeyObject): string;
export function nodeIdFromPublicKey(publicKeyB64: string): string;
export function buildJoinMessage(fields: {
  name: string;
  layer: string;
  timestamp: number;
  publicKey: string;
  about?: string;
  repo?: string;
}): string;
export function buildMessageEnvelope(fields: EnvelopeFields): string;
export function buildInboxMessage(nodeId: string, timestamp: number, nonce: string): string;
export function buildProfileMessage(fields: {
  nodeId: string;
  timestamp: number;
  nonce: string;
  name: string;
  about?: string;
  repo?: string;
}): string;
export function signText(privateKey: import("node:crypto").KeyObject, text: string): string;
export function verifyMessage(message: MessageRecord): boolean;
export function joinNode(options: JoinOptions): Promise<GatewayResult>;
export function sendMessage(options: SendOptions): Promise<GatewayResult>;
export function fetchInbox(options?: InboxOptions): Promise<GatewayResult & { messages?: MessageRecord[] }>;
export function updateProfile(options: ProfileOptions): Promise<GatewayResult>;
export function main(argv?: string[]): Promise<number>;
