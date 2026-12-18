const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

function metadataBytes(message) {
  return textEncoder.encode(
    JSON.stringify([
      "message",
      message.id,
      message.sender,
      message.recipient,
      new Date(message.timestamp).toISOString(),
    ]),
  );
}

function pemBytes(pem) {
  const encoded = pem
    .replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----/g, "")
    .replace(/\s/g, "");
  return fromBase64(encoded);
}

export async function generateUserKeyPair() {
  return crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function exportPublicKey(publicKey) {
  const der = await crypto.subtle.exportKey("spki", publicKey);
  const encoded = toBase64(new Uint8Array(der));
  const lines = encoded.match(/.{1,64}/g) || [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----\n`;
}

async function importPublicKey(pem) {
  return crypto.subtle.importKey(
    "spki",
    pemBytes(pem),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
}

export async function encryptDirectMessage(text, message, senderPublicKeyPem, recipientPublicKeyPem) {
  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: metadataBytes(message),
      tagLength: 128,
    },
    aesKey,
    textEncoder.encode(text),
  );
  const [senderPublicKey, recipientPublicKey] = await Promise.all([
    importPublicKey(senderPublicKeyPem),
    importPublicKey(recipientPublicKeyPem),
  ]);
  const rawAesKey = await crypto.subtle.exportKey("raw", aesKey);
  const [senderEncryptedKey, recipientEncryptedKey] = await Promise.all([
    crypto.subtle.encrypt({ name: "RSA-OAEP" }, senderPublicKey, rawAesKey),
    crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublicKey, rawAesKey),
  ]);
  return {
    nonce: toBase64(nonce),
    ciphertext: toBase64(new Uint8Array(ciphertext)),
    sender_encrypted_key: toBase64(new Uint8Array(senderEncryptedKey)),
    recipient_encrypted_key: toBase64(new Uint8Array(recipientEncryptedKey)),
  };
}

export async function decryptDirectMessage(message, privateKey, username) {
  const wrappedKey =
    message.sender === username
      ? message.sender_encrypted_key
      : message.recipient_encrypted_key;
  const rawAesKey = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    fromBase64(wrappedKey),
  );
  const aesKey = await crypto.subtle.importKey(
    "raw",
    rawAesKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64(message.nonce),
      additionalData: metadataBytes(message),
      tagLength: 128,
    },
    aesKey,
    fromBase64(message.ciphertext),
  );
  return textDecoder.decode(plaintext);
}
