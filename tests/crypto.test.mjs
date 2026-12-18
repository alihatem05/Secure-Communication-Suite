import assert from "node:assert/strict";
import test from "node:test";

const {
  decryptDirectMessage,
  encryptDirectMessage,
  exportPublicKey,
  generateUserKeyPair,
} = await import("../frontend/client/crypto.mjs");

test("direct-message ciphertext decrypts only for sender and recipient", async () => {
  const alice = await generateUserKeyPair();
  const bob = await generateUserKeyPair();
  const mallory = await generateUserKeyPair();
  const alicePublicKey = await exportPublicKey(alice.publicKey);
  const bobPublicKey = await exportPublicKey(bob.publicKey);
  const message = {
    id: "message-1",
    sender: "alice",
    recipient: "bob",
    timestamp: "2026-12-17T20:45:00.000Z",
  };
  const encrypted = await encryptDirectMessage(
    "Private hello",
    message,
    alicePublicKey,
    bobPublicKey,
  );
  const envelope = { ...message, ...encrypted };

  assert.equal(await decryptDirectMessage(envelope, alice.privateKey, "alice"), "Private hello");
  assert.equal(await decryptDirectMessage(envelope, bob.privateKey, "bob"), "Private hello");
  await assert.rejects(
    decryptDirectMessage(envelope, mallory.privateKey, "mallory"),
  );
});

test("direct-message authentication rejects metadata or ciphertext changes", async () => {
  const alice = await generateUserKeyPair();
  const bob = await generateUserKeyPair();
  const publicKey = await exportPublicKey(alice.publicKey);
  const message = {
    id: "message-2",
    sender: "alice",
    recipient: "bob",
    timestamp: "2026-12-17T20:45:00.000Z",
  };
  const encrypted = await encryptDirectMessage(
    "Do not alter",
    message,
    publicKey,
    await exportPublicKey(bob.publicKey),
  );
  const envelope = { ...message, ...encrypted };

  await assert.rejects(
    decryptDirectMessage({ ...envelope, recipient: "mallory" }, bob.privateKey, "bob"),
  );
  const bytes = Buffer.from(envelope.ciphertext, "base64");
  bytes[0] ^= 1;
  await assert.rejects(
    decryptDirectMessage(
      { ...envelope, ciphertext: bytes.toString("base64") },
      bob.privateKey,
      "bob",
    ),
  );
});
