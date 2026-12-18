import {
  decryptDirectMessage,
  encryptDirectMessage,
  exportPublicKey,
  generateUserKeyPair,
} from "./crypto.mjs";

const messageInput = document.querySelector("#message-text");
const deliveryStatus = document.querySelector("#delivery-status");
const sendButton = document.querySelector("#send-button");
const messageForm = document.querySelector("#message-form");
const recipientInput = document.querySelector("#recipient");
const logoutButton = document.querySelector("#logout-button");
const userLabel = document.querySelector("#current-user");
const messageList = document.querySelector("#messages");
const emptyState = document.querySelector("#empty-state");
const tokenStorageKey = "chat-access-token";
const messagesById = new Map();
let currentUser = null;
let privateKey = null;
let publicKeyPem = null;
let publicKeys = new Map();

function getAuthHeaders() {
  const token = sessionStorage.getItem(tokenStorageKey);
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function redirectToLogin() {
  sessionStorage.removeItem(tokenStorageKey);
  window.location.replace("/");
}

function openKeyDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("secure-communication-keys", 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore("users", { keyPath: "username" });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function loadOrCreateKeyPair(username) {
  const database = await openKeyDatabase();
  const existing = await new Promise((resolve, reject) => {
    const request = database.transaction("users").objectStore("users").get(username);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  if (existing) {
    database.close();
    return existing;
  }

  const keyPair = await generateUserKeyPair();
  const encodedPublicKey = await exportPublicKey(keyPair.publicKey);
  await new Promise((resolve, reject) => {
    const transaction = database.transaction("users", "readwrite");
    transaction.objectStore("users").put({
      username,
      privateKey: keyPair.privateKey,
      publicKeyPem: encodedPublicKey,
    });
    transaction.oncomplete = resolve;
    transaction.onerror = () => reject(transaction.error);
  });
  database.close();
  return { username, privateKey: keyPair.privateKey, publicKeyPem: encodedPublicKey };
}

async function apiRequest(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      ...getAuthHeaders(),
      ...options.headers,
    },
  });
  if (response.status === 401) {
    redirectToLogin();
    throw new Error("Your session expired. Please sign in again.");
  }
  if (!response.ok) {
    const error = await response.json();
    throw new Error(error.detail || `Server returned ${response.status}`);
  }
  return response.status === 204 ? null : response.json();
}

async function loadPublicKeys() {
  const entries = await apiRequest("/api/keys");
  publicKeys = new Map(entries.map((entry) => [entry.username, entry.public_key]));
  recipientInput.replaceChildren(new Option("Choose a recipient", ""));
  for (const username of publicKeys.keys()) {
    if (username !== currentUser) {
      recipientInput.add(new Option(username, username));
    }
  }
  recipientInput.disabled = recipientInput.options.length < 2;
  sendButton.disabled = recipientInput.disabled;
}

async function initializeIdentity() {
  const keyPair = await loadOrCreateKeyPair(currentUser);
  privateKey = keyPair.privateKey;
  publicKeyPem = keyPair.publicKeyPem;

  const currentKeys = await apiRequest("/api/keys");
  const registered = currentKeys.find((entry) => entry.username === currentUser);
  if (registered && registered.public_key !== publicKeyPem) {
    const replaceKey = window.confirm(
      "This browser does not have the account's registered private key. Replacing the key allows new messages but makes earlier encrypted messages unreadable. Continue?",
    );
    if (!replaceKey) {
      throw new Error("The browser key does not match the registered account key.");
    }
  }

  const result = await apiRequest("/api/keys/me", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ public_key: publicKeyPem }),
  });
  if (result.changed) {
    deliveryStatus.textContent =
      "Encryption key replaced. Messages encrypted for the previous key may no longer be readable.";
  }
  await loadPublicKeys();
}

function renderMessages(messages) {
  messageList.replaceChildren();
  emptyState.hidden = messages.length > 0;
  for (const message of messages) {
    const item = document.createElement("li");
    item.className = "message panel";
    const heading = document.createElement("strong");
    heading.textContent = message.sender === currentUser
      ? `To ${message.recipient}`
      : `From ${message.sender}`;
    const time = document.createElement("time");
    const sentAt = new Date(message.timestamp);
    time.dateTime = sentAt.toISOString();
    time.textContent = sentAt.toLocaleString();
    const text = document.createElement("p");
    text.textContent = message.text;
    item.append(heading, time, text);
    messageList.append(item);
  }
}

async function refreshMessages() {
  const encryptedMessages = await apiRequest("/api/messages");
  for (const message of encryptedMessages) {
    let text;
    try {
      text = await decryptDirectMessage(message, privateKey, currentUser);
    } catch (error) {
      console.error(`Could not decrypt message ${message.id}:`, error);
      text = "[Unable to decrypt this message with the key in this browser]";
    }
    messagesById.set(message.id, { ...message, text });
  }
  const orderedMessages = [...messagesById.values()].sort(
    (first, second) =>
      new Date(first.timestamp) - new Date(second.timestamp) ||
      first.id.localeCompare(second.id),
  );
  renderMessages(orderedMessages);
}

messageForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = messageInput.value.trim();
  const recipient = recipientInput.value;
  if (!text || !recipient) {
    deliveryStatus.textContent = "Choose a recipient and enter a message.";
    return;
  }

  sendButton.disabled = true;
  deliveryStatus.textContent = "Encrypting and sending...";
  try {
    const metadata = {
      id: crypto.randomUUID(),
      sender: currentUser,
      recipient,
      timestamp: new Date().toISOString(),
    };
    const encrypted = await encryptDirectMessage(
      text,
      metadata,
      publicKeys.get(currentUser),
      publicKeys.get(recipient),
    );
    await apiRequest("/api/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ...metadata, ...encrypted }),
    });
    messageInput.value = "";
    deliveryStatus.textContent = `End-to-end encrypted message sent to ${recipient}.`;
    await refreshMessages();
  } catch (error) {
    deliveryStatus.textContent = `Message could not be sent: ${error.message}`;
  } finally {
    sendButton.disabled = recipientInput.disabled;
    messageInput.focus();
  }
});

logoutButton.addEventListener("click", async () => {
  try {
    await fetch("/api/logout", {
      method: "POST",
      headers: getAuthHeaders(),
    });
  } catch (error) {
    console.error("Could not close the server connection:", error);
    deliveryStatus.textContent = "Could not contact the server to log out.";
  } finally {
    redirectToLogin();
  }
});

async function startClient() {
  const token = sessionStorage.getItem(tokenStorageKey);
  if (!token) {
    redirectToLogin();
    return;
  }

  const user = await apiRequest("/api/me");
  currentUser = user.username;
  userLabel.textContent = user.username;

  await initializeIdentity();
  await refreshMessages();
  window.setInterval(() => {
    refreshMessages().catch((error) => {
      deliveryStatus.textContent = `Could not refresh messages: ${error.message}`;
    });
  }, 5000);

  const infoResponse = await fetch("/api/info");
  if (!infoResponse.ok) {
    throw new Error(`Server returned ${infoResponse.status}`);
  }
  const info = await infoResponse.json();
  document.querySelector("#service-name").textContent = `${info.name} service`;
}

startClient().catch((error) => {
  deliveryStatus.textContent = `Could not start the client: ${error.message}`;
  console.error("Could not start client:", error);
});
