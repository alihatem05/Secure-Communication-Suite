const senderInput = document.querySelector("#sender");
const peerUrlInput = document.querySelector("#peer-url");
const messageInput = document.querySelector("#message-text");
const messageList = document.querySelector("#messages");
const emptyState = document.querySelector("#empty-state");
const connectionStatus = document.querySelector("#connection-status");
const deliveryStatus = document.querySelector("#delivery-status");
const sendButton = document.querySelector("#send-button");
const messageForm = document.querySelector("#message-form");

senderInput.value = localStorage.getItem("chat-name") || "";
peerUrlInput.value = localStorage.getItem("chat-peer-url") || "";

senderInput.addEventListener("input", () => {
  localStorage.setItem("chat-name", senderInput.value.trim());
});

peerUrlInput.addEventListener("change", () => {
  localStorage.setItem("chat-peer-url", peerUrlInput.value.trim().replace(/\/+$/, ""));
});

function renderMessages(messages) {
  messageList.replaceChildren();
  emptyState.hidden = messages.length > 0;

  for (const message of messages) {
    const item = document.createElement("li");
    item.className = "message";

    const heading = document.createElement("div");
    heading.className = "message-heading";

    const sender = document.createElement("strong");
    sender.textContent = message.sender;

    const time = document.createElement("time");
    const sentAt = new Date(message.timestamp);
    time.dateTime = sentAt.toISOString();
    time.textContent = sentAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

    const text = document.createElement("p");
    text.textContent = message.text;

    heading.append(sender, time);
    item.append(heading, text);
    messageList.append(item);
  }
}

async function refreshMessages() {
  try {
    const response = await fetch("/api/messages");
    if (!response.ok) {
      throw new Error(`Server returned ${response.status}`);
    }
    renderMessages(await response.json());
    connectionStatus.textContent = "Connected";
    connectionStatus.classList.add("online");
  } catch (error) {
    connectionStatus.textContent = "Chat server unavailable";
    connectionStatus.classList.remove("online");
    console.error("Could not load messages:", error);
  }
}

async function postMessage(url, message) {
  const response = await fetch(`${url}/api/messages`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(message),
  });
  if (!response.ok) {
    throw new Error(`Peer server returned ${response.status}`);
  }
}

messageForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const sender = senderInput.value.trim();
  const text = messageInput.value.trim();
  const peerUrl = peerUrlInput.value.trim().replace(/\/+$/, "");

  if (!sender || !text || !peerUrl) {
    deliveryStatus.textContent = "Enter your name, the other server URL, and a message.";
    return;
  }

  try {
    const peer = new URL(peerUrl);
    if (peer.protocol !== "http:" && peer.protocol !== "https:") {
      throw new Error("Use an http or https server URL.");
    }
  } catch (error) {
    deliveryStatus.textContent = error.message || "Enter a valid server URL.";
    return;
  }

  const message = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2)}`,
    sender,
    text,
    timestamp: new Date().toISOString(),
  };

  sendButton.disabled = true;
  deliveryStatus.textContent = "Sending...";
  try {
    await postMessage(peerUrl, message);
    const localResponse = await fetch("/api/messages", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(message),
    });
    if (!localResponse.ok) {
      throw new Error("Delivered to the peer, but could not save the local copy.");
    }
    messageInput.value = "";
    deliveryStatus.textContent = "Message delivered.";
    await refreshMessages();
  } catch (error) {
    deliveryStatus.textContent = `Message could not be delivered: ${error.message}`;
  } finally {
    sendButton.disabled = false;
    messageInput.focus();
  }
});

fetch("/api/info")
  .then((response) => {
    if (!response.ok) {
      throw new Error(`Server returned ${response.status}`);
    }
    return response.json();
  })
  .then((info) => {
    document.querySelector("#service-name").textContent = `${info.name} server`;
    if (!senderInput.value) {
      senderInput.value = info.name;
      localStorage.setItem("chat-name", info.name);
    }
  })
  .catch((error) => {
    document.querySelector("#service-name").textContent = "Server unavailable";
    console.error("Could not load server information:", error);
  });

refreshMessages();
window.setInterval(refreshMessages, 1500);
