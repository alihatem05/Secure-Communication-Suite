const messageInput = document.querySelector("#message-text");
const messageList = document.querySelector("#messages");
const emptyState = document.querySelector("#empty-state");
const connectionStatus = document.querySelector("#connection-status");
const deliveryStatus = document.querySelector("#delivery-status");
const sendButton = document.querySelector("#send-button");
const messageForm = document.querySelector("#message-form");
const inbox = document.querySelector("#inbox");
const logoutButton = document.querySelector("#logout-button");
const userLabel = document.querySelector("#current-user");
const tokenStorageKey = "chat-access-token";

let serverUrl = "";

function getAuthHeaders() {
  const token = sessionStorage.getItem(tokenStorageKey);
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function redirectToLogin() {
  sessionStorage.removeItem(tokenStorageKey);
  window.location.replace("/");
}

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
    const response = await fetch("/api/messages", { headers: getAuthHeaders() });
    if (response.status === 401) {
      redirectToLogin();
      return;
    }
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

messageForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = messageInput.value.trim();
  if (!text) {
    deliveryStatus.textContent = "Enter a message first.";
    return;
  }

  const message = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2)}`,
    text,
    timestamp: new Date().toISOString(),
  };

  sendButton.disabled = true;
  deliveryStatus.textContent = "Sending...";
  try {
    const response = await fetch(`${serverUrl}/api/incoming`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...getAuthHeaders() },
      body: JSON.stringify(message),
    });
    if (response.status === 401) {
      redirectToLogin();
      return;
    }
    if (!response.ok) {
      throw new Error(`Server returned ${response.status}`);
    }
    messageInput.value = "";
    deliveryStatus.textContent = "Message sent to the server.";
  } catch (error) {
    deliveryStatus.textContent = `Message could not be sent: ${error.message}`;
  } finally {
    sendButton.disabled = false;
    messageInput.focus();
  }
});

logoutButton.addEventListener("click", async () => {
  redirectToLogin();
});

async function startChat() {
  const infoResponse = await fetch("/api/info");
  if (!infoResponse.ok) {
    throw new Error(`Server returned ${infoResponse.status}`);
  }
  const info = await infoResponse.json();
  document.querySelector("#service-name").textContent = `${info.name} service`;
  document.querySelector("#service-role").textContent =
    info.role === "client" ? "MESSAGE SENDER" : "MESSAGE INBOX";

  if (info.role === "client") {
    const token = sessionStorage.getItem(tokenStorageKey);
    if (!token) {
      redirectToLogin();
      return;
    }
    const authResponse = await fetch("/api/auth/me", {
      headers: getAuthHeaders(),
    });
    if (authResponse.status === 401) {
      redirectToLogin();
      return;
    }
    if (!authResponse.ok) {
      throw new Error(`Authentication check failed with ${authResponse.status}`);
    }
    const user = await authResponse.json();
    userLabel.textContent = user.username;
    userLabel.hidden = false;
    logoutButton.hidden = false;

    serverUrl = info.server_url;
    messageForm.hidden = false;
    deliveryStatus.hidden = false;
    document.querySelector("#notice").textContent =
      `Messages are sent to ${info.server_url}. This client does not keep a message history.`;
    return;
  }

  inbox.hidden = false;
  document.querySelector("#notice").textContent =
    "This server receives and displays messages. Replies are not available.";
  await refreshMessages();
  window.setInterval(refreshMessages, 1500);
}

startChat().catch((error) => {
  connectionStatus.textContent = "Chat server unavailable";
  console.error("Could not start chat:", error);
});
