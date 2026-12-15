const messageInput = document.querySelector("#message-text");
const deliveryStatus = document.querySelector("#delivery-status");
const sendButton = document.querySelector("#send-button");
const messageForm = document.querySelector("#message-form");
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

logoutButton.addEventListener("click", redirectToLogin);

async function startClient() {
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

  const infoResponse = await fetch("/api/info");
  if (!infoResponse.ok) {
    throw new Error(`Server returned ${infoResponse.status}`);
  }
  const info = await infoResponse.json();
  serverUrl = info.server_url;
  document.querySelector("#notice").textContent =
    `Messages are sent to ${serverUrl}. This client does not keep a message history.`;
}

startClient().catch((error) => {
  deliveryStatus.textContent = `Could not start the client: ${error.message}`;
  console.error("Could not start client:", error);
});
