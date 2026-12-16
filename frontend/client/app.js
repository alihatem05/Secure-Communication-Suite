const messageInput = document.querySelector("#message-text");
const deliveryStatus = document.querySelector("#delivery-status");
const sendButton = document.querySelector("#send-button");
const messageForm = document.querySelector("#message-form");
const logoutButton = document.querySelector("#logout-button");
const userLabel = document.querySelector("#current-user");
const tokenStorageKey = "chat-access-token";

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
    deliveryStatus.textContent = "Enter a message.";
    return;
  }

  sendButton.disabled = true;
  deliveryStatus.textContent = "Sending...";
  try {
    const response = await fetch("/api/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...getAuthHeaders(),
      },
      body: JSON.stringify({ text }),
    });
    if (response.status === 401) {
      redirectToLogin();
      return;
    }
    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.detail || `Server returned ${response.status}`);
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

  const authResponse = await fetch("/api/me", {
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
  document.querySelector("#service-name").textContent = `${info.name} service`;
}

startClient().catch((error) => {
  deliveryStatus.textContent = `Could not start the client: ${error.message}`;
  console.error("Could not start client:", error);
});
