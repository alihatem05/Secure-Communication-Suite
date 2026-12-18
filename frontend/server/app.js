const messageList = document.querySelector("#messages");
const emptyState = document.querySelector("#empty-state");
const connectionStatus = document.querySelector("#connection-status");
const socketProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
const socket = new WebSocket(`${socketProtocol}//${window.location.host}/ws/inbox`);
const messagesById = new Map();

function renderMessages(messages) {
  messageList.replaceChildren();
  emptyState.hidden = messages.length > 0;

  for (const message of messages) {
    const item = document.createElement("li");
    item.className = "message";

    const heading = document.createElement("div");
    heading.className = "message-heading";

    const sender = document.createElement("strong");
    sender.textContent = `${message.sender} to ${message.recipient}`;

    const time = document.createElement("time");
    const sentAt = new Date(message.timestamp);
    time.dateTime = sentAt.toISOString();
    time.textContent = sentAt.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    });

    const text = document.createElement("p");
    text.textContent = "End-to-end encrypted message. Open the client chat to decrypt it.";

    heading.append(sender, time);
    item.append(heading, text);
    messageList.append(item);
  }
}

function addMessages(messages) {
  for (const message of messages) {
    messagesById.set(message.id, message);
  }
  const orderedMessages = [...messagesById.values()].sort(
    (first, second) =>
      new Date(first.timestamp) - new Date(second.timestamp) ||
      first.id.localeCompare(second.id),
  );
  renderMessages(orderedMessages);
}

socket.addEventListener("open", () => {
  connectionStatus.textContent = "Connected";
  connectionStatus.classList.add("online");
});

socket.addEventListener("message", (event) => {
  let update;
  try {
    update = JSON.parse(event.data);
  } catch (error) {
    connectionStatus.textContent = "Received an invalid server response";
    console.error("Could not parse server update:", error);
    return;
  }

  if (update.type === "history") {
    addMessages(update.messages);
  } else if (update.type === "new_message") {
    addMessages([update.message]);
  }
});

socket.addEventListener("close", () => {
  connectionStatus.textContent = "Disconnected from server";
  connectionStatus.classList.remove("online");
});

socket.addEventListener("error", () => {
  connectionStatus.textContent = "Could not connect to server";
  connectionStatus.classList.remove("online");
});
