const messageList = document.querySelector("#messages");
const emptyState = document.querySelector("#empty-state");
const connectionStatus = document.querySelector("#connection-status");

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
    time.textContent = sentAt.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    });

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

refreshMessages();
window.setInterval(refreshMessages, 1500);
