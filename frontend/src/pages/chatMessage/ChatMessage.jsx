import "./chatMessage.css";

const formatTime = (iso) => {
  const date = new Date(iso);
  const time = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return date.toDateString() === new Date().toDateString()
    ? time
    : `${date.toLocaleDateString([], { month: "short", day: "numeric" })}, ${time}`;
};

export default function ChatMessage({ message, isMine }) {
  return (
    <div className={`message ${isMine ? "sent" : "received"}`}>
      <p>{message.content}</p>
      <time dateTime={message.created_at}>{formatTime(message.created_at)}</time>
    </div>
  );
}
