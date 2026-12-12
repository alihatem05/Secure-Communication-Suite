import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Send } from "lucide-react";
import { useAuthStore } from "../../stores/authStore";
import { useConversation, useSendMessage } from "../../hooks/useChats";
import { errorMessage } from "../../api/client";
import ChatMessage from "../chatMessage/ChatMessage";
import "./chatPage.css";

export default function ChatPage() {
  const { chatId } = useParams();
  const userId = useAuthStore((s) => s.user?.id);
  const { data: chat, isLoading, isError, error } = useConversation(chatId);
  const send = useSendMessage(chatId);
  const [draft, setDraft] = useState("");
  const bottomRef = useRef(null);

  const messageCount = chat?.messages.length;
  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messageCount, chatId]);

  const submit = () => {
    const content = draft.trim();
    if (!content || send.isPending) return;
    send.mutate(content, { onSuccess: () => setDraft("") });
  };

  const handleKeyDown = (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      submit();
    }
  };

  if (isLoading) return <p className="chat-status">Loading conversation…</p>;
  if (isError) {
    const notFound = error?.response?.status === 404;
    return <p className="chat-status">{notFound ? "This conversation doesn't exist or isn't yours." : "Could not load this conversation."}</p>;
  }

  return (
    <section className="chat-page">
      <header className="chat-header">
        <Link to="/" className="chat-back" aria-label="Back to conversations">
          <ArrowLeft size={20} />
        </Link>
        <span className="avatar">{chat.participant.display_name[0]}</span>
        <h2>{chat.participant.display_name}</h2>
      </header>

      <div className="chat-messages">
        {chat.messages.length === 0 && <p className="chat-status">No messages yet. Say hello.</p>}
        {chat.messages.map((m) => (
          <ChatMessage key={m.id} message={m} isMine={m.sender_id === userId} />
        ))}
        <div ref={bottomRef} />
      </div>

      <div className="chat-input">
        {send.isError && <p className="error-text" role="alert">{errorMessage(send.error)}</p>}
        <div className="chat-input-row">
          <textarea
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Write a message"
            rows={1}
            maxLength={2000}
            aria-label="Message"
          />
          <button className="btn-primary" onClick={submit} disabled={!draft.trim() || send.isPending}>
            <Send size={16} /> Send
          </button>
        </div>
      </div>
    </section>
  );
}
