import { Outlet, useMatch } from "react-router-dom";
import { MessageSquare } from "lucide-react";
import Sidebar from "../sidebar/Sidebar";
import "./mainPage.css";

export default function MainPage() {
  const inChat = useMatch("/chats/:chatId");

  return (
    <div className={`main-layout ${inChat ? "has-chat" : ""}`}>
      <Sidebar />
      <main className="main-content">
        {inChat ? (
          <Outlet />
        ) : (
          <div className="empty-state">
            <MessageSquare size={36} />
            <p>Select a conversation to start messaging.</p>
          </div>
        )}
      </main>
    </div>
  );
}
