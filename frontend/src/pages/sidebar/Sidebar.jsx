import { NavLink } from "react-router-dom";
import { LogOut } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { useAuthStore } from "../../stores/authStore";
import { useConversations } from "../../hooks/useChats";
import "./sidebar.css";

export default function Sidebar() {
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const logout = useAuthStore((s) => s.logout);
  const { data: chats, isLoading, isError } = useConversations();

  const handleLogout = () => {
    logout();
    queryClient.clear();
  };

  return (
    <aside className="sidebar">
      <header className="sidebar-header">
        <h2>Secure Communication Suite</h2>
        <div className="sidebar-user">
          <span>{user?.display_name}</span>
          <button onClick={handleLogout} aria-label="Log out" title="Log out">
            <LogOut size={18} />
          </button>
        </div>
      </header>

      <nav className="chat-list" aria-label="Conversations">
        {isLoading && <p className="sidebar-note">Loading conversations…</p>}
        {isError && <p className="sidebar-note">Could not load conversations.</p>}
        {chats?.length === 0 && <p className="sidebar-note">No conversations yet.</p>}
        {chats?.map((chat) => (
          <NavLink key={chat.id} to={`/chats/${chat.id}`} className="chat-item">
            <span className="avatar">{chat.participant.display_name[0]}</span>
            <span>{chat.participant.display_name}</span>
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}
