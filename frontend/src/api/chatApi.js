import { api } from "./client";

export const getConversations = () => api.get("/chats").then((res) => res.data);

export const getConversation = (chatId) => api.get(`/chats/${chatId}`).then((res) => res.data);

export const sendMessage = (chatId, content) =>
  api.post(`/chats/${chatId}/messages`, { content }).then((res) => res.data);
