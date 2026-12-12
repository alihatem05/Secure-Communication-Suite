import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getConversation, getConversations, sendMessage } from "../api/chatApi";

const POLL_INTERVAL_MS = 3000; // simple polling instead of WebSockets

export const useConversations = () =>
  useQuery({ queryKey: ["chats"], queryFn: getConversations });

export const useConversation = (chatId) =>
  useQuery({
    queryKey: ["chats", chatId],
    queryFn: () => getConversation(chatId),
    refetchInterval: POLL_INTERVAL_MS,
  });

export const useSendMessage = (chatId) => {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (content) => sendMessage(chatId, content),
    onSuccess: (message) =>
      queryClient.setQueryData(["chats", chatId], (old) =>
        old ? { ...old, messages: [...old.messages, message] } : old
      ),
  });
};
