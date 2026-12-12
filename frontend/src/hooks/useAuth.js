import { useMutation } from "@tanstack/react-query";
import { login } from "../api/authApi";
import { useAuthStore } from "../stores/authStore";

export const useLogin = () => {
  const setAuth = useAuthStore((s) => s.login);
  return useMutation({
    mutationFn: ({ username, password }) => login(username, password),
    onSuccess: (data) => setAuth(data.access_token, data.user),
  });
};
