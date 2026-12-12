import { useState } from "react";
import { useLogin } from "../../hooks/useAuth";
import { errorMessage } from "../../api/client";
import "./login.css";

export default function Login() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const { mutate, isPending, error } = useLogin();

  const handleSubmit = (e) => {
    e.preventDefault();
    mutate({ username, password });
  };

  return (
    <div className="login-page">
      <section className="login-brand">
        <h1>Secure Communication Suite</h1>
        <p>Private one-to-one messages for the CSE461 cryptography project.</p>
      </section>

      <form className="login-form" onSubmit={handleSubmit}>
        <h2>Log in</h2>

        <label htmlFor="username">Username</label>
        <input
          id="username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="username"
          autoFocus
          required
        />

        <label htmlFor="password">Password</label>
        <input
          id="password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
          required
        />

        {error && <p className="error-text" role="alert">{errorMessage(error, "Could not reach the server.")}</p>}

        <button className="btn-primary" type="submit" disabled={isPending}>
          {isPending ? "Logging in…" : "Log in"}
        </button>
      </form>
    </div>
  );
}
