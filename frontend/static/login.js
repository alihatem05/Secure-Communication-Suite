const loginForm = document.querySelector("#login-form");
const loginButton = document.querySelector("#login-button");
const loginStatus = document.querySelector("#login-status");
const tokenStorageKey = "chat-access-token";

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const formData = new FormData(loginForm);
  const credentials = {
    username: formData.get("username").trim(),
    password: formData.get("password"),
  };

  loginButton.disabled = true;
  loginStatus.textContent = "Signing in...";
  try {
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(credentials),
    });
    if (response.status === 401) {
      loginStatus.textContent = "Invalid username or password.";
      return;
    }
    if (!response.ok) {
      throw new Error(`Server returned ${response.status}`);
    }
    const result = await response.json();
    sessionStorage.setItem(tokenStorageKey, result.access_token);
    window.location.replace("/chat");
  } catch (error) {
    loginStatus.textContent = `Could not sign in: ${error.message}`;
  } finally {
    loginButton.disabled = false;
  }
});

async function redirectIfLoggedIn() {
  const token = sessionStorage.getItem(tokenStorageKey);
  if (!token) {
    return;
  }

  try {
    const response = await fetch("/api/auth/me", {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (response.ok) {
      window.location.replace("/chat");
      return;
    }
    sessionStorage.removeItem(tokenStorageKey);
  } catch (error) {
    loginStatus.textContent = `Could not contact the server: ${error.message}`;
  }
}

redirectIfLoggedIn();
