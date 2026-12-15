const loginForm = document.querySelector(".login-form");
const usernameInput = document.querySelector("#username");
const passwordInput = document.querySelector("#password");
const loginButton = loginForm.querySelector(".btn-primary");
const tokenStorageKey = "chat-access-token";

function showError(message) {
  let el = loginForm.querySelector(".error-text");
  if (!message) {
    if (el) el.remove();
    return;
  }
  if (!el) {
    el = document.createElement("p");
    el.className = "error-text";
    el.setAttribute("role", "alert");
    loginForm.insertBefore(el, loginButton);
  }
  el.textContent = message;
}

function setPending(isPending) {
  loginButton.disabled = isPending;
  loginButton.textContent = isPending ? "Logging in…" : "Log in";
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const credentials = {
    username: usernameInput.value.trim(),
    password: passwordInput.value,
  };

  showError(null);
  setPending(true);
  try {
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(credentials),
    });
    if (response.status === 401) {
      showError("Invalid username or password.");
      return;
    }
    if (!response.ok) {
      throw new Error(`Server returned ${response.status}`);
    }
    const result = await response.json();
    sessionStorage.setItem(tokenStorageKey, result.access_token);
    window.location.replace("/chat");
  } catch (error) {
    showError(`Could not sign in: ${error.message}`);
  } finally {
    setPending(false);
  }
});

async function redirectIfLoggedIn() {
  const token = sessionStorage.getItem(tokenStorageKey);
  if (!token) return;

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
    showError(`Could not contact the server: ${error.message}`);
  }
}

redirectIfLoggedIn();