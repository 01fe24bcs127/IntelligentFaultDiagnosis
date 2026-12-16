
import { useState } from "react";
import "./Login.css";

function Login({ onRegister, onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);

  const handleLogin = async (e) => {
    e.preventDefault();

    if (!username || !password) {
      alert("Please enter your username and password.");
      return;
    }

    setLoading(true);

    try {
      const response = await fetch("http://localhost:5000/api/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username, password }),
      });

      const data = await response.json();

      if (!response.ok) {
        const errorCode = data.error?.code || data.code || "";
        const serverMessage =
          data.error?.message || data.message || "";

        if (
          errorCode === "USER_NOT_FOUND" ||
          serverMessage.toLowerCase().includes("unregistered") ||
          serverMessage.toLowerCase().includes("user not found")
        ) {
          alert("Unregistered username.");
        } else if (
          errorCode === "INVALID_PASSWORD" ||
          serverMessage.toLowerCase().includes("invalid password") ||
          serverMessage.toLowerCase().includes("wrong password")
        ) {
          alert("Invalid password.");
        } else if (response.status === 401) {
          alert("Invalid password.");
        } else {
          alert(serverMessage || "Login failed.");
        }

        return;
      }

      const token = data.data?.token || data.token || data.accessToken;

      if (token) {
        localStorage.setItem("token", token);
      }

      setShowPassword(false);
      onLogin();
    } catch (error) {
      alert("Unable to connect to the backend.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-badge">Wired Network Operations</div>

        <h1>Intelligent fault diagnosis</h1>
        <p className="subtitle">in wired network</p>

        <form onSubmit={handleLogin}>
          <div className="input-group">
            <label>Username</label>
            <input
              type="text"
              placeholder="Enter your username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>

          <div className="input-group">
            <label>Password</label>

            <div className="password-box">
              <input
                type={showPassword ? "text" : "password"}
                placeholder="Enter your password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />

              <button
                type="button"
                className="eye-button"
                onClick={() => setShowPassword((prev) => !prev)}
              >
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
          </div>

          <button type="submit" className="login-button" disabled={loading}>
            {loading ? "Signing in..." : "Sign In"}
          </button>
        </form>

        <p className="register-text">
          Don't have an account?{" "}
          <button
            type="button"
            className="register-link"
            onClick={onRegister}
          >
            Register
          </button>
        </p>
      </div>
    </div>
  );
}

export default Login;
