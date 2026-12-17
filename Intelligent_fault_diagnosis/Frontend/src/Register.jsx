import { useState } from "react";
import "./Register.css";

function Register({ onBackToLogin }) {
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const handleRegister = (e) => {
    e.preventDefault();

    if (password !== confirmPassword) {
      alert("Passwords do not match!");
      return;
    }

    alert("Registration form submitted!");
  };

  return (
    <div className="register-page">
      <div className="register-card">
        <div className="register-badge">Wired Network Operations</div>

        <h1>Create Account</h1>
        <p className="register-subtitle">
          Register for Intelligent Fault Diagnosis
        </p>

        <form onSubmit={handleRegister}>
          <div className="register-input-group">
            <label>Username</label>
            <input
              type="text"
              placeholder="Choose a username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>

          <div className="register-input-group">
            <label>Email</label>
            <input
              type="email"
              placeholder="Enter your email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </div>

          <div className="register-input-group">
            <label>Password</label>
            <div className="register-password-box">
              <input
                type={showPassword ? "text" : "password"}
                placeholder="Create a password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              <button
                type="button"
                className="register-eye-button"
                onClick={() => setShowPassword(!showPassword)}
              >
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
          </div>

          <div className="register-input-group">
            <label>Confirm Password</label>
            <input
              type="password"
              placeholder="Confirm your password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
            />
          </div>

          <button type="submit" className="register-submit-button">
            Create Account
          </button>
        </form>

        <p className="register-login-text">
          Already have an account?{" "}
          <button type="button" onClick={onBackToLogin}>
            Sign In
          </button>
        </p>
      </div>
    </div>
  );
}

export default Register;