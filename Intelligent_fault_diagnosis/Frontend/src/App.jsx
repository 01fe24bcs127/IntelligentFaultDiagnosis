import { useState } from "react";
import Login from "./Login";
import Register from "./Register";
import Dashboard from "./Dashboard";

function App() {
  const [page, setPage] = useState("login");

  return (
    <>
      {page === "login" && (
        <Login onRegister={() => setPage("register")} onLogin={() => setPage("dashboard")} />
      )}

      {page === "register" && (
        <Register onBackToLogin={() => setPage("login")} />
      )}

      {page === "dashboard" && <Dashboard />}
    </>
  );
}

export default App;