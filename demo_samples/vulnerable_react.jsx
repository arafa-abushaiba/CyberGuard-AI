// DEMO SAMPLE - intentionally vulnerable React component for CyberGuard AI (do not copy into real projects).
import React, { useEffect, useState } from "react";

// BAD: REACT_APP_* variables are inlined into the public JS bundle, so this "secret" ships to every visitor.
const API_SECRET = process.env.REACT_APP_API_SECRET;
const adminApiKey = "sk_demo_9f8e7d6c5b4a3210fedcba98";          // BAD: hard-coded credential in client code

export default function UserProfile({ userId }) {
  const [bio, setBio] = useState("");
  const [token, setToken] = useState(localStorage.getItem("jwt"));

  async function login(user, pass) {
    const res = await fetch("http://api.shop.example.com/login", {   // BAD: cleartext HTTP
      method: "POST",
      headers: { "X-API-Secret": API_SECRET },
      body: JSON.stringify({ user, pass }),
    });
    const data = await res.json();
    localStorage.setItem("jwt_token", data.token);                   // BAD: JWT in localStorage - any XSS steals it
    console.log("logged in", data.token, pass);                       // BAD: secrets in browser logs
    setToken(data.token);
  }

  useEffect(() => {
    fetch(`/api/users/${userId}/bio`).then((r) => r.text()).then(setBio);
    window.location = new URLSearchParams(window.location.search).get("next");   // BAD: open redirect
  }, [userId]);

  return (
    <div>
      {/* BAD: untrusted HTML rendered without sanitising -> stored XSS */}
      <div dangerouslySetInnerHTML={{ __html: bio }} />
      <a href="https://partner.example.com" target="_blank">Partner site</a>
      <button onClick={() => login("alice", "hunter2")}>Log in</button>
    </div>
  );
}
