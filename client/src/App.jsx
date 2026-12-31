import { useEffect, useState } from "react";
import { api, getToken, setToken } from "./api.js";
import AuthForm from "./components/AuthForm.jsx";

const FEATURES = [
  {
    title: "Message Checker",
    text: "SMS, WhatsApp message ya call ki baat paste karein — risk score aur Roman Urdu mein wajah milegi.",
    tag: "Roman Urdu",
  },
  {
    title: "Link Analysis",
    text: "Bank ya JazzCash / EasyPaisa ke naam par bane jaali links pehchane jayenge, click se pehle.",
    tag: "Phishing",
  },
  {
    title: "Family Alerts",
    text: "Ghar ka koi member khatarnak message check kare to guardian ko foran alert milega.",
    tag: "Guardian",
  },
  {
    title: "Scam History",
    text: "Har check save hoga — konsi scam types ghar ko target kar rahi hain, dashboard par saaf nazar ayega.",
    tag: "Dashboard",
  },
];

const TIPS = [
  "Bank ya wallet company kabhi OTP nahi mangti. OTP manga jaye to call band kar dein.",
  "Account band hone ki dhamki aur jaldi ka pressure scam ki sab se bari nishani hai.",
  "Prize jeetne ka message aye aur pehle paisay mange jayein to woh prize nahi, jaal hai.",
];

function ShieldMark() {
  return (
    <svg
      className="shield-mark"
      viewBox="0 0 48 48"
      width="40"
      height="40"
      aria-hidden="true"
    >
      <path
        d="M24 3 7 9v13c0 11 7.2 19.4 17 23 9.8-3.6 17-12 17-23V9L24 3z"
        fill="#0e7c5b"
      />
      <path
        d="m16.5 24.5 5.2 5.2L32 19.4"
        fill="none"
        stroke="#f5b942"
        strokeWidth="4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export default function App() {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(Boolean(getToken()));

  useEffect(() => {
    const token = getToken();
    if (!token) return;
    api("/api/auth/me", { token })
      .then((data) => setUser(data.user))
      .catch(() => setToken(null))
      .finally(() => setLoading(false));
  }, []);

  function handleAuth(token, nextUser) {
    setToken(token);
    setUser(nextUser);
  }

  function signOut() {
    setToken(null);
    setUser(null);
  }

  return (
    <div className="page">
      <header className="topbar">
        <div className="brand">
          <ShieldMark />
          <div>
            <strong>ScamShield Family</strong>
            <span>Har message check karein, click se pehle</span>
          </div>
        </div>
        {user && (
          <div className="topbar-user">
            <span className={`role-badge ${user.role}`}>{user.role}</span>
            <button type="button" className="ghost-btn light" onClick={signOut}>
              Sign out
            </button>
          </div>
        )}
      </header>

      <main>
        {loading ? (
          <p className="loading">Loading...</p>
        ) : user ? (
          <section className="dashboard">
            <div className="welcome">
              <h1>
                Assalam-o-Alaikum, {user.name.split(" ")[0]}
              </h1>
              <p>
                {user.familyName
                  ? `${user.familyName} ki hifazat yahan se hogi.`
                  : "Aap ki family ki hifazat yahan se hogi."}{" "}
                {user.role === "guardian"
                  ? "Aap guardian hain — members aur alerts aap ke control mein hain."
                  : "Koi bhi mashkook message aye to pehle yahan check karein."}
              </p>
            </div>

            <div className="feature-grid">
              {FEATURES.map((feature) => (
                <article key={feature.title} className="feature-card">
                  <span className="feature-tag">{feature.tag}</span>
                  <h2>{feature.title}</h2>
                  <p>{feature.text}</p>
                </article>
              ))}
            </div>

            <section className="tips" aria-label="Safety tips">
              <h2>Yaad rakhein</h2>
              <ul>
                {TIPS.map((tip) => (
                  <li key={tip}>{tip}</li>
                ))}
              </ul>
            </section>
          </section>
        ) : (
          <section className="hero">
            <div className="hero-copy">
              <span className="hero-badge">Roman Urdu scam checker</span>
              <h1>
                "Aap ka account band ho jayega" — ye message sach hai ya jaal?
              </h1>
              <p>
                ScamShield Family mashkook SMS, WhatsApp messages, links aur
                calls ko check kar ke Roman Urdu mein batata hai ke khatra
                kitna hai, kyun hai, aur ab kya karna chahiye. Guardian poori
                family par nazar rakh sakta hai.
              </p>
              <ul className="hero-points">
                <li>Risk score 0–100, wajah saaf Roman Urdu mein</li>
                <li>Jaali bank / wallet links ki pehchan</li>
                <li>Khatarnak check par guardian ko alert</li>
              </ul>
            </div>
            <AuthForm onAuth={handleAuth} />
          </section>
        )}
      </main>

      <footer className="footer">
        ScamShield Family — shak ho to pehle check karein, paisay baad mein.
      </footer>
    </div>
  );
}
