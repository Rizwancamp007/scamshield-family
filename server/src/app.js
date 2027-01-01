import cors from "cors";
import express from "express";
import { authRoutes } from "./routes/auth.js";
import { checkRoutes } from "./routes/checks.js";
import { createMemoryCheckStore } from "./store/checks.js";
import { createMemoryStore } from "./store/users.js";

export function createApp({ store, checkStore, authRateLimit, clientUrl, trustProxy } = {}) {
  const app = express();
  app.disable("x-powered-by");

  // Behind a host proxy (Render, Railway) every visitor would share the
  // proxy IP, so the auth rate limit would lock everyone out together.
  // TRUST_PROXY=1 trusts one proxy hop and rate limits key on the real
  // client IP. Off by default, so a spoofed X-Forwarded-For header
  // helps nobody on a direct deployment.
  const trust =
    trustProxy !== undefined
      ? trustProxy
      : process.env.TRUST_PROXY === "1" || process.env.TRUST_PROXY === "true"
        ? 1
        : Number.parseInt(process.env.TRUST_PROXY, 10) || 0;
  if (trust) app.set("trust proxy", trust);

  // Only the web app origin may call the API from a browser.
  // CLIENT_URL can hold a comma-separated list for preview deploys.
  const allowedOrigins = (clientUrl || process.env.CLIENT_URL || "http://localhost:5173")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
  app.use(
    cors({
      origin(origin, callback) {
        if (!origin || allowedOrigins.includes(origin)) {
          return callback(null, true);
        }
        return callback(null, false);
      },
    })
  );

  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader(
      "Permissions-Policy",
      "camera=(), microphone=(), geolocation=()"
    );
    next();
  });

  app.use(express.json({ limit: "256kb" }));

  const users = store || createMemoryStore();
  const checks = checkStore || createMemoryCheckStore();

  app.get("/health", (req, res) => {
    res.json({ status: "ok" });
  });

  app.get("/", (req, res) => {
    res.json({ message: "ScamShield Family API" });
  });

  app.use("/api/auth", authRoutes(users, { authRateLimit }));
  app.use("/api/checks", checkRoutes(users, checks));

  // Unknown paths still answer JSON, so the client never gets an HTML
  // error page it can't show.
  app.use((req, res) => {
    res.status(404).json({ message: "Not found" });
  });

  app.use((err, req, res, next) => {
    if (err.type === "entity.parse.failed") {
      return res.status(400).json({
        message: "That request wasn't valid, please try again",
      });
    }
    if (err.type === "entity.too.large") {
      return res.status(413).json({ message: "That request was too large" });
    }
    // A duplicate email can still slip past the check in the route if
    // two registrations land at the same moment.
    if (err.code === 11000) {
      return res
        .status(409)
        .json({ message: "An account with this email already exists" });
    }
    console.error(err);
    return res
      .status(500)
      .json({ message: "Something went wrong, please try again" });
  });

  return app;
}
