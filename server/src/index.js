import dotenv from "dotenv";
import mongoose from "mongoose";
import { createApp } from "./app.js";
import { ScamCheck } from "./models/ScamCheck.js";
import { User } from "./models/User.js";
import { createMemoryCheckStore, createMongooseCheckStore } from "./store/checks.js";
import { createMemoryStore, createMongooseStore } from "./store/users.js";

dotenv.config();

const PORT = process.env.PORT || 5000;

async function main() {
  if (!process.env.JWT_SECRET) {
    console.error("JWT_SECRET is not set, refusing to start");
    process.exit(1);
  }

  let store = createMemoryStore();
  let checkStore = createMemoryCheckStore();
  if (process.env.MONGODB_URI) {
    await mongoose.connect(process.env.MONGODB_URI);
    store = createMongooseStore(User);
    checkStore = createMongooseCheckStore(ScamCheck);
    console.log("Connected to MongoDB");
  } else {
    console.log("No MONGODB_URI set, using in-memory data (resets on restart)");
  }

  const app = createApp({ store, checkStore });
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
