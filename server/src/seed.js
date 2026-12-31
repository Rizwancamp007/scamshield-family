import dotenv from "dotenv";
import mongoose from "mongoose";
import { User } from "./models/User.js";
import { hashPassword } from "./services/auth.js";
import { createMongooseStore } from "./store/users.js";

dotenv.config();

// Creates the demo guardian and member accounts from environment
// variables. Nothing is hardcoded, and existing accounts are left
// untouched so re-running the seed is safe.
async function seedUser(store, { name, email, password, role, familyName, guardianId }) {
  if (!email || !password) {
    console.log(`Skipping ${role}: email/password not set in environment`);
    return null;
  }
  const cleanEmail = email.trim().toLowerCase();
  const existing = await store.findByEmail(cleanEmail);
  if (existing) {
    console.log(`${role} account already exists: ${cleanEmail}`);
    return existing;
  }
  const user = await store.create({
    name,
    email: cleanEmail,
    passwordHash: await hashPassword(password),
    role,
    familyName,
    guardianId,
  });
  console.log(`Created ${role} account: ${cleanEmail}`);
  return user;
}

async function main() {
  if (!process.env.MONGODB_URI) {
    console.error("MONGODB_URI is not set, cannot seed");
    process.exit(1);
  }
  await mongoose.connect(process.env.MONGODB_URI);
  const store = createMongooseStore(User);
  const guardian = await seedUser(store, {
    name: "Demo Guardian",
    email: process.env.DEMO_GUARDIAN_EMAIL,
    password: process.env.DEMO_GUARDIAN_PASSWORD,
    role: "guardian",
    familyName: "Demo Family",
    guardianId: null,
  });
  await seedUser(store, {
    name: "Demo Member",
    email: process.env.DEMO_MEMBER_EMAIL,
    password: process.env.DEMO_MEMBER_PASSWORD,
    role: "member",
    familyName: "Demo Family",
    guardianId: guardian ? String(guardian.id ?? guardian._id) : null,
  });
  await mongoose.disconnect();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
