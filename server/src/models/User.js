import mongoose from "mongoose";

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, maxlength: 60 },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
    },
    passwordHash: { type: String, required: true },
    // Guardian runs the family; member only checks messages. Member
    // accounts are created by a guardian or the seed script.
    role: { type: String, enum: ["guardian", "member"], default: "guardian" },
    familyName: { type: String, trim: true, maxlength: 60, default: "" },
    // Members belong to a guardian; guardians leave this empty.
    guardianId: { type: String, default: null },
  },
  { timestamps: true }
);

export const User = mongoose.models.User || mongoose.model("User", userSchema);
