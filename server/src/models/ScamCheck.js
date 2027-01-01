import mongoose from "mongoose";

const reasonSchema = new mongoose.Schema(
  {
    code: { type: String, required: true },
    title: { type: String, required: true },
    detail: { type: String, default: "" },
    weight: { type: Number, default: 0 },
  },
  { _id: false }
);

const linkSchema = new mongoose.Schema(
  {
    link: { type: String, required: true },
    host: { type: String, default: "" },
    official: { type: Boolean, default: false },
    score: { type: Number, default: 0 },
    signals: [{ type: String }],
  },
  { _id: false }
);

const scamCheckSchema = new mongoose.Schema(
  {
    // Who ran the check, and which guardian can see it. For a guardian
    // both are the same person; for a member, guardianId is the family
    // head who gets alerted about dangerous results.
    userId: { type: String, required: true, index: true },
    guardianId: { type: String, required: true, index: true },
    inputType: {
      type: String,
      enum: ["message", "link", "call"],
      default: "message",
    },
    text: { type: String, required: true, maxlength: 5000 },
    riskScore: { type: Number, required: true, min: 0, max: 100 },
    verdict: {
      type: String,
      enum: ["safe", "suspicious", "dangerous"],
      required: true,
      index: true,
    },
    category: { type: String, required: true },
    categoryLabel: { type: String, default: "" },
    reasons: [reasonSchema],
    links: [linkSchema],
    safeActions: [{ type: String }],
    engine: { type: String, default: "rules" },
  },
  { timestamps: true }
);

export const ScamCheck =
  mongoose.models.ScamCheck || mongoose.model("ScamCheck", scamCheckSchema);
