import { randomUUID } from "node:crypto";

export function publicCheck(check) {
  if (!check) return null;
  return {
    id: String(check.id ?? check._id),
    userId: String(check.userId),
    guardianId: String(check.guardianId),
    inputType: check.inputType,
    text: check.text,
    riskScore: check.riskScore,
    verdict: check.verdict,
    category: check.category,
    categoryLabel: check.categoryLabel || "",
    reasons: check.reasons || [],
    links: check.links || [],
    safeActions: check.safeActions || [],
    engine: check.engine || "rules",
    createdAt: check.createdAt || null,
  };
}

function newestFirst(a, b) {
  return String(b.createdAt).localeCompare(String(a.createdAt));
}

// Same shape for the in-memory demo store and MongoDB, so routes never
// care which one is underneath.
export function createMemoryCheckStore() {
  const byId = new Map();
  return {
    async create(data) {
      const check = {
        id: randomUUID(),
        ...data,
        createdAt: new Date().toISOString(),
      };
      byId.set(check.id, check);
      return check;
    },
    async findById(id) {
      return byId.get(String(id)) || null;
    },
    async listForUser(userId, { verdict, limit = 50 } = {}) {
      return [...byId.values()]
        .filter((check) => check.userId === String(userId))
        .filter((check) => !verdict || check.verdict === verdict)
        .sort(newestFirst)
        .slice(0, limit);
    },
    async listForGuardian(guardianId, { verdict, limit = 50 } = {}) {
      return [...byId.values()]
        .filter((check) => check.guardianId === String(guardianId))
        .filter((check) => !verdict || check.verdict === verdict)
        .sort(newestFirst)
        .slice(0, limit);
    },
    async remove(id) {
      return byId.delete(String(id));
    },
  };
}

export function createMongooseCheckStore(ScamCheck) {
  const query = (filter, { verdict, limit = 50 } = {}) =>
    ScamCheck.find({ ...filter, ...(verdict ? { verdict } : {}) })
      .sort({ createdAt: -1 })
      .limit(limit)
      .lean();
  return {
    async create(data) {
      const check = await ScamCheck.create(data);
      return check.toObject();
    },
    async findById(id) {
      if (!/^[a-f\d]{24}$/i.test(String(id))) return null;
      return (await ScamCheck.findById(id).lean()) || null;
    },
    async listForUser(userId, options) {
      return query({ userId: String(userId) }, options);
    },
    async listForGuardian(guardianId, options) {
      return query({ guardianId: String(guardianId) }, options);
    },
    async remove(id) {
      if (!/^[a-f\d]{24}$/i.test(String(id))) return false;
      const result = await ScamCheck.deleteOne({ _id: id });
      return result.deletedCount > 0;
    },
  };
}
