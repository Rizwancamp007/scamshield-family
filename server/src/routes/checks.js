import { Router } from "express";
import { asyncHandler } from "../middleware/asyncHandler.js";
import { requireAuth } from "../middleware/auth.js";
import { analyzeMessage, validateCheckInput } from "../services/scamEngine.js";
import { publicCheck } from "../store/checks.js";

const VERDICTS = ["safe", "suspicious", "dangerous"];

function parseLimit(value) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return 50;
  return Math.min(100, Math.max(1, parsed));
}

// A check is visible to the person who ran it and to their guardian.
// Everyone else gets the same 404 as a check that does not exist, so
// ids cannot be probed to learn about other families.
function canSee(user, check) {
  return (
    String(check.userId) === String(user.id) ||
    String(check.guardianId) === String(user.id)
  );
}

export function checkRoutes(users, checks) {
  const router = Router();
  router.use(requireAuth);

  router.post(
    "/",
    asyncHandler(async (req, res) => {
      const error = validateCheckInput(req.body);
      if (error) return res.status(400).json({ message: error });

      const me = await users.findById(req.user.id);
      if (!me) {
        return res.status(401).json({ message: "Please sign in to continue" });
      }

      const text = String(req.body.text).trim();
      const inputType = req.body.inputType || "message";
      const result = analyzeMessage(text, inputType);

      const check = await checks.create({
        userId: String(me.id ?? me._id),
        // Members report up to their guardian; a guardian's own checks
        // belong to their own family view.
        guardianId: me.guardianId ? String(me.guardianId) : String(me.id ?? me._id),
        inputType,
        text,
        ...result,
      });
      return res.status(201).json({ check: publicCheck(check) });
    })
  );

  router.get(
    "/",
    asyncHandler(async (req, res) => {
      const verdict = VERDICTS.includes(req.query.verdict)
        ? req.query.verdict
        : undefined;
      const limit = parseLimit(req.query.limit);
      // Guardians see the whole family; members see only their own.
      const list =
        req.user.role === "guardian"
          ? await checks.listForGuardian(req.user.id, { verdict, limit })
          : await checks.listForUser(req.user.id, { verdict, limit });
      return res.json({ checks: list.map(publicCheck) });
    })
  );

  router.get(
    "/:id",
    asyncHandler(async (req, res) => {
      const check = await checks.findById(req.params.id);
      if (!check || !canSee(req.user, check)) {
        return res.status(404).json({ message: "Check not found" });
      }
      return res.json({ check: publicCheck(check) });
    })
  );

  router.delete(
    "/:id",
    asyncHandler(async (req, res) => {
      const check = await checks.findById(req.params.id);
      // Only the person who ran a check can delete it from history.
      if (!check || String(check.userId) !== String(req.user.id)) {
        return res.status(404).json({ message: "Check not found" });
      }
      await checks.remove(check.id ?? check._id);
      return res.json({ message: "Check deleted" });
    })
  );

  return router;
}
