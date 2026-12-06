"use strict";

/**
 * Resolve room-level Telegram access from the current subscription checks.
 * A room is unlocked when at least one member has a verified subscription.
 */
function resolveRoomSubscription(members, checks, currentUid) {
  const safeMembers = Array.isArray(members) ? members.map(String) : [];
  const safeChecks = Array.isArray(checks) ? checks : [];
  const byUid = new Map(safeMembers.map((uid, index) => [
    uid,
    safeChecks[index] && typeof safeChecks[index] === "object"
      ? safeChecks[index]
      : { subscribed: false, telegramId: "" }
  ]));
  const own = byUid.get(String(currentUid)) || { subscribed: false, telegramId: "" };
  const subscriberUid = safeMembers.find(uid => byUid.get(uid).subscribed === true) || "";
  return { byUid, own, subscriberUid, hasRoomAccess: Boolean(subscriberUid) };
}

module.exports = { resolveRoomSubscription };
