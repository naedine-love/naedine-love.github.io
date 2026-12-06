"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { resolveRoomSubscription } = require("../telegram-entitlement");

test("one subscribed member unlocks the room for the other member", () => {
  for (const [members, checks, currentUid, expectedSubscriber] of [
    [["u1", "u2"], [{ subscribed: true, telegramId: "111" }, { subscribed: false, telegramId: "" }], "u2", "u1"],
    [["u1", "u2"], [{ subscribed: false, telegramId: "" }, { subscribed: true, telegramId: "222" }], "u1", "u2"]
  ]) {
    const result = resolveRoomSubscription(members, checks, currentUid);
    assert.equal(result.hasRoomAccess, true);
    assert.equal(result.subscriberUid, expectedSubscriber);
    assert.equal(result.own.subscribed, false);
  }
});

test("both subscribed members retain direct subscription status", () => {
  const result = resolveRoomSubscription(
    ["u1", "u2"],
    [{ subscribed: true, telegramId: "111" }, { subscribed: true, telegramId: "222" }],
    "u2"
  );
  assert.equal(result.hasRoomAccess, true);
  assert.equal(result.own.subscribed, true);
  assert.equal(result.subscriberUid, "u1");
  assert.equal(result.byUid.get("u2").subscribed, true);
});

test("a room without a subscribed member remains locked", () => {
  const result = resolveRoomSubscription(
    ["u1", "u2"],
    [{ subscribed: false, telegramId: "111" }, { subscribed: false, telegramId: "" }],
    "u1"
  );
  assert.equal(result.hasRoomAccess, false);
  assert.equal(result.subscriberUid, "");
  assert.equal(result.own.subscribed, false);
});

test("a single-member room still uses its own subscription", () => {
  const result = resolveRoomSubscription(["u1"], [{ subscribed: true, telegramId: "111" }], "u1");
  assert.equal(result.hasRoomAccess, true);
  assert.equal(result.own.subscribed, true);
});
