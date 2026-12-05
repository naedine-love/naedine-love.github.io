"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { isValidTelegramId } = require("../telegram-id");

test("accepts numeric Telegram IDs", () => {
  assert.equal(isValidTelegramId("123456789"), true);
  assert.equal(isValidTelegramId(123456789), true);
  assert.equal(isValidTelegramId("0"), true);
});

test("rejects empty, non-numeric, and oversized IDs", () => {
  for (const value of ["", "abc", "12 34", "-123", "123abc", "1".repeat(21), null, undefined]) {
    assert.equal(isValidTelegramId(value), false, String(value));
  }
});
