"use strict";

function isValidTelegramId(value) {
  return /^\d{1,20}$/.test(String(value ?? ""));
}

module.exports = { isValidTelegramId };
