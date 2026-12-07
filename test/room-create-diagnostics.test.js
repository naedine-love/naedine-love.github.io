"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ydbStore = require("../ydb-store");

const server = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
const frontend = fs.readFileSync(path.join(__dirname, "..", "full-k7x2m9.html"), "utf8");

test("room creation emits a request id and structured lifecycle diagnostics", () => {
  assert.match(server, /app\.post\("\/api\/room\/create"/);
  assert.match(server, /const requestId = crypto\.randomUUID\(\)/);
  assert.match(server, /room_create_start/);
  assert.match(server, /room_create_auth_ok/);
  assert.match(server, /room_create_ydb_transaction_start/);
  assert.match(server, /room_create_ydb_transaction_ok/);
  assert.match(server, /room_create_error/);
  assert.match(server, /room_create_end/);
  assert.match(server, /ydbStore\.describeError\(error\)/);
  assert.match(server, /request_id: requestId/);
  assert.match(server, /Access-Control-Expose-Headers", "X-Request-Id"/);
});

test("room API client preserves server code, HTTP status, and request id", () => {
  assert.match(frontend, /response\.text\(\)/);
  assert.match(frontend, /error\.code=\(data&&data\.code\)\|\|"room_api_failed"/);
  assert.match(frontend, /error\.requestId=requestId/);
  assert.match(frontend, /error\.status=response\.status/);
  assert.match(frontend, /Код обращения:/);
});

test("YDB diagnostic error descriptions redact bearer tokens and private keys", () => {
  const secretToken = "Bearer abcdefghijklmnopqrstuvwxyz.abcdefghijk.abcdefghijk";
  const privateKey = "private_key: super-secret-private-key";
  const diagnostic = ydbStore.describeError(new Error("request failed; " + secretToken + "; " + privateKey));
  const serialized = JSON.stringify(diagnostic);
  assert.equal(serialized.includes("abcdefghijklmnopqrstuvwxyz"), false);
  assert.equal(serialized.includes("super-secret-private-key"), false);
  assert.match(serialized, /REDACTED/);
});
