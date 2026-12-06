"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const ydbStore = require("./ydb-store");

test("validateKey normalizes leading and trailing slashes", () => {
  assert.deepEqual(ydbStore.validateKey("/rooms/ABC/", "answer-1"), {
    collectionPath: "rooms/ABC",
    documentId: "answer-1"
  });
});

test("validateKey rejects empty, oversized and traversal keys", () => {
  for (const [path, id] of [
    ["", "id"],
    ["rooms", ""],
    ["rooms/../users", "id"],
    ["rooms", "nested/id"],
    ["x".repeat(513), "id"],
    ["rooms", "x".repeat(513)]
  ]) {
    assert.throws(() => ydbStore.validateKey(path, id));
  }
});

test("YDB configuration requires both connection string and service key", () => {
  const previousConnection = process.env.YDB_CONNECTION_STRING;
  const previousKey = process.env.YDB_SERVICE_ACCOUNT_KEY_JSON;
  try {
    delete process.env.YDB_CONNECTION_STRING;
    delete process.env.YDB_SERVICE_ACCOUNT_KEY_JSON;
    assert.equal(ydbStore.isConfigured(), false);
    process.env.YDB_CONNECTION_STRING = "grpcs://example";
    assert.equal(ydbStore.isConfigured(), false);
    process.env.YDB_SERVICE_ACCOUNT_KEY_JSON = "{}";
    assert.equal(ydbStore.isConfigured(), true);
  } finally {
    if (previousConnection === undefined) delete process.env.YDB_CONNECTION_STRING;
    else process.env.YDB_CONNECTION_STRING = previousConnection;
    if (previousKey === undefined) delete process.env.YDB_SERVICE_ACCOUNT_KEY_JSON;
    else process.env.YDB_SERVICE_ACCOUNT_KEY_JSON = previousKey;
  }
});

test("diagnostics redact private keys, bearer tokens and JWTs", () => {
  const diagnostic = ydbStore.describeError(new Error(
    'private_key="-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----" ' +
    "Bearer abc.def.ghi eyJabcdefghijk.abc.def"
  ));
  const serialized = JSON.stringify(diagnostic);
  assert.doesNotMatch(serialized, /secret|abc\.def\.ghi|eyJabcdefghijk/);
  assert.match(serialized, /REDACTED/);
});
