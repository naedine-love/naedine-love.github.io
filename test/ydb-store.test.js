"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { validateKey } = require("../ydb-store");

test("validateKey normalizes collection path and preserves document id", () => {
  assert.deepEqual(validateKey("/rooms/ABC/presence/", "user-123"), {
    collectionPath: "rooms/ABC/presence",
    documentId: "user-123"
  });
});

test("validateKey accepts nested Firestore collection paths", () => {
  assert.deepEqual(validateKey("rooms/ABC/answers", "8_user-123"), {
    collectionPath: "rooms/ABC/answers",
    documentId: "8_user-123"
  });
});

test("validateKey rejects missing keys", () => {
  for (const [path, id] of [["", "doc"], ["rooms", ""], [null, "doc"], ["rooms", null]]) {
    assert.throws(() => validateKey(path, id), /Invalid YDB document key/);
  }
});

test("validateKey rejects traversal and path separators in document ids", () => {
  assert.throws(() => validateKey("rooms/../users", "doc"), /Invalid YDB document key/);
  assert.throws(() => validateKey("rooms", "nested/doc"), /Invalid YDB document key/);
});

test("validateKey enforces the 512-character key limits", () => {
  assert.throws(() => validateKey("r".repeat(513), "doc"), /Invalid YDB document key/);
  assert.throws(() => validateKey("rooms", "d".repeat(513)), /Invalid YDB document key/);
});
