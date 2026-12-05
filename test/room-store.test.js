"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createRoomStore, normalizeRoomCode } = require("../room-store");

function makeFakeStore() {
  const records = new Map();
  const key = (path, id) => path + "/" + id;
  return {
    records,
    async getRecord(path, id) { return records.get(key(path, id)) ?? null; },
    async putRecord(path, id, data) { records.set(key(path, id), data); return true; },
    async deleteRecord(path, id) { records.delete(key(path, id)); return true; },
    async listRecords(path, limit = 500) {
      const prefix = path + "/";
      return [...records.entries()].filter(([k]) => k.startsWith(prefix))
        .slice(0, limit).map(([k, data]) => ({ id: k.slice(prefix.length), data }));
    }
  };
}

test("room code accepts the app invite format and normalizes case", () => {
  assert.equal(normalizeRoomCode("abcd-2345-efgh"), "ABCD-2345-EFGH");
});

test("room repository stores the room document in rooms", async () => {
  const fake = makeFakeStore();
  const rooms = createRoomStore(fake);
  await rooms.putRoom("ABCD-2345-EFGH", { members: ["uid-a"] });
  assert.deepEqual(await rooms.getRoom("ABCD-2345-EFGH"), { members: ["uid-a"] });
  assert.ok(fake.records.has("rooms/ABCD-2345-EFGH"));
});

test("subcollection records are isolated by room path", async () => {
  const rooms = createRoomStore(makeFakeStore());
  await rooms.putRoomRecord("ABCD-2345-EFGH", "answers", "8_uid-a", { value: "hello" });
  await rooms.putRoomRecord("JKLM-2345-NPQR", "answers", "8_uid-a", { value: "other room" });
  assert.deepEqual(await rooms.getRoomRecord("ABCD-2345-EFGH", "answers", "8_uid-a"), { value: "hello" });
  assert.deepEqual(await rooms.listRoomRecords("ABCD-2345-EFGH", "answers"), [
    { id: "8_uid-a", data: { value: "hello" } }
  ]);
});

test("repository rejects malformed room codes and path injection", async () => {
  const rooms = createRoomStore(makeFakeStore());
  await assert.rejects(rooms.getRoom("../../../admin"), /Invalid room code/);
  await assert.rejects(rooms.getRoomRecord("ABCD-2345-EFGH", "../answers", "doc"), /Invalid room collection name/);
  await assert.rejects(rooms.getRoomRecord("ABCD-2345-EFGH", "answers", "nested/doc"), /Invalid room document ID/);
});

test("delete removes only the requested room record", async () => {
  const rooms = createRoomStore(makeFakeStore());
  await rooms.putRoomRecord("ABCD-2345-EFGH", "presence", "uid-a", { active: true });
  await rooms.putRoomRecord("ABCD-2345-EFGH", "presence", "uid-b", { active: true });
  await rooms.deleteRoomRecord("ABCD-2345-EFGH", "presence", "uid-a");
  assert.equal(await rooms.getRoomRecord("ABCD-2345-EFGH", "presence", "uid-a"), null);
  assert.deepEqual(await rooms.getRoomRecord("ABCD-2345-EFGH", "presence", "uid-b"), { active: true });
});
