"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createRoomStore, normalizeRoomCode, normalizeCollectionName, normalizeDocumentId } = require("./room-store");

const roomCode = "ABCD-EFGH-JKLM";
function createFakeStore() {
  const calls = [];
  const records = new Map();
  return {
    calls,
    async getRecord(path, id) { calls.push(["get", path, id]); return records.get(path + "/" + id) || null; },
    async putRecord(path, id, data) { calls.push(["put", path, id, data]); records.set(path + "/" + id, data); return true; },
    async deleteRecord(path, id) { calls.push(["delete", path, id]); records.delete(path + "/" + id); return true; },
    async listRecords(path, limit) { calls.push(["list", path, limit]); return []; },
    async runTransaction(callback) {
      calls.push(["transaction"]);
      return callback({
        getRecord: this.getRecord.bind(this),
        putRecord: this.putRecord.bind(this),
        deleteRecord: this.deleteRecord.bind(this),
        listRecords: this.listRecords.bind(this)
      });
    }
  };
}

test("normalizes room codes and rejects malformed room identifiers", () => {
  assert.equal(normalizeRoomCode("  abcd-efgh-jklm "), roomCode);
  assert.throws(() => normalizeRoomCode("ABCD/EFGH/JKLM"));
  assert.throws(() => normalizeRoomCode("ABCD-EFGH-0000"));
});

test("validates collection names and document IDs", () => {
  assert.equal(normalizeCollectionName("dailyAnswers"), "dailyAnswers");
  assert.equal(normalizeDocumentId("date_user"), "date_user");
  assert.throws(() => normalizeCollectionName("../users"));
  assert.throws(() => normalizeCollectionName("1collection"));
  assert.throws(() => normalizeDocumentId("nested/id"));
  assert.throws(() => normalizeDocumentId(""));
});

test("scopes every room record operation to the requested room", async () => {
  const fake = createFakeStore();
  const rooms = createRoomStore(fake);
  await rooms.putRoom(roomCode, { title: "test" });
  await rooms.getRoom(roomCode);
  await rooms.putRoomRecord(roomCode, "answers", "8_user", { answer: "yes" });
  await rooms.getRoomRecord(roomCode, "answers", "8_user");
  await rooms.listRoomRecords(roomCode, "answers", 25);
  await rooms.deleteRoomRecord(roomCode, "answers", "8_user");

  assert.deepEqual(fake.calls.map(call => call.slice(0, 3)), [
    ["put", "rooms", roomCode],
    ["get", "rooms", roomCode],
    ["put", "rooms/" + roomCode + "/answers", "8_user"],
    ["get", "rooms/" + roomCode + "/answers", "8_user"],
    ["list", "rooms/" + roomCode + "/answers", 25],
    ["delete", "rooms/" + roomCode + "/answers", "8_user"]
  ]);
});

test("runs room-scoped writes and reads inside one transaction", async () => {
  const fake = createFakeStore();
  const rooms = createRoomStore(fake);
  const result = await rooms.runRoomTransaction(roomCode, async tx => {
    await tx.putRecord("answers", "block8_user1", { answer: "together" });
    return tx.getRecord("answers", "block8_user1");
  });
  assert.deepEqual(result, { answer: "together" });
  assert.deepEqual(fake.calls.map(call => call.slice(0, 3)), [
    ["transaction"],
    ["put", "rooms/" + roomCode + "/answers", "block8_user1"],
    ["get", "rooms/" + roomCode + "/answers", "block8_user1"]
  ]);
});

test("rejects a room transaction when the store has no transaction support", async () => {
  const fake = createFakeStore();
  delete fake.runTransaction;
  const rooms = createRoomStore(fake);
  await assert.rejects(
    rooms.runRoomTransaction(roomCode, async () => true),
    /does not support transactions/
  );
});

test("rejects a store that cannot perform all required document operations", () => {
  assert.throws(() => createRoomStore({ getRecord() {}, putRecord() {}, deleteRecord() {} }));
});
