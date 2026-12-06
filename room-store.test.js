"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createRoomStore, createFirestoreRoomAdapter, normalizeRoomCode, normalizeCollectionName, normalizeDocumentId } = require("./room-store");

const roomCode = "ABCD-EFGH-JKLM";
function createFakeStore() {
  const calls = [];
  const records = new Map();
  return {
    calls,
    async getRecord(path, id) { calls.push(["get", path, id]); return records.get(path + "/" + id) || null; },
    async putRecord(path, id, data) { calls.push(["put", path, id, data]); records.set(path + "/" + id, data); return true; },
    async deleteRecord(path, id) { calls.push(["delete", path, id]); records.delete(path + "/" + id); return true; },
    async listRecords(path, limit) { calls.push(["list", path, limit]); const prefix = path + "/"; return Array.from(records.entries()).filter(([key]) => key.startsWith(prefix)).map(([key, data]) => ({ id: key.slice(prefix.length), data })).slice(0, limit); },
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


test("Firestore-shaped room adapter reads and writes only the selected YDB room", async () => {
  const fake = createFakeStore();
  const adapter = createFirestoreRoomAdapter(fake, roomCode);
  await adapter.roomRef.set({ members: ["u1", "u2"] });
  const room = await adapter.roomRef.get();
  assert.equal(room.exists, true);
  assert.deepEqual(room.data().members, ["u1", "u2"]);

  await adapter.roomRef.collection("dailyAnswers").doc("2026-12-06_u1")
    .set({ uid: "u1", answer: "hello" });
  const answer = await adapter.roomRef.collection("dailyAnswers").doc("2026-12-06_u1").get();
  assert.equal(answer.exists, true);
  assert.equal(answer.data().answer, "hello");
  await assert.rejects(async () => adapter.db.collection("rooms").doc("BCDE-FGHJ-KMNP"), /scope mismatch/i);
});

test("Firestore-shaped room adapter supports ordered collection reads and transactions", async () => {
  const fake = createFakeStore();
  const adapter = createFirestoreRoomAdapter(fake, roomCode);
  await adapter.roomRef.collection("activities").doc("a1").set({ createdAt: 1, title: "old" });
  await adapter.roomRef.collection("activities").doc("a2").set({ createdAt: 2, title: "new" });
  const snapshot = await adapter.roomRef.collection("activities").orderBy("createdAt", "desc").limit(1).get();
  assert.equal(snapshot.size, 1);
  assert.equal(snapshot.docs[0].id, "a2");

  const ref = adapter.roomRef.collection("games").doc("guess");
  await adapter.db.runTransaction(async tx => {
    await tx.create(ref, { started: true });
    const read = await tx.get(ref);
    assert.equal(read.data().started, true);
  });
  assert.equal((await ref.get()).data().started, true);
  await assert.rejects(
    adapter.db.runTransaction(tx => tx.create(ref, { started: false })),
    error => error && error.code === "ALREADY_EXISTS"
  );
});
