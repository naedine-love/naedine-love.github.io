"use strict";

const defaultStore = require("./ydb-store");

const ROOM_CODE_RE = /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/;
const COLLECTION_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

function normalizeRoomCode(value) {
  const code = String(value == null ? "" : value).trim().toUpperCase();
  if (!ROOM_CODE_RE.test(code)) {
    throw Object.assign(new Error("Invalid room code"), { stage: "validate_room_code" });
  }
  return code;
}

function normalizeCollectionName(value) {
  const name = String(value == null ? "" : value);
  if (!COLLECTION_RE.test(name)) {
    throw Object.assign(new Error("Invalid room collection name"), { stage: "validate_room_collection" });
  }
  return name;
}

function normalizeDocumentId(value) {
  const id = String(value == null ? "" : value);
  if (!id || id.length > 512 || id.includes("/")) {
    throw Object.assign(new Error("Invalid room document ID"), { stage: "validate_room_document_id" });
  }
  return id;
}

/*
 * Room-scoped YDB repository. It deliberately exposes only a room document
 * and its direct subcollections; callers must authenticate and authorize the
 * room membership before invoking these methods.
 */
function createRoomStore(store = defaultStore) {
  if (!store || typeof store.getRecord !== "function" ||
      typeof store.putRecord !== "function" ||
      typeof store.deleteRecord !== "function" ||
      typeof store.listRecords !== "function") {
    throw new TypeError("A compatible document store is required");
  }

  function roomPath(roomCode, collectionName) {
    const room = normalizeRoomCode(roomCode);
    const collection = normalizeCollectionName(collectionName);
    return "rooms/" + room + "/" + collection;
  }

  return Object.freeze({
    async getRoom(roomCode) {
      return store.getRecord("rooms", normalizeRoomCode(roomCode));
    },
    async putRoom(roomCode, data) {
      return store.putRecord("rooms", normalizeRoomCode(roomCode), data);
    },
    async getRoomRecord(roomCode, collectionName, documentId) {
      return store.getRecord(roomPath(roomCode, collectionName), normalizeDocumentId(documentId));
    },
    async putRoomRecord(roomCode, collectionName, documentId, data) {
      return store.putRecord(roomPath(roomCode, collectionName), normalizeDocumentId(documentId), data);
    },
    async deleteRoomRecord(roomCode, collectionName, documentId) {
      return store.deleteRecord(roomPath(roomCode, collectionName), normalizeDocumentId(documentId));
    },
    async listRoomRecords(roomCode, collectionName, limit) {
      return store.listRecords(roomPath(roomCode, collectionName), limit);
    },
    async runRoomTransaction(roomCode, callback, options) {
      if (typeof callback !== "function") throw new TypeError("A room transaction callback is required");
      if (typeof store.runTransaction !== "function") {
        throw new TypeError("The document store does not support transactions");
      }
      const room = normalizeRoomCode(roomCode);
      return store.runTransaction(async tx => callback(Object.freeze({
        async getRoom() {
          return tx.getRecord("rooms", room);
        },
        async putRoom(data) {
          return tx.putRecord("rooms", room, data);
        },
        async getRecord(collectionName, documentId) {
          return tx.getRecord(roomPath(room, collectionName), normalizeDocumentId(documentId));
        },
        async putRecord(collectionName, documentId, data) {
          return tx.putRecord(roomPath(room, collectionName), normalizeDocumentId(documentId), data);
        },
        async deleteRecord(collectionName, documentId) {
          return tx.deleteRecord(roomPath(room, collectionName), normalizeDocumentId(documentId));
        },
        async listRecords(collectionName, limit) {
          return tx.listRecords(roomPath(room, collectionName), limit);
        }
      })), options);
    }
  });
}

module.exports = {
  ROOM_CODE_RE,
  normalizeRoomCode,
  normalizeCollectionName,
  normalizeDocumentId,
  createRoomStore
};
