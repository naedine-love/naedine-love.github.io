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


/*
 * Narrow Firestore-shaped adapter for the existing couple API. Only room
 * documents and their direct subcollections are exposed; authentication and
 * room membership checks remain in server.js before access is granted.
 */
function createFirestoreRoomAdapter(store = defaultStore, roomCodeValue) {
  const roomCode = normalizeRoomCode(roomCodeValue);
  const roomCollectionPath = "rooms/" + roomCode;
  const makeSnapshot = (id, data) => ({
    id, exists: data !== null && data !== undefined,
    data: () => data == null ? undefined : data
  });
  const makeRef = (collectionName, documentId) => {
    const path = collectionName == null ? "rooms" : roomCollectionPath + "/" + normalizeCollectionName(collectionName);
    const id = collectionName == null ? normalizeRoomCode(documentId) : normalizeDocumentId(documentId);
    return {
      __roomRecord: true, path, id,
      async get() { return makeSnapshot(id, await store.getRecord(path, id)); },
      async set(data, options = {}) {
        const next = options.merge ? Object.assign({}, await store.getRecord(path, id) || {}, data) : data;
        return store.putRecord(path, id, next);
      },
      async update(data) {
        const current = await store.getRecord(path, id);
        if (!current) throw new Error("Document does not exist");
        return store.putRecord(path, id, Object.assign({}, current, data));
      },
      async delete() { return store.deleteRecord(path, id); }
    };
  };
  const makeCollection = name => {
    const collectionName = normalizeCollectionName(name);
    const path = roomCollectionPath + "/" + collectionName;
    const query = { orderField: null, orderDirection: "asc", max: 500, filters: [] };
    const buildQuery = (next) => ({
      doc(id) { return makeRef(collectionName, id); },
      orderBy(field, direction = "asc") {
        if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(String(field)) || !["asc", "desc"].includes(direction)) throw new Error("Invalid room query ordering");
        return buildQuery(Object.assign({}, next, { orderField: String(field), orderDirection: direction }));
      },
      limit(count) {
        const max = Math.max(1, Math.min(1000, Math.trunc(Number(count) || 1)));
        return buildQuery(Object.assign({}, next, { max }));
      },
      where(field, operator, value) {
        if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(String(field)) || !["==", "in", "<", "<=", ">", ">="].includes(operator)) throw new Error("Unsupported room query filter");
        return buildQuery(Object.assign({}, next, { filters: next.filters.concat([{ field: String(field), operator, value }]) }));
      },
      async get() {
        let records = await store.listRecords(path, 1000);
        records = records.filter(record => next.filters.every(filter => {
          const actual = record.data && record.data[filter.field];
          switch (filter.operator) {
            case "==": return actual === filter.value;
            case "in": return Array.isArray(filter.value) && filter.value.includes(actual);
            case "<": return actual < filter.value;
            case "<=": return actual <= filter.value;
            case ">": return actual > filter.value;
            case ">=": return actual >= filter.value;
            default: return false;
          }
        }));
        if (next.orderField) records.sort((a, b) => {
          const av = a.data && a.data[next.orderField], bv = b.data && b.data[next.orderField];
          const compared = av < bv ? -1 : av > bv ? 1 : 0;
          return next.orderDirection === "desc" ? -compared : compared;
        });
        records = records.slice(0, next.max);
        const docs = records.map(record => Object.assign(makeSnapshot(record.id, record.data), { ref: makeRef(collectionName, record.id) }));
        return { docs, size: docs.length, empty: docs.length === 0, forEach(callback) { docs.forEach(callback); } };
      }
    });
    return buildQuery(query);
  };
  const db = {
    collection(name) {
      if (String(name) !== "rooms") throw new Error("Room adapter only supports rooms");
      return {
        doc(code) {
          const normalized = normalizeRoomCode(code);
          if (normalized !== roomCode) throw new Error("Room adapter scope mismatch");
          return {
            ...makeRef(null, normalized),
            collection: makeCollection
          };
        }
      };
    },
    doc(path) {
      const match = String(path || "").match(/^rooms\/([^/]+)(?:\/([^/]+)\/([^/]+))?$/);
      if (!match || normalizeRoomCode(match[1]) !== roomCode) throw new Error("Room adapter scope mismatch");
      return match[2] ? makeRef(match[2], match[3]) : makeRef(null, match[1]);
    },
    async runTransaction(callback, options) {
      return store.runTransaction(async tx => {
        const txRef = ref => {
          if (!ref || ref.__roomRecord !== true) throw new Error("Transaction reference is outside room scope");
          return ref;
        };
        return callback({
          async get(ref) {
            const target = txRef(ref);
            return makeSnapshot(target.id, await tx.getRecord(target.path, target.id));
          },
          async set(ref, data, opts = {}) {
            const target = txRef(ref);
            const next = opts.merge ? Object.assign({}, await tx.getRecord(target.path, target.id) || {}, data) : data;
            return tx.putRecord(target.path, target.id, next);
          },
          async create(ref, data) {
            const target = txRef(ref);
            const existing = await tx.getRecord(target.path, target.id);
            if (existing !== null && existing !== undefined) {
              throw Object.assign(new Error("Document already exists"), { code: "ALREADY_EXISTS" });
            }
            return tx.putRecord(target.path, target.id, data);
          },
          async update(ref, data) {
            const target = txRef(ref), current = await tx.getRecord(target.path, target.id);
            if (!current) throw new Error("Document does not exist");
            return tx.putRecord(target.path, target.id, Object.assign({}, current, data));
          },
          async delete(ref) {
            const target = txRef(ref);
            return tx.deleteRecord(target.path, target.id);
          }
        });
      }, options);
    }
  };
  const roomRef = db.collection("rooms").doc(roomCode);
  return Object.freeze({ db, roomRef, roomCode });
}

module.exports = {
  ROOM_CODE_RE,
  normalizeRoomCode,
  normalizeCollectionName,
  normalizeDocumentId,
  createRoomStore,
  createFirestoreRoomAdapter
};
