"use strict";

let driver = null;
let Uint64 = null;
let sql = null;
let initPromise = null;
let schemaPromise = null;

const RECORDS_TABLE = "naedine_records";
const MIGRATIONS_TABLE = "naedine_migrations";

function isConfigured() {
  return Boolean(process.env.YDB_CONNECTION_STRING && process.env.YDB_SERVICE_ACCOUNT_KEY_JSON);
}

function safeDiagnosticString(value) {
  return String(value == null ? "" : value)
    .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/gi, "[REDACTED PRIVATE KEY]")
    .replace(/(private_key\s*[:=]\s*["']?)[^"',\s}]+/gi, "$1[REDACTED]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi, "Bearer [REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, "[REDACTED JWT]")
    .replace(/((?:token|secret|password|authorization)\s*[:=]\s*["']?)[^"'\s,}]+/gi, "$1[REDACTED]")
    .slice(0, 4000);
}

function describeError(error) {
  const chain = [];
  const seen = new Set();
  let current = error;
  while (current && chain.length < 4 && !seen.has(current)) {
    seen.add(current);
    const item = {
      name: safeDiagnosticString(current.name || "Error"),
      message: safeDiagnosticString(current.message || ""),
      code: safeDiagnosticString(current.code || ""),
      stage: safeDiagnosticString(current.stage || ""),
      syscall: safeDiagnosticString(current.syscall || ""),
      hostname: safeDiagnosticString(current.hostname || "")
    };
    if (current.stack) item.stack = safeDiagnosticString(String(current.stack).split("\n").slice(0, 12).join("\n"));
    chain.push(item);
    current = current.cause;
  }
  return { errors: chain };
}

async function getSql() {
  if (sql) return sql;
  if (!isConfigured()) throw Object.assign(new Error("YDB connection settings are not configured"), { stage: "validate_config" });
  if (initPromise) return initPromise;
  let stage = "validate_connection_string";
  initPromise = (async () => {
    const connectionString = process.env.YDB_CONNECTION_STRING;
    if (!connectionString.startsWith("grpcs://")) throw new Error("YDB_CONNECTION_STRING must use grpcs://");
    stage = "parse_service_account_key";
    const keyData = JSON.parse(process.env.YDB_SERVICE_ACCOUNT_KEY_JSON);
    if (!keyData || !keyData.service_account_id || !keyData.id || !keyData.private_key) throw new Error("YDB service account key is incomplete");
    stage = "load_ydb_sdk";
    const [{ Driver }, { query }, { ServiceAccountCredentialsProvider }, primitive] = await Promise.all([
      import("@ydbjs/core"), import("@ydbjs/query"), import("@ydbjs/auth-yandex-cloud"), import("@ydbjs/value/primitive")
    ]);
    Uint64 = primitive.Uint64;
    stage = "create_credentials_provider";
    const credentialsProvider = new ServiceAccountCredentialsProvider(keyData);
    stage = "create_driver";
    const nextDriver = new Driver(connectionString, { credentialsProvider });
    stage = "driver_ready";
    await nextDriver.ready();
    stage = "create_query_client";
    driver = nextDriver;
    sql = query(driver);
    return sql;
  })();
  try { return await initPromise; }
  catch (error) {
    if (error && typeof error === "object" && !error.stage) error.stage = stage;
    initPromise = null;
    throw error;
  }
}

/*
 * Firestore-compatible document storage foundation. Each Firestore document
 * maps to (collection_path, document_id); payload preserves the original JSON.
 */
async function ensureSchema() {
  if (schemaPromise) return schemaPromise;
  schemaPromise = (async () => {
    const runQuery = await getSql();
    await runQuery`CREATE TABLE IF NOT EXISTS naedine_records (
      collection_path Utf8 NOT NULL,
      document_id Utf8 NOT NULL,
      payload Utf8 NOT NULL,
      updated_at Uint64 NOT NULL,
      PRIMARY KEY (collection_path, document_id)
    )`;
    await runQuery`CREATE TABLE IF NOT EXISTS naedine_migrations (
      migration_id Utf8 NOT NULL,
      status Utf8 NOT NULL,
      cursor Utf8,
      processed_count Uint64 NOT NULL,
      updated_at Uint64 NOT NULL,
      PRIMARY KEY (migration_id)
    )`;
    return true;
  })();
  try { return await schemaPromise; }
  catch (error) { schemaPromise = null; throw error; }
}

function validateKey(collectionPath, documentId) {
  const path = String(collectionPath || "").replace(/^\/+|\/+$/g, "");
  const id = String(documentId || "");
  if (!path || path.length > 512 || !id || id.length > 512 || path.includes("..") || id.includes("/")) {
    throw Object.assign(new Error("Invalid YDB document key"), { stage: "validate_document_key" });
  }
  return { collectionPath: path, documentId: id };
}

async function getRecord(collectionPath, documentId) {
  const key = validateKey(collectionPath, documentId);
  await ensureSchema();
  const runQuery = await getSql();
  const sets = await runQuery`SELECT payload FROM naedine_records
    WHERE collection_path = ${key.collectionPath} AND document_id = ${key.documentId}`;
  const row = sets && sets[0] && sets[0][0];
  return row ? JSON.parse(String(row.payload)) : null;
}

async function putRecord(collectionPath, documentId, value) {
  const key = validateKey(collectionPath, documentId);
  const payload = JSON.stringify(value);
  if (typeof payload !== "string" || payload.length > 4 * 1024 * 1024) {
    throw Object.assign(new Error("YDB document payload is invalid or too large"), { stage: "validate_payload" });
  }
  await ensureSchema();
  const runQuery = await getSql();
  await runQuery`UPSERT INTO naedine_records
    (collection_path, document_id, payload, updated_at)
    VALUES (${key.collectionPath}, ${key.documentId}, ${payload}, ${new Uint64(BigInt(Date.now()))})`;
  return true;
}

async function deleteRecord(collectionPath, documentId) {
  const key = validateKey(collectionPath, documentId);
  await ensureSchema();
  const runQuery = await getSql();
  await runQuery`DELETE FROM naedine_records
    WHERE collection_path = ${key.collectionPath} AND document_id = ${key.documentId}`;
  return true;
}

async function listRecords(collectionPath, limit = 500) {
  const path = String(collectionPath || "").replace(/^\/+|\/+$/g, "");
  if (!path || path.length > 512) throw Object.assign(new Error("Invalid YDB collection path"), { stage: "validate_collection_path" });
  const safeLimit = Math.max(1, Math.min(1000, Math.trunc(Number(limit) || 500)));
  await ensureSchema();
  const runQuery = await getSql();
  const sets = await runQuery`SELECT document_id, payload FROM naedine_records
    WHERE collection_path = ${path}
    ORDER BY document_id
    LIMIT ${new Uint64(BigInt(safeLimit))}`;
  return (sets && sets[0] || []).map(row => ({ id: String(row.document_id), data: JSON.parse(String(row.payload)) }));
}

async function countRecords() {
  await ensureSchema();
  const runQuery = await getSql();
  const sets = await runQuery`SELECT COUNT(*) AS total FROM naedine_records`;
  const row = sets && sets[0] && sets[0][0];
  return row ? Number(row.total) : 0;
}

async function listAllRecordKeys() {
  await ensureSchema();
  const runQuery = await getSql();
  const sets = await runQuery`SELECT collection_path, document_id FROM naedine_records ORDER BY collection_path, document_id`;
  return (sets && sets[0] || []).map(row => ({
    collectionPath: String(row.collection_path),
    documentId: String(row.document_id)
  }));
}

async function saveMigrationState(migrationId, status, cursor, processedCount) {
  const id = String(migrationId || "");
  if (!/^[a-zA-Z0-9._-]{1,120}$/.test(id)) throw new Error("Invalid migration ID");
  const state = String(status || "");
  if (!["pending", "running", "completed", "failed"].includes(state)) throw new Error("Invalid migration status");
  await ensureSchema();
  const runQuery = await getSql();
  const count = new Uint64(BigInt(Math.max(0, Math.trunc(Number(processedCount) || 0))));
  const updatedAt = new Uint64(BigInt(Date.now()));
  if (cursor == null) {
    await runQuery`UPSERT INTO naedine_migrations
      (migration_id, status, cursor, processed_count, updated_at)
      VALUES (${id}, ${state}, CAST(NULL AS Utf8), ${count}, ${updatedAt})`;
  } else {
    const cursorValue = String(cursor);
    await runQuery`UPSERT INTO naedine_migrations
      (migration_id, status, cursor, processed_count, updated_at)
      VALUES (${id}, ${state}, ${cursorValue}, ${count}, ${updatedAt})`;
  }
  return true;
}

async function getMigrationState(migrationId) {
  const id = String(migrationId || "");
  await ensureSchema();
  const runQuery = await getSql();
  const sets = await runQuery`SELECT status, cursor, processed_count, updated_at
    FROM naedine_migrations WHERE migration_id = ${id}`;
  const row = sets && sets[0] && sets[0][0];
  if (!row) return null;
  return { status: String(row.status), cursor: row.cursor == null ? null : String(row.cursor),
    processedCount: Number(row.processed_count), updatedAt: Number(row.updated_at) };
}

async function runTransaction(callback, options = {}) {
  if (typeof callback !== "function") throw new TypeError("A transaction callback is required");
  await ensureSchema();
  const runQuery = await getSql();
  return runQuery.begin(options, async tx => {
    const operations = Object.freeze({
      async getRecord(collectionPath, documentId) {
        const key = validateKey(collectionPath, documentId);
        const sets = await tx`SELECT payload FROM naedine_records
          WHERE collection_path = ${key.collectionPath} AND document_id = ${key.documentId}`;
        const row = sets && sets[0] && sets[0][0];
        return row ? JSON.parse(String(row.payload)) : null;
      },
      async putRecord(collectionPath, documentId, value) {
        const key = validateKey(collectionPath, documentId);
        const payload = JSON.stringify(value);
        if (typeof payload !== "string" || payload.length > 4 * 1024 * 1024) {
          throw Object.assign(new Error("YDB document payload is invalid or too large"), { stage: "validate_payload" });
        }
        await tx`UPSERT INTO naedine_records
          (collection_path, document_id, payload, updated_at)
          VALUES (${key.collectionPath}, ${key.documentId}, ${payload}, ${new Uint64(BigInt(Date.now()))})`;
        return true;
      },
      async deleteRecord(collectionPath, documentId) {
        const key = validateKey(collectionPath, documentId);
        await tx`DELETE FROM naedine_records
          WHERE collection_path = ${key.collectionPath} AND document_id = ${key.documentId}`;
        return true;
      },
      async listRecords(collectionPath, limit = 500) {
  const path = String(collectionPath || "").replace(/^\/+|\/+$/g, "");
        if (!path || path.length > 512) throw Object.assign(new Error("Invalid YDB collection path"), { stage: "validate_collection_path" });
        const safeLimit = Math.max(1, Math.min(1000, Math.trunc(Number(limit) || 500)));
        const sets = await tx`SELECT document_id, payload FROM naedine_records
          WHERE collection_path = ${path}
          ORDER BY document_id
          LIMIT ${new Uint64(BigInt(safeLimit))}`;
        return (sets && sets[0] || []).map(row => ({ id: String(row.document_id), data: JSON.parse(String(row.payload)) }));
      }
    });
    return callback(operations);
  });
}

async function transactionPing() {
  const probeId = require("node:crypto").randomUUID();
  const probePath = "health/transaction-probes";
  const expected = { probeId, value: "ydb-transaction-ok" };
  return runTransaction(async tx => {
    await tx.putRecord(probePath, probeId, expected);
    const actual = await tx.getRecord(probePath, probeId);
    if (!actual || actual.probeId !== probeId || actual.value !== expected.value) {
      throw Object.assign(new Error("YDB transaction read-after-write verification failed"), { stage: "transaction_readback" });
    }
    await tx.deleteRecord(probePath, probeId);
    const deleted = await tx.getRecord(probePath, probeId);
    if (deleted !== null) {
      throw Object.assign(new Error("YDB transaction delete verification failed"), { stage: "transaction_delete" });
    }
    return true;
  });
}


async function transactionRollbackPing() {
  const probeId = require("node:crypto").randomUUID();
  const probePath = "health/transaction-rollback-probes";
  const rollbackMarker = "YDB_ROLLBACK_PROBE:" + probeId;
  let rolledBack = false;
  try {
    await runTransaction(async tx => {
      await tx.putRecord(probePath, probeId, { probeId, value: "must-rollback" });
      throw Object.assign(new Error(rollbackMarker), { code: "YDB_ROLLBACK_PROBE" });
    });
  } catch (error) {
    // The SDK may wrap callback failures; inspect the cause chain rather than
    // relying on Error object identity.
    const seen = new Set();
    let current = error;
    while (current && !seen.has(current)) {
      seen.add(current);
      if (current.code === "YDB_ROLLBACK_PROBE" || String(current.message || "").includes(rollbackMarker)) {
        rolledBack = true;
        break;
      }
      current = current.cause;
    }
    if (!rolledBack) throw error;
  }
  if (!rolledBack) {
    throw Object.assign(new Error("YDB transaction did not reject the rollback probe"), { stage: "transaction_rollback" });
  }
  const persisted = await getRecord(probePath, probeId);
  if (persisted !== null) {
    await deleteRecord(probePath, probeId).catch(() => {});
    throw Object.assign(new Error("YDB transaction rollback left a persisted record"), { stage: "transaction_rollback_readback" });
  }
  return true;
}

async function ping() {
  let stage = "get_sql";
  try {
    const runQuery = await getSql();
    stage = "schema_check";
    await ensureSchema();
    stage = "health_query";
    const resultSets = await runQuery`SELECT 1 AS connected`;
    if (!resultSets || !resultSets[0] || !resultSets[0][0]) throw Object.assign(new Error("YDB health query returned no rows"), { stage });
    return true;
  } catch (error) {
    if (error && typeof error === "object" && !error.stage) error.stage = stage;
    throw error;
  }
}

function close() {
  if (driver) {
    driver.close();
    driver = null;
    sql = null;
    initPromise = null;
    schemaPromise = null;
  }
}

module.exports = {
  isConfigured, ping, close, describeError, ensureSchema,
  getRecord, putRecord, deleteRecord, listRecords,
  saveMigrationState, getMigrationState, countRecords, listAllRecordKeys,
  validateKey, runTransaction, transactionPing, transactionRollbackPing
};
