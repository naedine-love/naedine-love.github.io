"use strict";

const crypto = require("node:crypto");

let driver = null;
let sql = null;
let initPromise = null;

function isConfigured() {
  return Boolean(
    process.env.YDB_CONNECTION_STRING &&
    process.env.YDB_SERVICE_ACCOUNT_KEY_JSON
  );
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
    if (current.stack) {
      item.stack = safeDiagnosticString(String(current.stack).split("\n").slice(0, 12).join("\n"));
    }
    chain.push(item);
    current = current.cause;
  }
  return { errors: chain };
}

async function getSql() {
  if (sql) return sql;
  if (!isConfigured()) {
    throw Object.assign(new Error("YDB connection settings are not configured"), { stage: "validate_config" });
  }
  if (initPromise) return initPromise;

  let stage = "validate_connection_string";
  initPromise = (async () => {
    const connectionString = process.env.YDB_CONNECTION_STRING;
    if (!connectionString.startsWith("grpcs://")) {
      throw new Error("YDB_CONNECTION_STRING must use grpcs://");
    }

    stage = "parse_service_account_key";
    const keyData = JSON.parse(process.env.YDB_SERVICE_ACCOUNT_KEY_JSON);
    if (!keyData || !keyData.service_account_id || !keyData.id || !keyData.private_key) {
      throw new Error("YDB service account key is incomplete");
    }

    stage = "load_ydb_sdk";
    const [{ Driver }, { query }, { ServiceAccountCredentialsProvider }] =
      await Promise.all([
        import("@ydbjs/core"),
        import("@ydbjs/query"),
        import("@ydbjs/auth-yandex-cloud")
      ]);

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

  try {
    return await initPromise;
  } catch (error) {
    if (error && typeof error === "object" && !error.stage) error.stage = stage;
    initPromise = null;
    throw error;
  }
}

async function ping() {
  let stage = "get_sql";
  try {
    const runQuery = await getSql();
    stage = "health_query";
    const resultSets = await runQuery`SELECT 1 AS connected`;
    if (!resultSets || !resultSets[0] || !resultSets[0][0]) {
      throw Object.assign(new Error("YDB health query returned no rows"), { stage });
    }
    return true;
  } catch (error) {
    if (error && typeof error === "object" && !error.stage) error.stage = stage;
    throw error;
  }
}

async function smokeTest() {
  const table = "naedine_backend_smoke_test_20261205";
  const testId = "smoke-" + crypto.randomBytes(12).toString("hex");
  const testValue = "YDB_WRITE_READ_TEST";
  const result = { tableCreated: false, writeOk: false, readOk: false, valueMatches: false, rowDeleted: false, tableDropped: false };
  let runQuery;
  try {
    runQuery = await getSql();
    await runQuery`CREATE TABLE naedine_backend_smoke_test_20261205 (id Utf8 NOT NULL, value Utf8, PRIMARY KEY (id))`;
    result.tableCreated = true;
    await runQuery`UPSERT INTO naedine_backend_smoke_test_20261205 (id, value) VALUES (${testId}, ${testValue})`;
    result.writeOk = true;
    const resultSets = await runQuery`SELECT id, value FROM naedine_backend_smoke_test_20261205 WHERE id = ${testId}`;
    const row = resultSets && resultSets[0] && resultSets[0][0];
    if (!row) throw Object.assign(new Error("YDB smoke test SELECT returned no row"), { stage: "smoke_read" });
    result.readOk = true;
    const actualValue = Array.isArray(row) ? row[1] : row.value;
    result.valueMatches = actualValue === testValue;
    if (!result.valueMatches) throw Object.assign(new Error("YDB smoke test value did not match"), { stage: "smoke_compare" });
  } catch (error) {
    result.error = describeError(error);
  } finally {
    if (result.tableCreated && runQuery) {
      try {
        await runQuery`DELETE FROM naedine_backend_smoke_test_20261205 WHERE id = ${testId}`;
        result.rowDeleted = true;
      } catch (error) { result.cleanupError = describeError(error); }
      try {
        await runQuery`DROP TABLE naedine_backend_smoke_test_20261205`;
        result.tableDropped = true;
      } catch (error) { result.cleanupError = describeError(error); }
    }
  }
  result.ok = result.tableCreated && result.writeOk && result.readOk && result.valueMatches && result.rowDeleted && result.tableDropped;
  return result;
}

function close() {
  if (driver) {
    driver.close();
    driver = null;
    sql = null;
    initPromise = null;
  }
}

module.exports = { isConfigured, ping, smokeTest, close, describeError };
