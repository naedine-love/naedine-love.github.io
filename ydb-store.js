"use strict";

let driver = null;
let sql = null;
let initPromise = null;

function isConfigured() {
  return Boolean(
    process.env.YDB_CONNECTION_STRING &&
    process.env.YDB_SERVICE_ACCOUNT_KEY_JSON
  );
}

async function getSql() {
  if (sql) return sql;
  if (!isConfigured()) {
    throw new Error("YDB connection settings are not configured");
  }
  if (initPromise) return initPromise;

  initPromise = (async () => {
    const connectionString = process.env.YDB_CONNECTION_STRING;
    if (!connectionString.startsWith("grpcs://")) {
      throw new Error("YDB_CONNECTION_STRING must use grpcs://");
    }

    const keyData = JSON.parse(process.env.YDB_SERVICE_ACCOUNT_KEY_JSON);
    if (!keyData || !keyData.service_account_id || !keyData.id || !keyData.private_key) {
      throw new Error("YDB service account key is incomplete");
    }

    const [{ Driver }, { query }, { ServiceAccountCredentialsProvider }] =
      await Promise.all([
        import("@ydbjs/core"),
        import("@ydbjs/query"),
        import("@ydbjs/auth-yandex-cloud")
      ]);

    const credentialsProvider = new ServiceAccountCredentialsProvider({
      id: keyData.service_account_id,
      keyId: keyData.id,
      privateKey: keyData.private_key
    });
    const nextDriver = new Driver(connectionString, { credentialsProvider });
    await nextDriver.ready();

    driver = nextDriver;
    sql = query(driver);
    return sql;
  })();

  try {
    return await initPromise;
  } catch (error) {
    initPromise = null;
    throw error;
  }
}

async function ping() {
  const runQuery = await getSql();
  const resultSets = await runQuery`SELECT 1 AS connected`;
  if (!resultSets || !resultSets[0] || !resultSets[0][0]) {
    throw new Error("YDB health query returned no rows");
  }
  return true;
}

function close() {
  if (driver) {
    driver.close();
    driver = null;
    sql = null;
    initPromise = null;
  }
}

module.exports = { isConfigured, ping, close };
