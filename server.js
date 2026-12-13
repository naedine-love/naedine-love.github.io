const express = require("express");
const crypto = require("node:crypto");
const { initializeApp, cert } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

const questions = (() => {
  try { return JSON.parse(process.env.PROTECTED_QUESTIONS_JSON || "null"); }
  catch { return null; }
})();

const paidQuestions = (() => {
  try { return JSON.parse(process.env.PAID_QUESTIONS_JSON || "null"); }
  catch { return null; }
})();

const app = express();
app.set("trust proxy", 1);
app.use((req, res, next) => {
  const origin = req.get("origin");
  if (!origin || origin === "https://naedine-love.github.io") {
    res.setHeader("Access-Control-Allow-Origin", origin || "https://naedine-love.github.io");
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});
app.use(express.urlencoded({ extended: false, limit: "32kb" }));
app.use(express.json({ limit: "32kb" }));

// Free subscription-only launch: payment APIs stay disabled unless explicitly enabled later.
if (process.env.PAYMENTS_ENABLED !== "true") {
  app.use("/api/purchase", (_req, res) => sendError(res, 410, "payments_disabled", "Покупки временно отключены. Доступ открывается по подписке на Telegram-канал."));
}

let firebaseReady = false;
let firebaseProjectId = process.env.FIREBASE_PROJECT_ID || "";
try {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (raw) {
    const serviceAccount = JSON.parse(raw);
    firebaseProjectId = process.env.FIREBASE_PROJECT_ID || serviceAccount.project_id || "";
    initializeApp({
      credential: cert(serviceAccount),
      projectId: process.env.FIREBASE_PROJECT_ID || serviceAccount.project_id
    });
    firebaseReady = true;
  }
} catch (error) {
  console.error("Firebase Admin initialization failed:", error.message);
}

// Safe Firebase project diagnostics: never expose credentials or private keys.
app.get("/health/firebase", (_req, res) => {
  let credentialProjectId = "";
  try {
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
    if (raw) credentialProjectId = String(JSON.parse(raw).project_id || "");
  } catch (_error) {}
  return res.json({
    ok: true,
    firebaseReady,
    configuredProjectId: String(process.env.FIREBASE_PROJECT_ID || ""),
    credentialProjectId,
    projectIdsMatch: !!credentialProjectId && credentialProjectId === String(process.env.FIREBASE_PROJECT_ID || credentialProjectId)
  });
});

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || "";
const CHANNEL_ID = process.env.TELEGRAM_CHANNEL_ID || "@zhenazekaa";
const TELEGRAM_BRIDGE_SECRET = process.env.TELEGRAM_BRIDGE_SECRET || "";
const WEBHOOK_KEY = crypto.createHash("sha256").update("naedine-webhook:" + BOT_TOKEN).digest("hex");
const WEBHOOK_URL = "https://naedine-telegram-access.onrender.com/telegram/webhook/" + WEBHOOK_KEY;
const SESSION_TTL_MS = 10 * 60 * 1000;
const ADMIN_IDS = new Set(String(process.env.ADMIN_TELEGRAM_IDS || "").split(",").map(x => x.trim()).filter(x => /^\d+$/.test(x)));
const ADMIN_CHALLENGE_TTL_MS = 2 * 60 * 1000;
const ADMIN_SESSION_TTL_MS = 8 * 60 * 60 * 1000;
function sha256(value) { return crypto.createHash("sha256").update(String(value)).digest("hex"); }
function adminAuthorized(req, res, next) {
  const match = String(req.get("authorization") || "").match(/^Bearer (.+)$/i);
  if (!match) return sendError(res, 401, "admin_auth_required", "Сначала войдите через Telegram.");
  const ref = getFirestore().collection("adminSessions").doc(sha256(match[1]));
  ref.get().then(snap => {
    if (!snap.exists || Number(snap.data().expiresAt) < Date.now()) return sendError(res, 401, "admin_session_expired", "Сессия завершилась. Войдите ещё раз.");
    req.adminSessionRef = ref;
    next();
  }).catch(() => sendError(res, 503, "admin_auth_unavailable", "Не удалось проверить доступ администратора."));
}

function sendError(res, status, code, message) {
  return res.status(status).json({ ok: false, code, message });
}
function requireConfig(res) {
  if (!firebaseReady || !BOT_TOKEN || !questions) {
    sendError(res, 503, "server_not_configured", "Сервер проверки ещё не настроен.");
    return false;
  }
  return true;
}
async function firebaseUser(req, res) {
  const match = String(req.get("authorization") || "").match(/^Bearer (.+)$/i);
  if (!match) {
    sendError(res, 401, "auth_required", "Не удалось определить сессию игры.");
    return null;
  }
  try { return await getAuth().verifyIdToken(match[1]); }
  catch (error) {
    console.error("Firebase ID token verification failed:", { code: error && error.code || "unknown", message: error && error.message || "unknown", adminProjectId: firebaseProjectId });
    sendError(res, 401, "invalid_firebase_token", "Сессия игры устарела. Обновите страницу.");
    return null;
  }
}
function membershipRef(telegramId) {
  return getFirestore().collection("telegramMemberships").doc(String(telegramId));
}
async function saveMembership(telegramId, subscribed, source) {
  await membershipRef(telegramId).set({
    telegramId: String(telegramId), subscribed: subscribed === true,
    source: String(source || "telegram_api"), updatedAt: Date.now()
  }, { merge: true });
}
function isSubscribedMember(member) {
  return member.status === "creator" || member.status === "administrator" ||
    member.status === "member" || (member.status === "restricted" && member.is_member === true);
}
async function getMembership(telegramId) {
  const response = await fetch("https://api.telegram.org/bot" + BOT_TOKEN + "/getChatMember", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: CHANNEL_ID, user_id: Number(telegramId) })
  });
  const result = await response.json();
  if (!response.ok || !result.ok) {
    const description = String(result.description || "");
    if (/not enough rights|chat not found|member list is inaccessible/i.test(description)) {
      const error = new Error("Боту нужны права администратора канала.");
      error.code = "bot_not_admin";
      throw error;
    }
    const error = new Error("Telegram временно не смог проверить подписку.");
    error.code = "telegram_api_error";
    throw error;
  }
  const subscribed = isSubscribedMember(result.result || {});
  await saveMembership(telegramId, subscribed, "telegram_api");
  return subscribed;
}

function bridgeAuthorized(req) {
  const supplied = Buffer.from(String(req.get("x-naedine-bridge-secret") || ""));
  const expected = Buffer.from(TELEGRAM_BRIDGE_SECRET);
  return !!expected.length && supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}
app.post("/internal/telegram/membership", async (req, res) => {
  if (!bridgeAuthorized(req)) return res.sendStatus(401);
  const telegramId = String(req.body && req.body.telegramId || "");
  if (!/^\d{1,20}$/.test(telegramId)) return sendError(res, 400, "invalid_telegram_id", "Некорректный Telegram ID.");
  try { return res.json({ ok: true, subscribed: await getMembership(telegramId) }); }
  catch (error) { return sendError(res, error.code === "bot_not_admin" ? 503 : 502, error.code || "telegram_api_error", error.message); }
});
app.post("/internal/telegram/health", async (req, res) => {
  if (!bridgeAuthorized(req)) return res.sendStatus(401);
  try {
    const response = await fetch("https://api.telegram.org/bot" + BOT_TOKEN + "/getWebhookInfo");
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.ok) return res.status(502).json({ ok: false, telegramApiReachable: true, error: result.description || "telegram_api_error" });
    return res.json({ ok: true, telegramApiReachable: true, webhookConfigured: !!(result.result && result.result.url) });
  } catch (_error) {
    return res.status(502).json({ ok: false, telegramApiReachable: false, error: "telegram_connection_failed" });
  }
});
function privateTelegramRef(uid) {
  return getFirestore().doc("users/" + uid + "/private/telegram");
}
function entitlementRef(uid) {
  return getFirestore().doc("users/" + uid + "/entitlements/telegram");
}
async function grantAccess(uid, telegramUser) {
  const now = FieldValue.serverTimestamp();
  await privateTelegramRef(uid).set({
    telegramId: String(telegramUser.id),
    username: String(telegramUser.username || ""),
    linkedAt: now
  }, { merge: true });
  await entitlementRef(uid).set({
    active: true, channel: CHANNEL_ID, checkedAt: now
  }, { merge: true });
}
async function grantDeviceAccess(deviceKeyHash, telegramUser, uid) {
  if (!deviceKeyHash) return;
  await getFirestore().collection("deviceEntitlements").doc(deviceKeyHash).set({
    telegramId: String(telegramUser.id),
    uid: String(uid),
    active: true,
    channel: CHANNEL_ID,
    checkedAt: FieldValue.serverTimestamp()
  }, { merge: true });
}
async function sendBotMessage(chatId, text, replyMarkup) {
  const payload = { chat_id: chatId, text };
  if (replyMarkup) payload.reply_markup = replyMarkup;
  return fetch("https://api.telegram.org/bot" + BOT_TOKEN + "/sendMessage", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload)
  });
}
const SUCCESS_IMAGE_BASE64 = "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";
async function sendBotPhoto(chatId, caption, replyMarkup) {
  const form = new FormData();
  form.append("chat_id", String(chatId));
  form.append("caption", caption);
  if (replyMarkup) form.append("reply_markup", JSON.stringify(replyMarkup));
  form.append("photo", new Blob([Buffer.from(SUCCESS_IMAGE_BASE64, "base64")], { type: "image/jpeg" }), "naedine-after-subscription.jpg");
  return fetch("https://api.telegram.org/bot" + BOT_TOKEN + "/sendPhoto", { method: "POST", body: form });
}
function subscriptionKeyboard(nonce) {
  return { inline_keyboard: [
    [{ text: "♡ Подписаться на канал", url: "https://t.me/zhenazekaa" }],
    [{ text: "✓ Я подписался", callback_data: "check_" + nonce }]
  ] };
}
function returnKeyboard(returnUrl) {
  const safeUrl = safeTelegramReturnUrl(returnUrl);
  return { inline_keyboard: [[{ text: "♡ Вернуться в свою комнату", url: safeUrl }]] };
}
function safeTelegramReturnUrl(value) {
  const fallback = "https://naedine-love.github.io/full-k7x2m9.html";
  try {
    const url = new URL(String(value || ""), fallback);
    if (url.origin !== "https://naedine-love.github.io" || url.pathname !== "/full-k7x2m9.html") return fallback;
    return url.toString();
  } catch (_error) { return fallback; }
}


/* Закрытая статистика: вход подтверждается Telegram ID из серверного allowlist. */
app.post("/api/admin/login/start", async (_req, res) => {
  if (!firebaseReady || !BOT_TOKEN || ADMIN_IDS.size === 0) return sendError(res, 503, "admin_not_configured", "Администраторский доступ ещё не настроен.");
  try {
    const challengeId = crypto.randomBytes(24).toString("base64url");
    const expiresAt = Date.now() + ADMIN_CHALLENGE_TTL_MS;
    await getFirestore().collection("adminLoginChallenges").doc(challengeId).set({
      status: "pending", createdAt: FieldValue.serverTimestamp(), expiresAt
    });
    return res.json({ ok: true, challengeId, expiresAt, botUrl: "https://t.me/NaedineAccessBot?start=admin_" + challengeId });
  } catch (error) {
    return sendError(res, 503, "admin_login_start_failed", "Не удалось начать вход. Попробуйте ещё раз.");
  }
});

app.get("/api/admin/login/status", async (req, res) => {
  if (!firebaseReady) return sendError(res, 503, "server_not_configured", "Сервер ещё не настроен.");
  const challengeId = String(req.query.challengeId || "");
  if (!/^[A-Za-z0-9_-]{24,40}$/.test(challengeId)) return sendError(res, 400, "invalid_challenge", "Ссылка входа недействительна.");
  const ref = getFirestore().collection("adminLoginChallenges").doc(challengeId);
  try {
    const snap = await ref.get();
    if (!snap.exists) return sendError(res, 404, "challenge_not_found", "Запрос входа не найден.");
    const data = snap.data();
    if (Number(data.expiresAt) < Date.now()) {
      await ref.delete().catch(() => {});
      return sendError(res, 410, "challenge_expired", "Время входа истекло. Начните заново.");
    }
    if (data.status !== "approved") return res.json({ ok: true, status: "pending" });
    const token = crypto.randomBytes(32).toString("base64url");
    const tokenHash = sha256(token);
    const sessionRef = getFirestore().collection("adminSessions").doc(tokenHash);
    const db = getFirestore();
    const outcome = await db.runTransaction(async tx => {
      const fresh = await tx.get(ref);
      if (!fresh.exists || fresh.data().status !== "approved" || fresh.data().consumed === true || Number(fresh.data().expiresAt) < Date.now()) return false;
      tx.set(sessionRef, {
        createdAt: FieldValue.serverTimestamp(),
        expiresAt: Date.now() + ADMIN_SESSION_TTL_MS,
        telegramId: String(fresh.data().telegramId || "")
      });
      tx.update(ref, { status: "consumed", consumed: true, consumedAt: FieldValue.serverTimestamp() });
      return true;
    });
    if (!outcome) return res.json({ ok: true, status: "pending" });
    return res.json({ ok: true, status: "approved", token, expiresAt: Date.now() + ADMIN_SESSION_TTL_MS });
  } catch (error) {
    return sendError(res, 503, "admin_login_status_failed", "Не удалось проверить подтверждение входа.");
  }
});

app.get("/api/admin/stats", adminAuthorized, async (req, res) => {
  const windowKey = ["today", "7d", "all"].includes(String(req.query.window || "7d")) ? String(req.query.window || "7d") : "7d";
  const now = Date.now();
  const todayStart = new Date(); todayStart.setUTCHours(0, 0, 0, 0);
  const cutoff = windowKey === "today" ? todayStart.getTime() : windowKey === "7d" ? now - 7 * 24 * 60 * 60 * 1000 : 0;
  try {
    const db = getFirestore();
    const roomSnap = await db.collection("rooms").get();
    const rooms = roomSnap.docs;
    const uniqueParticipants = new Set();
    const blockUsers = Array.from({ length: 7 }, () => new Set());
    const blockRooms = Array.from({ length: 7 }, () => new Set());
    const daily = new Map();
    let completedBlockEvents = 0;
    let completedToday = 0;
    let completed7d = 0;
    let fullyCompletedRooms = 0;
    let roomsCreatedInWindow = 0;
    const dayKey = ms => new Date(ms).toISOString().slice(0, 10);
    const todayKey = dayKey(todayStart.getTime());
    for (const roomDoc of rooms) {
      const room = roomDoc.data() || {};
      const members = Array.isArray(room.members) ? room.members : [];
      members.forEach(uid => uniqueParticipants.add(String(uid)));
      if (Number(room.created || 0) >= cutoff) roomsCreatedInWindow++;
      const doneSnap = await roomDoc.ref.collection("done").get();
      const perMember = new Map();
      for (const doneDoc of doneSnap.docs) {
        const d = doneDoc.data() || {};
        const block = Number(d.block);
        const uid = String(d.uid || "");
        const ts = Number(d.ts || 0);
        if (!uid || block < 1 || block > 7) continue;
        completedBlockEvents++;
        blockUsers[block - 1].add(roomDoc.id + ":" + uid);
        blockRooms[block - 1].add(roomDoc.id);
        const set = perMember.get(uid) || new Set(); set.add(block); perMember.set(uid, set);
        if (ts >= todayStart.getTime()) completedToday++;
        if (ts >= now - 7 * 24 * 60 * 60 * 1000) completed7d++;
        if (ts >= cutoff) {
          const key = dayKey(ts);
          daily.set(key, (daily.get(key) || 0) + 1);
        }
      }
      if (members.length === 2 && members.every(uid => (perMember.get(String(uid)) || new Set()).size === 7)) fullyCompletedRooms++;
    }
    const entSnap = await db.collectionGroup("entitlements").get();
    const activeTelegramUsers = new Set();
    let telegramChecksToday = 0, telegramChecks7d = 0;
    for (const doc of entSnap.docs) {
      const entitlement = doc.data() || {};
      if (entitlement.active !== true) continue;
      const uid = doc.ref.parent.parent && doc.ref.parent.parent.id;
      if (uid) activeTelegramUsers.add(uid);
      const checkedAt = entitlement.checkedAt;
      const ms = checkedAt && typeof checkedAt.toMillis === "function" ? checkedAt.toMillis() : 0;
      if (ms >= todayStart.getTime()) telegramChecksToday++;
      if (ms >= now - 7 * 24 * 60 * 60 * 1000) telegramChecks7d++;
    }
    const dailySeries = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date(now - i * 24 * 60 * 60 * 1000);
      const key = dayKey(d.getTime());
      dailySeries.push({ date: key, completions: daily.get(key) || 0 });
    }
    return res.json({
      ok: true,
      generatedAt: now,
      window: windowKey,
      totals: {
        participants: uniqueParticipants.size,
        roomsCreated: rooms.length,
        fullyCompletedRooms,
        completedBlockEvents,
        activeTelegramUsers: activeTelegramUsers.size
      },
      period: {
        roomsCreated: roomsCreatedInWindow,
        completedBlocks: windowKey === "today" ? completedToday : windowKey === "7d" ? completed7d : completedBlockEvents,
        telegramChecks: windowKey === "today" ? telegramChecksToday : windowKey === "7d" ? telegramChecks7d : activeTelegramUsers.size
      },
      blocks: blockUsers.map((users, i) => ({ block: i + 1, participants: users.size, rooms: blockRooms[i].size })),
      daily: dailySeries
    });
  } catch (error) {
    console.error("Admin stats error:", error.message);
    return sendError(res, 503, "admin_stats_failed", "Не удалось загрузить статистику.");
  }
});


app.get("/health", (_req, res) => {
  res.json({ ok: true, firebaseConfigured: firebaseReady, firebaseProjectId, telegramConfigured: !!BOT_TOKEN, questionsConfigured: !!questions });
});

/* Сайт создаёт короткоживущую сессию и получает deep-link бота. */
app.post("/api/telegram/start", async (req, res) => {
  try {
    if (!requireConfig(res)) return;
    const user = await firebaseUser(req, res);
    if (!user) return;
    const nonce = crypto.randomBytes(18).toString("base64url");
    const deviceKey = String(req.body && req.body.deviceKey || "");
    const deviceKeyHash = /^[a-f0-9]{64}$/i.test(deviceKey) ? sha256(deviceKey) : null;
    const expiresAt = Date.now() + SESSION_TTL_MS;
    await getFirestore().collection("telegramLoginSessions").doc(nonce).set({
      uid: user.uid, deviceKeyHash,
      roomCode: String(req.body && req.body.roomCode || "").trim().toUpperCase(),
      returnUrl: safeTelegramReturnUrl(req.body && req.body.returnUrl),
      status: "pending", createdAt: FieldValue.serverTimestamp(),
      expiresAt
    });
    return res.json({ ok: true, sessionId: nonce, botUrl: "https://t.me/NaedineAccessBot?start=" + nonce });
  } catch (error) {
    console.error("Telegram start session failed:", error.message);
    return sendError(res, 503, "telegram_start_failed", "Не удалось подготовить переход в Telegram. Попробуйте ещё раз.");
  }
});

/* Сайт опрашивает только свою сессию. В ответе вопросы отдаются лишь после проверки ботом. */
app.post("/api/telegram/status", async (req, res) => {
  if (!requireConfig(res)) return;
  const user = await firebaseUser(req, res);
  if (!user) return;
  const sessionId = String(req.body && req.body.sessionId || "");
  if (!/^[A-Za-z0-9_-]{20,40}$/.test(sessionId)) return sendError(res, 400, "invalid_session", "Ссылка проверки недействительна.");
  const ref = getFirestore().collection("telegramLoginSessions").doc(sessionId);
  const snap = await ref.get();
  const data = snap.exists ? snap.data() : null;
  const deviceKey = String(req.body && req.body.deviceKey || "");
  const deviceKeyHash = /^[a-f0-9]{64}$/i.test(deviceKey) ? sha256(deviceKey) : null;
  const sessionMatches = data && (data.deviceKeyHash
    ? data.deviceKeyHash === deviceKeyHash
    : data.uid === user.uid);
  if (!sessionMatches) return sendError(res, 404, "session_not_found", "Сессия проверки не найдена. Нажмите кнопку ещё раз.");
  if (Number(data.expiresAt) < Date.now()) {
    await ref.delete().catch(() => {});
    return sendError(res, 410, "session_expired", "Время проверки истекло. Попробуйте ещё раз.");
  }
  if (data.status !== "verified") return res.json({ ok: true, status: "pending" });
  const linked = await privateTelegramRef(user.uid).get();
  if (!linked.exists || !linked.data().telegramId) return sendError(res, 403, "telegram_not_linked", "Не удалось связать Telegram с игрой.");
  const subscribed = await getMembership(linked.data().telegramId);
  if (!subscribed) {
    await entitlementRef(user.uid).delete().catch(() => {});
    await ref.delete().catch(() => {});
    return sendError(res, 403, "not_subscribed", "Подписка на канал «Наедине» не найдена.");
  }
  await entitlementRef(user.uid).set({ active: true, channel: CHANNEL_ID, checkedAt: FieldValue.serverTimestamp() }, { merge: true });
  await ref.delete().catch(() => {});
  return res.json({ ok: true, status: "verified", blocks: questions });
});

/* Telegram webhook: показывает подписку на канал и проверяет её по кнопке. */
app.post("/telegram/webhook/" + WEBHOOK_KEY, async (req, res) => {
  if (!firebaseReady || !BOT_TOKEN) return res.sendStatus(503);
  const headerSecret = req.get("x-telegram-bot-api-secret-token") || "";
  if (headerSecret !== WEBHOOK_KEY) return res.sendStatus(401);
  res.sendStatus(200);
  try {
    const update = req.body || {};
    if (update.chat_member) {
      const change = update.chat_member;
      const chat = change.chat || {};
      const targetChannel = String(chat.id || "") === String(CHANNEL_ID) ||
        String(chat.username || "").toLowerCase() === String(CHANNEL_ID).replace(/^@/, "").toLowerCase();
      if (targetChannel && change.new_chat_member && change.new_chat_member.user) {
        const telegramId = String(change.new_chat_member.user.id || "");
        if (/^\d{1,20}$/.test(telegramId)) {
          const subscribed = isSubscribedMember(change.new_chat_member);
          await saveMembership(telegramId, subscribed, "chat_member_update");
        }
      }
      return;
    }
    if (update.callback_query) {
      const query = update.callback_query;
      const callbackData = String(query.data || "");
      const match = callbackData.match(/^check_([A-Za-z0-9_-]{20,40})$/);
      const chatId = query.message && query.message.chat && query.message.chat.id;
      const telegramUser = query.from;
      // Best-effort spinner acknowledgement must not block subscription verification.
      fetch("https://api.telegram.org/bot" + BOT_TOKEN + "/answerCallbackQuery", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ callback_query_id: query.id, text: "Проверяю подписку…" }),
        signal: AbortSignal.timeout(2500)
      }).catch(error => console.warn("Telegram callback acknowledgement failed:", error.message));
      if (!match || !chatId || !telegramUser) return;
      const nonce = match[1];
      const ref = getFirestore().collection("telegramLoginSessions").doc(nonce);
      const snap = await ref.get();
      if (!snap.exists || snap.data().status !== "pending" || Number(snap.data().expiresAt) < Date.now()) {
        await sendBotMessage(chatId, "Ссылка проверки устарела. Вернитесь на сайт и нажмите «Подписаться на Telegram» ещё раз.");
        return;
      }
      const subscribed = await getMembership(telegramUser.id);
      if (!subscribed) {
        await sendBotMessage(chatId, "Пока не вижу вашу подписку на канал «Наедине» 💚 Подпишитесь на канал, а затем нажмите «Я подписался».", subscriptionKeyboard(nonce));
        return;
      }
      await grantAccess(snap.data().uid, telegramUser);
      await grantDeviceAccess(snap.data().deviceKeyHash, telegramUser, snap.data().uid);
      await ref.set({ status: "verified", telegramId: String(telegramUser.id), verifiedAt: FieldValue.serverTimestamp() }, { merge: true });
      await sendBotMessage(chatId, "💗 Вы уже подписаны! Все оставшиеся темы «Наедине» для вас открыты. Продолжайте отвечать, делиться сокровенным и узнавать друг друга ещё ближе. ♡", returnKeyboard(snap.data().returnUrl));
      return;
    }

    const message = update.message;
    const messageText = String(message && message.text || "");
    const chatId = message && message.chat && message.chat.id;
    const from = message && message.from;
    if (chatId && from && message && message.chat && message.chat.type === "private") {
      const adminStart = messageText.match(/^\/start\s+admin_([A-Za-z0-9_-]{24,40})$/);
      if (adminStart) {
        if (!ADMIN_IDS.has(String(from.id))) {
          await sendBotMessage(chatId, "У этого аккаунта нет доступа к панели статистики.");
          return;
        }
        const challengeRef = getFirestore().collection("adminLoginChallenges").doc(adminStart[1]);
        const challengeSnap = await challengeRef.get();
        if (!challengeSnap.exists || challengeSnap.data().status !== "pending" || Number(challengeSnap.data().expiresAt) < Date.now()) {
          await sendBotMessage(chatId, "Запрос входа устарел. Вернитесь на страницу статистики и начните вход заново.");
          return;
        }
        await challengeRef.set({ status: "approved", telegramId: String(from.id), approvedAt: FieldValue.serverTimestamp() }, { merge: true });
        await sendBotMessage(chatId, "Доступ администратора подтверждён 💚 Вернитесь на страницу статистики.");
        return;
      }
    }
    if (chatId && from && message && message.chat && message.chat.type === "private" && /^\/myid(?:@NaedineAccessBot)?$/.test(messageText.trim())) {
      await sendBotMessage(chatId, "Ваш числовой Telegram ID: " + String(from.id) + "\\n\\nОтправьте этот номер в чат с ChatGPT, чтобы настроить закрытый доступ администратора. Не публикуйте его в открытых каналах.");
      return;
    }
    const startMatch = messageText.match(/^\/start(?:\s+([A-Za-z0-9_-]{20,40}))?/);
    if (!chatId || !from || !startMatch) return;
    const nonce = startMatch[1];
    if (!nonce) {
      await sendBotMessage(chatId, "Привет! ❤️ Чтобы открыть все оставшиеся темы, вернитесь на сайт «Наедине» и нажмите «Подписаться на Telegram».");
      return;
    }
    const ref = getFirestore().collection("telegramLoginSessions").doc(nonce);
    const snap = await ref.get();
    if (!snap.exists || snap.data().status !== "pending" || Number(snap.data().expiresAt) < Date.now()) {
      await sendBotMessage(chatId, "Ссылка проверки устарела. Вернитесь на сайт и нажмите «Подписаться на Telegram» ещё раз.");
      return;
    }
    const subscribed = await getMembership(from.id);
    if (!subscribed) {
      await sendBotMessage(chatId, "Привет! ❤️ Чтобы открыть оставшиеся 5 тем, подпишитесь на наш Telegram-канал, а затем нажмите «Я подписался».", subscriptionKeyboard(nonce));
      return;
    }
    await grantAccess(snap.data().uid, from);
    await ref.set({ status: "verified", telegramId: String(from.id), verifiedAt: FieldValue.serverTimestamp() }, { merge: true });
    await sendBotMessage(chatId, "💗 Вы уже подписаны! Все оставшиеся темы «Наедине» для вас открыты. Продолжайте отвечать, делиться сокровенным и узнавать друг друга ещё ближе. ♡", returnKeyboard(snap.data().returnUrl));
  } catch (error) {
    console.error("Telegram webhook error:", error.message);
  }
});

/* Совместимость с уже выданным доступом: при каждом восстановлении подписка проверяется заново. */
app.post("/api/telegram/access", async (req, res) => {
  if (!requireConfig(res)) return;
  const user = await firebaseUser(req, res); if (!user) return;
  const deviceKey=String(req.body&&req.body.deviceKey||""),deviceKeyHash=/^[a-f0-9]{64}$/i.test(deviceKey)?sha256(deviceKey):null;
  const roomCode=String(req.body&&req.body.roomCode||"").trim().toUpperCase();
  try {
    const db=getFirestore();
    let members=[user.uid], roomRef=null;
    if(roomCode){
      if(!/^[A-HJ-NP-Z2-9]{4}(?:-[A-HJ-NP-Z2-9]{4}){2}$/.test(roomCode))
        return sendError(res,400,"invalid_room","Проверьте код комнаты.");
      roomRef=db.collection("rooms").doc(roomCode);
      const roomSnap=await roomRef.get();
      if(!roomSnap.exists) return sendError(res,404,"room_not_found","Комната не найдена.");
      members=Array.isArray(roomSnap.data().members)?roomSnap.data().members.map(String):[];
      if(!members.includes(user.uid)) return sendError(res,403,"not_room_member","У вас нет доступа к этой комнате.");
      if(members.length<1||members.length>2) return sendError(res,409,"invalid_room_members","Состав комнаты некорректен.");
    }

    // Always verify current Telegram membership. Old Firestore/device grants
    // are not proof of a current subscription and must not keep locks open.
    async function checkCurrentSubscription(uid) {
      const linked=await privateTelegramRef(uid).get();
      const telegramId=String(linked.exists&&linked.data().telegramId||"");
      if(!telegramId) return {subscribed:false,telegramId:""};
      return {subscribed:await getMembership(telegramId),telegramId};
    }

    const checks=await Promise.all(members.map(uid=>checkCurrentSubscription(uid)));
    const byUid=new Map(members.map((uid,index)=>[uid,checks[index]]));
    const own=byUid.get(user.uid)||{subscribed:false,telegramId:""};
    const subscriberUid=members.find(uid=>(byUid.get(uid)||{}).subscribed===true)||"";
    const hasRoomAccess=!!subscriberUid;

    // Keep a direct grant only for a member whose own Telegram account is
    // currently subscribed. The other room member receives a room-scoped grant.
    for(const uid of members){
      const ref=entitlementRef(uid);
      const check=byUid.get(uid)||{subscribed:false};
      if(check.subscribed){
        await ref.set({
          active:true,channel:CHANNEL_ID,checkedAt:FieldValue.serverTimestamp(),
          sharedFromRoom:FieldValue.delete(),
          sharedFromUid:FieldValue.delete()
        },{merge:true});
      }else if(hasRoomAccess&&uid!==subscriberUid){
        await ref.set({
          active:true,channel:CHANNEL_ID,sharedFromRoom:roomCode,
          sharedFromUid:subscriberUid,checkedAt:FieldValue.serverTimestamp()
        },{merge:true});
      }else{
        const previous=await ref.get();
        if(previous.exists&&(!previous.data().sharedFromRoom||previous.data().sharedFromRoom===roomCode||uid===user.uid))
          await ref.delete();
      }
    }

    if(!hasRoomAccess){
      if(deviceKeyHash) await db.collection("deviceEntitlements").doc(deviceKeyHash).delete().catch(()=>{});
      return sendError(res,403,own.telegramId?"not_subscribed":"telegram_not_linked",
        own.telegramId?"Подписка на канал «Наедине» не найдена.":"Сначала подтвердите подписку через бота.");
    }
    if(deviceKeyHash){
      await db.collection("deviceEntitlements").doc(deviceKeyHash).set({
        uid:user.uid,active:true,channel:CHANNEL_ID,roomCode:roomCode||"",
        checkedAt:FieldValue.serverTimestamp()
      },{merge:true});
    }
    return res.json({ok:true,access:own.subscribed?"subscriber":"couple",blocks:questions});
  } catch(error) {
    return sendError(res,error.code==="bot_not_admin"?503:502,error.code||"telegram_api_error",error.message);
  }
});

const COUPLE_IDEAS = new Set([
  "phone-free-evening","cook-together","sunset-walk","dream-trip","first-date-replay",
  "home-spa","board-game-night","new-hobby","memory-album","breakfast-in-bed",
  "kindness-day","future-letter"
]);
function requireFirebaseReady(res) {
  if (!firebaseReady) {
    sendError(res, 503, "firebase_not_configured", "Сервис пары временно недоступен.");
    return false;
  }
  return true;
}
async function coupleContext(req, res) {
  const user = await firebaseUser(req, res);
  if (!user) return null;
  const roomCode = String(req.body && req.body.roomCode || "").trim().toUpperCase();
  if (!/^[A-HJ-NP-Z2-9]{4}(?:-[A-HJ-NP-Z2-9]{4}){2}$/.test(roomCode)) {
    sendError(res, 400, "invalid_room", "Проверьте код комнаты.");
    return null;
  }
  try {
    const db = getFirestore();
    const roomRef = db.collection("rooms").doc(roomCode);
    const roomSnap = await roomRef.get();
    if (!roomSnap.exists) {
      sendError(res, 404, "room_not_found", "Комната не найдена.");
      return null;
    }
    const room = roomSnap.data() || {};
    const members = Array.isArray(room.members) ? room.members.map(String) : [];
    if (!members.includes(user.uid)) {
      sendError(res, 403, "not_room_member", "У вас нет доступа к этой комнате.");
      return null;
    }
    if (members.length < 1 || members.length > 2) {
      sendError(res, 409, "invalid_room_members", "Состав комнаты некорректен.");
      return null;
    }
    return { db, user, roomRef, room, roomCode, members, partnerUid: members.find(uid => uid !== user.uid) || null };
  } catch (error) {
    console.error("Couple room lookup failed:", error.message);
    sendError(res, 503, "room_lookup_failed", "Не удалось загрузить комнату. Попробуйте ещё раз.");
    return null;
  }
}
function validCoupleDate(value) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(value || "")) && Number.isFinite(Date.parse(String(value) + "T00:00:00Z"));
}
async function addCoupleActivity(ctx, fields) {
  if (!ctx.partnerUid) return;
  const ref = ctx.roomRef.collection("activities").doc(crypto.randomUUID());
  await ref.set({
    toUid: ctx.partnerUid,
    fromUid: ctx.user.uid,
    type: String(fields.type || "activity"),
    title: String(fields.title || "Новое событие"),
    availableAt: Number(fields.availableAt || Date.now()),
    createdAt: Date.now(),
    readBy: []
  });
}

/* Каталог разовых покупок. Цены указаны в рублях; платёжный шлюз подключается отдельно. */
app.get("/api/purchase/catalog", (_req, res) => {
  return res.json({
    ok: true,
    currency: "RUB",
    products: [
      { id: "block", price: 99, title: "Один этап основной программы", allowedBlocks: [8,9,10,11,12,13,14,15], questionCount: 15, freeQuestions: 2 },
      { id: "bundle", price: 399, title: "Основная программа", blocks: [8,9,10,11,12,13,14,15], questionCount: 120, freeQuestionsPerBlock: 2 },
      { id: "distance", price: 149, title: "Коллекция «На расстоянии»", blocks: [16,17], questionCount: 30, freeQuestionsPerBlock: 2 }
    ],
    access: "lifetime",
    sharedWithRoom: true,
    futureUpdatesIncluded: true,
    checkoutConfigured: false
  });
});

/* Создание серверного заказа. Пока платёжный провайдер не подключён, заказ остаётся без возможности оплаты. */
app.post("/api/purchase/order", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;

  const productId = String(req.body && req.body.productId || "");
  const block = Number(req.body && req.body.block);
  const idempotencyKey = String(req.body && req.body.idempotencyKey || "").trim();
  if (!/^[A-Za-z0-9_-]{16,80}$/.test(idempotencyKey)) {
    return sendError(res, 400, "invalid_idempotency_key", "Не удалось безопасно создать заказ. Обновите страницу и попробуйте ещё раз.");
  }

  let product;
  if (productId === "block" && Number.isInteger(block) && block >= 8 && block <= 15) {
    product = { productId: "block", block, amount: 99, title: "Один этап основной программы", blocks: [block] };
  } else if (productId === "bundle" && (!req.body.block || block === 0)) {
    product = { productId: "bundle", block: null, amount: 399, title: "Основная программа 8–15", blocks: [8,9,10,11,12,13,14,15] };
  } else if (productId === "distance" && (!req.body.block || block === 0)) {
    product = { productId: "distance", block: null, amount: 149, title: "Коллекция «На расстоянии» 16–17", blocks: [16,17] };
  } else {
    return sendError(res, 400, "invalid_purchase_product", "Выберите блок или пакет из доступных вариантов.");
  }

  try {
    const orderId = sha256(ctx.roomCode + ":" + ctx.user.uid + ":" + idempotencyKey).slice(0, 40);
    const orderRef = ctx.roomRef.collection("purchaseOrders").doc(orderId);
    let order;
    let reused = false;
    await ctx.db.runTransaction(async tx => {
      const existing = await tx.get(orderRef);
      if (existing.exists) {
        const previous = existing.data() || {};
        if (previous.createdBy !== ctx.user.uid || previous.productId !== product.productId ||
            Number(previous.block || 0) !== Number(product.block || 0) || Number(previous.amount) !== product.amount) {
          const conflict = new Error("idempotency_conflict");
          throw conflict;
        }
        order = previous;
        reused = true;
        return;
      }
      order = {
        orderId,
        roomCode: ctx.roomCode,
        createdBy: ctx.user.uid,
        productId: product.productId,
        block: product.block,
        blocks: product.blocks || (product.block ? [product.block] : []),
        title: product.title,
        amount: product.amount,
        currency: "RUB",
        status: "awaiting_payment_setup",
        provider: null,
        checkoutUrl: null,
        createdAt: Date.now(),
        updatedAt: Date.now(),
        lifetime: true,
        sharedWithRoom: true,
        futureUpdatesIncluded: true
      };
      tx.create(orderRef, order);
    });
    return res.status(reused ? 200 : 201).json({
      ok: true,
      order: {
        id: order.orderId,
        productId: order.productId,
        block: order.block,
        amount: order.amount,
        currency: order.currency,
        status: order.status,
        createdAt: order.createdAt,
        lifetime: true,
        sharedWithRoom: true
      },
      reused,
      checkoutReady: false,
      code: "payment_provider_not_configured",
      message: "Заказ сохранён, но оплата пока не подключена. Списаний не будет."
    });
  } catch (error) {
    if (error.message === "idempotency_conflict") {
      return sendError(res, 409, "idempotency_conflict", "Этот ключ уже использован для другого заказа. Обновите страницу и попробуйте ещё раз.");
    }
    console.error("Purchase order creation failed:", error.message);
    return sendError(res, 503, "purchase_order_failed", "Не удалось сохранить заказ. Попробуйте ещё раз.");
  }
});


/* Создание платёжной ссылки Robokassa. Цена и товар определяются только сервером. */
app.post("/api/purchase/checkout", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;

  const productId = String(req.body && req.body.productId || "");
  const block = Number(req.body && req.body.block || 0);
  const idempotencyKey = String(req.body && req.body.idempotencyKey || "").trim();
  if (!/^[A-Za-z0-9_-]{16,80}$/.test(idempotencyKey)) {
    return sendError(res, 400, "invalid_idempotency_key", "Не удалось создать заказ. Обновите страницу и попробуйте ещё раз.");
  }

  let product;
  if (productId === "block" && Number.isInteger(block) && block >= 8 && block <= 15) {
    product = { productId: "block", block, amount: 99, title: "Один этап основной программы", blocks: [block] };
  } else if (productId === "bundle" && block === 0) {
    product = { productId: "bundle", block: null, amount: 399, title: "Основная программа 8–15", blocks: [8,9,10,11,12,13,14,15] };
  } else if (productId === "distance" && block === 0) {
    product = { productId: "distance", block: null, amount: 149, title: "Коллекция «На расстоянии» 16–17", blocks: [16,17] };
  } else {
    return sendError(res, 400, "invalid_purchase_product", "Выберите доступный вариант покупки.");
  }

  const isTest = String(process.env.ROBOKASSA_IS_TEST || "1") !== "0";
  const merchantLogin = String(process.env.ROBOKASSA_MERCHANT_LOGIN || "").trim();
  const password1 = String(isTest ? process.env.ROBOKASSA_TEST_PASSWORD1 || "" : process.env.ROBOKASSA_PASSWORD1 || "");
  if (!merchantLogin || !password1) {
    return sendError(res, 503, "robokassa_not_configured", "Оплата пока не настроена на сервере. Списаний не будет.");
  }

  try {
    const orderId = sha256(ctx.roomCode + ":" + ctx.user.uid + ":" + idempotencyKey).slice(0, 40);
    const orderRef = ctx.roomRef.collection("purchaseOrders").doc(orderId);
    let order;
    let reused = false;
    await ctx.db.runTransaction(async tx => {
      const existing = await tx.get(orderRef);
      if (existing.exists) {
        const previous = existing.data() || {};
        if (previous.createdBy !== ctx.user.uid || previous.productId !== product.productId ||
            Number(previous.block || 0) !== Number(product.block || 0) || Number(previous.amount) !== product.amount) {
          throw new Error("idempotency_conflict");
        }
        if (previous.status === "paid") {
          order = previous;
          reused = true;
          return;
        }
        if (previous.checkoutUrl && previous.invoiceId) {
          order = previous;
          reused = true;
          return;
        }
      }
      const invoiceId = String(Date.now()) + String(crypto.randomInt(100, 1000));
      const outSum = product.amount.toFixed(2);
      // Return the buyer to the exact room they purchased from.
      // The room code is already validated by coupleContext and is safe to place in the return URL.
      const successUrl2 = "https://naedine-love.github.io/full-k7x2m9.html?r=" + encodeURIComponent(ctx.roomCode);
      const successUrl2Method = "GET";
      // Robokassa requires SuccessUrl2 and SuccessUrl2Method in the signature
      // modifier sequence whenever these parameters are sent.
      const signature = crypto.createHash("md5")
        .update(merchantLogin + ":" + outSum + ":" + invoiceId + ":" + successUrl2 + ":" + successUrl2Method + ":" + password1, "utf8")
        .digest("hex");
      const params = new URLSearchParams({
        MerchantLogin: merchantLogin,
        OutSum: outSum,
        InvId: invoiceId,
        Description: "Наедине — " + product.title,
        SuccessUrl2: successUrl2,
        SuccessUrl2Method: successUrl2Method,
        SignatureValue: signature,
        Culture: "ru"
      });
      if (isTest) params.set("IsTest", "1");
      const checkoutUrl = "https://auth.robokassa.ru/Merchant/Index.aspx?" + params.toString();
      const invoiceRef = ctx.db.collection("robokassaInvoices").doc(invoiceId);
      const now = Date.now();
      order = {
        orderId, roomCode: ctx.roomCode, createdBy: ctx.user.uid,
        productId: product.productId, block: product.block, blocks: product.blocks,
        title: product.title, amount: product.amount, currency: "RUB",
        status: "pending_payment", provider: "robokassa", invoiceId, checkoutUrl,
        isTest, createdAt: now, updatedAt: now, lifetime: true,
        sharedWithRoom: true, futureUpdatesIncluded: true
      };
      tx.set(orderRef, order);
      tx.create(invoiceRef, {
        invoiceId, orderId, roomCode: ctx.roomCode, productId: product.productId,
        block: product.block, amount: product.amount, currency: "RUB",
        status: "pending", isTest, createdAt: now
      });
    });
    if (order.status === "paid") {
      return res.json({ ok: true, alreadyPaid: true, orderId: order.orderId, checkoutUrl: null });
    }
    return res.json({
      ok: true, reused, orderId: order.orderId, amount: order.amount,
      currency: order.currency, checkoutUrl: order.checkoutUrl, isTest: order.isTest === true
    });
  } catch (error) {
    if (error.message === "idempotency_conflict") {
      return sendError(res, 409, "idempotency_conflict", "Этот ключ уже использован для другого заказа. Обновите страницу.");
    }
    console.error("Robokassa checkout creation failed:", error.message);
    return sendError(res, 503, "purchase_checkout_failed", "Не удалось подготовить оплату. Попробуйте ещё раз.");
  }
});

/* Серверное подтверждение платежа. Доступ выдаётся только после проверки подписи Robokassa. */
app.post("/api/purchase/robokassa/result", async (req, res) => {
  const reply = (status, body) => res.status(status).type("text/plain; charset=utf-8").send(body);
  const outSum = String(req.body && req.body.OutSum || "");
  const invoiceId = String(req.body && (req.body.InvId || req.body.InvID) || "");
  const suppliedSignature = String(req.body && req.body.SignatureValue || "").toLowerCase();
  const isTest = String(process.env.ROBOKASSA_IS_TEST || "1") !== "0";
  const password2 = String(isTest ? process.env.ROBOKASSA_TEST_PASSWORD2 || "" : process.env.ROBOKASSA_PASSWORD2 || "");
  if (!password2 || !/^\d{1,24}$/.test(invoiceId) || !/^\d+(?:\.\d{1,6})?$/.test(outSum) || !/^[a-f0-9]{32}$/.test(suppliedSignature)) {
    return reply(400, "invalid notification");
  }
  const expectedSignature = crypto.createHash("md5")
    .update(outSum + ":" + invoiceId + ":" + password2, "utf8")
    .digest("hex");
  const supplied = Buffer.from(suppliedSignature, "hex");
  const expected = Buffer.from(expectedSignature, "hex");
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    return reply(400, "invalid signature");
  }
  if (!firebaseReady) return reply(503, "firebase unavailable");

  try {
    const db = getFirestore();
    const invoiceRef = db.collection("robokassaInvoices").doc(invoiceId);
    const invoiceSnap = await invoiceRef.get();
    if (!invoiceSnap.exists) return reply(404, "invoice not found");
    const invoice = invoiceSnap.data() || {};
    const amountCents = Math.round(Number(outSum) * 100);
    if (invoice.isTest !== isTest || amountCents !== Math.round(Number(invoice.amount) * 100)) {
      return reply(400, "amount or mode mismatch");
    }
    const roomRef = db.collection("rooms").doc(String(invoice.roomCode || ""));
    const orderRef = roomRef.collection("purchaseOrders").doc(String(invoice.orderId || ""));
    await db.runTransaction(async tx => {
      const [currentInvoice, orderSnap, accessSnap] = await Promise.all([
        tx.get(invoiceRef), tx.get(orderRef), tx.get(roomRef.collection("purchaseAccess").doc("current"))
      ]);
      if (!currentInvoice.exists || !orderSnap.exists) throw new Error("purchase_not_found");
      const current = currentInvoice.data() || {};
      const order = orderSnap.data() || {};
      if (current.status === "paid" || order.status === "paid") return;
      if (current.isTest !== isTest || Math.round(Number(current.amount) * 100) !== amountCents ||
          Math.round(Number(order.amount) * 100) !== amountCents || order.invoiceId !== invoiceId) {
        throw new Error("purchase_mismatch");
      }
      const access = accessSnap.exists ? (accessSnap.data() || {}) : {};
      const blocks = Array.isArray(access.blocks) ? access.blocks.map(Number).filter(n => Number.isInteger(n) && n >= 8 && n <= 17) : [];
      const next = Object.assign({}, access, {
        blocks: Array.from(new Set(blocks.concat(Array.isArray(order.blocks) ? order.blocks.map(Number) : []))).sort((a,b) => a-b),
        updatedAt: Date.now(),
        lifetime: true,
        sharedWithRoom: true
      });
      if (order.productId === "bundle") next.mainBundleActive = true;
      if (order.productId === "distance") next.distanceBundleActive = true;
      tx.set(roomRef.collection("purchaseAccess").doc("current"), next, { merge: true });
      tx.update(orderRef, { status: "paid", provider: "robokassa", paidAt: Date.now(), updatedAt: Date.now() });
      tx.update(invoiceRef, { status: "paid", paidAt: Date.now(), updatedAt: Date.now() });
    });
    return reply(200, "OK" + invoiceId);
  } catch (error) {
    console.error("Robokassa result processing failed:", error.message);
    return reply(503, "processing failed");
  }
});

/* История заказов доступна только участникам соответствующей комнаты. */
app.get("/api/purchase/orders", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const user = await firebaseUser(req, res);
  if (!user) return;
  const roomCode = String(req.query && req.query.roomCode || "").trim().toUpperCase();
  if (!/^[A-HJ-NP-Z2-9]{4}(?:-[A-HJ-NP-Z2-9]{4}){2}$/.test(roomCode)) {
    return sendError(res, 400, "invalid_room", "Проверьте код комнаты.");
  }
  try {
    const roomRef = getFirestore().collection("rooms").doc(roomCode);
    const roomSnap = await roomRef.get();
    if (!roomSnap.exists || !Array.isArray(roomSnap.data().members) || !roomSnap.data().members.map(String).includes(user.uid)) {
      return sendError(res, 403, "not_room_member", "У вас нет доступа к этой комнате.");
    }
    const snap = await roomRef.collection("purchaseOrders").orderBy("createdAt", "desc").limit(20).get();
    const orders = snap.docs.map(doc => {
      const d = doc.data() || {};
      return {
        id: doc.id,
        productId: String(d.productId || ""),
        block: Number(d.block || 0) || null,
        amount: Number(d.amount || 0),
        currency: String(d.currency || "RUB"),
        status: String(d.status || "unknown"),
        createdAt: Number(d.createdAt || 0),
        updatedAt: Number(d.updatedAt || 0)
      };
    });
    return res.json({ ok: true, orders });
  } catch (error) {
    console.error("Purchase order history failed:", error.message);
    return sendError(res, 503, "purchase_orders_failed", "Не удалось загрузить историю заказов.");
  }
});

/* Покупки комнаты доступны только её участникам. Запись выдаёт только сервер после подтверждённого платежа. */
app.post("/api/purchase/access", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  try {
    const snap = await ctx.roomRef.collection("purchaseAccess").doc("current").get();
    const data = snap.exists ? (snap.data() || {}) : {};
    const validBlocks = Array.isArray(data.blocks)
      ? Array.from(new Set(data.blocks.map(Number).filter(n => Number.isInteger(n) && n >= 8 && n <= 17)))
      : [];
    const legacyBundleActive = data.bundleActive === true && data.mainBundleActive !== true;
    const mainBundleActive = data.mainBundleActive === true || legacyBundleActive;
    const distanceBundleActive = data.distanceBundleActive === true || legacyBundleActive;
    const ownedBlocks = Array.from(new Set([
      ...validBlocks,
      ...(mainBundleActive ? [8,9,10,11,12,13,14,15] : []),
      ...(distanceBundleActive ? [16,17] : [])
    ])).sort((a,b) => a-b);
    return res.json({
      ok: true,
      ownedBlocks,
      bundleActive: mainBundleActive,
      mainBundleActive,
      distanceBundleActive,
      lifetime: true,
      sharedWithRoom: true,
      checkoutConfigured: false
    });
  } catch (error) {
    console.error("Purchase access lookup failed:", error.message);
    return sendError(res, 503, "purchase_access_failed", "Не удалось проверить покупки. Попробуйте ещё раз.");
  }
});

app.post("/api/couple/sync", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  try {
    const now = Date.now();
    const date = validCoupleDate(req.body && req.body.date) ? String(req.body.date) : new Date().toISOString().slice(0, 10);
    const name = String(req.body && req.body.name || "").trim().slice(0, 40);
    if (name) await ctx.roomRef.collection("profiles").doc(ctx.user.uid).set({ uid: ctx.user.uid, name, updatedAt: now }, { merge: true });
    const profileRefs = ctx.members.map(uid => ctx.roomRef.collection("profiles").doc(uid));
    const [profileSnaps, mineDailySnap, partnerDailySnap, ideasSnap, lettersSnap, activitiesSnap, doneSnap, memoriesSnap] = await Promise.all([
      Promise.all(profileRefs.map(ref => ref.get())),
      ctx.roomRef.collection("dailyAnswers").doc(date + "_" + ctx.user.uid).get(),
      ctx.partnerUid ? ctx.roomRef.collection("dailyAnswers").doc(date + "_" + ctx.partnerUid).get() : Promise.resolve(null),
      ctx.roomRef.collection("ideas").limit(40).get(),
      ctx.roomRef.collection("letters").orderBy("createdAt", "desc").limit(100).get(),
      ctx.roomRef.collection("activities").orderBy("createdAt", "desc").limit(60).get(),
      ctx.roomRef.collection("done").get(),
      ctx.roomRef.collection("coupleMemories").orderBy("createdAt", "desc").limit(100).get()
    ]);
    const [mineComplimentSnap, partnerComplimentSnap, datesSnap, guessSnap, truthSnap] = await Promise.all([
      ctx.roomRef.collection("compliments").doc(date + "_" + ctx.user.uid).get(),
      ctx.partnerUid ? ctx.roomRef.collection("compliments").doc(date + "_" + ctx.partnerUid).get() : Promise.resolve(null),
      ctx.roomRef.collection("coupleDates").orderBy("date", "asc").limit(100).get(),
      ctx.roomRef.collection("games").doc("guess").get(),
      ctx.roomRef.collection("games").doc("truth").get()
    ]);
    const profiles = {};
    profileSnaps.forEach((snap, i) => { profiles[ctx.members[i]] = snap.exists ? (snap.data().name || "") : ""; });
    const entitlementSnaps = ctx.members.length === 2
      ? await Promise.all(ctx.members.map(uid => entitlementRef(uid).get()))
      : [];
    const canReadProtectedHistory = ctx.members.length === 2 &&
      entitlementSnaps.every(snap => snap.exists && snap.data().active === true);
    const mineDaily = mineDailySnap.exists ? mineDailySnap.data() : null;
    const partnerDaily = partnerDailySnap && partnerDailySnap.exists ? partnerDailySnap.data() : null;
    const bothDaily = !!(mineDaily && partnerDaily);
    const ideas = ideasSnap.docs.map(doc => {
      const d = doc.data() || {};
      return { id: doc.id, doneBy: Array.isArray(d.doneBy) ? d.doneBy : [], wantBy: Array.isArray(d.wantBy) ? d.wantBy : [], updatedAt: Number(d.updatedAt || 0), title: String(d.title || ""), description: String(d.description || ""), custom: d.custom === true, createdBy: String(d.createdBy || "") };
    });
    const customIdeas = ideas.filter(item => item.custom).map(item => ({id:item.id,title:item.title,description:item.description,createdBy:item.createdBy,doneBy:item.doneBy,wantBy:item.wantBy,updatedAt:item.updatedAt}));
    const letters = lettersSnap.docs.map(doc => {
      const d = doc.data() || {};
      if (d.fromUid !== ctx.user.uid && d.toUid !== ctx.user.uid) return null;
      const received = d.toUid === ctx.user.uid;
      const available = Number(d.openAt || 0) <= now;
      return {
        id: doc.id, fromUid: d.fromUid, toUid: d.toUid, openAt: Number(d.openAt || 0),
        createdAt: Number(d.createdAt || 0), openedAt: Number(d.openedAt || 0),
        body: !received || available ? String(d.body || "") : "",
        locked: received && !available,
        senderName: profiles[d.fromUid] || ""
      };
    }).filter(Boolean).sort((a, b) => b.createdAt - a.createdAt);
    const notifications = activitiesSnap.docs.map(doc => {
      const d = doc.data() || {};
      if (d.toUid !== ctx.user.uid || Number(d.availableAt || 0) > now) return null;
      return {
        id: doc.id, type: String(d.type || "activity"), title: String(d.title || "Новое событие"),
        createdAt: Number(d.createdAt || 0), read: Array.isArray(d.readBy) && d.readBy.includes(ctx.user.uid)
      };
    }).filter(Boolean).sort((a, b) => b.createdAt - a.createdAt).slice(0, 30);
    const doneMap = {};
    doneSnap.docs.forEach(doc => {
      const d = doc.data() || {};
      const block = Number(d.block), uid = String(d.uid || "");
      if (block >= 1 && block <= 7 && ctx.members.includes(uid)) {
        (doneMap[block] || (doneMap[block] = {}))[uid] = Number(d.ts || 0);
      }
    });
    const history = [];
    for (let block = 1; block <= 7; block++) {
      const completed = doneMap[block] || {};
      if (block > 2 && !canReadProtectedHistory) continue;
      if (!ctx.partnerUid || !completed[ctx.user.uid] || !completed[ctx.partnerUid]) continue;
      const [mine, partner] = await Promise.all([
        ctx.roomRef.collection("answers").doc(block + "_" + ctx.user.uid).get(),
        ctx.roomRef.collection("answers").doc(block + "_" + ctx.partnerUid).get()
      ]);
      if (!mine.exists || !partner.exists) continue;
      history.push({
        block,
        completedAt: Math.max(completed[ctx.user.uid], completed[ctx.partnerUid]),
        answers: {
          [ctx.user.uid]: (mine.data() || {}).a || {},
          [ctx.partnerUid]: (partner.data() || {}).a || {}
        }
      });
    }
    history.sort((a, b) => a.completedAt - b.completedAt);
    return res.json({
      ok: true, roomCode: ctx.roomCode, uid: ctx.user.uid, partnerUid: ctx.partnerUid,
      members: ctx.members, profiles, roomCreatedAt: Number(ctx.room.created || 0),
      date, daily: {
        mine: mineDaily ? { answer: String(mineDaily.answer || ""), questionId: String(mineDaily.questionId || "") } : null,
        partnerAnswered: !!partnerDaily,
        bothAnswered: bothDaily,
        partnerAnswer: bothDaily ? String(partnerDaily.answer || "") : ""
      },
      ideas, customIdeas, letters, notifications, history,
      coupleMemories: memoriesSnap.docs.map(doc => {
        const d = doc.data() || {};
        return { id: doc.id, title: String(d.title || ""), date: String(d.date || ""),
          note: String(d.note || ""), favorite: !!d.favorite, createdBy: String(d.createdBy || ""),
          createdAt: Number(d.createdAt || 0) };
      }),
      compliment: {
        mine: mineComplimentSnap.exists ? String((mineComplimentSnap.data() || {}).text || "") : "",
        partnerSent: !!partnerComplimentSnap && partnerComplimentSnap.exists,
        bothSent: mineComplimentSnap.exists && !!partnerComplimentSnap && partnerComplimentSnap.exists,
        partnerText: mineComplimentSnap.exists && partnerComplimentSnap && partnerComplimentSnap.exists
          ? String((partnerComplimentSnap.data() || {}).text || "") : ""
      },
      coupleDates: datesSnap.docs.map(doc => {
        const d = doc.data() || {};
        return { id: doc.id, title: String(d.title || ""), date: String(d.date || ""),
          note: String(d.note || ""), createdBy: String(d.createdBy || ""), createdAt: Number(d.createdAt || 0) };
      }),
      games: {
        guess: guessSnap.exists ? (() => {
          const g=guessSnap.data()||{},mine=(g.playerAnswers||{})[ctx.user.uid]||{};
          return {completed:!!g.completed,rounds:g.completed&&Array.isArray(g.rounds)?g.rounds:[],
            myAnswers:mine,answeredCount:Object.keys(mine).length,
            partnerCompleted:!!ctx.partnerUid&&(Array.isArray(g.completedBy)&&g.completedBy.includes(ctx.partnerUid))};
        })() : null,
        truth: truthSnap.exists ? (truthSnap.data() || {}) : null
      }
    });
  } catch (error) {
    console.error("Couple sync failed:", error.message);
    return sendError(res, 503, "couple_sync_failed", "Не удалось обновить пространство пары.");
  }
});
app.post("/api/couple/daily", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  const date = String(req.body && req.body.date || "");
  const questionId = String(req.body && req.body.questionId || "");
  const answer = String(req.body && req.body.answer || "").trim();
  if (!validCoupleDate(date) || !/^[a-z0-9_-]{1,40}$/i.test(questionId) || !answer || answer.length > 2000) {
    return sendError(res, 400, "invalid_daily_answer", "Напишите ответ длиной до 2000 символов.");
  }
  try {
    const ref = ctx.roomRef.collection("dailyAnswers").doc(date + "_" + ctx.user.uid);
    const existed = await ref.get();
    await ref.set({ uid: ctx.user.uid, date, questionId, answer, updatedAt: Date.now() }, { merge: true });
    if (!existed.exists) await addCoupleActivity(ctx, { type: "daily_answer", title: "Партнёр ответил на вопрос дня" });
    return res.json({ ok: true, saved: true });
  } catch (error) {
    console.error("Daily answer save failed:", error.message);
    return sendError(res, 503, "daily_save_failed", "Не удалось сохранить ответ. Попробуйте ещё раз.");
  }
});
app.post("/api/couple/idea/toggle", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  const ideaId = String(req.body && req.body.ideaId || "");
  if (!COUPLE_IDEAS.has(ideaId)) return sendError(res, 400, "invalid_idea", "Такой идеи нет в списке.");
  try {
    const ref = ctx.roomRef.collection("ideas").doc(ideaId);
    const mode = String(req.body && req.body.mode || "done");
    if (!["done", "want"].includes(mode)) return sendError(res, 400, "invalid_idea_mode", "Неизвестное действие.");
    let completed = false;
    await ctx.db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      const data = snap.exists ? snap.data() : {};
      const field = mode === "want" ? "wantBy" : "doneBy";
      const values = Array.isArray(data[field]) ? data[field].slice() : [];
      const had = values.includes(ctx.user.uid);
      const next = had ? values.filter(uid => uid !== ctx.user.uid) : values.concat(ctx.user.uid);
      completed = !had;
      tx.set(ref, { id: ideaId, [field]: next, updatedAt: Date.now(), updatedBy: ctx.user.uid }, { merge: true });
    });
    if (completed) await addCoupleActivity(ctx, { type: mode === "want" ? "idea_wanted" : "idea_completed", title: mode === "want" ? "Партнёр хочет попробовать идею для свидания" : "Партнёр отметил идею для свидания" });
    return res.json({ ok: true, completed });
  } catch (error) {
    console.error("Date idea update failed:", error.message);
    return sendError(res, 503, "idea_update_failed", "Не удалось обновить идею.");
  }
});
app.post("/api/couple/idea/add", async (req,res)=>{
  if(!requireFirebaseReady(res))return;
  const ctx=await coupleContext(req,res);if(!ctx)return;
  const title=String(req.body&&req.body.title||"").trim(),description=String(req.body&&req.body.description||"").trim();
  if(title.length<3||title.length>100||description.length>500)return sendError(res,400,"invalid_custom_idea","Название — от 3 до 100 символов, описание — до 500.");
  try{
    const id="custom_"+crypto.randomUUID().replace(/-/g,"");
    await ctx.roomRef.collection("ideas").doc(id).set({id,custom:true,title,description,createdBy:ctx.user.uid,doneBy:[],wantBy:[],createdAt:Date.now(),updatedAt:Date.now()});
    await addCoupleActivity(ctx,{type:"custom_idea",title:"Партнёр добавил вашу идею"});
    return res.json({ok:true,id});
  }catch(error){console.error("Custom couple idea failed:",error.message);return sendError(res,503,"custom_idea_failed","Не удалось сохранить идею.")}
});
app.post("/api/couple/letter/send", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  const body = String(req.body && req.body.body || "").trim();
  const openAt = Number(req.body && req.body.openAt || 0);
  const now = Date.now();
  if (!body || body.length > 3000 || !Number.isFinite(openAt) || openAt < now || openAt > now + 366 * 24 * 60 * 60 * 1000) {
    return sendError(res, 400, "invalid_letter", "Проверьте текст и дату открытия послания.");
  }
  try {
    const id = crypto.randomUUID();
    await ctx.roomRef.collection("letters").doc(id).set({
      fromUid: ctx.user.uid, toUid: ctx.partnerUid, body, openAt, createdAt: now, openedAt: 0
    });
    await addCoupleActivity(ctx, { type: "letter", title: "Для тебя приготовлено послание", availableAt: openAt });
    return res.json({ ok: true, letterId: id });
  } catch (error) {
    console.error("Secret letter save failed:", error.message);
    return sendError(res, 503, "letter_send_failed", "Не удалось отправить послание.");
  }
});
app.post("/api/couple/compliment/send", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  if (!ctx.partnerUid) return sendError(res, 409, "partner_not_joined", "Сначала пригласите вторую половинку в комнату.");
  const date = String(req.body && req.body.date || "");
  const text = String(req.body && req.body.text || "").trim();
  if (!validCoupleDate(date) || !text || text.length > 500) return sendError(res, 400, "invalid_compliment", "Напишите комплимент длиной до 500 символов.");
  try {
    const ref = ctx.roomRef.collection("compliments").doc(date + "_" + ctx.user.uid);
    const existed = await ref.get();
    await ref.set({ uid: ctx.user.uid, date, text, updatedAt: Date.now() }, { merge: true });
    if (!existed.exists) await addCoupleActivity(ctx, { type: "compliment", title: "Партнёр отправил комплимент дня" });
    return res.json({ ok: true });
  } catch (error) {
    console.error("Compliment save failed:", error.message);
    return sendError(res, 503, "compliment_save_failed", "Не удалось сохранить комплимент.");
  }
});
app.post("/api/couple/date/add", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  const title = String(req.body && req.body.title || "").trim().slice(0, 80);
  const date = String(req.body && req.body.date || "");
  const note = String(req.body && req.body.note || "").trim().slice(0, 300);
  if (!title || !validCoupleDate(date)) return sendError(res, 400, "invalid_couple_date", "Укажите название и корректную дату.");
  try {
    const id = crypto.randomUUID();
    await ctx.roomRef.collection("coupleDates").doc(id).set({ title, date, note, createdBy: ctx.user.uid, createdAt: Date.now() });
    await addCoupleActivity(ctx, { type: "couple_date", title: "В календаре пары появилась новая дата" });
    return res.json({ ok: true, id });
  } catch (error) {
    console.error("Couple date save failed:", error.message);
    return sendError(res, 503, "couple_date_save_failed", "Не удалось добавить дату.");
  }
});
app.post("/api/couple/memory/add", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  const title = String(req.body && req.body.title || "").trim().slice(0, 100);
  const date = String(req.body && req.body.date || "");
  const note = String(req.body && req.body.note || "").trim().slice(0, 1500);
  const favorite = req.body && req.body.favorite === true;
  if (!title || !validCoupleDate(date)) return sendError(res, 400, "invalid_couple_memory", "Укажите название и корректную дату воспоминания.");
  try {
    const id = crypto.randomUUID();
    const createdAt = Date.now();
    await ctx.roomRef.collection("coupleMemories").doc(id).set({
      title, date, note, favorite, createdBy: ctx.user.uid, createdAt, updatedAt: createdAt
    });
    await addCoupleActivity(ctx, { type: "couple_memory", title: "В общей истории появилось новое воспоминание" });
    return res.json({ ok: true, id, saved: true });
  } catch (error) {
    console.error("Couple memory save failed:", error.message);
    return sendError(res, 503, "couple_memory_save_failed", "Не удалось сохранить воспоминание.");
  }
});

app.post("/api/couple/game/guess/start", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res); if (!ctx) return;
  if (!ctx.partnerUid) return sendError(res,409,"partner_not_joined","Для игры нужны оба участника комнаты.");
  try {
    const ref=ctx.roomRef.collection("games").doc("guess");let state;
    await ctx.db.runTransaction(async tx=>{
      const snap=await tx.get(ref),cur=snap.exists?snap.data():null;
      if(!cur||cur.completed||req.body&&req.body.restart===true){
        state={playerAnswers:{},completedBy:[],rounds:[],completed:false,startedAt:Date.now(),updatedAt:Date.now()};tx.set(ref,state);
      }else state=cur;
    });
    const mine=(state.playerAnswers||{})[ctx.user.uid]||{};
    return res.json({ok:true,state:{completed:!!state.completed,rounds:state.completed?(state.rounds||[]):[],myAnswers:mine,answeredCount:Object.keys(mine).length,partnerCompleted:(state.completedBy||[]).includes(ctx.partnerUid),completedBy:state.completedBy||[]}});
  }catch(error){console.error("Guess start failed:",error.message);return sendError(res,503,"guess_start_failed","Не удалось открыть игру.");}
});
app.post("/api/couple/game/guess/answer", async (req,res)=>{
  if(!requireFirebaseReady(res))return;
  const ctx=await coupleContext(req,res);if(!ctx)return;
  const round=Number(req.body&&req.body.round),choice=String(req.body&&req.body.choice||"").trim();
  if(!Number.isInteger(round)||round<0||round>9||!choice||choice.length>120)return sendError(res,400,"invalid_guess_answer","Выберите вариант или напишите свой (до 120 символов).");
  try{
    const ref=ctx.roomRef.collection("games").doc("guess");let state;
    await ctx.db.runTransaction(async tx=>{
      const snap=await tx.get(ref);if(!snap.exists)throw new Error("game_not_started");
      const cur=snap.data()||{};if(cur.completed)throw new Error("game_completed");
      const playerAnswers=Object.assign({},cur.playerAnswers||{}),mine=Object.assign({},playerAnswers[ctx.user.uid]||{});
      if(mine[round]!==undefined)throw new Error("already_answered");
      mine[round]=choice;playerAnswers[ctx.user.uid]=mine;
      const completedBy=Array.isArray(cur.completedBy)?cur.completedBy.slice():[];
      if(Object.keys(mine).length>=10&&!completedBy.includes(ctx.user.uid))completedBy.push(ctx.user.uid);
      const next=Object.assign({},cur,{playerAnswers,completedBy,updatedAt:Date.now()});
      if(ctx.partnerUid&&completedBy.includes(ctx.user.uid)&&completedBy.includes(ctx.partnerUid)){
        next.rounds=Array.from({length:10},(_,i)=>({round:i,answers:{[ctx.user.uid]:playerAnswers[ctx.user.uid][i],[ctx.partnerUid]:playerAnswers[ctx.partnerUid][i]}}));
        next.completed=true;next.completedAt=Date.now();
      }
      tx.set(ref,next,{merge:true});state=next;
    });
    const mine=(state.playerAnswers||{})[ctx.user.uid]||{};
    return res.json({ok:true,state:{completed:!!state.completed,rounds:state.completed?(state.rounds||[]):[],myAnswers:mine,answeredCount:Object.keys(mine).length,partnerCompleted:(state.completedBy||[]).includes(ctx.partnerUid),completedBy:state.completedBy||[]}});
  }catch(error){const conflict=["already_answered","game_completed"].includes(error.message);return sendError(res,conflict?409:503,error.message||"guess_answer_failed",conflict?"Этот вопрос уже сохранён.":"Не удалось сохранить ответ.");}
});
app.post("/api/couple/game/truth/choose", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  const category = String(req.body && req.body.category || "");
  const kind = String(req.body && req.body.kind || "");
  const prompt = String(req.body && req.body.prompt || "").trim().slice(0, 500);
  if (!["romance", "humor", "honesty", "adult"].includes(category) || !["truth", "action"].includes(kind) || !prompt) return sendError(res, 400, "invalid_truth_prompt", "Выберите категорию и задание.");
  try {
    const ref = ctx.roomRef.collection("games").doc("truth");
    let state;
    await ctx.db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      const current = snap.exists ? snap.data() : {};
      const turnUid = current.currentTurnUid || ctx.members[0];
      if (turnUid !== ctx.user.uid) throw new Error("not_your_turn");
      if (current.pending) throw new Error("turn_pending");
      state = Object.assign({}, current, {
        currentTurnUid: turnUid, turnNo: Number(current.turnNo || 0) + 1,
        pending: { category, kind, prompt, byUid: ctx.user.uid, createdAt: Date.now() },
        history: Array.isArray(current.history) ? current.history : [], updatedAt: Date.now()
      });
      tx.set(ref, state, { merge: true });
    });
    return res.json({ ok: true, state });
  } catch (error) {
    const conflict = error.message === "not_your_turn" || error.message === "turn_pending";
    return sendError(res, conflict ? 409 : 503, error.message || "truth_choose_failed", "Сейчас нельзя начать этот ход.");
  }
});
app.post("/api/couple/game/truth/complete", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  try {
    const ref = ctx.roomRef.collection("games").doc("truth");
    let state;
    await ctx.db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw new Error("no_active_turn");
      const current = snap.data() || {};
      if (!current.pending || current.pending.byUid !== ctx.user.uid || current.currentTurnUid !== ctx.user.uid) throw new Error("not_your_turn");
      const history = Array.isArray(current.history) ? current.history.slice(-49) : [];
      history.push(Object.assign({}, current.pending, { completedAt: Date.now() }));
      state = Object.assign({}, current, { history, pending: null, currentTurnUid: ctx.partnerUid || ctx.user.uid, updatedAt: Date.now() });
      tx.set(ref, state, { merge: true });
    });
    return res.json({ ok: true, state });
  } catch (error) {
    const conflict = error.message === "not_your_turn" || error.message === "no_active_turn";
    return sendError(res, conflict ? 409 : 503, error.message || "truth_complete_failed", "Не удалось завершить ход.");
  }
});

app.post("/api/couple/notifications/read", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const ctx = await coupleContext(req, res);
  if (!ctx) return;
  const activityId = String(req.body && req.body.activityId || "");
  if (!/^[A-Za-z0-9_-]{10,80}$/.test(activityId)) return sendError(res, 400, "invalid_activity", "Уведомление не найдено.");
  try {
    const ref = ctx.roomRef.collection("activities").doc(activityId);
    const snap = await ref.get();
    if (!snap.exists || snap.data().toUid !== ctx.user.uid) return sendError(res, 404, "activity_not_found", "Уведомление не найдено.");
    await ref.update({ readBy: FieldValue.arrayUnion(ctx.user.uid) });
    return res.json({ ok: true });
  } catch (error) {
    console.error("Notification read failed:", error.message);
    return sendError(res, 503, "notification_update_failed", "Не удалось отметить уведомление.");
  }
});

/* Одноразовый перенос существующей комнаты в другой браузер без добавления нового участника. */
app.post("/api/room-transfer/create", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const user = await firebaseUser(req, res);
  if (!user) return;
  const roomCode = String(req.body && req.body.roomCode || "").trim().toUpperCase();
  if (!/^[A-HJ-NP-Z2-9]{4}(?:-[A-HJ-NP-Z2-9]{4}){2}$/.test(roomCode)) {
    return sendError(res, 400, "invalid_room", "Проверьте код комнаты.");
  }
  try {
    const db = getFirestore();
    const roomRef = db.collection("rooms").doc(roomCode);
    const roomSnap = await roomRef.get();
    const members = roomSnap.exists && Array.isArray(roomSnap.data().members) ? roomSnap.data().members.map(String) : [];
    if (!roomSnap.exists || !members.includes(user.uid)) {
      return sendError(res, 403, "not_room_member", "Перенос доступен только участнику этой комнаты.");
    }
    if (members.length < 1 || members.length > 2) {
      return sendError(res, 409, "invalid_room_members", "Состав комнаты некорректен.");
    }
    const transferToken = crypto.randomBytes(32).toString("base64url");
    const expiresAt = Date.now() + 30 * 60 * 1000;
    await db.collection("roomTransfers").doc(sha256(transferToken)).create({
      uid: user.uid,
      roomCode,
      createdAt: Date.now(),
      expiresAt,
      used: false
    });
    res.setHeader("Cache-Control", "no-store");
    return res.json({ ok: true, transferToken, expiresAt });
  } catch (error) {
    console.error("Room transfer creation failed:", error.message);
    return sendError(res, 503, "room_transfer_create_failed", "Не удалось создать ссылку для переноса комнаты.");
  }
});

app.post("/api/room-transfer/redeem", async (req, res) => {
  if (!requireFirebaseReady(res)) return;
  const token = String(req.body && req.body.token || "");
  if (!/^[A-Za-z0-9_-]{40,50}$/.test(token)) {
    return sendError(res, 400, "invalid_transfer_token", "Ссылка для переноса недействительна.");
  }
  try {
    const db = getFirestore();
    const transferRef = db.collection("roomTransfers").doc(sha256(token));
    const result = await db.runTransaction(async tx => {
      const transferSnap = await tx.get(transferRef);
      if (!transferSnap.exists) return { error: "transfer_not_found" };
      const transfer = transferSnap.data() || {};
      if (transfer.used === true) return { error: "transfer_used" };
      if (Number(transfer.expiresAt || 0) < Date.now()) return { error: "transfer_expired" };
      const roomRef = db.collection("rooms").doc(String(transfer.roomCode || ""));
      const roomSnap = await tx.get(roomRef);
      const members = roomSnap.exists && Array.isArray(roomSnap.data().members) ? roomSnap.data().members.map(String) : [];
      if (!roomSnap.exists || !members.includes(String(transfer.uid || "")) || members.length < 1 || members.length > 2) {
        return { error: "room_membership_changed" };
      }
      tx.update(transferRef, { used: true, usedAt: Date.now() });
      return { uid: String(transfer.uid), roomCode: String(transfer.roomCode) };
    });
    if (result.error) {
      const messages = {
        transfer_not_found: "Ссылка для переноса не найдена. Создайте новую.",
        transfer_used: "Эта ссылка уже использована. Создайте новую.",
        transfer_expired: "Срок ссылки истёк. Создайте новую.",
        room_membership_changed: "Доступ к комнате изменился. Создайте новую ссылку из комнаты."
      };
      return sendError(res, 410, result.error, messages[result.error]);
    }
    const customToken = await getAuth().createCustomToken(result.uid, { roomTransfer: true });
    res.setHeader("Cache-Control", "no-store");
    return res.json({ ok: true, customToken, roomCode: result.roomCode });
  } catch (error) {
    console.error("Room transfer redemption failed:", error.message);
    return sendError(res, 503, "room_transfer_redeem_failed", "Не удалось восстановить комнату. Создайте новую ссылку.");
  }
});

async function configureWebhook(attempt = 0) {
  if (!BOT_TOKEN || !WEBHOOK_URL) {
    console.error("Telegram webhook not configured: bot token or backend URL is missing");
    return false;
  }
  try {
    const response = await fetch("https://api.telegram.org/bot" + BOT_TOKEN + "/setWebhook", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        url: WEBHOOK_URL,
        secret_token: WEBHOOK_KEY,
        allowed_updates: ["message", "callback_query", "chat_member"]
      }),
      signal: AbortSignal.timeout(10000)
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || result.ok !== true) {
      const error = new Error(String(result.description || "Telegram setWebhook HTTP " + response.status));
      error.retryable = response.status === 429 || response.status >= 500;
      throw error;
    }
    console.log("Telegram webhook configured" + (attempt ? " after retry " + attempt : ""));
    return true;
  } catch (error) {
    const retryable = error.retryable === true || /fetch failed|timeout|network|ECONN|EAI_AGAIN/i.test(String(error && error.message || ""));
    console.error("Telegram webhook setup failed:", error.message);
    if (retryable && attempt < 5) {
      const delayMs = [3000, 8000, 15000, 30000, 60000][attempt];
      const timer = setTimeout(() => configureWebhook(attempt + 1), delayMs);
      if (timer && typeof timer.unref === "function") timer.unref();
    }
    return false;
  }
}

/* Shared invitation identity: the same bearer invite maps Telegram WebView and Safari
   to one Firebase UID, so one human cannot consume both room slots. */
function validRoomCode(value) {
  return typeof value === "string" && /^[A-Z0-9]{4}(?:-[A-Z0-9]{4}){2}$/.test(value);
}
function inviteHash(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}
app.post("/api/rooms/invite", async (req, res) => {
  if (!firebaseReady) return sendError(res, 503, "firebase_not_configured", "Сервер комнаты ещё не настроен.");
  const user = await firebaseUser(req, res);
  if (!user) return;
  const roomCode = String(req.body && req.body.roomCode || "").trim().toUpperCase();
  if (!validRoomCode(roomCode)) return sendError(res, 400, "invalid_room_code", "Некорректный код комнаты.");
  try {
    const db = getFirestore();
    const roomRef = db.collection("rooms").doc(roomCode);
    const room = await roomRef.get();
    if (!room.exists || !(room.data().members || []).includes(user.uid)) {
      return sendError(res, 403, "room_owner_required", "Создать приглашение может только участник этой комнаты.");
    }
    const token = crypto.randomBytes(32).toString("base64url");
    const participantUid = "naedine_" + crypto.randomBytes(18).toString("hex");
    const expiresAt = Date.now() + 7 * 24 * 60 * 60 * 1000;
    await db.collection("roomInvites").doc(inviteHash(token)).create({
      roomCode, ownerUid: user.uid, participantUid, expiresAt,
      createdAt: FieldValue.serverTimestamp()
    });
    return res.json({ ok: true, token, expiresAt });
  } catch (error) {
    console.error("Room invite creation failed:", error.message);
    return sendError(res, 500, "room_invite_create_failed", "Не удалось подготовить приглашение. Попробуйте ещё раз.");
  }
});

app.post("/api/rooms/redeem", async (req, res) => {
  if (!firebaseReady) return sendError(res, 503, "firebase_not_configured", "Сервер комнаты ещё не настроен.");
  const token = String(req.body && req.body.token || "");
  if (token.length < 40 || token.length > 100) return sendError(res, 400, "invalid_invite", "Ссылка-приглашение некорректна.");
  try {
    const db = getFirestore();
    const inviteRef = db.collection("roomInvites").doc(inviteHash(token));
    const result = await db.runTransaction(async (tx) => {
      const inviteSnap = await tx.get(inviteRef);
      if (!inviteSnap.exists) {
        const error = new Error("Приглашение не найдено или уже недействительно.");
        error.code = "invite_not_found";
        throw error;
      }
      const invite = inviteSnap.data();
      if (!invite.expiresAt || invite.expiresAt < Date.now()) {
        const error = new Error("Срок действия приглашения истёк. Попросите отправить новую ссылку.");
        error.code = "invite_expired";
        throw error;
      }
      const roomRef = db.collection("rooms").doc(invite.roomCode);
      const roomSnap = await tx.get(roomRef);
      if (!roomSnap.exists) {
        const error = new Error("Комната больше не существует.");
        error.code = "room_not_found";
        throw error;
      }
      const members = Array.isArray(roomSnap.data().members) ? roomSnap.data().members : [];
      if (members.includes(invite.participantUid)) {
        return { roomCode: invite.roomCode, participantUid: invite.participantUid };
      }
      if (members.length !== 1 || members[0] !== invite.ownerUid) {
        const error = new Error("В этой комнате уже есть второй участник. Попросите владельца создать новую комнату.");
        error.code = "room_full";
        throw error;
      }
      tx.update(roomRef, { members: [invite.ownerUid, invite.participantUid] });
      return { roomCode: invite.roomCode, participantUid: invite.participantUid };
    });
    const customToken = await getAuth().createCustomToken(result.participantUid);
    return res.json({ ok: true, roomCode: result.roomCode, customToken });
  } catch (error) {
    const code = error.code || "invite_redeem_failed";
    const status = code === "invite_not_found" || code === "invite_expired" ? 404
      : code === "room_full" ? 409 : code === "room_not_found" ? 404 : 500;
    if (status === 500) console.error("Room invite redemption failed:", error.message);
    return sendError(res, status, code, error.message || "Не удалось открыть приглашение.");
  }
});

app.listen(process.env.PORT || 10000, "0.0.0.0", () => {
  console.log("Naedine Telegram access API started");
  configureWebhook(0);
});
