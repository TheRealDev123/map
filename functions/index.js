const { onRequest } = require('firebase-functions/v2/https');
const { initializeApp } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore, FieldValue, Timestamp } = require('firebase-admin/firestore');
const express = require('express');
const crypto = require('node:crypto');

initializeApp();
const db = getFirestore();
const app = express();
app.use(express.json({ limit: '256kb' }));
app.disable('x-powered-by');
// Hosting forwards /api/* paths while direct function URLs strip the function name.
app.use((req, res, next) => { if (req.url === '/api' || req.url.startsWith('/api/')) req.url = req.url.slice(4) || '/'; next(); });
const fail = (status, message) => Object.assign(new Error(message), { status });
const hash = (value) => crypto.createHash('sha256').update(value).digest('hex');
const validId = (value) => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value);
const iso = (value) => value && typeof value.toDate === 'function' ? value.toDate().toISOString() : value;
const allowedOperations = new Set(['data.create', 'data.update', 'data.delete']);

app.use(async (req, res, next) => {
  try {
    const header = req.get('authorization') || '';
    const match = /^Bearer (.+)$/.exec(header);
    if (!match) throw fail(401, 'A Firebase ID token is required.');
    req.identity = await getAuth().verifyIdToken(match[1], true);
    // A revoked device session must not use any API route to mint replacement access.
    if (req.identity.deviceId) {
      await activeDevice(req.identity.uid, req.identity.deviceId);
      await deviceRef(req.identity.uid, req.identity.deviceId).update({ lastActiveAt: FieldValue.serverTimestamp() });
    }
    next();
  } catch (error) { next(error.status ? error : fail(401, 'The Firebase ID token is invalid or expired.')); }
});

async function rateLimit(uid, action, max, windowMs) {
  const now = Date.now();
  const ref = db.collection('rateLimits').doc(`${uid}_${action}`);
  await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const current = snap.exists ? snap.data() : {};
    const count = current.windowEnd > now ? current.count : 0;
    if (count >= max) throw fail(429, 'Too many requests. Wait before trying again.');
    tx.set(ref, { count: count + 1, windowEnd: current.windowEnd > now ? current.windowEnd : now + windowMs });
  });
}
function logActivity(uid, data) {
  return db.collection('users').doc(uid).collection('activity').add({ ...data, createdAt: FieldValue.serverTimestamp() });
}
async function recordActivity(uid, data) {
  try { await logActivity(uid, data); }
  catch (error) { console.error('Activity audit write failed', { uid, action: data.action, message: error.message }); }
}
function userRef(uid) { return db.collection('users').doc(uid); }
function deviceRef(uid, id) { return userRef(uid).collection('devices').doc(id); }
async function activeDevice(uid, id) {
  if (id === 'web') return null;
  if (!validId(id)) throw fail(400, 'A valid deviceId is required.');
  const ref = deviceRef(uid, id); const snap = await ref.get();
  if (!snap.exists || snap.get('status') !== 'active') throw fail(403, 'This device is not authorized or has been revoked.');
  return ref;
}
function requireDeviceIdentity(identity, deviceId) {
  if (identity.deviceId ? identity.deviceId !== deviceId : deviceId !== 'web') throw fail(403, 'The Firebase session is not authenticated as this device. Sign in with the device credential returned during linking.');
}
async function consumeChallenge(uid, deviceId, challengeId, operation, resourceId, mutate) {
  if (!validId(challengeId)) throw fail(400, 'A challengeId is required.');
  const cRef = db.collection('transferChallenges').doc(challengeId);
  const dRef = deviceId === 'web' ? null : deviceRef(uid, deviceId);
  const result = await db.runTransaction(async (tx) => {
    const cSnap = await tx.get(cRef);
    if (!cSnap.exists) throw fail(403, 'Transfer challenge is invalid or already used.');
    const c = cSnap.data();
    if (c.uid !== uid || c.deviceId !== deviceId || c.operation !== operation || c.resourceId !== resourceId || c.used || c.expiresAt.toMillis() <= Date.now()) throw fail(403, 'Transfer challenge is invalid, expired, mismatched, or already used.');
    let dSnap;
    if (dRef) { dSnap = await tx.get(dRef); if (!dSnap.exists || dSnap.get('status') !== 'active') throw fail(403, 'This device is not authorized or has been revoked.'); }
    const value = await mutate(tx);
    tx.update(cRef, { used: true, usedAt: FieldValue.serverTimestamp() });
    if (dRef) tx.update(dRef, { lastActiveAt: FieldValue.serverTimestamp() });
    return value;
  });
  await recordActivity(uid, { action: `transfer.${operation}`, deviceId, status: 'success' });
  return result;
}

app.post('/devices/link-codes', async (req, res, next) => {
  try {
    await rateLimit(req.identity.uid, 'link_code', 5, 15 * 60_000);
    const code = crypto.randomBytes(6).toString('base64url').toUpperCase().slice(0, 8);
    const id = hash(code);
    const expiresAt = Timestamp.fromMillis(Date.now() + 10 * 60_000);
    await db.collection('deviceLinkRequests').doc(id).create({ uid: req.identity.uid, expiresAt, used: false, createdAt: FieldValue.serverTimestamp(), deviceType: typeof req.body.deviceType === 'string' ? req.body.deviceType.slice(0, 40) : 'windows' });
    await recordActivity(req.identity.uid, { action: 'device.link_code_created', status: 'success' });
    res.status(201).json({ code, expiresAt: expiresAt.toDate().toISOString() });
  } catch (e) { next(e); }
});

app.post('/devices/link', async (req, res, next) => {
  try {
    await rateLimit(req.identity.uid, 'link_attempt', 10, 15 * 60_000);
    const code = typeof req.body.code === 'string' ? req.body.code.trim().toUpperCase() : '';
    const deviceName = typeof req.body.deviceName === 'string' ? req.body.deviceName.trim().slice(0, 80) : '';
    const deviceType = typeof req.body.deviceType === 'string' ? req.body.deviceType.trim().slice(0, 40) : 'windows';
    if (!/^[A-Z0-9_-]{8}$/.test(code) || !deviceName) throw fail(400, 'Provide a valid eight-character code and device name.');
    const requestRef = db.collection('deviceLinkRequests').doc(hash(code));
    const deviceId = crypto.randomUUID(); const dRef = deviceRef(req.identity.uid, deviceId);
    await db.runTransaction(async (tx) => {
      const request = await tx.get(requestRef);
      if (!request.exists || request.get('uid') !== req.identity.uid || request.get('used') || request.get('expiresAt').toMillis() <= Date.now()) throw fail(400, 'The code is invalid, expired, already used, or belongs to another account.');
      tx.update(requestRef, { used: true, usedAt: FieldValue.serverTimestamp() });
      tx.create(dRef, { name: deviceName, deviceType: deviceType || request.get('deviceType') || 'windows', status: 'active', linkedAt: FieldValue.serverTimestamp(), lastActiveAt: FieldValue.serverTimestamp() });
    });
    await recordActivity(req.identity.uid, { action: 'device.linked', deviceId, deviceName, status: 'success' });
    const customToken = await getAuth().createCustomToken(req.identity.uid, { deviceId });
    res.status(201).json({ deviceId, name: deviceName, status: 'active', customToken });
  } catch (e) { next(e); }
});

app.get('/devices/status', async (req, res, next) => {
  try {
    const snap = await userRef(req.identity.uid).collection('devices').get();
    res.json({ devices: snap.docs.map((d) => ({ deviceId: d.id, ...d.data(), linkedAt: iso(d.get('linkedAt')), lastActiveAt: iso(d.get('lastActiveAt')), revokedAt: iso(d.get('revokedAt')) })) });
  } catch (e) { next(e); }
});
app.patch('/devices/:deviceId', async (req, res, next) => {
  try {
    const { deviceId } = req.params; if (!validId(deviceId)) throw fail(400, 'Invalid device ID.');
    const ref = deviceRef(req.identity.uid, deviceId);
    const name = typeof req.body.name === 'string' ? req.body.name.trim().slice(0, 80) : '';
    if (!name) throw fail(400, 'A device name is required.');
    await db.runTransaction(async (tx) => { const s = await tx.get(ref); if (!s.exists) throw fail(404, 'Device not found.'); if (s.get('status') !== 'active') throw fail(403, 'Revoked devices cannot be changed.'); tx.update(ref, { name, updatedAt: FieldValue.serverTimestamp() }); });
    await recordActivity(req.identity.uid, { action: 'device.renamed', deviceId, deviceName: name, status: 'success' }); res.json({ deviceId, name });
  } catch (e) { next(e); }
});
app.delete('/devices/:deviceId', async (req, res, next) => {
  try {
    const { deviceId } = req.params; if (!validId(deviceId)) throw fail(400, 'Invalid device ID.');
    const ref = deviceRef(req.identity.uid, deviceId);
    await db.runTransaction(async (tx) => { const s = await tx.get(ref); if (!s.exists) throw fail(404, 'Device not found.'); tx.update(ref, { status: 'revoked', revokedAt: FieldValue.serverTimestamp() }); });
    await recordActivity(req.identity.uid, { action: 'device.revoked', deviceId, status: 'success' }); res.status(204).end();
  } catch (e) { next(e); }
});

app.post('/transfers/challenges', async (req, res, next) => {
  try {
    await rateLimit(req.identity.uid, 'challenge', 60, 60_000);
    const { deviceId, operation, resourceId } = req.body || {};
    if (!validId(deviceId) || !allowedOperations.has(operation) || !validId(resourceId)) throw fail(400, 'Provide valid deviceId, operation, and resourceId.');
    requireDeviceIdentity(req.identity, deviceId);
    await activeDevice(req.identity.uid, deviceId);
    const challengeId = crypto.randomBytes(24).toString('base64url');
    const expiresAt = Timestamp.fromMillis(Date.now() + 2 * 60_000);
    await db.collection('transferChallenges').doc(challengeId).create({ uid: req.identity.uid, deviceId, operation, resourceId, used: false, expiresAt, createdAt: FieldValue.serverTimestamp() });
    res.status(201).json({ challengeId, operation, resourceId, expiresAt: expiresAt.toDate().toISOString() });
  } catch (e) { next(e); }
});

app.get('/data', async (req, res, next) => {
  try {
    const cursor = typeof req.query.updatedAfter === 'string' ? new Date(req.query.updatedAfter) : null;
    let q = userRef(req.identity.uid).collection('data').orderBy('updatedAt', 'desc').limit(100);
    if (cursor && !Number.isNaN(cursor.getTime())) q = userRef(req.identity.uid).collection('data').where('updatedAt', '>', Timestamp.fromDate(cursor)).orderBy('updatedAt').limit(100);
    const snap = await q.get();
    res.json({ items: snap.docs.map((d) => ({ id: d.id, ...d.data(), createdAt: iso(d.get('createdAt')), updatedAt: iso(d.get('updatedAt')) })), hasMore: snap.size === 100 });
  } catch (e) { next(e); }
});
app.post('/data', async (req, res, next) => {
  try {
    const { requestId, title, content, challengeId, deviceId } = req.body || {};
    if (!validId(requestId) || !validId(deviceId) || typeof title !== 'string' || !title.trim() || title.length > 120 || typeof content !== 'string' || content.length > 20_000) throw fail(400, 'Invalid item payload.');
    requireDeviceIdentity(req.identity, deviceId);
    const ref = userRef(req.identity.uid).collection('data').doc(requestId);
    const result = await consumeChallenge(req.identity.uid, deviceId, challengeId, 'data.create', requestId, async (tx) => {
      const existing = await tx.get(ref); if (existing.exists) return { id: ref.id, ...existing.data(), duplicate: true };
      const now = Timestamp.now();
      const item = { title: title.trim(), content, version: 1, createdAt: now, updatedAt: now, updatedByDevice: deviceId };
      tx.create(ref, item); return { id: ref.id, ...item, createdAt: now.toDate().toISOString(), updatedAt: now.toDate().toISOString() };
    });
    result.createdAt = iso(result.createdAt); result.updatedAt = iso(result.updatedAt);
    res.status(201).json(result);
  } catch (e) { next(e); }
});
app.put('/data/:documentId', async (req, res, next) => {
  try {
    const { documentId } = req.params; const { title, content, challengeId, deviceId, expectedUpdatedAt } = req.body || {};
    if (!validId(documentId) || !validId(deviceId) || typeof title !== 'string' || !title.trim() || title.length > 120 || typeof content !== 'string' || content.length > 20_000) throw fail(400, 'Invalid item payload.');
    requireDeviceIdentity(req.identity, deviceId);
    const ref = userRef(req.identity.uid).collection('data').doc(documentId);
    const result = await consumeChallenge(req.identity.uid, deviceId, challengeId, 'data.update', documentId, async (tx) => {
      const snap = await tx.get(ref); if (!snap.exists) throw fail(404, 'Data item not found.');
      if (expectedUpdatedAt && new Date(expectedUpdatedAt).getTime() !== snap.get('updatedAt').toMillis()) throw fail(409, 'This item changed elsewhere. Refresh it before saving.');
      const version = (snap.get('version') || 1) + 1;
      const updatedAt = Timestamp.now();
      tx.update(ref, { title: title.trim(), content, version, updatedAt, updatedByDevice: deviceId }); return { id: documentId, version, updatedAt: updatedAt.toDate().toISOString() };
    });
    res.json(result);
  } catch (e) { next(e); }
});
app.delete('/data/:documentId', async (req, res, next) => {
  try {
    const { documentId } = req.params; const { challengeId, deviceId } = req.body || {};
    if (!validId(documentId) || !validId(deviceId)) throw fail(400, 'Invalid delete request.');
    requireDeviceIdentity(req.identity, deviceId);
    const ref = userRef(req.identity.uid).collection('data').doc(documentId);
    await consumeChallenge(req.identity.uid, deviceId, challengeId, 'data.delete', documentId, async (tx) => { const s = await tx.get(ref); if (!s.exists) throw fail(404, 'Data item not found.'); tx.delete(ref); return true; });
    res.status(204).end();
  } catch (e) { next(e); }
});

app.use((req, res) => res.status(404).json({ error: 'Endpoint not found.' }));
app.use((err, req, res, next) => {
  console.error('API request failed', { path: req.path, status: err.status || 500, message: err.message });
  if (res.headersSent) return next(err);
  res.status(err.status || 500).json({ error: err.status ? err.message : 'Internal server error.' });
});
exports.api = onRequest({ region: 'us-central1', cors: true, maxInstances: 10 }, app);
