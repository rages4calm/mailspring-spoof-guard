// services.js
// Mailspring-side plumbing shared by the badge and the background scanner:
//   - fetching a message's raw source (GetMessageRFC2822Task) into a private
//     temp folder, de-duplicated and always cleaned up
//   - the shared DNS resolver and reputation checker
//   - address-book lookups (ContactStore) for contact-impersonation checks
//   - analyzeFull(): raw fetch + the full pipeline + cache
//
// Mailspring API notes (verified against the bundled 2.0.2 source):
//   GetMessageRFC2822Task({ messageId, accountId, filepath }) writes the .eml
//   to `filepath`; TaskQueue.waitForPerformRemote(task) resolves when done.
//   ContactStore.searchContacts(text, { limit }) returns contacts you have
//   exchanged mail with (refs > 0), matched on name or email.

'use strict';

var mailspring = require('mailspring-exports');
var Actions = mailspring.Actions;
var TaskQueue = mailspring.TaskQueue;
var GetMessageRFC2822Task = mailspring.GetMessageRFC2822Task;

var config = require('./config');
var cache = require('./result-cache');
var pipeline = require('./pipeline');
var resolverMod = require('./verify/resolver');
var reputationMod = require('./reputation');
var domains = require('./analyzer/domains');

var resolver = resolverMod.create({ timeoutMs: 4000 });
var reputation = reputationMod.create();

// --- raw source -----------------------------------------------------------------

var tmpDir = null;
function privateTmpDir() {
  if (tmpDir) return tmpDir;
  var fs = require('fs');
  var os = require('os');
  var path = require('path');
  // A private, per-session folder (mode 0700 where the OS supports it) so the
  // raw message never sits in a shared temp location under a guessable name.
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spoofguard-'));
  try { fs.chmodSync(tmpDir, 448); } catch (e) { /* Windows ignores modes */ }
  return tmpDir;
}

function removeLater(filepath) {
  var fs = require('fs');
  // The task may still write the file after we gave up waiting: sweep it later.
  setTimeout(function () { try { fs.unlinkSync(filepath); } catch (e) { /* gone */ } }, 120000);
}

var inflight = new Map(); // messageId -> Promise<byteString>

function fetchRawSource(message, timeoutMs) {
  if (!GetMessageRFC2822Task) return Promise.reject(new Error('raw source not available in this Mailspring'));
  if (inflight.has(message.id)) return inflight.get(message.id);
  var fs = require('fs');
  var path = require('path');
  var crypto = require('crypto');
  var filepath = path.join(privateTmpDir(), crypto.randomBytes(8).toString('hex') + '.eml');

  var p = new Promise(function (resolve, reject) {
    var done = false;
    var timer = setTimeout(function () {
      if (done) return;
      done = true;
      removeLater(filepath);
      reject(new Error('raw fetch timed out'));
    }, timeoutMs || 45000);
    try {
      var task = new GetMessageRFC2822Task({ messageId: message.id, accountId: message.accountId, filepath: filepath });
      Actions.queueTask(task);
      TaskQueue.waitForPerformRemote(task).then(function () {
        if (done) return;
        done = true;
        clearTimeout(timer);
        try {
          // Read as bytes: DKIM verification needs the exact octets.
          var raw = fs.readFileSync(filepath).toString('latin1');
          try { fs.unlinkSync(filepath); } catch (e) { removeLater(filepath); }
          resolve(raw);
        } catch (e) { reject(e); }
      }, function (e) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        removeLater(filepath);
        reject(e);
      });
    } catch (e) {
      done = true;
      clearTimeout(timer);
      reject(e);
    }
  });
  inflight.set(message.id, p);
  p.then(function () { inflight.delete(message.id); }, function () { inflight.delete(message.id); });
  return p;
}

function cleanupTmp() {
  if (!tmpDir) return;
  try { require('fs').rmSync(tmpDir, { recursive: true, force: true }); } catch (e) { /* best effort */ }
  tmpDir = null;
}

// --- address book -------------------------------------------------------------

function lookupContacts(displayName, email) {
  var ContactStore = mailspring.ContactStore;
  if (!ContactStore || !ContactStore.searchContacts || !displayName) {
    return Promise.resolve({ contacts: [], knownSender: false });
  }
  var name = String(displayName).trim();
  if (domains.normalizeName(name).split(' ').length < 2) return Promise.resolve({ contacts: [], knownSender: false });
  return Promise.all([
    ContactStore.searchContacts(name, { limit: 10 }),
    email ? ContactStore.searchContacts(email, { limit: 3 }) : Promise.resolve([]),
  ]).then(function (r) {
    var lower = String(email || '').toLowerCase();
    return {
      contacts: (r[0] || []).map(function (c) { return { name: c.name, email: c.email }; }),
      knownSender: (r[1] || []).some(function (c) { return String(c.email || '').toLowerCase() === lower; }),
    };
  }).catch(function () { return { contacts: [], knownSender: false }; });
}

// --- per-message options ----------------------------------------------------------

// Is this the user's own sent mail (Sent folder + own From)?
// Mailspring >= 1.25: Message has a `folders` map and categories(), not `folder`.
function sentByMe(message) {
  try {
    var inSent = typeof message.categories === 'function'
      ? message.categories().some(function (c) { return c && c.role === 'sent'; })
      : !!(message.folder && message.folder.role === 'sent');
    var fromMe = typeof message.isFromMe === 'function' ? message.isFromMe() : false;
    return !!(inSent && fromMe);
  } catch (e) {
    return false;
  }
}

function optionsForMessage(message) {
  var c = config.get();
  var acct = null;
  try {
    var AccountStore = mailspring.AccountStore;
    if (AccountStore && AccountStore.accountForId) acct = AccountStore.accountForId(message.accountId);
  } catch (e) { /* ignore */ }
  return {
    accountEmail: acct ? acct.emailAddress : null,
    accountName: acct ? acct.name : null,
    accountAliases: acct ? (acct.aliases || []) : [],
    sentByMe: sentByMe(message),
    trustedSenders: c.trustedSenders,
    blockSenders: c.blockSenders,
    trustedDomains: c.myDomains,
  };
}

// --- pipeline -------------------------------------------------------------------

function deps() {
  var c = config.get();
  return {
    resolver: resolver,
    verifyAuth: c.verifyAuth,
    reputation: reputation,
    onlineChecks: c.onlineChecks,
    lookupContacts: c.checkContacts ? lookupContacts : null,
    scanQr: c.scanQr,
  };
}

// Full, verified analysis of a message (cached).
function analyzeFull(message, options, opts) {
  opts = opts || {};
  var hit = cache.get(message.id);
  if (hit && hit.full && !opts.force) return Promise.resolve(hit.result);
  return fetchRawSource(message, opts.timeoutMs).then(function (raw) {
    return pipeline.fullAnalysis(raw, options, deps());
  }).then(function (result) {
    cache.put(message.id, message.threadId, result, true);
    return result;
  });
}

// Instant analysis (+ address-book check), cached unless a full result exists.
function analyzeQuick(message, options) {
  return pipeline.quickAnalysis(message, options, deps()).then(function (result) {
    cache.put(message.id, message.threadId, result, false);
    return result;
  });
}

module.exports = {
  fetchRawSource: fetchRawSource,
  analyzeFull: analyzeFull,
  analyzeQuick: analyzeQuick,
  lookupContacts: lookupContacts,
  optionsForMessage: optionsForMessage,
  cleanupTmp: cleanupTmp,
  resolver: resolver,
};
