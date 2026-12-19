// spam-mover.js
// Background scanning of new mail, the optional opt-in auto-move of high-risk
// mail to the Spam folder, and the manual "scan inbox now" sweep.
//
// Triggers (all gated by settings):
//   - maybeMove(): called by the badge after it analyzes a message you open.
//   - DatabaseStore listener: analyzes NEW inbox mail as it arrives — instantly
//     (feeds the thread-list warning icons), plus an optional throttled deep
//     pass that fetches full headers and verifies SPF/DKIM/DMARC.
//   - scanInboxNow(): a manual, user-initiated sweep of existing inbox mail.
//
// Safety: auto-move only acts when enabled; never touches allow-listed senders
// or your own sent mail; only mail currently in the Inbox (never Sent/Spam/
// Trash); a per-message guard prevents repeats. If anything is uncertain, it
// does nothing.

'use strict';

var mailspring = require('mailspring-exports');
var Actions = mailspring.Actions;
var TaskFactory = mailspring.TaskFactory;
var DatabaseStore = mailspring.DatabaseStore;
var CategoryStore = mailspring.CategoryStore;
var AccountStore = mailspring.AccountStore;
var Thread = mailspring.Thread;
var Message = mailspring.Message;

var analyzer = require('./analyzer');
var config = require('./config');
var cache = require('./result-cache');
var services = require('./services');

var LEVEL_RANK = { 'low': 0, 'suspicious': 1, 'high': 2, 'very-high': 3 };
var START = Date.now();
var processed = {};       // message.id -> true (move already decided)
var seen = {};            // message.id -> true (already scanned in background)
var unsubscribe = null;

// --- helpers ---------------------------------------------------------------

function threadHasRole(thread, role) {
  try {
    return (thread.categories || []).some(function (c) { return c && c.role === role; });
  } catch (e) {
    return false;
  }
}

function inInbox(thread) {
  return !!thread && threadHasRole(thread, 'inbox') &&
    !threadHasRole(thread, 'spam') && !threadHasRole(thread, 'trash');
}

function moveToSpam(thread, message, result) {
  try {
    if (!CategoryStore.getSpamCategory(message.accountId)) return false; // no Spam folder
    var tasks = TaskFactory.tasksForMarkingAsSpam({ threads: [thread], source: 'SpoofGuard' });
    if (tasks && tasks.length) {
      Actions.queueTasks(tasks);
      console.log('[SpoofGuard] moved to Spam (risk ' + result.score + ')');
      return true;
    }
  } catch (e) {
    console.error('[SpoofGuard] moveToSpam', e);
  }
  return false;
}

// Shared decision core. requireAutoSpam=false lets the manual sweep run even
// when the background auto-move toggle is off.
function decideAndMove(message, thread, result, requireAutoSpam) {
  try {
    var c = config.get();
    if (!c.enabled) return false;
    if (requireAutoSpam && !c.autoSpam) return false;
    if (!message || !thread || !result) return false;
    if (message.draft) return false;
    if (processed[message.id]) return false;
    if (result.details && result.details.allowListed) return false;
    // Never act on the user's own sent mail.
    if (result.details && result.details.sentByMe) return false;
    // For mail from the user's OWN address, only act on a raw-verified result —
    // the instant (pre-fetch) pass can't yet see the Received headers that
    // distinguish a genuine sent copy from an inbound spoof.
    if (result.details && result.details.fromMyAddress &&
        result.details.authStatus === 'pending') return false;
    var rank = (result.levelRank != null) ? result.levelRank : (LEVEL_RANK[result.level] || 0);
    if (rank < LEVEL_RANK[c.autoSpamLevel]) return false;
    if (!inInbox(thread)) return false;
    processed[message.id] = true;
    return moveToSpam(thread, message, result);
  } catch (e) {
    console.error('[SpoofGuard] decideAndMove', e);
    return false;
  }
}

// Called by the badge (on-view). Requires the auto-move toggle.
function maybeMove(message, thread, result) {
  decideAndMove(message, thread, result, true);
}

// --- background deep-scan queue (throttled, one at a time) ------------------

var deepQueue = [];
var deepQueued = {};
var deepBusy = false;

function enqueueDeep(message) {
  if (deepQueued[message.id] || processed[message.id]) return;
  if (deepQueue.length > 200) return; // a sync storm must not queue thousands of fetches
  deepQueued[message.id] = true;
  deepQueue.push(message);
  processDeep();
}

function processDeep() {
  if (deepBusy) return;
  var message = deepQueue.shift();
  if (!message) return;
  deepBusy = true;

  DatabaseStore.find(Thread, message.threadId).then(function (thread) {
    if (!inInbox(thread) || processed[message.id]) return null;
    return services.analyzeFull(message, services.optionsForMessage(message), { timeoutMs: 60000 })
      .then(function (result) { decideAndMove(message, thread, result, true); });
  }).catch(function (e) {
    console.warn('[SpoofGuard] deep-scan skipped:', e && e.message);
  }).then(function () {
    deepBusy = false;
    delete deepQueued[message.id];
    if (deepQueue.length) setTimeout(processDeep, 1500); // be gentle on the server
  });
}

// --- background listener ----------------------------------------------------

function analyzeNew(message) {
  if (!message || seen[message.id] || message.draft) return;
  var when = message.date ? new Date(message.date).getTime() : 0;
  if (when && when < START - 60 * 60 * 1000) return; // only mail that arrived around/after launch
  seen[message.id] = true;

  var c = config.get();
  DatabaseStore.find(Thread, message.threadId).then(function (thread) {
    if (!inInbox(thread)) return;
    // Instant pass: catches content scams (sextortion, malware names, ClickFix…)
    // right away and gives the thread list its warning icon.
    var result = analyzer.analyzeMessage(message, services.optionsForMessage(message));
    cache.put(message.id, message.threadId, result, false);
    // Auto-move only touches mail that arrived since launch (never history).
    var arrivedSinceLaunch = !when || when >= START - 60 * 1000;
    if (c.autoSpam && message.unread && arrivedSinceLaunch) {
      decideAndMove(message, thread, result, true);
      if (!processed[message.id] && c.deepScan) enqueueDeep(message);
    }
  }).catch(function (e) { console.error('[SpoofGuard] scan', e); });
}

function onDataChanged(change) {
  try {
    var c = config.get();
    if (!c.enabled || (!c.autoSpam && !c.threadIcons)) return;
    if (!change || change.type === 'unpersist') return;
    // objectClass is the model class NAME (string) in current Mailspring.
    if (change.objectClass !== Message.name && change.objectClass !== Message) return;
    (change.objects || []).forEach(analyzeNew);
  } catch (e) {
    console.error('[SpoofGuard] onDataChanged', e);
  }
}

function start() {
  try {
    if (unsubscribe || !DatabaseStore) return;
    unsubscribe = DatabaseStore.listen(onDataChanged);
  } catch (e) {
    console.error('[SpoofGuard] scanner start', e);
  }
}

function stop() {
  try { if (unsubscribe) unsubscribe(); } catch (e) { /* ignore */ }
  unsubscribe = null;
  deepQueue = [];
  deepQueued = {};
}

// --- manual "scan inbox now" ------------------------------------------------

function latestMessage(messages) {
  if (!messages || !messages.length) return null;
  var best = messages[0];
  messages.forEach(function (m) {
    if (m && m.date && best.date && new Date(m.date) > new Date(best.date)) best = m;
  });
  return best;
}

function scanThread(thread, total) {
  if (threadHasRole(thread, 'spam') || threadHasRole(thread, 'trash')) return Promise.resolve();
  return DatabaseStore.findAll(Message)
    .where(Message.attributes.threadId.equal(thread.id))
    .then(function (messages) {
      var message = latestMessage(messages);
      if (!message) return;
      total.scanned++;
      var hit = cache.get(message.id);
      var result = hit && hit.full ? hit.result
        : analyzer.analyzeMessage(message, services.optionsForMessage(message));
      if (!hit) cache.put(message.id, message.threadId, result, false);
      // Manual sweep doesn't require the auto-move toggle (user clicked Scan).
      if (decideAndMove(message, thread, result, false)) total.moved++;
    });
}

function scanAccountInbox(account, total) {
  var inbox = CategoryStore.getInboxCategory(account.id);
  if (!inbox || !CategoryStore.getSpamCategory(account.id)) return Promise.resolve();
  return DatabaseStore.findAll(Thread)
    .where(Thread.attributes.categories.contains(inbox.id))
    .limit(2000)
    .then(function (threads) {
      return threads.reduce(function (p, thread) {
        return p.then(function () { return scanThread(thread, total); });
      }, Promise.resolve());
    });
}

// Returns a Promise<{ scanned, moved }>.
function scanInboxNow() {
  var total = { scanned: 0, moved: 0 };
  var accounts;
  try { accounts = AccountStore.accounts() || []; } catch (e) { accounts = []; }
  return accounts.reduce(function (p, account) {
    return p.then(function () {
      return scanAccountInbox(account, total).catch(function (e) {
        console.error('[SpoofGuard] scanInbox account', e);
      });
    });
  }, Promise.resolve()).then(function () { return total; });
}

module.exports = {
  maybeMove: maybeMove,
  start: start,
  stop: stop,
  scanInboxNow: scanInboxNow,
};
