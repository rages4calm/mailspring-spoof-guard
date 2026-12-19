// result-cache.js
// In-memory cache of analysis results, keyed by message id and indexed by
// thread, shared by the badge, the background scanner and the thread-list icon.
//
// - Re-opening a message shows its full (SPF/DKIM/DMARC-verified) result at
//   once instead of fetching the raw source again.
// - The thread-list icon reads the worst result for each thread.
// - Cleared whenever Spoof Guard's settings change (lists, thresholds), so a
//   stale verdict never outlives the rule that produced it.
//
// Only results are kept (score, level, signals, a few header facts) — never the
// message source or body.

'use strict';

var MAX = 1500;
var byMessage = new Map();   // messageId -> { result, threadId, full }
var listeners = new Set();
var notifyTimer = null;

function notify() {
  if (notifyTimer) return;
  notifyTimer = setTimeout(function () {
    notifyTimer = null;
    listeners.forEach(function (fn) {
      try { fn(); } catch (e) { /* a listener must not break the others */ }
    });
  }, 50);
}

// full=true marks a raw-source (verified) result; a later instant result never
// overwrites a full one.
function put(messageId, threadId, result, full) {
  if (!messageId || !result) return;
  var prev = byMessage.get(messageId);
  if (prev && prev.full && !full) return;
  byMessage.delete(messageId);
  byMessage.set(messageId, { result: result, threadId: threadId || null, full: !!full });
  if (byMessage.size > MAX) byMessage.delete(byMessage.keys().next().value);
  notify();
}

function get(messageId) {
  var e = byMessage.get(messageId);
  return e ? e : null;
}

// Worst cached result among a thread's messages (or null).
function worstForThread(threadId) {
  var worst = null;
  byMessage.forEach(function (e) {
    if (e.threadId !== threadId) return;
    if (!worst || (e.result.score || 0) > (worst.score || 0)) worst = e.result;
  });
  return worst;
}

function clear() {
  byMessage.clear();
  notify();
}

function listen(fn) {
  listeners.add(fn);
  return function () { listeners.delete(fn); };
}

module.exports = { put: put, get: get, worstForThread: worstForThread, clear: clear, listen: listen };
