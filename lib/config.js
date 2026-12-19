// config.js
// Thin wrapper over Mailspring's AppEnv.config for the plugin's settings.
// Keys live under the "spoofGuard.*" namespace. Only required by Mailspring-side
// code (not the analyzer), so it's safe to reference the global AppEnv here.

'use strict';

function cfg() {
  // AppEnv is a renderer global in Mailspring.
  return (typeof AppEnv !== 'undefined') ? AppEnv.config : null;
}

function getRaw(key, def) {
  try {
    var c = cfg();
    if (!c) return def;
    var v = c.get('spoofGuard.' + key);
    return (v === undefined || v === null) ? def : v;
  } catch (e) {
    return def;
  }
}

function set(key, val) {
  try {
    var c = cfg();
    if (c) c.set('spoofGuard.' + key, val);
  } catch (e) { /* ignore */ }
}

function observe(cb) {
  try {
    var c = cfg();
    if (c) return c.observe('spoofGuard', cb);
  } catch (e) { /* ignore */ }
  return { dispose: function () {} };
}

// Splits a textarea value into a clean, lower-cased list. Lines starting with
// "#" are comments.
function parseList(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map(function (line) { return line.replace(/#.*$/, ''); })
    .join(' ')
    .split(/[\s,;]+/)
    .map(function (s) { return s.trim().toLowerCase(); })
    .filter(Boolean);
}

// Appends an entry to one of the list settings (used by the badge's
// "Trust sender" / "Block sender" buttons). No-op if already present.
function addToList(key, entry) {
  var e = String(entry || '').trim().toLowerCase();
  if (!e) return false;
  var current = String(getRaw(key, '') || '');
  if (parseList(current).indexOf(e) !== -1) return false;
  set(key, (current.replace(/\s+$/, '') + (current.trim() ? '\n' : '') + e));
  return true;
}

function removeFromList(key, entry) {
  var e = String(entry || '').trim().toLowerCase();
  var current = String(getRaw(key, '') || '');
  var lines = current.split(/\r?\n/).filter(function (l) { return l.trim().toLowerCase() !== e; });
  set(key, lines.join('\n'));
}

// Normalised settings object used by the rest of the plugin.
function get() {
  return {
    enabled: getRaw('enabled', true) !== false,
    trustedSenders: parseList(getRaw('trustedSendersText', '')),
    blockSenders: parseList(getRaw('blockSendersText', '')),
    myDomains: parseList(getRaw('myDomainsText', '')),
    autoSpam: getRaw('autoSpam', false) === true,
    autoSpamLevel: getRaw('autoSpamLevel', 'very-high'),
    deepScan: getRaw('deepScan', true) !== false,
    onlineChecks: getRaw('onlineChecks', false) === true,
    // v0.2
    verifyAuth: getRaw('verifyAuth', true) !== false,       // local SPF/DKIM/DMARC over DNS
    checkContacts: getRaw('checkContacts', true) !== false, // address-book impersonation
    scanQr: getRaw('scanQr', true) !== false,               // read QR codes in message images
    threadIcons: getRaw('threadIcons', true) !== false,     // warning icon in the thread list
    aiAuto: getRaw('aiAuto', false) === true,               // auto-ask on-device AI for suspicious+ mail
  };
}

var LEVEL_SCORE = { 'suspicious': 20, 'high': 45, 'very-high': 70 };
function thresholdScore(level) {
  return LEVEL_SCORE[level] || 70;
}

module.exports = {
  get: get,
  getRaw: getRaw,
  set: set,
  observe: observe,
  parseList: parseList,
  addToList: addToList,
  removeFromList: removeFromList,
  thresholdScore: thresholdScore,
};
