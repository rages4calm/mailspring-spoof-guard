// resolver.js
// A small DNS facade used by the DKIM / SPF / DMARC verifiers and the
// reputation checks. It normalises Node's DNS errors into three outcomes:
//
//   resolves to an array      -> records found
//   resolves to []            -> the name or record type does not exist
//                                (NXDOMAIN / NODATA: an authoritative "no")
//   rejects with err.temp=true -> could not get an answer (timeout, SERVFAIL,
//                                offline). Verifiers turn this into "temperror"
//                                and never into a failure verdict.
//
// Answers are cached for the session and every query is time-limited, so a slow
// resolver can never hang the message view. Tests inject a fake with the same
// four methods.

'use strict';

var NOT_FOUND = { ENOTFOUND: 1, ENODATA: 1, NXDOMAIN: 1, NOTFOUND: 1 };

function tempError(cause) {
  var e = new Error('DNS temporary failure' + (cause && cause.code ? ' (' + cause.code + ')' : ''));
  e.temp = true;
  e.code = cause && cause.code;
  return e;
}

function create(opts) {
  opts = opts || {};
  var timeoutMs = opts.timeoutMs || 4000;
  var maxEntries = opts.maxEntries || 2000;
  var dns = opts.dns || require('dns').promises;
  var cache = new Map(); // key -> Promise

  function query(type, name, fn) {
    var key = type + ':' + String(name).toLowerCase();
    if (cache.has(key)) return cache.get(key);
    var p = new Promise(function (resolve, reject) {
      var done = false;
      var t = setTimeout(function () {
        if (done) return;
        done = true;
        reject(tempError({ code: 'ETIMEOUT' }));
      }, timeoutMs);
      Promise.resolve().then(fn).then(function (v) {
        if (done) return;
        done = true;
        clearTimeout(t);
        resolve(v || []);
      }, function (err) {
        if (done) return;
        done = true;
        clearTimeout(t);
        if (err && NOT_FOUND[err.code]) resolve([]);
        else reject(tempError(err));
      });
    });
    // Don't cache temporary failures: the next message should try again.
    p.catch(function () { cache.delete(key); });
    if (cache.size >= maxEntries) cache.delete(cache.keys().next().value);
    cache.set(key, p);
    return p;
  }

  return {
    // -> [[chunk, chunk], ...]
    resolveTxt: function (name) { return query('txt', name, function () { return dns.resolveTxt(name); }); },
    resolve4: function (name) { return query('a', name, function () { return dns.resolve4(name); }); },
    resolve6: function (name) { return query('aaaa', name, function () { return dns.resolve6(name); }); },
    // -> [{ exchange, priority }]
    resolveMx: function (name) { return query('mx', name, function () { return dns.resolveMx(name); }); },
  };
}

// Joins TXT chunks and returns the records as strings.
function txtStrings(records) {
  return (records || []).map(function (chunks) {
    return Array.isArray(chunks) ? chunks.join('') : String(chunks);
  });
}

module.exports = { create: create, txtStrings: txtStrings, tempError: tempError };
