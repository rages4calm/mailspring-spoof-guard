// verify/index.js
// Local email authentication: verifies DKIM signatures, evaluates SPF for the
// connecting server, and computes DMARC — using only DNS. This is what lets the
// plugin judge SPF/DKIM/DMARC itself when the mail host strips or never adds an
// Authentication-Results header, and cross-check that header when it exists.
//
// Network use: DNS queries only (DKIM keys, SPF and DMARC TXT records, and the
// A/MX records SPF needs). No message content is ever sent anywhere.
//
// verifyMessage(parsed, opts) -> Promise<localAuth>
//   parsed: mime.parseMessage() output
//   opts:   { resolver, now, timeoutMs }
//
// localAuth = {
//   ran: true,
//   dkim: [{ domain, selector, result, reason, bodyOk, headersOk, bodyLength,
//            unsignedBodyBytes, timestamp, restoredSubject, ... }],
//   spf:  { result, reason, domain, ip, helo },
//   dmarc:{ result, policy, record, foundAt, dkimAligned, spfAligned },
//   arc:  { result, reason, forged, bodyModified, sets:[{instance,sealer,cv,sealResult}], aar:{} }  (see arc.js)
//   receivedAt: ms epoch of the receiving server's Received header (or null),
// }

'use strict';

var mime = require('../analyzer/mime');
var domains = require('../analyzer/domains');
var dkimMod = require('./dkim');
var spfMod = require('./spf');
var dmarcMod = require('./dmarc');
var arcMod = require('./arc');

// --- Received-chain parsing ----------------------------------------------------

function isPublicIp(ip) {
  if (!ip) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    var p = ip.split('.').map(Number);
    if (p.some(function (n) { return n > 255; })) return false;
    return !(p[0] === 10 || p[0] === 127 || p[0] === 0 || p[0] >= 224 ||
      (p[0] === 192 && p[1] === 168) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127));
  }
  if (ip.indexOf(':') !== -1) {
    var l = ip.toLowerCase();
    return !(l === '::1' || l === '::' || /^f[cd]/.test(l) || /^fe[89ab]/.test(l) || /^::ffff:(10|127|192\.168)\./.test(l));
  }
  return false;
}

// Parses one Received header into { fromHost, helo, ip, byHost, date }.
function parseReceived(value) {
  var v = String(value || '');
  var semi = v.lastIndexOf(';');
  var date = semi !== -1 ? Date.parse(v.slice(semi + 1).trim().replace(/\s*\([^)]*\)\s*$/, '')) : NaN;
  var main = semi !== -1 ? v.slice(0, semi) : v;
  var byIdx = main.search(/\sby\s/i);
  var fromPart = byIdx !== -1 ? main.slice(0, byIdx) : main;
  var byPart = byIdx !== -1 ? main.slice(byIdx) : '';
  var fromM = fromPart.match(/^\s*from\s+([^\s(]+)/i);
  var heloM = fromPart.match(/helo=([^\s)]+)/i) || fromPart.match(/^\s*from\s+([^\s(]+)/i);
  // IPs appear bracketed: [203.0.113.5], [IPv6:2001:db8::1], or (203.0.113.5)
  var ipM = fromPart.match(/\[(?:IPv6:)?([0-9a-f.:]+)\]/i) || fromPart.match(/\((?:[^()]*\s)?(\d{1,3}(?:\.\d{1,3}){3})\)/);
  var byM = byPart.match(/\sby\s+([^\s;(]+)/i);
  var ip = ipM ? ipM[1].replace(/^::ffff:(?=\d)/i, '') : null;
  return {
    fromHost: fromM ? fromM[1].toLowerCase().replace(/\.$/, '') : null,
    helo: heloM ? heloM[1].toLowerCase().replace(/\.$/, '') : null,
    ip: ip,
    byHost: byM ? byM[1].toLowerCase().replace(/\.$/, '') : null,
    date: isFinite(date) ? date : null,
  };
}

// Finds the hop where the message entered the receiving organisation: the
// topmost Received header with a public "from" IP whose sending host isn't part
// of the same organisation as the receiving host (internal relays such as a
// separate spam-filter box are skipped).
function connectingHop(headers) {
  var hops = mime.getHeaderValues(headers, 'Received').map(parseReceived);
  for (var i = 0; i < hops.length; i++) {
    var h = hops[i];
    if (!isPublicIp(h.ip)) continue;
    var fromOrg = domains.baseDomain(h.fromHost || h.helo || '');
    var byOrg = domains.baseDomain(h.byHost || '');
    if (fromOrg && byOrg && fromOrg === byOrg) continue; // internal relay
    return { hop: h, index: i, total: hops.length };
  }
  return null;
}

function withTimeout(promise, ms, fallback) {
  return new Promise(function (resolve) {
    var done = false;
    var t = setTimeout(function () { if (!done) { done = true; resolve(fallback); } }, ms);
    promise.then(function (v) { if (!done) { done = true; clearTimeout(t); resolve(v); } },
      function () { if (!done) { done = true; clearTimeout(t); resolve(fallback); } });
  });
}

function verifyMessage(parsed, opts) {
  opts = opts || {};
  var resolver = opts.resolver;
  var headers = parsed.headers;
  var from = mime.getHeaderValues(headers, 'From')[0] || '';
  var fromDomain = domains.extractDomain(from);
  var orgDomain = domains.baseDomain(fromDomain);
  var returnPath = (mime.getHeaderValues(headers, 'Return-Path')[0] || '').replace(/[<>\s]/g, '');
  var conn = connectingHop(headers);
  var received = mime.getHeaderValues(headers, 'Received');
  var top = received.length ? parseReceived(received[0]) : null;

  var dkimP = dkimMod.verifyAll(parsed, { resolver: resolver, now: opts.now });
  var spfP = conn
    ? spfMod.create(resolver).check({ ip: conn.hop.ip, sender: returnPath, helo: conn.hop.helo })
    : Promise.resolve({ result: 'none', reason: 'connecting server not found in the Received headers' });
  var dmarcP = dmarcMod.lookup(fromDomain, orgDomain, resolver);
  var arcP = arcMod.verifyChain(parsed, { resolver: resolver, now: opts.now });

  var work = Promise.all([dkimP, spfP, dmarcP, arcP]).then(function (r) {
    var dkim = r[0];
    var spf = r[1];
    var dm = r[2];
    var evald = dmarcMod.evaluate({
      fromDomain: fromDomain,
      dkim: dkim,
      spf: spf,
      record: dm.record,
      policy: dm.policy,
      baseDomain: domains.baseDomain,
    });
    if (dm.error && evald.result !== 'pass') evald.result = 'temperror';
    return {
      ran: true,
      dkim: dkim,
      spf: spf,
      dmarc: Object.assign(evald, { record: dm.record ? dm.record.raw : null, foundAt: dm.foundAt || null }),
      arc: r[3],
      connectingIp: conn ? conn.hop.ip : null,
      receivedAt: (top && top.date) || (conn && conn.hop.date) || null,
    };
  });

  return withTimeout(work, opts.timeoutMs || 9000, {
    ran: false,
    reason: 'timed out',
    dkim: [], spf: { result: 'temperror' }, dmarc: { result: 'temperror' }, arc: { result: 'temperror', sets: [], aar: {} },
  });
}

module.exports = {
  verifyMessage: verifyMessage,
  parseReceived: parseReceived,
  connectingHop: connectingHop,
  isPublicIp: isPublicIp,
};
