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
  // Postfix/Sendmail style "(rdns [ip])": the name the receiving server looked up.
  var rdnsM = fromPart.match(/\(\s*([a-z0-9.-]+\.[a-z]{2,})\.?\s+\[/i);
  var byM = byPart.match(/\sby\s+([^\s;(]+)/i);
  var ip = ipM ? ipM[1].replace(/^::ffff:(?=\d)/i, '') : null;
  return {
    fromHost: fromM ? fromM[1].toLowerCase().replace(/\.$/, '') : null,
    helo: heloM ? heloM[1].toLowerCase().replace(/\.$/, '') : null,
    rdns: rdnsM ? rdnsM[1].toLowerCase() : null,
    ip: ip,
    byHost: byM ? byM[1].toLowerCase().replace(/\.$/, '') : null,
    date: isFinite(date) ? date : null,
  };
}

// Finds the hop where the message entered the receiving organisation: the
// topmost Received header with a public "from" IP that isn't one of the
// receiving organisation's own relays (a separate spam-filter box, say).
//
// Every name in a Received line can be chosen by the sender: the HELO always,
// and the reverse-DNS name too, on any host where the attacker controls the
// PTR record. A hop is skipped as internal only when a name in the receiving
// organisation resolves (A/AAAA) back to that hop's IP. Nobody but the domain's
// owner can make mail.mydomain.com point at their server, so claiming to be
// it no longer hides the real connection.
//
// findConnectingHop(headers, resolver) -> Promise<{ hop, index, total } | null>
function findConnectingHop(headers, resolver) {
  var hops = mime.getHeaderValues(headers, 'Received').map(parseReceived);

  function confirmed(name, ip) {
    if (!resolver) return Promise.resolve(false);
    var fn = ip.indexOf(':') !== -1 ? resolver.resolve6 : resolver.resolve4;
    if (!fn) return Promise.resolve(false);
    return fn.call(resolver, name).then(function (addrs) {
      return (addrs || []).some(function (a) { return String(a).toLowerCase() === ip.toLowerCase(); });
    }, function () { return false; });
  }

  function at(i) {
    if (i >= hops.length) return Promise.resolve(null);
    var h = hops[i];
    if (!isPublicIp(h.ip)) return at(i + 1);
    var byOrg = domains.baseDomain(h.byHost || '');
    var claimed = [h.rdns, h.fromHost, h.helo].filter(function (n, k, all) {
      return n && all.indexOf(n) === k && /[a-z]/i.test(n) && byOrg && domains.baseDomain(n) === byOrg;
    });
    if (!claimed.length) return Promise.resolve({ hop: h, index: i, total: hops.length });
    return Promise.all(claimed.map(function (n) { return confirmed(n, h.ip); })).then(function (ok) {
      if (ok.some(Boolean)) return at(i + 1); // a real internal relay
      return { hop: h, index: i, total: hops.length };
    });
  }
  return at(0);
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
  var received = mime.getHeaderValues(headers, 'Received');
  var top = received.length ? parseReceived(received[0]) : null;
  var conn = null;

  // Signatures are judged as of arrival, not today: a DKIM x= expiry that
  // passes after delivery does not make a real message forged. The newest
  // Received header is written by the user's own server, so its date is the
  // one to trust; a date in the future (bad clock) is ignored.
  var nowMs = opts.now || Date.now();
  var arrived = top && top.date && top.date <= nowMs + 86400000 ? top.date : nowMs;

  var dkimP = dkimMod.verifyAll(parsed, { resolver: resolver, now: arrived });
  var spfP = findConnectingHop(headers, resolver).then(function (c) {
    conn = c;
    return c
      ? spfMod.create(resolver).check({ ip: c.hop.ip, sender: returnPath, helo: c.hop.helo })
      : { result: 'none', reason: 'connecting server not found in the Received headers' };
  });
  var dmarcP = dmarcMod.lookup(fromDomain, orgDomain, resolver);
  var arcP = arcMod.verifyChain(parsed, { resolver: resolver, now: arrived });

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
  findConnectingHop: findConnectingHop,
  isPublicIp: isPublicIp,
};
