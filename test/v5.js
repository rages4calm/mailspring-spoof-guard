// test/v5.js
// Four bugs reported against 0.3.1, each reproduced with a test message:
//  1. The From domain was taken from the first "@domain" in the From line, even
//     inside the display name, so '"x@evil.example" <boss@mydomain.com>' was
//     judged as mail from evil.example.
//  2. The connecting server was found by trusting the HELO name, which the
//     sender chooses: claiming to be mail.mydomain.com skipped the real
//     connection and let a forged Received line below it decide SPF.
//  3. DKIM expiry (x=) was checked against today instead of the arrival time,
//     so real mail turned "forged" once its signature aged out.
//  4. SPF rejected a valid "include:" that ends in a dot.
// Offline: DNS is a fake zone.

'use strict';

var domains = require('../lib/analyzer/domains');
var analyzer = require('../lib/analyzer');
var mime = require('../lib/analyzer/mime');
var verify = require('../lib/verify');
var spf = require('../lib/verify/spf');
var pipeline = require('../lib/pipeline');
var expFx = require('./fixtures/dkim-expiring.json');

var pass = 0, fail = 0;
function check(name, ok, info) {
  if (ok) pass++; else fail++;
  console.log('[' + (ok ? 'PASS' : 'FAIL') + '] ' + name + (info ? '  ' + info : ''));
}
function ids(r) { return r.signals.map(function (s) { return s.id; }); }
function has(r, id) { return ids(r).indexOf(id) !== -1; }
function summary(r) { return '(score ' + r.score + ', ' + r.level + ') ' + ids(r).join(', '); }

function fakeResolver(zone) {
  function get(type, name) {
    var key = type + ' ' + String(name).toLowerCase().replace(/\.$/, '');
    if (zone[key] === 'TEMP') return Promise.reject(Object.assign(new Error('timeout'), { temp: true }));
    return Promise.resolve(zone[key] || []);
  }
  return {
    resolveTxt: function (n) { return get('TXT', n).then(function (r) { return r.map(function (x) { return [x]; }); }); },
    resolve4: function (n) { return get('A', n); },
    resolve6: function (n) { return get('AAAA', n); },
    resolveMx: function (n) { return get('MX', n); },
  };
}

var ZONE = {
  'TXT mydomain.com': ['v=spf1 ip4:198.51.100.0/24 -all'],
  'TXT _dmarc.mydomain.com': ['v=DMARC1; p=reject'],
  'A mail.mydomain.com': ['198.51.100.7'],
  'A filter.mydomain.com': ['198.51.100.20'],
  'TXT exp1._domainkey.mydomain.com': [expFx.key],
  'TXT dotted.example': ['v=spf1 include:_spf.mailer.example. -all'],
  'TXT _spf.mailer.example': ['v=spf1 ip4:192.0.2.10 -all'],
};
var resolver = fakeResolver(ZONE);
var OPTS = { accountEmail: 'me@mydomain.com', accountName: 'Pat Example', trustedDomains: ['mydomain.com'] };

var tests = [];
function t(fn) { tests.push(fn); }

// --- 1. From address parsing ----------------------------------------------------
t(function () {
  var cases = [
    ['"x@evil.example" <boss@mydomain.com>', 'mydomain.com', 'boss@mydomain.com'],
    ['x@evil.example <boss@mydomain.com>', 'mydomain.com', 'boss@mydomain.com'],
    ['"Bob <x@evil.example>" <boss@mydomain.com>', 'mydomain.com', 'boss@mydomain.com'],
    ['boss@mydomain.com (x@evil.example)', 'mydomain.com', 'boss@mydomain.com'],
    ['"Bob" <bob@mail.example.com>', 'mail.example.com', 'bob@mail.example.com'],
    ['bob@example.com', 'example.com', 'bob@example.com'],
    ['<bob@example.com>', 'example.com', 'bob@example.com'],
  ];
  cases.forEach(function (c) {
    var d = domains.extractDomain(c[0]);
    var e = domains.extractEmail(c[0]);
    check('From ' + c[0] + ' -> ' + c[2], d === c[1] && e === c[2], 'got ' + e + ' / ' + d);
  });
});

t(function () {
  // The attacker's domain passes authentication; the address mail clients
  // show is the user's own.
  var raw = [
    'Received: from out.evil.example (out.evil.example [203.0.113.66]) by mx.mydomain.com with esmtps; Sun, 20 Dec 2026 14:08:41 +0000',
    'Authentication-Results: mx.mydomain.com; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=pass header.from=evil.example',
    'From: "x@evil.example" <boss@mydomain.com>',
    'To: <me@mydomain.com>',
    'Subject: Wire transfer today',
    'Date: Sun, 20 Dec 2026 14:08:00 +0000',
    'Content-Type: text/plain',
    '',
    'Please send the wire today.',
  ].join('\r\n');
  var r = analyzer.analyze(raw, OPTS);
  check('Display name hiding another address: spoof of your own domain is flagged', r.levelRank >= 2 &&
    has(r, 'internal_spoof') && !(r.details.auth && r.details.auth.trusted), summary(r));
  check('...and the display-name address check fires', has(r, 'display_name_email_spoof'), summary(r));
});

// --- 2. HELO is chosen by the sender --------------------------------------------
function forged(topHelo, topRdns) {
  return [
    // Added by the user's own server: the real connection, from the attacker's IP.
    'Received: from ' + topHelo + ' (' + topRdns + ' [203.0.113.66]) by mx.mydomain.com with esmtp; Sun, 20 Dec 2026 14:08:41 +0000',
    // Forged by the attacker: a hop from an address the domain's SPF allows.
    'Received: from smtp.hostco.example (smtp.hostco.example [198.51.100.7]) by mail.mydomain.com with esmtp; Sun, 20 Dec 2026 14:08:30 +0000',
    'Return-Path: <boss@mydomain.com>',
    'From: "Boss" <boss@mydomain.com>',
    'To: <me@mydomain.com>',
    'Subject: Wire transfer today',
    'Date: Sun, 20 Dec 2026 14:08:00 +0000',
    'Content-Type: text/plain',
    '',
    'Please send the wire today.',
  ].join('\r\n');
}
[['mail.mydomain.com', 'unknown'], ['mail.mydomain.com', 'mail.mydomain.com']].forEach(function (c) {
  t(function () {
    var parsed = mime.parseMessage(forged(c[0], c[1]));
    return verify.verifyMessage(parsed, { resolver: resolver }).then(function (la) {
      check('HELO ' + c[0] + ', reverse DNS ' + c[1] + ': SPF is judged on the real IP', la.spf.result === 'fail' &&
        la.connectingIp === '203.0.113.66', 'spf ' + la.spf.result + ' ip ' + la.connectingIp);
      return pipeline.fullAnalysis(forged(c[0], c[1]), OPTS, { verifyAuth: true, resolver: resolver });
    }).then(function (r) {
      check('...and the forged mail is not trusted', r.levelRank >= 2 && !r.details.auth.trusted, summary(r));
    });
  });
});

t(function () {
  // A genuine internal relay whose name resolves to its IP is still skipped.
  var raw = [
    'Received: from filter.mydomain.com (filter.mydomain.com [198.51.100.20]) by mx.mydomain.com with esmtp; Sun, 20 Dec 2026 14:08:41 +0000',
    'Received: from out.sender.example (out.sender.example [192.0.2.55]) by filter.mydomain.com with esmtps; Sun, 20 Dec 2026 14:08:30 +0000',
    'From: <a@sender.example>',
    'Subject: hi',
    '',
    'hi',
  ].join('\r\n');
  return verify.verifyMessage(mime.parseMessage(raw), { resolver: resolver }).then(function (la) {
    check('A real internal relay (name resolves to its IP) is still skipped', la.connectingIp === '192.0.2.55',
      'ip ' + la.connectingIp);
  });
});

// --- 3. DKIM expiry is judged at arrival -----------------------------------------
t(function () {
  var later = Date.parse('2026-12-24T12:00:00Z');
  return verify.verifyMessage(mime.parseMessage(expFx.message), { resolver: resolver, now: later }).then(function (la) {
    var d = la.dkim[0] || {};
    check('A 7-day DKIM signature still passes after it expires, judged at arrival', d.result === 'pass',
      d.result + ' ' + (d.reason || ''));
  });
});

t(function () {
  // Same signature, but the mail arrived after it had expired.
  var late = expFx.message.replace('Mon, 14 Dec 2026 10:00:00 +0000', 'Tue, 22 Dec 2026 10:00:00 +0000');
  return verify.verifyMessage(mime.parseMessage(late), { resolver: resolver, now: Date.parse('2026-12-24T12:00:00Z') })
    .then(function (la) {
      var d = la.dkim[0] || {};
      check('A signature that had already expired when the mail arrived still fails', d.result !== 'pass',
        d.result + ' ' + (d.reason || ''));
    });
});

// --- 4. SPF include with a trailing dot --------------------------------------------
t(function () {
  return spf.create(resolver).check({ ip: '192.0.2.10', sender: 'a@dotted.example', helo: 'x' }).then(function (r) {
    check('"include:_spf.mailer.example." (trailing dot) is valid', r.result === 'pass', r.result + ' ' + (r.reason || ''));
  });
});

tests.reduce(function (p, fn) { return p.then(fn); }, Promise.resolve()).then(function () {
  console.log('\n' + pass + ' passed, ' + fail + ' failed.');
  if (fail) process.exit(1);
}, function (e) {
  console.error(e);
  process.exit(1);
});
