// test/v6.js
// What 0.3.2 still got wrong about the From line: names that hide the address
// by being encoded, and genuine "via" mail flagged by the revived name check.
// Runs offline: DNS is a fake resolver.

'use strict';

var analyzer = require('../lib/analyzer');
var domains = require('../lib/analyzer/domains');
var pipeline = require('../lib/pipeline');

var pass = 0, fail = 0;
function check(name, ok, info) {
  if (ok) pass++; else fail++;
  console.log('[' + (ok ? 'PASS' : 'FAIL') + '] ' + name + (info ? '  ' + info : ''));
}
function ids(r) { return r.signals.map(function (s) { return s.id; }); }
function has(r, id) { return ids(r).indexOf(id) !== -1; }
function summary(r) { return '(score ' + r.score + ', ' + r.level + ', from ' + r.details.fromDomain + ') ' + ids(r).join(', '); }

var ZONE = {
  'TXT mydomain.com': ['v=spf1 ip4:192.0.2.1 -all'],
  'TXT _dmarc.mydomain.com': ['v=DMARC1; p=reject'],
  'TXT evil.example': ['v=spf1 ip4:203.0.113.66 -all'],
  'TXT _dmarc.evil.example': ['v=DMARC1; p=reject'],
  'TXT docs.example': ['v=spf1 ip4:198.51.100.7 -all'],
  'TXT _dmarc.docs.example': ['v=DMARC1; p=reject'],
  'TXT bank.example': ['v=spf1 ip4:198.51.100.80 -all'],
  'TXT _dmarc.bank.example': ['v=DMARC1; p=reject'],
  'AAAA filter.mydomain.com': ['2001:db8::25'],
};
function get(type, name) { return Promise.resolve(ZONE[type + ' ' + String(name).toLowerCase()] || []); }
var resolver = {
  resolveTxt: function (n) { return get('TXT', n).then(function (r) { return r.map(function (x) { return [x]; }); }); },
  resolve4: function (n) { return get('A', n); },
  resolve6: function (n) { return get('AAAA', n); },
  resolveMx: function (n) { return get('MX', n); },
};
var OPTS = { accountEmail: 'me@mydomain.com', trustedDomains: ['mydomain.com'] };
var DATE = 'Mon, 21 Dec 2026 10:00:00 +0000';
function mail(from, returnPath, received, extra) {
  return pipeline.fullAnalysis(['Return-Path: <' + returnPath + '>'].concat(received.map(function (r) { return 'Received: ' + r + '; ' + DATE; }), extra || [], [
    'From: ' + from, 'To: me@mydomain.com', 'Subject: Quick question', 'Date: ' + DATE, 'Message-ID: <2@x>', '',
    'Are you at your desk?',
  ]).join('\r\n'), OPTS, { resolver: resolver, verifyAuth: true });
}
function encoded(s) { return '=?utf-8?B?' + Buffer.from(s).toString('base64') + '?='; }
var EVIL = ['from evil.example (evil.example [203.0.113.66]) by mx.mydomain.com with ESMTP'];
var DOCS = ['from out.docs.example (out.docs.example [198.51.100.7]) by mx.mydomain.com with ESMTPS'];

var tests = [];
function t(fn) { tests.push(fn); }

// --- mail from your own domain, sent by evil.example ---------------------------
[
  ['plain name (control)', '"The Boss" <boss@mydomain.com>'],
  ['encoded quotes around the address', '=?utf-8?Q?The_Boss_=22?= <boss@mydomain.com> =?utf-8?Q?=22_x=40evil.example?='],
  ['encoded brackets around the address', encoded('The Boss (') + ' <boss@mydomain.com> ' + encoded(') x@evil.example')],
  ['encoded <address> as the name', encoded('<x@evil.example>') + ' <boss@mydomain.com>'],
  ['encoded <address> after the address', '<boss@mydomain.com> ' + encoded('<x@evil.example>')],
  ['quoted mailbox name', '"x@evil.example" <"boss"@mydomain.com>'],
  ['quoted mailbox name with a space', '"x@evil.example" <"the boss"@mydomain.com>'],
  ['a second sender', 'The Boss <boss@mydomain.com>, x <x@evil.example>'],
  ['a second sender, listed last', 'x <x@evil.example>, The Boss <boss@mydomain.com>'],
  ['a second sender, comma in a quoted name', '"Ops, x@evil.example" <x@evil.example>, <boss@mydomain.com>'],
].forEach(function (c) {
  t(function () {
    return mail(c[1], 'x@evil.example', EVIL).then(function (r) {
      var ownFirst = c[0].indexOf('second sender,') === -1;
      check('own-domain spoof caught: ' + c[0], (!ownFirst || r.details.fromDomain === 'mydomain.com') && has(r, 'internal_spoof') && r.level === 'very-high', summary(r));
    });
  });
});

// --- a name that shows another address -------------------------------------------
['"alerts@bank.example" <x@evil.example>', '"Bank <alerts@bank.example>" <x@evil.example>', encoded('Bank <alerts@bank.example>') + ' <x@evil.example>'].forEach(function (from) {
  t(function () {
    return mail(from, 'x@evil.example', EVIL).then(function (r) {
      check('name showing another address is flagged: ' + from, has(r, 'display_name_email_spoof') && r.details.fromDomain === 'evil.example', summary(r));
    });
  });
});
// Mailing lists and sharing services put the writer's address in the name.
var VIA = '"\'jane@acme.example\' via Docs" <share@docs.example>';
var LIST = ['List-Id: <docs.docs.example>'];
t(function () {
  return mail(VIA, 'share@docs.example', DOCS, LIST).then(function (r) {
    check('"jane@acme.example via Docs" from a verified list is clean', r.details.auth.trusted && r.levelRank === 0, summary(r));
  });
});
// Authentication only proves the sender owns its own domain, which anyone can.
t(function () {
  return mail(VIA, 'share@docs.example', DOCS).then(function (r) {
    check('"via" from a verified sender that is not a list is still flagged', has(r, 'display_name_email_spoof'), summary(r));
  });
});
[['your own domain', '"ceo@mydomain.com via Docs" <share@docs.example>'],
 ['a well-known brand', '"security@paypal.com via Support" <share@docs.example>']].forEach(function (c) {
  t(function () {
    return mail(c[1], 'share@docs.example', DOCS, LIST).then(function (r) {
      check('"via" never excuses a name showing ' + c[0] + ', even from a list', has(r, 'display_name_email_spoof'), summary(r));
    });
  });
});
t(function () {
  return mail(VIA, 'x@evil.example', EVIL).then(function (r) {
    check('"jane@acme.example via Docs" from an unverified sender is flagged', has(r, 'display_name_email_spoof'), summary(r));
  });
});
t(function () {
  var r = analyzer.analyzeMessage({ from: [{ name: "'jane@acme.example' via Docs", email: 'share@docs.example' }], subject: 'hi', body: '' }, OPTS);
  check('"jane@acme.example via Docs" is not flagged before its headers are read', !has(r, 'display_name_email_spoof'), summary(r));
  r = analyzer.analyzeMessage({ from: [{ name: 'ceo@mydomain.com via Docs', email: 'share@docs.example' }], subject: 'hi', body: '' }, OPTS);
  check('"ceo@mydomain.com via Docs" is flagged before its headers are read', has(r, 'display_name_email_spoof'), summary(r));
  r = analyzer.analyzeMessage({ from: [{ name: '" <x@evil.example> "', email: 'boss@mydomain.com' }], subject: 'hi', body: '' }, OPTS);
  check('quotes in a contact name do not change the sender', r.details.fromDomain === 'mydomain.com', summary(r));
  return Promise.resolve();
});

// --- plain reading still works -------------------------------------------------------
t(function () {
  [
    ['Bob <bob@x.example>', 'bob@x.example', 'Bob'], ['bob@x.example (Bob)', 'bob@x.example', null], ['"Doe, Bob" <bob@x.example>', 'bob@x.example', 'Doe, Bob'],
    ['Doe, Bob <bob@x.example>', 'bob@x.example', 'Doe, Bob'], ['"Bob \\"B\\" Doe" <bob@x.example>', 'bob@x.example', 'Bob "B" Doe'],
    ['"unclosed <bob@x.example>', 'bob@x.example', 'unclosed'], ['"bob@x.example"', 'bob@x.example', null],
  ].forEach(function (c) {
    check('read from ' + c[0], domains.extractEmail(c[0]) === c[1] && domains.extractDomain(c[0]) === 'x.example' && domains.extractDisplayName(c[0]) === c[2],
      domains.extractEmail(c[0]) + ' | ' + domains.extractDisplayName(c[0]));
  });
  [
    ['Bob <bob@x.example>', ['bob@x.example']], ['"Doe, Bob" <bob@x.example>', ['bob@x.example']],
    ['A <a@x.example>, b@y.example', ['a@x.example', 'b@y.example']], ['"a@x.example, b@y.example" <c@z.example>', ['c@z.example']],
  ].forEach(function (c) {
    var got = domains.extractAllEmails(c[0]);
    check('all senders in ' + c[0], JSON.stringify(got) === JSON.stringify(c[1]), JSON.stringify(got));
  });
  return Promise.resolve();
});

// --- one character split across two encoded words ----------------------------------
t(function () {
  var mime = require('../lib/analyzer/mime');
  function hv(name, value) { return mime.parseMessage(name + ': ' + value + '\r\n\r\nx').headers[name][0]; }
  var b = Buffer.from('Zo\u00eb M\u00fcller');
  var b64 = '=?utf-8?B?' + b.slice(0, 3).toString('base64') + '?= =?utf-8?B?' + b.slice(3).toString('base64') + '?=';
  var q = '=?UTF-8?Q?Zo=C3?=\r\n =?utf-8?Q?=AB_M=C3=BCller?=';
  [
    ['base64 name split inside "\u00eb"', hv('From', b64 + ' <zoe@x.example>'), 'Zo\u00eb M\u00fcller <zoe@x.example>'],
    ['Q name split inside "\u00eb", folded', hv('From', q + ' <zoe@x.example>'), 'Zo\u00eb M\u00fcller <zoe@x.example>'],
    ['subject split inside "\u00eb"', hv('Subject', b64), 'Zo\u00eb M\u00fcller'],
    ['two charsets side by side', hv('Subject', '=?utf-8?Q?caf=C3=A9?= =?iso-8859-1?Q?_na=EFve?='), 'caf\u00e9 na\u00efve'],
    ['encoded quote still neutral in a joined run', hv('From', '=?utf-8?Q?A_=22?= =?utf-8?Q?B?= <a@x.example>'), 'A  B <a@x.example>'],
  ].forEach(function (c) {
    check('decoded: ' + c[0], c[1] === c[2], JSON.stringify(c[1]));
  });
  return Promise.resolve();
});

// --- the same IPv6 address can be written in more than one way -------------------------
t(function () {
  return mail('Bank <alerts@bank.example>', 'x@bank.example', [
    'from filter.mydomain.com (filter.mydomain.com [IPv6:2001:db8:0:0:0:0:0:25]) by mx.mydomain.com with ESMTP',
    'from out.bank.example (out.bank.example [198.51.100.80]) by filter.mydomain.com with ESMTPS',
  ]).then(function (r) {
    check('genuine mail through your own IPv6 filter is clean', !has(r, 'spf_fail') && r.levelRank === 0, summary(r));
  });
});

// --- run sequentially ---------------------------------------------------------
tests.reduce(function (p, fn) { return p.then(fn); }, Promise.resolve()).then(function () {
  console.log('\n' + pass + ' passed, ' + fail + ' failed.');
  process.exit(fail ? 1 : 0);
}, function (e) {
  console.error(e);
  process.exit(1);
});
