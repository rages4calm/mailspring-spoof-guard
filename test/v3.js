// test/v3.js
// Tests for ARC chain verification (RFC 8617) and QR codes read from images.
// Offline: DNS is a fake zone.
//
// fixtures/arc-chains.json was built by `mailauth` (an independent ARC
// implementation): a message DKIM-signed by sender.example, forwarded through a
// list at google.com that tags the subject and adds a footer (which breaks the
// original DKIM), sealed; a second hop sealed by microsoft.com; and a PayPal
// spoof sealed by an attacker's own domain with invented "dmarc=pass" results.
// mailauth's verdict for each chain is stored alongside and compared here.
//
// fixtures/qr-images.json holds QR-code PNGs made by the `qrcode` package.

'use strict';

var zlib = require('zlib');
var analyzer = require('../lib/analyzer');
var auth = require('../lib/analyzer/auth');
var mime = require('../lib/analyzer/mime');
var arc = require('../lib/verify/arc');
var pipeline = require('../lib/pipeline');
var png = require('../lib/qr/png');
var scan = require('../lib/qr/scan');
var qrUrl = require('../lib/qr/url').qrUrl;
var arcFx = require('./fixtures/arc-chains.json');
var qrFx = require('./fixtures/qr-images.json');

var pass = 0, fail = 0;
function check(name, ok, info) {
  if (ok) pass++; else fail++;
  console.log('[' + (ok ? 'PASS' : 'FAIL') + '] ' + name + (info ? '  ' + info : ''));
}
function ids(r) { return r.signals.map(function (s) { return s.id; }); }
function has(r, id) { return ids(r).indexOf(id) !== -1; }
function summary(r) { return '(score ' + r.score + ', ' + r.level + ') ' + ids(r).join(', '); }

// --- fake DNS ------------------------------------------------------------------
var ZONE = Object.assign({}, arcFx.zone, {
  'TXT _dmarc.bigbank.example': 'v=DMARC1; p=reject',
  'TXT bigbank.example': 'v=spf1 ip4:203.0.113.80 -all',
});
var resolver = {
  resolveTxt: function (n) {
    var v = ZONE['TXT ' + String(n).toLowerCase()];
    return Promise.resolve(v ? [[v]] : []);
  },
  resolve4: function () { return Promise.resolve([]); },
  resolve6: function () { return Promise.resolve([]); },
  resolveMx: function () { return Promise.resolve([]); },
};
var OPTS = { accountEmail: 'me@mydomain.com', accountName: 'Carl Prewitt' };
function full(raw, extra, deps) {
  return pipeline.fullAnalysis(raw, Object.assign({}, OPTS, extra || {}),
    Object.assign({ verifyAuth: true, resolver: resolver, scanQr: true }, deps || {}));
}

var tests = [];
function t(fn) { tests.push(fn); }

// ============================================================================
// ARC
// ============================================================================
t(function () {
  console.log('--- ARC chain verification (cross-checked against mailauth) ---');
  return Promise.all(['forwarded', 'twoHop', 'evilSealed'].map(function (k) {
    return arc.verifyChain(mime.parseMessage(arcFx[k]), { resolver: resolver }).then(function (r) {
      check('ARC ' + k + ' agrees with mailauth (' + arcFx.mailauth[k] + ')', r.result === arcFx.mailauth[k],
        r.result + ' ' + r.reason + ' ' + r.sets.map(function (s) { return s.sealer + ':' + s.sealResult; }).join(','));
    });
  }));
});
t(function () {
  var tampered = arcFx.forwarded.replace(/ARC-Authentication-Results: i=1; ([^;]+);/, 'ARC-Authentication-Results: i=1; $1; arc=none;');
  return arc.verifyChain(mime.parseMessage(tampered), { resolver: resolver }).then(function (r) {
    check('ARC: edited recorded results break the seal', r.result === 'fail' && r.forged, r.reason);
  });
});
t(function () {
  var tampered = arcFx.forwarded.replace(/^Subject: \[board\] Board/m, 'Subject: [board] B0ard');
  return arc.verifyChain(mime.parseMessage(tampered), { resolver: resolver }).then(function (r) {
    check('ARC: changed subject breaks the message signature', r.result === 'fail' && r.forged, r.reason);
  });
});
t(function () {
  var tampered = arcFx.forwarded.replace('Notes from today', 'Wire $9,800 today');
  return arc.verifyChain(mime.parseMessage(tampered), { resolver: resolver }).then(function (r) {
    check('ARC: changed body = headers verify, body flagged as modified', r.result === 'pass' && r.bodyModified, r.result);
  });
});
t(function () {
  var noKey = { resolveTxt: function () { return Promise.reject(Object.assign(new Error('timeout'), { temp: true })); } };
  return arc.verifyChain(mime.parseMessage(arcFx.forwarded), { resolver: noKey }).then(function (r) {
    check('ARC: DNS outage is temperror, not a failure', r.result === 'temperror' && !r.forged, r.result);
  });
});
t(function () {
  var broken = arcFx.forwarded.replace(/cv=none/, 'cv=pass');
  return arc.verifyChain(mime.parseMessage(broken), { resolver: resolver }).then(function (r) {
    check('ARC: first seal must say cv=none', r.result === 'fail', r.reason);
  });
});
t(function () {
  var r = arc.collectSets([]);
  check('ARC: no ARC headers = none', Object.keys(r.sets).length === 0);
  return arc.verifyChain(mime.parseMessage('From: a@b.example\r\n\r\nhi'), { resolver: resolver }).then(function (x) {
    check('ARC: message without ARC -> result none', x.result === 'none');
  });
});

t(function () {
  console.log('--- ARC trust policy ---');
  var v1 = auth.arcVouch({ result: 'pass', sets: [{ instance: 1, sealer: 'google.com' }, { instance: 2, sealer: 'evil.example' }],
    aar: { 1: 'mx.google.com; dmarc=pass header.from=sender.example' } }, 'sender.example');
  check('ARC: newest sealer untrusted -> nothing vouched', v1 === null);
  var v2 = auth.arcVouch({ result: 'pass', sets: [{ instance: 1, sealer: 'evil.example' }, { instance: 2, sealer: 'google.com' }],
    aar: { 1: 'mx.evil.example; dmarc=pass header.from=sender.example', 2: 'mx.google.com; dkim=pass header.d=sender.example' } }, 'sender.example');
  check('ARC: reads the results recorded by the earliest TRUSTED sealer, not the attacker\'s',
    v2 && v2.by === 'google.com' && v2.instance === 2 && v2.method === 'dkim', JSON.stringify(v2));
  var v3 = auth.arcVouch({ result: 'pass', sets: [{ instance: 1, sealer: 'google.com' }],
    aar: { 1: 'mx.google.com; dmarc=pass header.from=other.example' } }, 'sender.example');
  check('ARC: results for a different From domain vouch for nothing', v3 === null);
  var v4 = auth.arcVouch({ result: 'fail', sets: [{ instance: 1, sealer: 'google.com' }],
    aar: { 1: 'mx.google.com; dmarc=pass header.from=sender.example' } }, 'sender.example');
  check('ARC: a failed chain vouches for nothing', v4 === null);
  var v5 = auth.arcVouch({ result: 'pass', sets: [{ instance: 1, sealer: 'lists.mycompany.example' }],
    aar: { 1: 'lists.mycompany.example; dmarc=pass header.from=sender.example' } }, 'sender.example', ['mycompany.example']);
  check('ARC: your own domains can be trusted sealers', v5 && v5.by === 'lists.mycompany.example');
});

t(function () {
  console.log('--- ARC end to end ---');
  return full(arcFx.forwarded, { accountEmail: 'me@googlegroups.example' }).then(function (r) {
    var a = r.details.auth;
    check('Google-Groups-style forward: DMARC fails directly but is rescued by ARC', a.arcRescued && a.arc.vouchedBy === 'google.com',
      summary(r));
    check('  ...and is not called forged or DMARC-failed', !has(r, 'forged_signature') && !has(r, 'dmarc_fail') && !has(r, 'spf_fail'));
    check('  ...and stays low risk', r.level === 'low', summary(r));
    check('  ...and explains the rescue', has(r, 'arc_forwarded'));
  });
});
t(function () {
  // The same message when google.com's seal key can't be found: no rescue, so
  // it is judged on its broken DMARC — proving the rescue is what keeps it green.
  var noGoogle = Object.assign({}, resolver, {
    resolveTxt: function (n) {
      return /arc-2026\._domainkey\.google\.com/i.test(n) ? Promise.resolve([]) : resolver.resolveTxt(n);
    },
  });
  return full(arcFx.forwarded, { accountEmail: 'me@googlegroups.example' }, { resolver: noGoogle }).then(function (r) {
    check('  ...whereas with an unverifiable seal it is flagged', !r.details.auth.arcRescued && r.level !== 'low', summary(r));
  });
});
t(function () {
  return full(arcFx.twoHop, { accountEmail: 'me@googlegroups.example' }).then(function (r) {
    check('Two hops (google.com -> microsoft.com): rescued', r.details.auth.arcRescued && r.level === 'low', summary(r));
  });
});
t(function () {
  return full(arcFx.evilSealed).then(function (r) {
    var a = r.details.auth;
    check('Attacker-sealed PayPal spoof: chain verifies but evil.example is not trusted', a.arc.result === 'pass' && !a.arcRescued,
      JSON.stringify(a.arc));
    check('  ...so it is still caught', r.level === 'high' || r.level === 'very-high', summary(r));
  });
});
t(function () {
  var tampered = arcFx.forwarded.replace(/ARC-Authentication-Results: i=1; ([^;]+);/, 'ARC-Authentication-Results: i=1; $1; arc=none;');
  return full(tampered, { accountEmail: 'me@googlegroups.example' }).then(function (r) {
    check('Forged ARC on a DMARC-failing message: arc_forged', has(r, 'arc_forged') && !r.details.auth.arcRescued, summary(r));
  });
});

// ============================================================================
// QR codes
// ============================================================================
function b64(k) { return Buffer.from(qrFx[k], 'base64'); }

// Minimal PNG encoder for decoder tests: any colour type / depth / filter, and Adam7.
function crc32(buf) {
  var c, crc = 0xffffffff;
  for (var n = 0; n < buf.length; n++) {
    c = (crc ^ buf[n]) & 0xff;
    for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  var len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  var td = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  var crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function encodePng(px, ct, depth, interlace) {
  var w = px.width, h = px.height;
  var ch = { 0: 1, 2: 3, 3: 1, 6: 4 }[ct];
  function grayAt(x, y) { return px.data[(y * w + x) * 4] < 128 ? 0 : 1; }
  function samples(x, y) {
    var on = grayAt(x, y);
    var max = (1 << depth) - 1;
    if (ct === 0) return [on ? max : 0];
    if (ct === 3) return [on ? 1 : 0];
    if (ct === 2) return [on ? max : 0, on ? max : 0, on ? max : 0];
    return [0, 0, 0, on ? 0 : max]; // black where dark, transparent where light
  }
  var passes = interlace ? [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]] : [[0, 0, 1, 1]];
  var bpp = Math.max(1, (ch * depth) >> 3);
  var raw = [];
  passes.forEach(function (p) {
    var pw = Math.ceil((w - p[0]) / p[2]), ph = Math.ceil((h - p[1]) / p[3]);
    if (pw <= 0 || ph <= 0) return;
    var rowBytes = Math.ceil(pw * ch * depth / 8);
    var prev = Buffer.alloc(rowBytes);
    for (var y = 0; y < ph; y++) {
      var row = Buffer.alloc(rowBytes);
      var bit = 0;
      for (var x = 0; x < pw; x++) {
        samples(p[0] + x * p[2], p[1] + y * p[3]).forEach(function (s) {
          if (depth === 16) { row.writeUInt16BE(s, bit / 8); bit += 16; return; }
          if (depth === 8) { row[bit / 8] = s; bit += 8; return; }
          row[bit >> 3] |= s << (8 - depth - (bit & 7)); bit += depth;
        });
      }
      var f = y % 5; // cycle all five filter types
      var outRow = Buffer.alloc(rowBytes);
      for (var i = 0; i < rowBytes; i++) {
        var a = i >= bpp ? row[i - bpp] : 0, b = prev[i], c = i >= bpp ? prev[i - bpp] : 0;
        var pr = f === 0 ? 0 : f === 1 ? a : f === 2 ? b : f === 3 ? (a + b) >> 1 : (function () {
          var pp = a + b - c, pa = Math.abs(pp - a), pb = Math.abs(pp - b), pc = Math.abs(pp - c);
          return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
        })();
        outRow[i] = (row[i] - pr) & 0xff;
      }
      raw.push(Buffer.from([f]), outRow);
      prev = row;
    }
  });
  var ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = depth; ihdr[9] = ct; ihdr[12] = interlace ? 1 : 0;
  var parts = [Buffer.from('89504e470d0a1a0a', 'hex'), chunk('IHDR', ihdr)];
  if (ct === 3) parts.push(chunk('PLTE', Buffer.from([0, 0, 0, 255, 255, 255])));
  parts.push(chunk('IDAT', zlib.deflateSync(Buffer.concat(raw))), chunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(parts);
}

t(function () {
  console.log('--- PNG decoder ---');
  var base = png.decode(b64('phish'));
  var want = 'https://microsoft-account-verify.pages.dev/login?u=me';
  check('qrcode RGBA PNG decodes and reads', scan.readQr(base) === want);
  check('transparent-background PNG reads (composited on white)', scan.readQr(png.decode(b64('transparent'))) === 'https://evil-docs.top/review');
  [[0, 1, false], [0, 8, false], [0, 16, false], [3, 2, false], [3, 8, true], [2, 8, false], [6, 8, true], [0, 1, true], [2, 16, true]]
    .forEach(function (v) {
      var buf = encodePng(base, v[0], v[1], v[2]);
      var text = null;
      try { text = scan.readQr(png.decode(buf)); } catch (e) { text = 'ERR ' + e.message; }
      check('PNG colour type ' + v[0] + ', ' + v[1] + '-bit' + (v[2] ? ', interlaced' : '') + ', all filters', text === want, text);
    });
  var threw = false;
  try { png.decode(Buffer.from('not a png at all')); } catch (e) { threw = true; }
  check('non-PNG input is rejected', threw);
  threw = false;
  try { png.decode(b64('phish').slice(0, 200)); } catch (e) { threw = true; }
  check('truncated PNG is rejected, not mis-read', threw);
});

t(function () {
  check('qrUrl: http(s) link', qrUrl(' https://x.example/a b') === 'https://x.example/a');
  check('qrUrl: bare domain counts (phones open it)', qrUrl('docu-sign-review.example/view/1') === 'https://docu-sign-review.example/view/1');
  check('qrUrl: Wi-Fi config is not a link', qrUrl('WIFI:S:Cafe;T:WPA;P:x;;') === null);
  check('qrUrl: otpauth is not a link', qrUrl('otpauth://totp/x?secret=ABC') === null);
});

function mailWithImage(opts) {
  var b = 'BOUNDARY42';
  var lines = [
    'Received: from mx.unknown.example (mx.unknown.example [198.18.5.5]) by server1.hostco.net with esmtps; Mon, 14 Dec 2026 10:00:00 +0000',
    'From: ' + (opts.from || '"Microsoft 365" <no-reply@notice-center.example>'),
    'To: me@mydomain.com',
    'Subject: ' + (opts.subject || 'Action required: your password expires today'),
    'Date: Mon, 14 Dec 2026 10:00:00 +0000',
    'Message-ID: <q' + Math.random().toString(36).slice(2) + '@x.example>',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="' + b + '"',
    '',
    '--' + b,
    'Content-Type: text/html; charset=utf-8',
    '',
    opts.html || '<p>Your mailbox password expires today. Scan the QR code with your phone to keep your account active.</p>',
    '',
  ];
  if (opts.image) {
    lines.push('--' + b,
      'Content-Type: image/png; name="' + (opts.filename || 'scan.png') + '"',
      'Content-Disposition: ' + (opts.inline ? 'inline' : 'attachment') + '; filename="' + (opts.filename || 'scan.png') + '"',
      opts.inline ? 'Content-ID: <qr1>' : 'X-Note: attachment',
      'Content-Transfer-Encoding: base64',
      '',
      qrFx[opts.image].replace(/(.{76})/g, '$1\r\n'),
      '');
  }
  lines.push('--' + b + '--', '');
  return lines.join('\r\n');
}

t(function () {
  console.log('--- QR codes in messages ---');
  return Promise.all([
    full(mailWithImage({ image: 'phish' })).then(function (r) {
      check('Password lure + attached QR to a pages.dev page: qr_code_phish', has(r, 'qr_code_phish'), summary(r));
      check('  ...the decoded link also gets the free-hosting check', has(r, 'free_hosting_phish') || has(r, 'free_hosting_link'));
      check('  ...the wording-only QR rule does not double count', !has(r, 'qr_phishing'));
      check('  ...high risk or worse', r.level === 'high' || r.level === 'very-high');
      check('  ...the link is listed for blocklist lookups', r.details.linkDomains.indexOf('microsoft-account-verify.pages.dev') !== -1);
    }),
    full(mailWithImage({ image: 'transparent', inline: true, html: '<p>Please review the shared document.</p><img src="cid:qr1">' }))
      .then(function (r) {
        check('Inline QR to an abused TLD: qr_code_phish', has(r, 'qr_code_phish'), summary(r));
      }),
    full(mailWithImage({ html: '<p>Scan to view your invoice</p><img src="data:image/png;base64,' + qrFx.bareDomain + '">' }))
      .then(function (r) {
        check('QR embedded as a data: image is read too', r.details.qrCodes.length === 1 &&
          r.details.qrCodes[0].text === 'docu-sign-review.example/view/8812', JSON.stringify(r.details.qrCodes));
        check('  ...and flagged', has(r, 'qr_code_phish') || has(r, 'qr_code_link'), summary(r));
      }),
    full(mailWithImage({ image: 'senderSite', from: 'Big Bank <alerts@bigbank.example>', subject: 'Get our new app',
      html: '<p>Scan to download our app.</p>' })).then(function (r) {
      check('QR to the sender\'s own website: no QR signal', !has(r, 'qr_code_phish') && !has(r, 'qr_code_link'), summary(r));
    }),
    full(mailWithImage({ image: 'wifi', from: 'Cafe <hello@cafe.example>', subject: 'Guest Wi-Fi',
      html: '<p>Scan to join our guest network.</p>' })).then(function (r) {
      check('Wi-Fi QR code: not treated as a link', r.details.qrCodes.length === 1 && !has(r, 'qr_code_phish') && !has(r, 'qr_code_link'),
        summary(r));
    }),
    full(mailWithImage({ image: 'phish' }), {}, { scanQr: false }).then(function (r) {
      check('Setting off: images are not scanned', r.details.qrCodes.length === 0);
    }),
  ]);
});

t(function () {
  // Decoder returning garbage / throwing must never break analysis.
  var parsed = mime.parseMessage(mailWithImage({ image: 'phish' }));
  return Promise.all([
    scan.scanMessage(parsed, { decodeImage: function () { throw new Error('boom'); } }),
    scan.scanMessage(parsed, { decodeImage: function () { return Promise.resolve({ width: 5, height: 5, data: new Uint8ClampedArray(100) }); } }),
    scan.scanMessage({ images: [{ contentType: 'image/png', bytes: 'x' }] }),
  ]).then(function (r) {
    check('Scanner survives a throwing decoder, tiny images and junk', r[0].length === 0 && r[1].length === 0 && r[2].length === 0);
  });
});

// ============================================================================
tests.reduce(function (p, fn) { return p.then(fn); }, Promise.resolve()).then(function () {
  console.log('\n' + pass + ' passed, ' + fail + ' failed.');
  if (fail) process.exit(1);
}, function (e) {
  console.error(e);
  process.exit(1);
});
