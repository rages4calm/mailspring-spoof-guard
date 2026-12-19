// dkim.js
// Local DKIM signature verification (RFC 6376, RFC 8463 for Ed25519).
//
// Why this exists: many hosts (including cPanel/Exim + MailScanner setups) do
// not hand the client a trustworthy Authentication-Results header. Before this
// module the plugin treated "a DKIM-Signature header naming your domain exists"
// as proof of authenticity, so a spoofer could defeat own-domain spoof
// detection by pasting a fake `DKIM-Signature: d=yourdomain.com` header. Now
// every signature is checked cryptographically against the public key the
// signing domain publishes in DNS.
//
// Outcomes per signature:
//   pass        headers and body both verify
//   pass-headers the header signature verifies (so the signing domain really did
//               sign this From/Subject/...), but the body hash does not match —
//               typically a mail host appended a footer or "disarmed" HTML after
//               delivery. Accepted for "who sent this", never for "the content
//               is genuine".
//   fail        the signature does not verify (forged, or altered headers)
//   permerror   malformed signature or unusable key
//   temperror   key could not be fetched (DNS timeout, offline)
//   neutral     algorithm we don't verify
//
// Also reported: the l= body-length tag (anything after the signed length can be
// appended by anyone) and the signature timestamp t= (used for replay hints).

'use strict';

var crypto = require('crypto');
var resolverMod = require('./resolver');

// Ed25519 SubjectPublicKeyInfo DER prefix; DKIM publishes the raw 32-byte key.
var ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

// --- tag-list parsing --------------------------------------------------------

function parseTags(value) {
  var tags = {};
  String(value || '').split(';').forEach(function (part) {
    var idx = part.indexOf('=');
    if (idx === -1) return;
    var k = part.slice(0, idx).replace(/\s+/g, '').toLowerCase();
    var v = part.slice(idx + 1).replace(/^\s+|\s+$/g, '');
    if (k && !(k in tags)) tags[k] = v;
  });
  return tags;
}

function stripWs(s) { return String(s || '').replace(/[\s]+/g, ''); }

// --- canonicalisation ----------------------------------------------------------

// Normalises bare LF / CR to CRLF so stores that save LF-only files still verify.
function toCRLF(s) {
  return String(s).replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\n/g, '\r\n');
}

function canonHeaderRelaxed(field) {
  var idx = field.indexOf(':');
  var name = field.slice(0, idx).replace(/[ \t]+$/, '').toLowerCase();
  var value = field.slice(idx + 1)
    .replace(/\r\n/g, '')
    .replace(/[ \t]+/g, ' ')
    .replace(/^[ \t]+|[ \t]+$/g, '');
  return name + ':' + value;
}

function canonHeader(field, mode) {
  return mode === 'relaxed' ? canonHeaderRelaxed(field) : field;
}

function canonBody(body, mode) {
  var b = toCRLF(body);
  if (mode === 'relaxed') {
    b = b.split('\r\n').map(function (line) {
      return line.replace(/[ \t]+/g, ' ').replace(/ $/, '');
    }).join('\r\n');
    b = b.replace(/(\r\n)*$/, '');
    return b.length ? b + '\r\n' : '';
  }
  b = b.replace(/(\r\n)*$/, '');
  return b + '\r\n';
}

// Picks the header fields listed in h= in order, each time taking the
// bottom-most not-yet-used instance (RFC 6376 §5.4.2). Names listed but absent
// contribute nothing (that is how "oversigning" works).
function selectHeaders(fields, hList) {
  var used = {};
  var out = [];
  hList.forEach(function (name) {
    var target = name.toLowerCase();
    for (var i = fields.length - 1; i >= 0; i--) {
      if (used[i]) continue;
      if (fields[i].name.toLowerCase() === target) {
        used[i] = true;
        out.push(fields[i].raw);
        return;
      }
    }
  });
  return out;
}

// The DKIM-Signature field itself, with the b= value removed.
function blankSignatureValue(rawField) {
  return rawField.replace(/((?:^|[;\s:])b\s*=)[^;]*/i, '$1');
}

function buildPublicKey(p, keyType) {
  var der = Buffer.from(stripWs(p), 'base64');
  if (keyType === 'ed25519') {
    if (der.length !== 32) throw new Error('bad ed25519 key length');
    return crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, der]), format: 'der', type: 'spki' });
  }
  try {
    return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch (e) {
    return crypto.createPublicKey({ key: der, format: 'der', type: 'pkcs1' });
  }
}

// --- key lookup ----------------------------------------------------------------

function fetchKey(resolver, selector, domain) {
  var name = selector + '._domainkey.' + domain;
  return resolver.resolveTxt(name).then(function (records) {
    var strs = resolverMod.txtStrings(records);
    // Ignore unrelated TXT records (some hosts publish several).
    var rec = strs.filter(function (s) { return /(^|;)\s*p\s*=/.test(s); })[0];
    if (!rec) return { error: 'permerror', reason: 'no DKIM key published at ' + name };
    var tags = parseTags(rec);
    if (tags.v && tags.v !== 'DKIM1') return { error: 'permerror', reason: 'bad key record version' };
    if (!stripWs(tags.p)) return { error: 'permerror', reason: 'key has been revoked' };
    return { tags: tags };
  }, function () {
    return { error: 'temperror', reason: 'could not look up the DKIM key (DNS unavailable)' };
  });
}

// --- verification --------------------------------------------------------------

// verifyBytes(keyType, hashAlg, pub, data, sig) -> bool
// Ed25519 signs the SHA-256 of the canonical data (RFC 8463 §3).
function verifyBytes(keyType, hashAlg, pub, data, sig) {
  try {
    if (keyType === 'ed25519') {
      return crypto.verify(null, crypto.createHash('sha256').update(data).digest(), pub, sig);
    }
    return crypto.verify(hashAlg === 'sha1' ? 'sha1' : 'sha256', data, pub, sig);
  } catch (e) {
    return false;
  }
}

// verifyOne(sigField, ctx, kind) -> Promise<result>
//   ctx: { fields:[{name,raw}], body:string(byte string), resolver,
//          headerVariants: [fields, ...]  alternative header sets to try }
//   kind: 'dkim' (default) or 'ams' — an ARC-Message-Signature (RFC 8617 §4.1.2)
//         is verified exactly like a DKIM signature except that it has no v=,
//         its i= is the ARC instance number, and it need not cover From.
function verifyOne(sigField, ctx, kind) {
  var isAms = kind === 'ams';
  var value = sigField.raw.slice(sigField.raw.indexOf(':') + 1);
  var tags = parseTags(value);
  var result = {
    domain: (tags.d || '').toLowerCase(),
    selector: tags.s || '',
    algorithm: (tags.a || '').toLowerCase(),
    result: 'permerror',
    reason: '',
    bodyOk: false,
    headersOk: false,
    signedHeaders: [],
    bodyLength: null,
    unsignedBodyBytes: 0,
    timestamp: tags.t ? Number(tags.t) : null,
    expires: tags.x ? Number(tags.x) : null,
    restoredSubject: false,
  };

  if ((!isAms && tags.v !== '1') || (isAms && !/^\d+$/.test(tags.i || '')) ||
      !tags.d || !tags.s || !tags.b || !tags.bh || !tags.h || !tags.a) {
    result.reason = 'malformed signature (missing required tags)';
    return Promise.resolve(result);
  }
  var algoM = result.algorithm.match(/^(rsa|ed25519)-(sha256|sha1)$/);
  if (!algoM) {
    result.result = 'neutral';
    result.reason = 'unsupported algorithm ' + result.algorithm;
    return Promise.resolve(result);
  }
  var keyType = algoM[1];
  var hashAlg = algoM[2];
  var hList = tags.h.split(':').map(function (s) { return s.trim(); }).filter(Boolean);
  result.signedHeaders = hList.map(function (n) { return n.toLowerCase(); });
  if (!isAms && result.signedHeaders.indexOf('from') === -1) {
    result.reason = 'signature does not cover the From header';
    return Promise.resolve(result);
  }
  // i= must be in d= or a subdomain of it.
  if (tags.i && !isAms) {
    var iDom = tags.i.split('@').pop().toLowerCase();
    if (iDom !== result.domain && !iDom.endsWith('.' + result.domain)) {
      result.reason = 'identity (i=) is outside the signing domain';
      return Promise.resolve(result);
    }
  }
  if (result.expires && result.timestamp && result.expires < result.timestamp) {
    result.reason = 'expiry is before the signing time';
    return Promise.resolve(result);
  }

  var c = (tags.c || 'simple/simple').toLowerCase().split('/');
  var headerCanon = c[0] === 'relaxed' ? 'relaxed' : 'simple';
  var bodyCanon = (c[1] || 'simple') === 'relaxed' ? 'relaxed' : 'simple';

  // Body hash.
  var body = canonBody(ctx.body, bodyCanon);
  if (tags.l != null && tags.l !== '') {
    var l = Number(stripWs(tags.l));
    if (!isFinite(l) || l < 0 || l > body.length) {
      result.reason = 'body length (l=) is larger than the body';
      return Promise.resolve(result);
    }
    result.bodyLength = l;
    result.unsignedBodyBytes = body.length - l;
    body = body.slice(0, l);
  }
  var bh = crypto.createHash(hashAlg).update(Buffer.from(body, 'latin1')).digest('base64');
  result.bodyOk = bh === stripWs(tags.bh);

  return fetchKey(ctx.resolver, result.selector, result.domain).then(function (key) {
    if (key.error) {
      result.result = key.error;
      result.reason = key.reason;
      return result;
    }
    var kt = (key.tags.k || 'rsa').toLowerCase();
    if (kt !== keyType) {
      result.reason = 'key type does not match the signature algorithm';
      return result;
    }
    if (key.tags.h && key.tags.h.split(':').map(function (s) { return s.trim().toLowerCase(); }).indexOf(hashAlg) === -1) {
      result.reason = 'key does not allow ' + hashAlg;
      return result;
    }
    var pub;
    try { pub = buildPublicKey(key.tags.p, keyType); } catch (e) {
      result.reason = 'unusable public key';
      return result;
    }
    if (keyType === 'rsa' && pub.asymmetricKeyDetails && pub.asymmetricKeyDetails.modulusLength) {
      result.keyBits = pub.asymmetricKeyDetails.modulusLength;
    }
    result.testing = /(^|:)\s*y\s*($|:)/i.test(key.tags.t || '');

    var sig = Buffer.from(stripWs(tags.b), 'base64');
    var sigHeader = canonHeader(blankSignatureValue(sigField.raw), headerCanon);
    var variants = ctx.headerVariants && ctx.headerVariants.length ? ctx.headerVariants : [ctx.fields];

    for (var vi = 0; vi < variants.length; vi++) {
      var selected = selectHeaders(variants[vi], hList).map(function (f) {
        return canonHeader(f, headerCanon) + '\r\n';
      }).join('');
      var data = Buffer.from(selected + sigHeader, 'latin1');
      if (verifyBytes(keyType, hashAlg, pub, data, sig)) {
        result.headersOk = true;
        result.restoredSubject = vi > 0;
        break;
      }
    }

    if (result.headersOk && result.bodyOk) {
      result.result = 'pass';
    } else if (result.headersOk) {
      result.result = 'pass-headers';
      result.reason = 'body was changed after signing';
    } else {
      result.result = 'fail';
      result.reason = result.bodyOk ? 'signature does not match the headers' : 'signature and body hash do not match';
    }
    if (result.result !== 'fail' && result.expires && ctx.now && result.expires < ctx.now / 1000) {
      result.result = 'fail';
      result.reason = 'signature has expired';
    }
    return result;
  });
}

// Host-added subject tags that break the signed Subject. If a message fails
// verification only because the host prepended "{Disarmed} " or "[SPAM] ",
// verifying against the subject with those tags removed recovers it.
var HOST_SUBJECT_TAG = /^([ \t]*)((?:\{[^}\r\n]{1,40}\}|\[(?:SPAM|SUSPECTED SPAM|DISARMED|EXTERNAL|POSSIBLE SPAM)[^\]\r\n]{0,30}\])[ \t]*)+/i;

function headerVariants(fields) {
  var variants = [fields];
  var changed = false;
  var alt = fields.map(function (f) {
    if (f.name.toLowerCase() !== 'subject') return f;
    var idx = f.raw.indexOf(':');
    var val = f.raw.slice(idx + 1);
    var stripped = val.replace(HOST_SUBJECT_TAG, '$1');
    if (stripped === val) return f;
    changed = true;
    return { name: f.name, raw: f.raw.slice(0, idx + 1) + stripped };
  });
  if (changed) variants.push(alt);
  return variants;
}

// verifyAll(parsed, opts) -> Promise<[result...]>
//   parsed: output of mime.parseMessage (needs rawHeaders + bodyRaw)
//   opts:   { resolver, now, maxSignatures }
function verifyAll(parsed, opts) {
  opts = opts || {};
  var fields = (parsed.rawHeaders || []).map(function (f) {
    return { name: f.name, raw: toCRLF(f.raw) };
  });
  var sigs = fields.filter(function (f) { return f.name.toLowerCase() === 'dkim-signature'; })
    .slice(0, opts.maxSignatures || 5);
  if (!sigs.length) return Promise.resolve([]);
  var ctx = {
    fields: fields,
    headerVariants: headerVariants(fields),
    body: parsed.bodyRaw || '',
    resolver: opts.resolver,
    now: opts.now || Date.now(),
  };
  return Promise.all(sigs.map(function (s) {
    return verifyOne(s, ctx).catch(function (e) {
      return { domain: '', selector: '', result: 'temperror', reason: String(e && e.message || e) };
    });
  }));
}

module.exports = {
  verifyAll: verifyAll,
  verifyOne: verifyOne,
  verifyBytes: verifyBytes,
  fetchKey: fetchKey,
  buildPublicKey: buildPublicKey,
  headerVariants: headerVariants,
  toCRLF: toCRLF,
  parseTags: parseTags,
  canonBody: canonBody,
  canonHeaderRelaxed: canonHeaderRelaxed,
  selectHeaders: selectHeaders,
  blankSignatureValue: blankSignatureValue,
  HOST_SUBJECT_TAG: HOST_SUBJECT_TAG,
};
