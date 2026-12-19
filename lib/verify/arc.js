// arc.js
// Authenticated Received Chain verification (RFC 8617).
//
// Why: forwarding and mailing lists break SPF and often DKIM (a list adds a
// subject tag or footer), so perfectly legitimate forwarded mail fails DMARC.
// ARC fixes that: each forwarder records the authentication results it saw
// (ARC-Authentication-Results), signs the message (ARC-Message-Signature) and
// seals the chain so far (ARC-Seal). If the chain verifies AND the forwarder is
// one we trust, its record of "this passed DMARC when I received it" can be
// believed.
//
// Before this module the plugin took the ARC headers' word for it (a "cv=pass"
// string anyone can type). Now every seal and the newest message signature are
// checked cryptographically, the same way as DKIM.
//
// verifyChain(parsed, { resolver }) -> Promise<{
//   result: 'none' | 'pass' | 'fail' | 'temperror',
//   reason, instances,
//   forged:      a seal or the message signature is cryptographically invalid
//   bodyModified the newest message signature's headers verify but the body
//                was changed after sealing (e.g. the receiving host rewrote it)
//   sets: [{ instance, sealer, selector, cv, sealResult }]   oldest first
//   aar:  { <instance>: 'authserv-id; dkim=pass ...' }        recorded results
// }>
// Never rejects.

'use strict';

var dkim = require('./dkim');

var MAX_INSTANCES = 50;

function fieldValue(f) { return f.raw.slice(f.raw.indexOf(':') + 1); }

function instanceOf(f) {
  var m = fieldValue(f).match(/^\s*i\s*=\s*(\d+)\s*;/) || fieldValue(f).match(/(?:^|;)\s*i\s*=\s*(\d+)/);
  return m ? Number(m[1]) : null;
}

// Groups the ARC header fields into sets by instance number.
function collectSets(fields) {
  var sets = {};
  var problem = null;
  fields.forEach(function (f) {
    var n = f.name.toLowerCase();
    var key = n === 'arc-authentication-results' ? 'aar'
      : n === 'arc-message-signature' ? 'ams'
        : n === 'arc-seal' ? 'as' : null;
    if (!key) return;
    var i = instanceOf(f);
    if (!i || i < 1 || i > MAX_INSTANCES) { problem = 'an ARC header has a bad instance number'; return; }
    sets[i] = sets[i] || {};
    if (sets[i][key]) { problem = 'ARC instance ' + i + ' appears more than once'; return; }
    sets[i][key] = f;
  });
  return { sets: sets, problem: problem };
}

// Verifies ARC-Seal number k: it signs every ARC set 1..k in order (AAR, AMS,
// AS), relaxed header canonicalisation, with its own b= emptied (RFC 8617 §5.1.1).
function verifySeal(sets, k, resolver) {
  var seal = sets[k].as;
  var tags = dkim.parseTags(fieldValue(seal));
  var out = {
    instance: k,
    sealer: (tags.d || '').toLowerCase(),
    selector: tags.s || '',
    cv: (tags.cv || '').toLowerCase(),
    sealResult: 'permerror',
    reason: '',
  };
  if (!tags.d || !tags.s || !tags.b || !tags.a || !tags.cv) {
    out.reason = 'seal is missing required tags';
    return Promise.resolve(out);
  }
  if (tags.h) {
    out.reason = 'seal must not carry an h= tag';
    return Promise.resolve(out);
  }
  var algo = String(tags.a).toLowerCase().match(/^(rsa|ed25519)-(sha256)$/);
  if (!algo) {
    out.sealResult = 'neutral';
    out.reason = 'unsupported seal algorithm ' + tags.a;
    return Promise.resolve(out);
  }
  var data = '';
  for (var i = 1; i <= k; i++) {
    data += dkim.canonHeaderRelaxed(sets[i].aar.raw) + '\r\n';
    data += dkim.canonHeaderRelaxed(sets[i].ams.raw) + '\r\n';
    data += i < k
      ? dkim.canonHeaderRelaxed(sets[i].as.raw) + '\r\n'
      : dkim.canonHeaderRelaxed(dkim.blankSignatureValue(sets[i].as.raw));
  }
  return dkim.fetchKey(resolver, out.selector, out.sealer).then(function (key) {
    if (key.error) {
      out.sealResult = key.error;
      out.reason = key.reason;
      return out;
    }
    if ((key.tags.k || 'rsa').toLowerCase() !== algo[1]) {
      out.reason = 'key type does not match the seal algorithm';
      return out;
    }
    var pub;
    try { pub = dkim.buildPublicKey(key.tags.p, algo[1]); } catch (e) {
      out.reason = 'unusable public key';
      return out;
    }
    var sig = Buffer.from(String(tags.b).replace(/\s+/g, ''), 'base64');
    var ok = dkim.verifyBytes(algo[1], algo[2], pub, Buffer.from(data, 'latin1'), sig);
    out.sealResult = ok ? 'pass' : 'fail';
    if (!ok) out.reason = 'ARC-Seal ' + k + ' (' + out.sealer + ') does not verify';
    return out;
  });
}

function verifyChain(parsed, opts) {
  opts = opts || {};
  var fields = (parsed.rawHeaders || []).map(function (f) {
    return { name: f.name, raw: dkim.toCRLF(f.raw) };
  });
  var base = { result: 'none', reason: '', instances: 0, forged: false, bodyModified: false, sets: [], aar: {} };
  var grouped = collectSets(fields);
  var nums = Object.keys(grouped.sets).map(Number).sort(function (a, b) { return a - b; });
  if (!nums.length) return Promise.resolve(base);

  var n = nums[nums.length - 1];
  base.instances = n;
  function fail(reason) {
    base.result = 'fail';
    base.reason = reason;
    return Promise.resolve(base);
  }
  if (grouped.problem) return fail(grouped.problem);
  for (var i = 1; i <= n; i++) {
    var s = grouped.sets[i];
    if (!s || !s.aar || !s.ams || !s.as) return fail('ARC set ' + i + ' is incomplete');
    base.aar[i] = fieldValue(s.aar).replace(/^\s*i\s*=\s*\d+\s*;/, '').replace(/\r\n/g, '').trim();
  }
  for (var j = 1; j <= n; j++) {
    var cv = (dkim.parseTags(fieldValue(grouped.sets[j].as)).cv || '').toLowerCase();
    if (j === n && cv === 'fail') return fail('a forwarder already marked this chain as broken');
    if (j === 1 && cv !== 'none') return fail('the first ARC seal must say cv=none');
    if (j > 1 && cv !== 'pass') return fail('ARC seal ' + j + ' does not say cv=pass');
  }

  var ctx = {
    fields: fields,
    headerVariants: dkim.headerVariants(fields),
    body: parsed.bodyRaw || '',
    resolver: opts.resolver,
    now: opts.now || Date.now(),
  };
  var amsP = dkim.verifyOne(grouped.sets[n].ams, ctx, 'ams');
  var sealPs = [];
  for (var k = n; k >= 1; k--) sealPs.push(verifySeal(grouped.sets, k, opts.resolver));

  return Promise.all([amsP, Promise.all(sealPs)]).then(function (r) {
    var ams = r[0];
    var seals = r[1].sort(function (a, b) { return a.instance - b.instance; });
    base.sets = seals;
    base.ams = { result: ams.result, reason: ams.reason, domain: ams.domain };
    base.bodyModified = ams.result === 'pass-headers';

    var temp = ams.result === 'temperror' || seals.some(function (x) { return x.sealResult === 'temperror'; });
    var badSeal = seals.filter(function (x) { return x.sealResult !== 'pass'; })[0];
    var amsOk = ams.result === 'pass' || ams.result === 'pass-headers';

    base.forged = ams.result === 'fail' || seals.some(function (x) { return x.sealResult === 'fail'; });
    if (amsOk && !badSeal) {
      base.result = 'pass';
    } else if (temp && !base.forged) {
      base.result = 'temperror';
      base.reason = 'could not look up an ARC key (DNS unavailable)';
    } else {
      base.result = 'fail';
      base.reason = !amsOk
        ? 'the newest ARC-Message-Signature (' + (ams.domain || '?') + ') does not verify: ' + (ams.reason || ams.result)
        : badSeal.reason || 'an ARC seal does not verify';
    }
    return base;
  }).catch(function (e) {
    base.result = 'temperror';
    base.reason = String(e && e.message || e);
    return base;
  });
}

module.exports = { verifyChain: verifyChain, collectSets: collectSets };
