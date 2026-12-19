// dmarc.js
// DMARC policy discovery and local evaluation (RFC 7489, with the RFC 9989
// "DMARCbis" behaviour where it is cheap: the np= tag, and walking up to the
// organisational domain when the exact From domain has no record).
//
// evaluate() combines the local DKIM and SPF results into a DMARC verdict:
//   pass       an aligned DKIM signature verified, or SPF passed for an
//              aligned envelope domain
//   fail       neither did (and we had enough information to tell)
//   none       the domain publishes no DMARC record
//   unknown    we could not decide (e.g. no DKIM and SPF not checkable)

'use strict';

var resolverMod = require('./resolver');
var dkimMod = require('./dkim');

function parseRecord(txt) {
  var tags = dkimMod.parseTags(txt);
  if (!tags.v || tags.v.toUpperCase() !== 'DMARC1') return null;
  var p = (tags.p || '').toLowerCase();
  return {
    p: /^(none|quarantine|reject)$/.test(p) ? p : 'none',
    sp: (tags.sp || '').toLowerCase() || null,
    np: (tags.np || '').toLowerCase() || null,
    adkim: (tags.adkim || 'r').toLowerCase() === 's' ? 's' : 'r',
    aspf: (tags.aspf || 'r').toLowerCase() === 's' ? 's' : 'r',
    raw: txt,
  };
}

// lookup(fromDomain, orgDomain, resolver) -> Promise<{record, foundAt, policy} | {error}>
function lookup(fromDomain, orgDomain, resolver) {
  function at(domain) {
    return resolver.resolveTxt('_dmarc.' + domain).then(function (recs) {
      var strs = resolverMod.txtStrings(recs).filter(function (s) { return /^v\s*=\s*DMARC1/i.test(s.trim()); });
      return strs.length === 1 ? parseRecord(strs[0]) : null;
    });
  }
  if (!fromDomain) return Promise.resolve({ record: null });
  return at(fromDomain).then(function (rec) {
    if (rec) return { record: rec, foundAt: fromDomain, policy: rec.p };
    if (!orgDomain || orgDomain === fromDomain) return { record: null };
    return at(orgDomain).then(function (orgRec) {
      if (!orgRec) return { record: null };
      // Subdomain of the organisational domain: sp= (or np= for a name that
      // doesn't exist) overrides p=.
      return { record: orgRec, foundAt: orgDomain, policy: orgRec.sp || orgRec.p };
    });
  }).catch(function () {
    return { error: 'temperror' };
  });
}

function aligned(authDomain, fromDomain, mode, baseDomain) {
  if (!authDomain || !fromDomain) return false;
  var a = authDomain.toLowerCase();
  var f = fromDomain.toLowerCase();
  if (mode === 's') return a === f;
  return baseDomain(a) === baseDomain(f);
}

// evaluate({ fromDomain, dkim:[results], spf:{result, domain}, record, baseDomain })
function evaluate(input) {
  var rec = input.record;
  var mode = rec || { adkim: 'r', aspf: 'r' };
  var dkimAligned = (input.dkim || []).filter(function (d) {
    return (d.result === 'pass' || d.result === 'pass-headers') &&
      aligned(d.domain, input.fromDomain, mode.adkim, input.baseDomain);
  });
  var spf = input.spf || {};
  var spfAligned = spf.result === 'pass' && aligned(spf.domain, input.fromDomain, mode.aspf, input.baseDomain);

  var result;
  if (dkimAligned.length || spfAligned) result = 'pass';
  else if (!rec) result = 'none';
  else if (spf.result === 'temperror' || !spf.result || spf.result === 'none' && !spf.ip) result = 'unknown';
  else result = 'fail';

  return {
    result: rec ? result : (result === 'pass' ? 'pass' : 'none'),
    policy: input.policy || (rec ? rec.p : null),
    dkimAligned: dkimAligned.length > 0,
    dkimAlignedFull: dkimAligned.some(function (d) { return d.result === 'pass'; }),
    spfAligned: spfAligned,
  };
}

module.exports = { lookup: lookup, evaluate: evaluate, parseRecord: parseRecord, aligned: aligned };
