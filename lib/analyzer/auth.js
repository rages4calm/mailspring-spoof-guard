// auth.js
// Works out SPF / DKIM / DMARC for a message and whether the visible From:
// domain is actually the one that authenticated ("alignment" — the core of real
// spoof detection).
//
// Two sources, combined:
//
// 1. Authentication-Results headers stamped by the RECEIVING server. Only the
//    receiving server's own results are trusted (RFC 8601 §5): the topmost
//    Authentication-Results header defines the trusted authserv-id, and any
//    other A-R headers — which a sender can simply write into the message — are
//    ignored for the verdict. A lower header that claims a pass the trusted
//    results don't support is reported as forged.
//
// 2. Local verification (lib/verify): real cryptographic DKIM checks, plus SPF
//    and DMARC evaluated over DNS. Used when the host supplies no trustworthy
//    A-R header, and to cross-check the header when it does. Passed in as
//    `localAuth`; when absent (offline, disabled, instant phase) we fall back to
//    the older behaviour.

'use strict';

var mime = require('./mime');
var domains = require('./domains');
var dkimTags = require('../verify/dkim').parseTags;

var RESULT_RANK = { pass: 6, 'pass-headers': 5, neutral: 3, none: 2, policy: 2, temperror: 1, permerror: 0, fail: 0, softfail: 1, invalid: 0 };

// "mx.example.com; spf=pass ...; dkim=pass header.d=x" -> parsed resinfo list
function parseAuthResults(value) {
  var v = String(value || '').replace(/\([^()]*\)/g, ' '); // drop comments
  var parts = v.split(';');
  var authserv = (parts.shift() || '').trim().split(/\s+/)[0].toLowerCase();
  var results = [];
  parts.forEach(function (p) {
    var m = p.match(/^\s*([a-z][a-z0-9_-]*)\s*=\s*([a-z0-9_-]+)/i);
    if (!m) return;
    var props = {};
    var re = /([a-z][a-z0-9_-]*\.[a-z0-9_.-]+)\s*=\s*("[^"]*"|[^\s;]+)/gi;
    var pm;
    while ((pm = re.exec(p)) !== null) props[pm[1].toLowerCase()] = pm[2].replace(/^"|"$/g, '');
    results.push({ method: m[1].toLowerCase(), result: m[2].toLowerCase(), props: props, text: p });
  });
  return { authserv: authserv, results: results };
}

function bestResult(list) {
  var best = null;
  list.forEach(function (r) {
    if (best === null || (RESULT_RANK[r] || 0) > (RESULT_RANK[best] || 0)) best = r;
  });
  return best;
}

function addrDomain(v) {
  if (!v) return null;
  var s = String(v).replace(/^<|>$/g, '');
  return (s.indexOf('@') !== -1 ? s.split('@').pop() : s).toLowerCase() || null;
}

// analyzeAuth(headers, fromDomain, localAuth?) -> structured verdict
function analyzeAuth(headers, fromDomain, localAuth) {
  var arHeaders = mime.getHeaderValues(headers, 'Authentication-Results').map(parseAuthResults);
  var trustedId = arHeaders.length ? arHeaders[0].authserv : null;
  var trustedAR = arHeaders.filter(function (a) { return a.authserv === trustedId; });
  var foreignAR = arHeaders.filter(function (a) { return a.authserv !== trustedId; });

  var trustedResults = [];
  trustedAR.forEach(function (a) { trustedResults = trustedResults.concat(a.results); });
  function verdicts(method) {
    return trustedResults.filter(function (r) { return r.method === method; });
  }

  var headerPresent = trustedResults.some(function (r) {
    return r.method === 'spf' || r.method === 'dkim' || r.method === 'dmarc';
  });

  // --- header-derived verdicts --------------------------------------------------
  var hSpf = verdicts('spf');
  var hDkim = verdicts('dkim');
  var hDmarc = verdicts('dmarc');
  var hArc = verdicts('arc');

  var spf = bestResult(hSpf.map(function (r) { return r.result; })) || 'none';
  var dkim = bestResult(hDkim.map(function (r) { return r.result; })) || 'none';
  var dmarc = bestResult(hDmarc.map(function (r) { return r.result; })) || 'none';

  var hDkimPassDomains = hDkim.filter(function (r) { return r.result === 'pass'; })
    .map(function (r) { return (r.props['header.d'] || addrDomain(r.props['header.i']) || '').toLowerCase(); })
    .filter(Boolean);
  var hDkimDomain = hDkimPassDomains[0] || (hDkim[0] && (hDkim[0].props['header.d'] || '').toLowerCase()) || null;
  var hSpfDomain = null;
  hSpf.forEach(function (r) {
    if (!hSpfDomain) hSpfDomain = addrDomain(r.props['smtp.mailfrom']) || addrDomain(r.props['smtp.helo']);
  });
  var dmarcPolicy = null;
  hDmarc.forEach(function (r) {
    if (dmarcPolicy) return;
    var pm = r.text.match(/\bp=([a-z]+)/i) || String(r.props['policy.dmarc'] || '').match(/^([a-z]+)/i);
    if (pm) dmarcPolicy = pm[1].toLowerCase();
  });
  // Comments were stripped above; DMARC policy is often written in one: "(p=REJECT sp=...)".
  if (!dmarcPolicy) {
    mime.getHeaderValues(headers, 'Authentication-Results').slice(0, trustedAR.length).some(function (raw) {
      var pm = String(raw).match(/dmarc=[a-z]+\s*\([^)]*\bp=([a-z]+)/i);
      if (pm) dmarcPolicy = pm[1].toLowerCase();
      return !!pm;
    });
  }

  // --- DKIM-Signature headers present in the message -------------------------------
  var dkimSigs = mime.getHeaderValues(headers, 'DKIM-Signature');
  var sigInfo = dkimSigs.map(function (s) { return dkimTags(s); });
  var sigDomains = sigInfo.map(function (t) { return (t.d || '').toLowerCase(); }).filter(Boolean);
  var dkimWeak = sigInfo.some(function (t) { return /rsa-sha1/i.test(t.a || ''); });

  // --- local verification -------------------------------------------------------------
  var local = localAuth && localAuth.ran ? localAuth : null;
  var localDkim = local ? (local.dkim || []) : [];
  function alignedTo(d) { return !!(d && fromDomain && domains.sameBaseDomain(d, fromDomain)); }
  var alignedLocal = localDkim.filter(function (r) { return alignedTo(r.domain); });
  var alignedLocalOk = alignedLocal.filter(function (r) { return r.result === 'pass' || r.result === 'pass-headers'; });
  var alignedLocalFull = alignedLocal.filter(function (r) { return r.result === 'pass'; });
  var alignedLocalFailed = alignedLocal.filter(function (r) { return r.result === 'fail' || r.result === 'permerror'; });
  var alignedLocalTemp = alignedLocal.filter(function (r) { return r.result === 'temperror'; });

  var source = headerPresent ? 'header' : (local ? 'local' : 'none');
  if (!headerPresent && local) {
    spf = local.spf && local.spf.result ? local.spf.result : 'none';
    var localBest = bestResult(localDkim.map(function (r) { return r.result; }));
    dkim = localBest || 'none';
    dmarc = local.dmarc && local.dmarc.result ? local.dmarc.result : 'none';
    dmarcPolicy = (local.dmarc && local.dmarc.policy) || null;
  }

  var dkimDomain = headerPresent ? hDkimDomain
    : ((alignedLocalOk[0] || localDkim.filter(function (r) { return r.result === 'pass' || r.result === 'pass-headers'; })[0] || localDkim[0] || {}).domain || null);
  var spfDomain = headerPresent ? hSpfDomain : (local && local.spf ? local.spf.domain || null : null);

  var dkimAligned;
  if (headerPresent) {
    dkimAligned = hDkimPassDomains.some(alignedTo);
  } else if (local) {
    dkimAligned = alignedLocalOk.length > 0;
  } else {
    dkimAligned = false;
  }
  var spfAligned = spf === 'pass' && alignedTo(spfDomain);

  var dmarcPass = dmarc === 'pass' || (dkim === 'pass' && dkimAligned) || spfAligned ||
    (!headerPresent && local && dkimAligned);

  // --- "signed by its own domain" ---------------------------------------------------
  // When local verification ran, only a cryptographically valid aligned
  // signature counts. Without it (offline / still loading) we can only see that
  // a signature *claims* the domain — weaker, and spoofable, so it's tracked
  // separately and never used to clear an own-domain spoof once verification
  // has actually run.
  var claimedSelfSigned = sigDomains.some(alignedTo);
  var selfSigned;
  var selfSignedVerified = false;
  if (local && alignedLocal.length && alignedLocalTemp.length < alignedLocal.length) {
    selfSigned = alignedLocalOk.length > 0;
    selfSignedVerified = selfSigned;
  } else {
    selfSigned = claimedSelfSigned;
  }

  // A signature for the From domain that is present but does NOT verify.
  var forgedSignature = !!local && alignedLocalFailed.length > 0 && alignedLocalOk.length === 0;

  // Header says DKIM passed for a domain, but local crypto proves otherwise.
  var contradicted = false;
  if (headerPresent && local && hDkimPassDomains.length) {
    contradicted = hDkimPassDomains.some(function (d) {
      var mine = localDkim.filter(function (r) { return r.domain === d; });
      return mine.length > 0 && mine.every(function (r) { return r.result === 'fail'; });
    });
  }

  // Lower A-R headers (not from the receiving server) that claim a pass the
  // trusted verdict doesn't support — someone wrote fake results into the mail.
  var forgedAR = foreignAR.some(function (a) {
    return a.results.some(function (r) {
      if (r.result !== 'pass') return false;
      if (r.method === 'dmarc') return !dmarcPass;
      if (r.method === 'dkim') return !(dkimAligned || dkim === 'pass');
      if (r.method === 'spf') return spf !== 'pass';
      return false;
    });
  }) && (headerPresent || !!local);

  // --- extra local facts ----------------------------------------------------------------
  var bodyModified = alignedLocalOk.length > 0 && alignedLocalFull.length === 0;
  var lTagRisk = alignedLocalOk.filter(function (r) { return r.bodyLength != null && r.unsignedBodyBytes > 0; });
  var restoredSubject = alignedLocalOk.some(function (r) { return r.restoredSubject; });
  var sigAgeDays = null;
  if (local && local.receivedAt) {
    alignedLocalOk.forEach(function (r) {
      if (r.timestamp) {
        var age = (local.receivedAt / 1000 - r.timestamp) / 86400;
        if (sigAgeDays === null || age < sigAgeDays) sigAgeDays = age;
      }
    });
  }

  var arcSeal = mime.getHeaderValues(headers, 'ARC-Seal')[0] || '';
  var arcPass = hArc.some(function (r) { return r.result === 'pass'; }) || /cv=pass/i.test(arcSeal);

  var trusted = !!dmarcPass && (dkimAligned || spfAligned);
  // Softer trust used only to avoid false positives on CONTENT checks. A
  // header-only DKIM pass (body changed) doesn't count: the content isn't proven.
  var looksLegit = trusted && !(source === 'local' && bodyModified && !spfAligned) ||
    (selfSigned && (!local || alignedLocalFull.length > 0));

  return {
    present: headerPresent || !!local,
    headerPresent: headerPresent,
    source: source,
    authservId: trustedId,
    spf: spf,
    dkim: dkim,
    dmarc: dmarc,
    dmarcPolicy: dmarcPolicy || 'none',
    dkimDomain: dkimDomain,
    spfDomain: spfDomain,
    dkimAligned: dkimAligned,
    spfAligned: spfAligned,
    aligned: dkimAligned || spfAligned,
    dmarcPass: !!dmarcPass,
    arcPass: arcPass,
    selfSigned: selfSigned,
    selfSignedVerified: selfSignedVerified,
    claimedSelfSigned: claimedSelfSigned,
    dkimWeak: dkimWeak,
    forgedSignature: forgedSignature,
    contradicted: contradicted,
    forgedAuthResults: forgedAR,
    bodyModified: bodyModified,
    restoredSubject: restoredSubject,
    lTagUnsignedBytes: lTagRisk.length ? Math.max.apply(null, lTagRisk.map(function (r) { return r.unsignedBodyBytes; })) : 0,
    signatureAgeDays: sigAgeDays,
    local: local ? {
      dkim: localDkim.map(function (r) {
        return { domain: r.domain, selector: r.selector, result: r.result, reason: r.reason, algorithm: r.algorithm };
      }),
      spf: local.spf || null,
      dmarc: local.dmarc || null,
      connectingIp: local.connectingIp || null,
    } : null,
    trusted: trusted,
    looksLegit: !!looksLegit,
  };
}

module.exports = { analyzeAuth: analyzeAuth, parseAuthResults: parseAuthResults };
