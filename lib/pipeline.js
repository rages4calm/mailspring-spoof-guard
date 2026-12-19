// pipeline.js
// The full analysis pipeline, shared by the message badge and the background
// scanner so both reach the same verdict:
//
//   raw .eml ─► parse ─► local SPF/DKIM/DMARC/ARC (DNS) ─► analyze
//                                   │
//            QR codes in images ────┤  (lib/qr, local)
//            address-book check ────┤  (Mailspring contacts)
//            blocklists (opt-in) ───┘  ─► final result
//
// Mailspring-specific lookups are injected as `deps`, so this module runs (and
// is tested) in plain Node.

'use strict';

var analyzer = require('./analyzer');
var mime = require('./analyzer/mime');
var domains = require('./analyzer/domains');
var verify = require('./verify');
var qr = require('./qr/scan');

// deps:
//   resolver           DNS facade (lib/verify/resolver)          — needed for verify
//   verifyAuth: bool   run local SPF/DKIM/DMARC
//   reputation         lib/reputation instance                  — optional
//   onlineChecks: bool run DNS blocklists
//   lookupContacts(displayName, email) -> Promise<{ contacts, knownSender }>  — optional
//   scanQr: bool       read QR codes in the message's images
//   decodeImage(img) -> Promise<{width,height,data}|null>  — optional (default:
//                      browser decoder, then the built-in PNG decoder)
function fullAnalysis(raw, options, deps) {
  deps = deps || {};
  var byteRaw = mime.toByteString(raw);
  var parsed = mime.parseMessage(byteRaw);
  var from = mime.getHeaderValues(parsed.headers, 'From')[0] || '';

  var authP = deps.verifyAuth && deps.resolver
    ? verify.verifyMessage(parsed, { resolver: deps.resolver }).catch(function () { return null; })
    : Promise.resolve(null);
  var contactsP = contactFacts(deps, domains.extractDisplayName(from), domains.extractEmail(from));
  var qrP = deps.scanQr
    ? qr.scanMessage(parsed, { decodeImage: deps.decodeImage }).catch(function () { return []; })
    : Promise.resolve([]);

  return Promise.all([authP, contactsP, qrP]).then(function (r) {
    var opts = Object.assign({}, options, {
      parsed: parsed,
      localAuth: r[0],
      contacts: r[1].contacts,
      knownSender: r[1].knownSender,
      qrCodes: r[2],
    });
    var result = analyzer.analyze(byteRaw, opts);
    if (!deps.onlineChecks || !deps.reputation || result.details.allowListed || result.details.sentByMe) {
      return result;
    }
    var d = result.details;
    return deps.reputation.analyze({
      fromDomain: d.fromDomain,
      senderIp: (r[0] && r[0].connectingIp) || d.senderIp,
      linkDomains: d.linkDomains,
    }).then(function (rep) {
      if (!rep || (!rep.signals.length && !rep.facts)) return result;
      return analyzer.analyze(byteRaw, Object.assign({}, opts, {
        extraSignals: (opts.extraSignals || []).concat(rep.signals),
        reputationFacts: rep.facts,
      }));
    }, function () { return result; });
  });
}

// Phase-1 helper: the instant analysis plus the address-book check.
function quickAnalysis(message, options, deps) {
  deps = deps || {};
  var c = (message && message.from && message.from[0]) || {};
  return contactFacts(deps, c.name, c.email).then(function (facts) {
    return analyzer.analyzeMessage(message, Object.assign({}, options, {
      contacts: facts.contacts,
      knownSender: facts.knownSender,
    }));
  });
}

function contactFacts(deps, displayName, email) {
  if (!deps.lookupContacts || !displayName) return Promise.resolve({ contacts: [], knownSender: false });
  return Promise.resolve()
    .then(function () { return deps.lookupContacts(displayName, email); })
    .then(function (f) { return f || { contacts: [], knownSender: false }; },
      function () { return { contacts: [], knownSender: false }; });
}

module.exports = { fullAnalysis: fullAnalysis, quickAnalysis: quickAnalysis };
