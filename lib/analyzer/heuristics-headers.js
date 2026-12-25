// heuristics-headers.js
// Header-based spoof signals. Each check pushes a signal {id, label, severity}.
// Weights live in scoring.js so all tuning is in one place.

'use strict';

var mime = require('./mime');
var domains = require('./domains');
var text = require('./text');

function localNote(auth) {
  return auth.source === 'local' ? ' (checked locally)' : '';
}

function headerSignals(headers, ctx) {
  var signals = [];
  var auth = ctx.auth;

  var fromDomain = ctx.fromDomain;
  var replyDomain = ctx.replyDomain;
  var returnDomain = ctx.returnDomain;

  // The set of domains we consider "ours" (account domain + any user-trusted).
  var ours = ctx.trustedDomains || [];
  var claimsOurs = fromDomain && ours.some(function (d) {
    return domains.sameBaseDomain(fromDomain, d);
  });

  // --- the big one: someone claiming to be your own domain --------------------
  // From: looks like one of your domains, but the message did NOT authenticate
  // as it (DMARC/aligned pass) AND did NOT carry an aligned DKIM-Signature for
  // it. Real mail from your domain is always one or the other — so if it's
  // neither, it's a spoof. This deliberately works even when the receiving host
  // stripped the Authentication-Results header (as the user's host does).
  // A From line can list more than one sender, and mail clients show them all,
  // but authentication only ever vouches for one domain (DMARC takes the first).
  // Any other sender on your own domain is unauthenticated, whatever the order.
  var fromAddrs = ctx.fromAddresses || [];
  var otherOurs = null;
  fromAddrs.forEach(function (a) {
    var d = a.slice(a.lastIndexOf('@') + 1);
    if (!otherOurs && fromDomain && !domains.sameBaseDomain(d, fromDomain) &&
        ours.some(function (o) { return domains.sameBaseDomain(d, o); })) otherOurs = d;
  });
  if ((claimsOurs && !auth.trusted && !auth.selfSigned) || otherOurs) {
    signals.push({
      id: 'internal_spoof',
      label: otherOurs
        ? 'Lists a second sender on your own domain (' + otherOurs + ') that nothing authenticates'
        : 'Claims to be from your own domain but is not authenticated or signed as it',
      severity: 'critical',
    });
  }

  // --- authentication verdicts ------------------------------------------------
  // --- forged / contradicted authentication ------------------------------------
  if (auth.forgedSignature) {
    signals.push({
      id: 'forged_signature',
      label: 'A DKIM signature claims to be from ' + (fromDomain || 'the sender') +
        ' but does not verify — forged, or the message was altered',
      severity: 'high',
    });
  }
  if (auth.contradicted) {
    signals.push({
      id: 'auth_results_contradicted',
      label: 'The Authentication-Results header claims DKIM passed, but the signature does not verify',
      severity: 'high',
    });
  }
  if (auth.forgedAuthResults) {
    signals.push({
      id: 'forged_auth_results',
      label: 'Contains fake "authentication passed" results written by the sender, not by your mail server',
      severity: 'high',
    });
  }
  if (auth.lTagUnsignedBytes > 0) {
    signals.push({
      id: 'dkim_body_length',
      label: 'The signature only covers part of the body — ' + auth.lTagUnsignedBytes +
        ' bytes were added after signing (DKIM l= abuse)',
      severity: 'medium',
    });
  }
  if (auth.bodyModified && !auth.lTagUnsignedBytes) {
    signals.push({
      id: 'dkim_body_modified',
      label: 'Signed by ' + (auth.dkimDomain || 'the sender') + ', but the body changed after signing' +
        ' (usually a mail-host footer or "disarm"; occasionally swapped content)',
      severity: 'low',
    });
  }
  // ARC headers whose signatures don't verify. Against a failed DMARC that is a
  // forged "trust me, I was forwarded" chain; otherwise just a broken one.
  if (auth.arc && auth.arc.forged) {
    if (!auth.dmarcPass) {
      signals.push({
        id: 'arc_forged',
        label: 'Its forwarding (ARC) signatures are forged or were altered — a fake "this was forwarded, trust it" chain',
        severity: 'high',
      });
    } else {
      signals.push({
        id: 'arc_broken',
        label: 'Its forwarding (ARC) signatures do not verify',
        severity: 'low',
      });
    }
  }

  // DKIM replay: an old, genuinely signed message resent in bulk. A fresh
  // message is signed seconds before delivery; a signature days old that wasn't
  // even addressed to you is the replay pattern (AWS / IETF DKIM2 guidance).
  if (auth.signatureAgeDays != null && auth.signatureAgeDays > 7 && ctx.myEmails && ctx.myEmails.length) {
    var visible = (ctx.toCc || '').toLowerCase();
    var addressedToMe = ctx.myEmails.some(function (e) { return visible.indexOf(e) !== -1; });
    if (!addressedToMe && !ctx.isList) {
      signals.push({
        id: 'dkim_replay_suspect',
        label: 'Signed ' + Math.round(auth.signatureAgeDays) + ' days before it reached you and not addressed to you' +
          ' — looks like an old signed message being replayed',
        severity: 'medium',
      });
    }
  }

  if (!auth.present) {
    // Don't warn about "no auth results" while we're still in the instant phase
    // before the raw headers have been fetched — that would be a false alarm.
    if (!ctx.authPending) {
      signals.push({
        id: 'auth_missing',
        label: 'No authentication results present — sender could not be verified',
        severity: 'info',
      });
    }
  } else if (auth.arcRescued) {
    // Forwarded / list mail: the original authentication broke in transit, but
    // a trusted forwarder's verified ARC record shows it passed on arrival.
    signals.push({
      id: 'arc_forwarded',
      label: 'Forwarded by ' + auth.arc.vouchedBy + ': its verified ARC record shows the original passed ' +
        auth.arc.vouchedMethod.toUpperCase() + ' before forwarding broke it',
      severity: 'info',
    });
  } else {
    if (auth.dmarc === 'fail') {
      signals.push({
        id: 'dmarc_fail',
        label: 'DMARC failed' + localNote(auth) +
          (auth.dmarcPolicy && auth.dmarcPolicy !== 'none' ? ' — ' + fromDomain + ' asks receivers to ' + auth.dmarcPolicy + ' such mail' : ''),
        severity: 'high',
      });
    }
    if ((auth.dkim === 'fail' || auth.dkim === 'invalid' || auth.dkim === 'permerror') && !auth.forgedSignature) {
      signals.push({ id: 'dkim_fail', label: 'DKIM signature invalid or failed' + localNote(auth), severity: 'high' });
    }
    // Locally-checked SPF is only reported when DMARC didn't pass: forwarded and
    // relayed mail legitimately fails SPF while DKIM still proves the sender.
    var spfCounts = auth.source !== 'local' || !auth.dmarcPass;
    if (auth.spf === 'fail' && spfCounts) {
      signals.push({ id: 'spf_fail', label: 'SPF failed (sending server not authorized)' + localNote(auth), severity: 'high' });
    } else if (auth.spf === 'softfail' && spfCounts) {
      signals.push({ id: 'spf_softfail', label: 'SPF soft-failed' + localNote(auth), severity: 'medium' });
    }
    // From: domain is not the domain that authenticated, and DMARC didn't pass.
    if (!auth.dmarcPass && !auth.aligned && fromDomain && (auth.dkimDomain || auth.spfDomain)) {
      signals.push({
        id: 'from_unaligned',
        label: 'Visible sender domain does not match the authenticated sending domain',
        severity: 'high',
      });
    }
  }

  // --- Reply-To / Return-Path mismatches -------------------------------------
  if (replyDomain && fromDomain && !domains.sameBaseDomain(replyDomain, fromDomain)) {
    signals.push({
      id: 'reply_to_mismatch',
      label: 'Reply-To uses a different domain (' + replyDomain + ') than From',
      severity: 'medium',
    });
  }
  if (returnDomain && fromDomain && !domains.sameBaseDomain(returnDomain, fromDomain)) {
    signals.push({
      id: 'return_path_mismatch',
      label: 'Return-Path domain (' + returnDomain + ') differs from From',
      severity: 'medium',
    });
  }
  // A null Return-Path (<>) on a normal, content-bearing message is a spam/phish
  // tell. Legit null-senders (bounces, some no-reply) are usually authenticated,
  // so we only flag it when the message isn't authenticated+aligned.
  if (ctx.returnPathNull && !auth.looksLegit) {
    signals.push({
      id: 'return_path_null',
      label: 'Empty Return-Path (<>) — typical of bulk spam, not a real reply address',
      severity: 'medium',
    });
  }

  // --- impersonating YOU / the recipient from an unrelated free-mail address --
  // e.g. display name "Jane Smith" but the real sender is randomguy@gmail.com.
  // The visible name matches the account owner (or the recipient) yet the mail
  // comes from a consumer mailbox that isn't one of our domains.
  var displayName = ctx.displayName;
  if (displayName && fromDomain && !claimsOurs) {
    var matchesYou = domains.namesMatch(displayName, ctx.accountName) ||
      domains.namesMatch(displayName, ctx.recipientName);
    if (matchesYou && domains.isFreemail(fromDomain)) {
      signals.push({
        id: 'impersonates_you',
        label: 'Uses your name but was sent from an unrelated free-mail address (' + fromDomain + ')',
        severity: 'high',
      });
    }
  }

  // --- contact impersonation (Mailspring address book) ------------------------
  // The display name matches someone you actually correspond with, but the
  // address is not theirs — the textbook business-email-compromise opener.
  var contact = contactImpersonation(ctx);
  if (contact) {
    signals.push({
      id: 'known_contact_impersonation',
      label: 'Uses the name of your contact "' + contact.name + '" (' + contact.email +
        ') but was sent from a different address',
      severity: 'high',
    });
  }

  // --- bidi controls in names ----------------------------------------------------
  if (text.hasBidiControl(ctx.from) || text.hasBidiControl(ctx.subject)) {
    signals.push({
      id: 'bidi_trick',
      label: 'Sender or subject contains hidden right-to-left override characters that reverse displayed text',
      severity: 'high',
    });
  }

  // --- fake reply ("RE:" with no conversation behind it) ----------------------
  if (ctx.isRawSource && /^\s*(re|fwd?|aw|sv|antw)\s*:/i.test(ctx.subject || '') &&
      !mime.getHeaderValues(headers, 'In-Reply-To').length &&
      !mime.getHeaderValues(headers, 'References').length && !ctx.isList) {
    signals.push({
      id: 'fake_reply',
      label: 'Subject says "' + (ctx.subject.match(/^\s*([a-z]+)\s*:/i) || [, 'Re'])[1] +
        ':" but it is not a reply to any earlier message (fake thread)',
      severity: 'medium',
    });
  }

  // --- homoglyph / mixed-script display name ---------------------------------
  if (domains.looksHomoglyph(displayName) || domains.looksHomoglyph(ctx.subject)) {
    signals.push({
      id: 'homoglyph_name',
      label: 'Sender name or subject mixes look-alike Unicode characters (homoglyph spoof)',
      severity: 'high',
    });
  }

  // --- BEC: corporate-looking From, but replies go to a free-mail account -----
  if (fromDomain && replyDomain && !domains.isFreemail(fromDomain) &&
      domains.isFreemail(replyDomain) && !domains.sameBaseDomain(replyDomain, fromDomain)) {
    signals.push({
      id: 'reply_to_freemail',
      label: 'Replies would go to a personal free-mail address (' + replyDomain + '), not the sender domain',
      severity: 'high',
    });
  }

  // --- more than one sender in From ------------------------------------------------
  if (fromAddrs.length > 1) {
    signals.push({
      id: 'multiple_from',
      label: 'The From line lists ' + fromAddrs.length + ' senders; only ' + (fromDomain || 'the first') +
        ' can be checked',
      severity: 'medium',
    });
  }

  // --- display-name impersonation --------------------------------------------
  if (displayName) {
    // A display name that literally embeds an email address whose domain differs.
    // Mailing lists and sharing services do this openly ("ann@x.com via Docs").
    var nameDomain = domains.extractDomain(displayName);
    // Being authenticated proves only that the sender owns its own domain, which
    // anyone can arrange, so "via" alone is not enough: the mail must also come
    // from a list (List-Id / Precedence: list), and the name must not show one
    // of your own domains or a well-known brand. Before the headers are read the
    // list headers are unknown, so only the own-domain/brand part applies.
    var nameIsSensitive = nameDomain && (
      (ctx.trustedDomains || []).some(function (o) { return domains.sameBaseDomain(nameDomain, o); }) ||
      !!domains.claimedBrand(nameDomain));
    var openlyVia = /\bvia\s+\S/i.test(displayName) && !nameIsSensitive &&
      (ctx.authPending || (auth.trusted && ctx.isList));
    if (nameDomain && fromDomain && !openlyVia && !domains.sameBaseDomain(nameDomain, fromDomain)) {
      signals.push({
        id: 'display_name_email_spoof',
        label: 'Display name shows "' + nameDomain + '" but the real sender is ' + fromDomain,
        severity: 'high',
      });
    }
    // A display name claiming a well-known brand the sending domain isn't.
    var brand = domains.claimedBrand(displayName);
    if (brand && fromDomain && domains.baseDomain(fromDomain).indexOf(brand) === -1 &&
        !domains.isBrandDomain(brand, fromDomain)) {
      signals.push({
        id: 'display_name_brand',
        label: 'Display name impersonates "' + brand + '" but sender domain is ' + fromDomain,
        severity: 'high',
      });
    }
  }

  // Deprecated rsa-sha1 DKIM — weak corroborating signal (throwaway spam infra).
  if (auth.dkimWeak) {
    signals.push({
      id: 'weak_dkim',
      label: 'Message signed with deprecated rsa-sha1 DKIM (common in spam infrastructure)',
      severity: 'low',
    });
  }

  // --- look-alike / suspicious sending domain --------------------------------
  if (domains.isPunycode(fromDomain)) {
    signals.push({
      id: 'punycode_from',
      label: 'Sender domain uses punycode/IDN (possible homograph spoof): ' + fromDomain,
      severity: 'high',
    });
  }
  if (domains.suspiciousTld(fromDomain)) {
    signals.push({
      id: 'suspicious_tld',
      label: 'Sender uses a frequently-abused top-level domain: ' + fromDomain,
      severity: 'medium',
    });
  }
  // Look-alike of one of our trusted domains (carl-prewltt.com vs carl-prewitt.com),
  // by edit distance or by confusable characters (rn/m, 1/l, Cyrillic а/a).
  if (fromDomain && !claimsOurs) {
    var fb = domains.baseDomain(domains.toUnicode(fromDomain));
    var flagged = false;
    ours.forEach(function (d) {
      if (flagged) return;
      var ob = domains.baseDomain(d);
      if (!ob || ob.length < 5) return;
      var dist = domains.levenshtein(fb, ob);
      var sameSkeleton = domains.skeleton(domains.sld(fb)) === domains.skeleton(domains.sld(ob));
      if ((dist > 0 && dist <= 2) || (sameSkeleton && fb !== ob)) {
        signals.push({
          id: 'lookalike_domain',
          label: 'Sender domain "' + fb + '" closely resembles your domain "' + ob + '"',
          severity: 'high',
        });
        flagged = true;
      }
    });
    // Look-alike of a well-known brand's real domain (paypa1.com, micros0ft-support.com).
    var la = domains.lookalikeBrand(fromDomain);
    if (la && !flagged) {
      signals.push({
        id: 'lookalike_brand_domain',
        label: 'Sender domain "' + fromDomain + '" imitates ' + la.real,
        severity: 'high',
      });
    }
  }

  // --- routing sanity ---------------------------------------------------------
  var received = mime.getHeaderValues(headers, 'Received');
  if (received.length === 0 && auth.present === false && !ctx.authPending) {
    signals.push({
      id: 'no_received',
      label: 'Message has no Received headers (unusual routing)',
      severity: 'low',
    });
  }

  return signals;
}

// contactImpersonation(ctx) -> { name, email } | null
// ctx.contacts: address-book contacts you have exchanged mail with whose name
// matched the sender's display name (looked up by the Mailspring layer).
function contactImpersonation(ctx) {
  var contacts = ctx.contacts || [];
  if (!contacts.length || !ctx.displayName || !ctx.fromEmail) return null;
  var want = domains.normalizeName(ctx.displayName);
  if (!want || want.split(' ').length < 2 || want.length < 6) return null;
  var fromEmail = ctx.fromEmail.toLowerCase();
  // If this exact address is already one of your contacts, it's a known sender.
  if (contacts.some(function (c) { return String(c.email || '').toLowerCase() === fromEmail; })) return null;
  if (ctx.knownSender) return null;
  for (var i = 0; i < contacts.length; i++) {
    var c = contacts[i];
    if (!c.email || domains.normalizeName(c.name) !== want) continue;
    // Same organisation, different mailbox (bob@ vs robert@): not impersonation.
    var cd = domains.extractDomain('@' + String(c.email).split('@').pop());
    if (cd && ctx.fromDomain && domains.sameBaseDomain(cd, ctx.fromDomain) && !domains.isFreemail(cd)) continue;
    return { name: c.name, email: c.email };
  }
  return null;
}

module.exports = { headerSignals: headerSignals, contactImpersonation: contactImpersonation };
