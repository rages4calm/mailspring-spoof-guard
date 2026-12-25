// domains.js
// Domain comparison and look-alike helpers. No network, no dependencies.

'use strict';

// A small public-suffix-ish list. A full PSL is overkill for v1; this covers the
// multi-label TLDs people actually get spoofed with so base-domain comparison
// (the heart of DMARC-style alignment) is correct for the common cases.
var MULTI_LABEL_TLDS = [
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'co.nz', 'org.nz', 'net.nz', 'co.za', 'org.za',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'com.br', 'net.br', 'org.br',
  'com.mx', 'org.mx', 'com.tr', 'com.sg', 'com.my', 'com.ph', 'com.pk', 'com.ng',
  'com.ar', 'com.co', 'com.pe', 'com.ve', 'com.ec', 'com.uy', 'com.cn', 'com.hk',
  'com.tw', 'com.vn', 'com.ua', 'com.eg', 'com.sa', 'com.gh', 'com.bd', 'com.np',
  'co.zw', 'co.in', 'net.in', 'org.in', 'co.id', 'co.ke', 'co.th', 'co.il', 'co.kr',
  'or.kr', 'co.ug', 'co.tz', 'gov.in', 'ac.in', 'edu.cn', 'gov.cn',
  // Shared hosting suffixes: each customer subdomain is a different owner, so
  // they are treated as public suffixes for alignment and reputation.
  'github.io', 'pages.dev', 'workers.dev', 'r2.dev', 'vercel.app', 'netlify.app',
  'web.app', 'firebaseapp.com', 'herokuapp.com', 'glitch.me', 'onrender.com',
  'blogspot.com', 'wixsite.com', 'weebly.com', 'azurewebsites.net', 'fly.dev',
  'replit.app', 'repl.co', 'surge.sh', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com',
  'webflow.io', 'framer.app', 'framer.website', 'notion.site', 'canva.site',
  'square.site', 'carrd.co', 'gitlab.io', 'appspot.com', 'amplifyapp.com',
];

// The address a mail client actually uses from a header value. The display
// name is chosen by the sender and may itself contain an address, as in
// '"x@evil.example" <boss@mydomain.com>', so it is never the source: quoted
// strings and (comments) are removed first, then the <angle-bracket> address
// wins, and only a header without one falls back to a bare address. With more
// than one sender, the first is used.
function withoutNames(text) {
  return String(text)
    .replace(/"(?:[^"\\]|\\.)*"/g, ' ')
    .replace(/\((?:[^()\\]|\\.)*\)/g, ' ');
}

function addressOf(text) {
  if (!text) return null;
  var s = withoutNames(text);
  var m = s.match(/<([^<>]*@[^<>]*)>/);
  if (!m) m = s.match(/([^\s<>"'(),;:]+@[^\s<>"'(),;:]+)/);
  if (!m && s.indexOf('@') === -1) m = String(text).match(/([^\s<>"'(),;:]+@[^\s<>"'(),;:]+)/);
  return m ? m[1].toLowerCase().replace(/\s+/g, '').replace(/[.,;>]+$/, '') : null;
}

// The domain of that address: '"Bob" <bob@mail.example.com>' -> 'mail.example.com'.
// Also used on free text (link labels), where the first address is the one.
function extractDomain(text) {
  if (!text) return null;
  var a = addressOf(text);
  var m = a && a.match(/@([a-z0-9.-]+\.[a-z]{2,})$/i);
  // A bare "@domain" (as in an allow-list entry) still counts, outside names.
  if (!m) m = withoutNames(text).match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
  return m ? m[1].toLowerCase().replace(/[.>,;]+$/, '') : null;
}

// Every address in an address list, in order: 'A <a@x.com>, b@y.com' ->
// ['a@x.com', 'b@y.com']. Names are removed first, so a comma or an address
// inside a quoted name does not count; a piece without an address is skipped.
function extractAllEmails(text) {
  if (!text) return [];
  var out = [];
  withoutNames(text).split(',').forEach(function (piece) {
    if (piece.indexOf('@') === -1) return;
    var a = addressOf(piece);
    if (a && a[0] !== '@' && out.indexOf(a) === -1) out.push(a);
  });
  return out;
}

// The email address out of a header value: '"Bob" <bob@x.com>' -> 'bob@x.com'.
function extractEmail(text) {
  var a = addressOf(text);
  return a && a[0] !== '@' ? a : null; // <"quoted name"@x.com> has only its domain left
}

// The display name portion of a From/To header (the part before <...>).
function extractDisplayName(text) {
  if (!text) return null;
  var m = String(text).match(/^\s*(?:"((?:[^"\\]|\\.)*)"|"?([^"<]*?)"?)\s*</);
  var name = m ? (m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2]).trim() : '';
  return name || null;
}

// Registered/organizational domain (used for alignment comparisons).
function baseDomain(domain) {
  if (!domain) return null;
  var parts = domain.toLowerCase().split('.');
  if (parts.length <= 2) return domain.toLowerCase();
  var lastTwo = parts.slice(-2).join('.');
  var lastThree = parts.slice(-3).join('.');
  if (MULTI_LABEL_TLDS.indexOf(lastTwo) !== -1) return lastThree;
  return lastTwo;
}

// True when two domains share the same organizational domain (relaxed alignment).
function sameBaseDomain(a, b) {
  if (!a || !b) return false;
  return baseDomain(a) === baseDomain(b);
}

// Punycode / IDN homograph domains begin a label with "xn--".
function isPunycode(domain) {
  return !!domain && /(^|\.)xn--/i.test(domain);
}

var SUSPICIOUS_TLDS = [
  'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'work', 'click', 'link', 'zip',
  'mov', 'country', 'kim', 'xyz', 'rest', 'fit', 'review', 'date', 'loan',
  // currently abuse-heavy TLDs / ccTLDs (2025-2026)
  'zw', 'icu', 'sbs', 'cfd', 'cyou', 'lol', 'quest', 'mom', 'bond',
  'makeup', 'skin', 'hair', 'monster', 'beauty', 'autos', 'boats',
];

function suspiciousTld(domain) {
  if (!domain) return false;
  var tld = domain.split('.').pop();
  return SUSPICIOUS_TLDS.indexOf(tld) !== -1;
}

// Free / consumer mail providers. A "request from the boss" that actually comes
// from one of these (instead of the corporate domain) is a classic BEC tell.
var FREEMAIL = [
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com',
  'msn.com', 'yahoo.com', 'ymail.com', 'aol.com', 'icloud.com', 'me.com',
  'proton.me', 'protonmail.com', 'gmx.com', 'gmx.net', 'mail.com',
  'yandex.com', 'zoho.com', 'tutanota.com', 'fastmail.com',
];

function isFreemail(domain) {
  if (!domain) return false;
  return FREEMAIL.indexOf(baseDomain(domain)) !== -1;
}

// Normalises a person's name for comparison ("Jane  Smith" -> "jane smith").
function normalizeName(name) {
  if (!name) return '';
  return String(name).toLowerCase().replace(/[^a-z\s]/g, ' ').replace(/\s+/g, ' ').trim();
}

// True when two names refer to the same person (exact, or one fully contains
// the other and it's a meaningful length).
function namesMatch(a, b) {
  a = normalizeName(a);
  b = normalizeName(b);
  if (!a || !b || a.length < 4 || b.length < 4) return false;
  if (a === b) return true;
  return a.indexOf(b) !== -1 || b.indexOf(a) !== -1;
}

// Homoglyph / mixed-script text: Latin letters mixed with Cyrillic or Greek
// look-alikes (e.g. "Аpple" where the A is Cyrillic U+0410). A favourite trick
// for display names and brand names that bypass domain-level checks.
function looksHomoglyph(text) {
  if (!text) return false;
  var hasLatin = /[a-z]/i.test(text);
  var hasConfusable = /[Ѐ-ӿͰ-Ͽ]/.test(text); // Cyrillic / Greek
  return hasLatin && hasConfusable;
}

// Levenshtein distance, capped — used to spot look-alike domains
// (paypa1.com vs paypal.com, micros0ft.com vs microsoft.com).
function levenshtein(a, b) {
  a = a || '';
  b = b || '';
  var m = a.length, n = b.length;
  if (Math.abs(m - n) > 3) return 99;
  var prev = [], cur = [], i, j;
  for (j = 0; j <= n; j++) prev[j] = j;
  for (i = 1; i <= m; i++) {
    cur[0] = i;
    for (j = 1; j <= n; j++) {
      var cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
    }
    for (j = 0; j <= n; j++) prev[j] = cur[j];
  }
  return prev[n];
}

// Brands commonly impersonated. If a display name claims one of these but the
// sending domain isn't that brand (and isn't aligned), it's a strong signal.
var KNOWN_BRANDS = [
  'paypal', 'apple', 'microsoft', 'amazon', 'google', 'netflix', 'facebook',
  'instagram', 'docusign', 'dropbox', 'linkedin', 'fedex', 'ups', 'dhl',
  'wellsfargo', 'chase', 'bankofamerica', 'coinbase', 'binance', 'usps',
  'irs', 'norton', 'mcafee', 'geeksquad', 'adobe', 'intuit', 'quickbooks', 'venmo',
  'zelle', 'ebay', 'walmart', 'costco', 'verizon', 'tmobile', 'godaddy', 'namecheap',
  'cpanel', 'shopify', 'wetransfer', 'onedrive', 'sharepoint', 'coinbase',
  // Deliberately NOT listed (common words that would misfire on real names):
  // outlook, zoom, steam, spectrum, at&t ("Att:"), stripe.
];

// Spelled-out forms of the squashed brand keys above.
var BRAND_VARIANTS = {
  wellsfargo: 'wells fargo',
  bankofamerica: 'bank of america',
  geeksquad: 'geek squad',
  tmobile: 't-mobile',
  wetransfer: 'we transfer',
};

// Returns the brand name a piece of text claims to be (from a known list),
// or null. Whole-word matching only — substring matching would hit "ups" inside
// "Groups", "irs" inside "first", "apple" inside "pineapple", etc.
function claimedBrand(text) {
  if (!text) return null;
  var lower = String(text).toLowerCase();
  for (var i = 0; i < KNOWN_BRANDS.length; i++) {
    var b = KNOWN_BRANDS[i];
    if (new RegExp('\\b' + b + '\\b', 'i').test(lower)) return b;
    var v = BRAND_VARIANTS[b];
    if (v && new RegExp('\\b' + v + '\\b', 'i').test(lower)) return b;
  }
  return null;
}


// --- allow / block list matching ----------------------------------------------
// Entries may be:
//   bob@example.com   exact address
//   example.com       the domain and all of its subdomains
//   *.example.com     subdomains of example.com only
//   .shop  / *.shop   a whole top-level domain (or any suffix)
//   @example.com      same as example.com
function listEntryMatches(entry, email, domain) {
  var e = String(entry || '').trim().toLowerCase();
  if (!e) return false;
  email = String(email || '').toLowerCase();
  domain = String(domain || '').toLowerCase().replace(/\.$/, '');
  if (e.charAt(0) === '@') e = e.slice(1);
  if (e.indexOf('@') !== -1) return !!email && e === email;
  if (!domain) return false;
  if (e.indexOf('*.') === 0) {
    var suf = e.slice(1); // ".example.com"
    return domain.length > suf.length && domain.slice(-suf.length) === suf;
  }
  if (e.charAt(0) === '.') return domain === e.slice(1) || domain.slice(-e.length) === e;
  return domain === e || domain.slice(-(e.length + 1)) === '.' + e ||
    (baseDomain(domain) === baseDomain(e) && e.split('.').length <= 2);
}

function matchesList(list, email, domain) {
  return (list || []).some(function (entry) { return listEntryMatches(entry, email, domain); });
}

// --- confusable skeletons ---------------------------------------------------------
// A cheap version of the Unicode TR39 "skeleton": maps characters that look
// alike to one representative so "paypa1.com", "rnicrosoft.com" and
// "аpple.com" (Cyrillic а) all collapse onto the real name.
var CONFUSABLE_MAP = {
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '9': 'g', '$': 's', '@': 'a',
  'i': 'l', '|': 'l', '!': 'l',
  // Cyrillic
  'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c',
  'т': 't', 'у': 'y', 'х': 'x', 'і': 'l', 'ї': 'l', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'ԛ': 'q', 'ԝ': 'w',
  // Greek
  'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'l', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
  // Latin look-alikes
  'ı': 'l', 'ł': 'l', 'ɩ': 'l', 'ǀ': 'l', 'ß': 'b', 'ø': 'o', 'đ': 'd', 'ħ': 'h',
};

function skeleton(s) {
  var t = String(s || '').toLowerCase();
  try { t = t.normalize('NFKD').replace(/[\u0300-\u036f]/g, ''); } catch (e) { /* ignore */ }
  t = t.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd');
  var out = '';
  for (var ch of t) out += Object.prototype.hasOwnProperty.call(CONFUSABLE_MAP, ch) ? CONFUSABLE_MAP[ch] : ch;
  return out.replace(/[-_.]/g, '');
}

// Unicode form of a punycode domain ("xn--pypal-4ve.com" -> "pаypal.com").
function toUnicode(domain) {
  if (!domain) return domain;
  try {
    var url = require('url');
    if (url.domainToUnicode) return url.domainToUnicode(domain) || domain;
  } catch (e) { /* ignore */ }
  return domain;
}

// The registrable label without its TLD: "login.paypal.co.uk" -> "paypal".
function sld(domain) {
  var b = baseDomain(domain);
  return b ? b.split('.')[0] : null;
}

// Official sending/link domains for commonly impersonated brands. Used to tell
// a brand's real mail and links apart from look-alikes. Keys match KNOWN_BRANDS.
var BRAND_DOMAINS = {
  paypal: ['paypal.com', 'paypal.me', 'paypal-communication.com', 'paypalobjects.com'],
  apple: ['apple.com', 'icloud.com', 'me.com', 'apple.news', 'itunes.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com', 'outlook.com', 'live.com', 'sharepoint.com', 'onmicrosoft.com', 'microsoft365.com', 'aka.ms', 'msn.com', 'azure.com', 'skype.com', 'xbox.com', 'bing.com', 'windows.com', 'onedrive.com', 'mail.microsoft'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.ca', 'amazon.de', 'amazonses.com', 'amazon.in', 'amazon.com.au', 'aws.com', 'amazonaws.com', 'a2z.com', 'primevideo.com'],
  google: ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com', 'goo.gl', 'g.co', 'googleusercontent.com', 'googleapis.com', 'withgoogle.com', 'gstatic.com'],
  netflix: ['netflix.com', 'netflix.net', 'nflxso.net'],
  facebook: ['facebook.com', 'facebookmail.com', 'fb.com', 'meta.com', 'metamail.com'],
  instagram: ['instagram.com', 'mail.instagram.com', 'facebookmail.com'],
  docusign: ['docusign.com', 'docusign.net'],
  dropbox: ['dropbox.com', 'dropboxmail.com'],
  linkedin: ['linkedin.com', 'licdn.com', 'lnkd.in'],
  fedex: ['fedex.com'],
  ups: ['ups.com'],
  dhl: ['dhl.com', 'dhl.de', 'dhl.co.uk'],
  wellsfargo: ['wellsfargo.com', 'wf.com', 'wellsfargoemail.com'],
  chase: ['chase.com', 'jpmorgan.com', 'jpmchase.com'],
  bankofamerica: ['bankofamerica.com', 'bofa.com', 'ealerts.bankofamerica.com'],
  coinbase: ['coinbase.com'],
  binance: ['binance.com'],
  usps: ['usps.com', 'usps.gov'],
  irs: ['irs.gov'],
  norton: ['norton.com', 'nortonlifelock.com', 'gen.digital'],
  mcafee: ['mcafee.com'],
  geeksquad: ['geeksquad.com', 'bestbuy.com'],
  adobe: ['adobe.com', 'adobesign.com', 'echosign.com'],
  zoom: ['zoom.us', 'zoom.com'],
  intuit: ['intuit.com', 'quickbooks.com', 'turbotax.com'],
  quickbooks: ['quickbooks.com', 'intuit.com'],
  venmo: ['venmo.com'],
  zelle: ['zellepay.com'],
  ebay: ['ebay.com'],
  walmart: ['walmart.com'],
  costco: ['costco.com'],
  steam: ['steampowered.com', 'steamcommunity.com'],
  verizon: ['verizon.com', 'verizonwireless.com'],
  att: ['att.com', 'att.net'],
  tmobile: ['t-mobile.com'],
  spectrum: ['spectrum.com', 'spectrum.net', 'charter.com'],
  godaddy: ['godaddy.com', 'secureserver.net'],
  namecheap: ['namecheap.com'],
  cpanel: ['cpanel.net', 'cpanel.com'],
  stripe: ['stripe.com'],
  shopify: ['shopify.com'],
  wetransfer: ['wetransfer.com'],
  onedrive: ['onedrive.com', 'microsoft.com', 'live.com', 'sharepoint.com'],
  sharepoint: ['sharepoint.com', 'microsoft.com'],
  outlook: ['outlook.com', 'microsoft.com', 'office.com', 'live.com'],
};

function isBrandDomain(brand, domain) {
  var list = BRAND_DOMAINS[brand];
  if (!list || !domain) return false;
  var d = String(domain).toLowerCase();
  return list.some(function (b) { return d === b || d.slice(-(b.length + 1)) === '.' + b || baseDomain(d) === baseDomain(b); }) ||
    sld(d) === brand;
}

var PHISH_FILLER = /^(secure|security|login|logon|signin|sign|verify|verification|account|accounts|support|update|updates|service|services|billing|help|helpdesk|auth|online|wallet|pay|payment|alert|alerts|notice|team|id|access|recovery|unlock|confirm|portal|web|mail|my|customer|center|info|official|app|rewards?|refund|claim|us|usa|en)+$/;

// Is `domain` a look-alike of a well-known brand's real domain?
// Returns { brand, real } or null.
function lookalikeBrand(domain) {
  if (!domain) return null;
  var d = toUnicode(String(domain).toLowerCase());
  var label = sld(d);
  if (!label || label.length < 4) return null;
  var sk = skeleton(label);
  for (var brand in BRAND_DOMAINS) {
    if (isBrandDomain(brand, domain)) return null;
  }
  for (var b in BRAND_DOMAINS) {
    if (b.length < 4) continue;
    var real = BRAND_DOMAINS[b][0];
    var realSk = skeleton(sld(real));
    if (sk === realSk && label !== sld(real)) return { brand: b, real: real };
    // brand + phishing filler: "paypal-secure-login", "secure-paypal",
    // "microsoftverify". Plain combinations ("zoom-photo") are left alone.
    var parts = label.split('-');
    var hasBrandPart = parts.some(function (p) { return skeleton(p) === realSk; });
    var rest = parts.filter(function (p) { return skeleton(p) !== realSk; });
    if (hasBrandPart && rest.length && rest.every(function (p) { return PHISH_FILLER.test(p); })) {
      return { brand: b, real: real };
    }
    if (parts.length === 1 && realSk.length >= 5 && sk.indexOf(realSk) === 0 &&
        PHISH_FILLER.test(sk.slice(realSk.length))) {
      return { brand: b, real: real };
    }
    // One inserted or dropped character ("paypall", "micosoft"). Same-length
    // substitutions are skipped: real words like "finance" vs "binance".
    if (Math.abs(sk.length - realSk.length) === 1 && realSk.length >= 6 && levenshtein(sk, realSk) === 1) {
      return { brand: b, real: real };
    }
  }
  return null;
}

// Free hosting / developer platforms that are heavily abused to host phishing
// pages, because their domains carry a good reputation (Securelist 2026: pages.dev,
// vercel.app, github.io, netlify.app, IPFS gateways and workers.dev led the list).
var FREE_HOSTING = [
  'pages.dev', 'workers.dev', 'r2.dev', 'vercel.app', 'github.io', 'netlify.app',
  'web.app', 'firebaseapp.com', 'herokuapp.com', 'glitch.me', 'onrender.com',
  'replit.app', 'repl.co', 'surge.sh', 'fly.dev', 'webflow.io', 'framer.app',
  'framer.website', 'notion.site', 'canva.site', 'my.canva.site', 'carrd.co',
  'square.site', 'wixsite.com', 'weebly.com', 'blogspot.com', 'sites.google.com',
  'storage.googleapis.com', 'firebasestorage.googleapis.com', 'blob.core.windows.net',
  'web.core.windows.net', 'azurewebsites.net', 's3.amazonaws.com', 'amplifyapp.com',
  'appspot.com', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'gitlab.io',
  'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com', 'ipfs.w3s.link', 'nftstorage.link',
  'fleek.co', '4everland.io', 'pinata.cloud', 'translate.goog', 'docs.google.com/forms',
  'forms.gle', 'forms.office.com', 'typeform.com', 'jotform.com', 'appsheet.com',
  'larksuite.com', 'filesusr.com', 'dropboxusercontent.com',
];

// Returns the matched platform for a hostname (+ optional path), or null.
function freeHostingMatch(host, path) {
  if (!host) return null;
  var h = String(host).toLowerCase().replace(/^www\./, '');
  var hp = h + (path || '');
  for (var i = 0; i < FREE_HOSTING.length; i++) {
    var f = FREE_HOSTING[i];
    if (f.indexOf('/') !== -1) {
      if (hp.indexOf(f) === 0) return f;
    } else if (h === f || h.slice(-(f.length + 1)) === '.' + f) {
      return f;
    }
  }
  if (/(^|\.)ipfs\./.test(h) || /\.ipfs\.[a-z]/.test(h) || /\/ipfs\/(bafy|qm)/i.test(hp)) return 'IPFS gateway';
  return null;
}

module.exports = {
  extractDomain: extractDomain,
  extractEmail: extractEmail,
  extractAllEmails: extractAllEmails,
  extractDisplayName: extractDisplayName,
  baseDomain: baseDomain,
  sameBaseDomain: sameBaseDomain,
  isPunycode: isPunycode,
  suspiciousTld: suspiciousTld,
  levenshtein: levenshtein,
  claimedBrand: claimedBrand,
  isFreemail: isFreemail,
  normalizeName: normalizeName,
  namesMatch: namesMatch,
  looksHomoglyph: looksHomoglyph,
  listEntryMatches: listEntryMatches,
  matchesList: matchesList,
  skeleton: skeleton,
  toUnicode: toUnicode,
  sld: sld,
  BRAND_DOMAINS: BRAND_DOMAINS,
  isBrandDomain: isBrandDomain,
  lookalikeBrand: lookalikeBrand,
  freeHostingMatch: freeHostingMatch,
  FREE_HOSTING: FREE_HOSTING,
  KNOWN_BRANDS: KNOWN_BRANDS,
  FREEMAIL: FREEMAIL,
};
