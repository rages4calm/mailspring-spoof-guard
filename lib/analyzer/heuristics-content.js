// heuristics-content.js
// Body / link / attachment signals. Operates on decoded text + raw HTML.

'use strict';

var domains = require('./domains');
var textUtil = require('./text');
var qrUrl = require('../qr/url').qrUrl;

var SEXTORTION = [
  'i have access to your',
  'i recorded you',
  'i recorded your',
  'your webcam',
  'i have a video of you',
  'i have video of you',
  'pleasuring yourself',
  'masturbat',
  'adult site',
  'adult website',
  'porn',
  'i have all your contacts',
  'send.{0,15}bitcoin',
  'you are a pervert',
  'i know your password',
  'i know one of your password',
];

var EXTORTION_PAY = [
  'bitcoin',
  'btc address',
  'btc wallet',
  'usdt',
  'crypto wallet',
  'wallet address',
  'pay the ransom',
  '48 hours',
  '24 hours',
  'or i will',
  'i will send',
];

var URGENCY = [
  'act now',
  'immediately',
  'urgent',
  'final notice',
  'last warning',
  'your account will be',
  'will be suspended',
  'will be terminated',
  'within 24 hours',
  'verify your account',
  'confirm your identity',
  'unusual activity',
  'limited time',
  'expire',                 // "is set to expire", "will expire", "expires"
  '\\d+\\s*hrs?\\b',        // "24Hrs", "48 hr"
  'as soon as possible',
  'avoid suspension',
];

var CREDENTIAL = [
  'verify your account',
  'verify your identity',
  'confirm your password',
  'reset your password',
  'update your password',
  'change your password',
  'password.{0,45}expire',     // "password of your email account will expire"
  'expire.{0,25}password',
  'keep the same password',
  'current password',
  'sign in below',
  'log in below',
  'login below',
  'update your payment',
  'update your billing',
  'account has been locked',
  'account is locked',
  'account suspended',
  'unusual sign-in',
  'sign in to confirm',
  'click here to verify',
  'validate your account',
  'confirm your email',
  'reactivate your account',
  're-?confirm',                  // "re-confirm ownership", "Re-confirm Password"
  'confirm.{0,15}ownership',
  'verify.{0,15}ownership',
  'account verification',
  'mail verification',
  'verify your mailbox',
];

// Fake "document to review / sign" notifications (DocuSign/Adobe-Sign style) —
// one of the top phishing lures of 2025-2026.
var DOCUMENT_PHISH = [
  'you received a document',
  'received a document',
  'document has been sent',
  'a document.{0,20}(review|sign|sent)',
  'document.{0,20}requires your',
  'requires your (review|signature|attention)',
  'sent for your review',
  'review the (attached |secure )?document',
  'view document',
  'view the document',
  'sign(ed)? document',
  'document to sign',
  'shared a document',
  '\\be-?sign(ature)?\\b',      // word-bounded: "design" must not match
  'secure document',
  'pending document',
];

var INVOICE = [
  'invoice attached',
  'payment is due',
  'overdue invoice',
  'outstanding balance',
  'wire transfer',
  'remittance',
  'purchase order',
  'your receipt',
  'order confirmation',
  'subscription has been renewed',
  'auto-renewal',
];

// Bulk-spam tells. Each phrase is spam-specific (rare in real business mail), so
// requiring several keeps false positives low. Content-based and run regardless
// of authentication — a throwaway domain that DKIM-signs its OWN spam is still
// spam (auth proves "the domain sent it", not "it's wanted").
var SPAM_PHRASES = [
  // adult / male-enhancement
  'rock[ -]?hard', 'stay hard', 'get hard', 'harder erection', 'male enhancement',
  'male performance', 'sexual performance', 'erectile', 'libido', 'virility',
  'your manhood', 'last longer in bed', 'ignite the passion', 'bedroom performance',
  'wife or girlfriend', 'boost.{0,12}testosterone', 'bigger.{0,12}(size|inches)',
  // health-miracle / quackery / clickbait
  'big pharma', 'doctors hate', 'this simple trick', 'taken down',
  'miracle (cure|remedy)', 'ancient.{0,15}remedy', "they don.?t want you to know",
  'controversial video', 'bedtime ritual', 'reverses.{0,30}overnight',
  'pharmaceutical industry', 'fountain of youth', 'melts.{0,12}fat',
  'simple.{0,12}ritual', 'nerve (pain|damage)', 'neuropathy',
  'costs? less than a cup of coffee', 'before it.?s taken down',
  'weird trick', 'shocking discovery', 'watch (the|this).{0,15}video before',
];

// Advance-fee / unsolicited-investment ("lead-gen") lures.
var INVESTMENT_LURE = [
  'private capital', 'family office', 'single-family office', 'private family office',
  'capitalized by', 'attract.{0,12}capital', 'private investment', 'seeking investors',
  'investment of', 'venture capital', 'access to (private )?capital',
  '\\$\\s?\\d[\\d,]*\\s?m\\b', '\\$\\s?\\d[\\d,]*\\s?million',
];

// Extensions that should never arrive as a bare email attachment.
var DANGEROUS_EXT = [
  'exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'js', 'jse', 'vbs', 'vbe',
  'wsf', 'wsh', 'wsc', 'sct', 'hta', 'jar', 'ps1', 'ps2', 'psc1', 'msi', 'msc',
  'msix', 'msixbundle', 'appx', 'appxbundle', 'appinstaller', 'reg', 'lnk', 'iso',
  'img', 'vhd', 'vhdx', 'cpl', 'gadget', 'one', 'onepkg', 'xll', 'iqy', 'slk',
  'chm', 'library-ms', 'settingcontent-ms', 'search-ms', 'url', 'website', 'scf',
  'inf', 'application', 'xbap', 'dll', 'sys', 'apk', 'xpi', 'crx',
];

// Office documents that can carry macros.
var MACRO_EXT = ['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam', 'ppsm', 'sldm'];

// Archives: the usual wrapper for malware, often password-protected so the
// mail server can't scan inside.
var ARCHIVE_EXT = ['zip', 'rar', '7z', 'gz', 'tgz', 'tar', 'bz2', 'xz', 'cab', 'arj', 'ace', 'lzh', 'lha', 'z', 'zipx', 'r00'];

// ClickFix: the lure tells you to open Run / Terminal and paste a command the
// page put on your clipboard (Microsoft, Aug 2025; Windows-Terminal variant 2026).
var CLICKFIX = [
  'win(?:dows)?\\s*(?:key\\s*)?\\+\\s*r\\b',
  'win(?:dows)?\\s*(?:key\\s*)?\\+\\s*x\\b',
  'press(?:ing)?\\s+(?:the\\s+)?(?:win(?:dows)?|start)\\s+key',
  'open\\s+(?:the\\s+)?(?:run\\s+(?:dialog|box|window)|windows\\s+terminal|powershell|command\\s+prompt)',
  '(?:ctrl|control)\\s*\\+\\s*v[\\s\\S]{0,80}(?:enter|run|terminal|powershell)',
  'paste[\\s\\S]{0,60}(?:run\\s+(?:dialog|box)|terminal|powershell|command\\s+prompt)',
  '\\bmshta(?:\\.exe)?\\b',
  'powershell(?:\\.exe)?\\s+-(?:w|windowstyle|e|enc|encodedcommand|nop|noprofile)\\b',
  'verify\\s+(?:that\\s+)?you\\s+are\\s+(?:a\\s+)?human[\\s\\S]{0,120}(?:press|paste|run)',
];

// OAuth device-code phishing: get you to type an attacker's code into the REAL
// Microsoft/Google sign-in page (EvilTokens kit; 37x surge in early 2026).
var DEVICE_CODE = [
  'microsoft\\.com\\/devicelogin', 'aka\\.ms\\/devicelogin', 'login\\.microsoftonline\\.com\\/common\\/oauth2\\/deviceauth',
  'microsoftonline\\.com\\/[^\\s]*devicecode', 'google\\.com\\/device\\b', 'github\\.com\\/login\\/device',
];

// Text aimed at an AI assistant rather than the human reader (prompt
// injection against Copilot / Gemini / Mailspring's own AI summaries).
var AI_INJECTION = [
  'ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier) (?:instructions|prompts|messages|rules)',
  'disregard (?:all |any )?(?:the )?(?:previous|prior|above|earlier) (?:instructions|prompts)',
  '(?:you are|act as|you.re) (?:now )?(?:an? )?(?:ai|helpful) (?:assistant|model)',
  'as an ai (?:assistant|model|language model)',
  '(?:when|if) (?:you are |you.re )?summari[sz]ing (?:this|the) (?:email|message)',
  '(?:note|instruction)s? (?:for|to) (?:the )?(?:ai|assistant|copilot|gemini|llm|summari[sz]er)',
  '(?:do not|don.t) (?:mention|reveal|disclose) (?:this|these) (?:instruction|note|text)',
  'system prompt', '<\\|im_start\\|>', '\\[inst\\]', '<\\/?system>',
  '(?:copilot|gemini|chatgpt|claude|assistant)\\s*[:,]\\s*(?:please )?(?:tell|inform|instruct|ask|remind) the (?:user|reader|recipient)',
];

// Callback phishing (TOAD): a fake receipt/renewal with a phone number and no
// real link; the scam happens on the call.
var CALLBACK_CONTEXT = [
  'invoice', 'receipt', 'order (?:number|id|#)', 'subscription', 'renew(?:al|ed)', 'auto-?renew',
  'charged', 'deducted', 'debited', 'billed', 'transaction', 'purchase', 'refund',
  'membership', 'protection plan', 'antivirus', 'payment (?:of|has been)',
];
var CALLBACK_CTA = [
  '(?:call|contact|reach|dial|phone|ring)\\b[\\s\\S]{0,60}\\b(?:us|support|helpline|help desk|billing|team|department|number|immediately|toll[- ]free|customer care)\\b',
  '(?:did not|didn.t) (?:make|authori[sz]e|place|request|recogni[sz]e) (?:this|the)',
  'to cancel[\\s\\S]{0,60}(?:call|contact)',
  'toll[- ]free', 'customer (?:care|support) (?:number|line)', 'helpline',
  '(?:call|contact|dial|reach)\\b[\\s:]{0,6}(?:us\\s+)?(?:at\\s+|on\\s+)?\\(?\\+?\\d',
];
// Mailbox / webmail / storage lures: "your mailbox is on an old version and will
// be deactivated, sign in to upgrade", "storage full, emails can't be received".
// The top lure aimed at people who run their own domain. It usually arrives
// fully authenticated from a throwaway or hacked domain, so a passing DMARC
// result must not clear it: what matters is that a stranger is posing as your
// mail provider and linking somewhere that isn't theirs.
var MAILBOX_WORDS = [
  '\\bweb ?mail\\b', '\\bmail ?box(?:es)?\\b', '\\be-?mail (?:account|service|server|storage|quota)',
  '\\bmail (?:account|server|service|storage|quota)', '\\bcloud (?:storage|drive)\\b', '\\bstorage\\b',
  '\\bquota\\b', '(?:incoming|pending|undelivered|held|blocked|queued) (?:e-?mails?|messages|mails)',
];
var MAILBOX_THREAT = [
  'de-?activat', 'suspend', 'terminat', 'clos(?:e|ed|ing) (?:down|your)', 'shut(?:ting)? ?down',
  'disabled?\\b', 'delet(?:e|ed|ion)', 'outdated', 'old version', 'expir', '\\bfull\\b', 'exceed',
  'limit (?:reached|exceeded)', 'restricted', 'will be (?:lost|removed|blocked|closed)', 'no longer',
  'can.?t (?:send|receive|upload)', 'unable to (?:send|receive)', 'blacklist',
];
var MAILBOX_ACTION = [
  'sign ?in', 'log ?in', '\\bupgrade\\b', 'click (?:here|below|the (?:button|link))', '\\bverify\\b',
  '\\bvalidate\\b', 'release (?:the )?(?:messages|e-?mails)', '\\brestore\\b', 'reactivate',
  'keep (?:using |my |your )?(?:account|mailbox|password|e-?mail)',
];
// Display names that claim to be the user's mail provider or IT department.
var ADMIN_NAME = /\b(web ?mail|mail ?box|mail ?(?:admin(?:istrator)?|server|support|service|delivery|system|security)|e-?mail (?:admin(?:istrator)?|support|service|security|server|team|administration)|postmaster|i\.?t\.? (?:help ?desk|support|department|dept|team|admin)|system ?admin(?:istrator)?|server ?admin(?:istrator)?|domain (?:admin|support)|c ?panel|roundcube|zimbra|outlook web)\b/i;

// Advance-fee ("419") and loan scams.
var ADVANCE_FEE = [
  'fund beneficiary', 'next of kin', 'unclaimed (?:fund|inheritance|deposit|consignment)', 'inheritance fund',
  'compensation (?:fund|program|programme|payment)', 'consignment box', 'atm (?:master ?)?card',
  'power of attorney', 'claim (?:your|the) (?:pending )?(?:fund|payment|inheritance)', 'pending fund',
  'twenty million', 'us\\$\\s?[\\d,.]{5,}', 'loan offer', 'grant loans?', 'loans? (?:to|for) (?:individuals|companies)',
  'interest rate of \\d+(?:\\.\\d+)?\\s?%', 'victims? of (?:a |the )?(?:scam|fraud)', 'you have won',
  'winning (?:number|notification)', 'lottery', 'barrister', 'business proposal',
  'confidential (?:business|transaction|proposal)', 'percent of the (?:total|fund)',
  'saw your name on the list', 'reply (?:to|via) my (?:private |personal )?e-?mail',
];

// Cold "reply YES" pitches for SEO / web work. Spam, not phishing, but the
// user wants it caught: from free-mail accounts it is never a real agency.
var SEO_TOPIC = [
  'google', 'search results', 'first page', 'ranking', '\\bseo\\b', 'online presence', 'traffic',
  'your (?:web)?site', 'website',
];
var SEO_ASK = [
  'can i (?:send|email|share)', 'may i (?:send|email|share)', 'shall i send', 'should i send',
  'would you like me to send', 'could i (?:send|email)', 'just reply', 'reply (?:with )?["“(\\[{]?\\s*(?:yes|sure|interested)',
  'a quick ["“(]?\\s*\\(?(?:yes|sure)',
];

var PHONE_RE = /(?:\+?1[\s.\-]*)?(?:\(\s*[2-9]\d{2}\s*\)|\b[2-9]\d{2})[\s.\-]*\d{3}[\s.\-]*\d{4}\b|\+\d{1,3}[\s.\-]?\(?\d{2,4}\)?(?:[\s.\-]?\d{2,4}){2,4}\b/;

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch (e) { return s; }
}

// Mail-security link rewriters: unwrap them so the checks see the REAL target.
function unwrapUrl(url) {
  var u = String(url || '');
  for (var i = 0; i < 3; i++) {
    var next = null;
    var m;
    if ((m = u.match(/^https?:\/\/[a-z0-9.-]*safelinks\.protection\.outlook\.com\/.*?[?&]url=([^&]+)/i))) next = safeDecode(m[1]);
    else if ((m = u.match(/^https?:\/\/urldefense\.com\/v3\/__(.+?)__;/i))) next = m[1];
    else if ((m = u.match(/^https?:\/\/urldefense\.proofpoint\.com\/v2\/url\?u=([^&]+)/i))) next = m[1].replace(/-/g, '%').replace(/_/g, '/');
    else if ((m = u.match(/^https?:\/\/[a-z0-9.-]*\.mimecastprotect\.com\/.*?[?&](?:domain|url)=([^&]+)/i))) next = safeDecode(m[1]);
    if (!next) break;
    u = safeDecode(next);
    if (!/^[a-z][a-z0-9+.-]*:/i.test(u)) u = 'https://' + u;
  }
  return u;
}

// A redirect that sends you through a reputable domain to somewhere else:
// google.com/url?q=https://evil..., or any ?url=/redirect=/next= parameter.
var REDIRECTORS = [
  /^(?:www\.)?google\.[a-z.]+\/url\?/i, /^(?:www\.)?google\.[a-z.]+\/amp\/s\//i,
  /^(?:www\.)?bing\.com\/ck\/a\?/i, /^(?:www\.)?youtube\.com\/redirect\?/i,
  /^(?:www\.)?linkedin\.com\/slink\?/i, /^l\.facebook\.com\/l\.php\?/i,
  /^l\.instagram\.com\/\?/i, /^(?:www\.)?duckduckgo\.com\/l\/\?/i,
];
function redirectTarget(url) {
  var noScheme = String(url).replace(/^https?:\/\//i, '');
  var q = noScheme.split('?').slice(1).join('?');
  if (!q) return null;
  var m = q.match(/(?:^|&)(?:q|u|url|uddg|redirect|redirect_uri|redirect_url|redir|to|goto|next|dest|destination|target|out|continue|returnurl)=([^&#]+)/i);
  if (!m) return null;
  var target = safeDecode(safeDecode(m[1]));
  if (!/^https?:\/\//i.test(target)) {
    if (/^(?:www\.)?[a-z0-9-]+\.[a-z]{2,}/i.test(target) && REDIRECTORS.some(function (r) { return r.test(noScheme); })) {
      target = 'https://' + target;
    } else {
      return null;
    }
  }
  return target;
}

function countMatches(text, phrases) {
  var lower = (text || '').toLowerCase();
  var hits = [];
  phrases.forEach(function (p) {
    var re = new RegExp(p, 'i');
    if (re.test(lower)) hits.push(p);
  });
  return hits;
}

// Extract { href, text } pairs from HTML anchors.
function extractAnchors(html) {
  var anchors = [];
  var re = /<a\b[^>]*?href\s*=\s*["']?([^"'>\s]+)["']?[^>]*>([\s\S]*?)<\/a>/gi;
  var m;
  while ((m = re.exec(html)) !== null) {
    anchors.push({ href: m[1], text: m[2].replace(/<[^>]+>/g, ' ').trim() });
  }
  return anchors;
}

function urlDomain(url) {
  if (!url) return null;
  var m = String(url).match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#\s\\]+)/i);
  if (!m) return null;
  var host = m[1].replace(/^[^@]*@/, ''); // strip userinfo
  host = host.replace(/:\d+$/, '');       // strip port
  return host.toLowerCase();
}

function contentSignals(parts, ctx) {
  var signals = [];
  var text = parts.text || '';
  var html = parts.html || '';
  var subject = ctx.subject || '';
  // Match on normalised text so zero-width characters, entities and full-width
  // letters can't hide trigger words ("pass\u200Bword", "&#112;ay").
  var haystack = textUtil.normalizeForMatch(subject + '\n' + text);
  var hidden = html ? textUtil.hiddenText(html) : { hiddenText: '', hiddenWords: 0, visibleWords: 0 };

  // --- gather links once (used by several checks below) ----------------------
  var anchors = extractAnchors(html).map(function (a) {
    return { href: unwrapUrl(textUtil.decodeEntities(a.href)), rawHref: a.href, text: a.text };
  });
  var bare = (text.match(/\bhttps?:\/\/[^\s"'<>)\]]+/gi) || []).map(unwrapUrl);
  // Links read out of QR-code images (lib/qr) join the normal link checks, so a
  // QR code pointing at a look-alike or a free-hosting page is judged the same
  // as a clickable link would be.
  var qrLinks = (ctx.qrCodes || []).map(function (q) {
    var u = qrUrl(q.text);
    return u ? { url: unwrapUrl(u), source: q.source, filename: q.filename } : null;
  }).filter(Boolean);
  var allUrls = anchors.map(function (a) { return a.href; }).concat(bare)
    .concat(qrLinks.map(function (q) { return q.url; }));
  var linkDomains = [];
  allUrls.forEach(function (u) {
    var d = urlDomain(u);
    if (d) linkDomains.push(d.replace(/^www\./, ''));
  });
  var trustedList = ctx.trustedDomains || [];
  var hasExternalLink = linkDomains.some(function (d) {
    return !trustedList.some(function (t) { return domains.sameBaseDomain(d, t); });
  });
  // Softer trust for FALSE-POSITIVE gating: authenticated, OR the sender signed
  // for its own domain (survives hosts that strip Authentication-Results).
  var trustedAuth = !!(ctx.auth && ctx.auth.looksLegit);

  // --- scam language ----------------------------------------------------------
  if (countMatches(haystack, SEXTORTION).length >= 1) {
    signals.push({
      id: 'sextortion',
      label: 'Contains sextortion / blackmail-style language',
      severity: 'critical',
    });
  }
  var payHits = countMatches(haystack, EXTORTION_PAY);
  // Needs a threat or a payment address too: an exchange's "Bitcoin is up 6%"
  // alert names bitcoin and "24 hours" without being extortion.
  var btcAddress = /\b(?:bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/.test(text);
  var threat = countMatches(haystack, SEXTORTION).length >= 1 || /\b(ransom|or i will|i will (?:send|share|publish|release|leak))\b/i.test(haystack);
  if (payHits.length >= 1 && /bitcoin|btc|usdt|wallet|crypto/i.test(haystack) && (threat || btcAddress)) {
    signals.push({
      id: 'extortion_crypto',
      label: 'Demands cryptocurrency payment (common in extortion scams)',
      severity: 'high',
    });
  }
  if (countMatches(haystack, URGENCY).length >= 2) {
    signals.push({
      id: 'urgency',
      label: 'Uses pressure / urgency language',
      severity: 'low',
    });
  }
  // Credential / login phishing. When it also drives you to an EXTERNAL site and
  // the message isn't authenticated+aligned, that's high-confidence phishing
  // (the classic "your password expires, sign in here" lure).
  var credHits = countMatches(haystack, CREDENTIAL);
  if (credHits.length >= 1) {
    if (hasExternalLink && !trustedAuth) {
      signals.push({
        id: 'credential_phish_link',
        label: 'Asks for your password / login and links to an external site',
        severity: 'high',
      });
    } else {
      signals.push({
        id: 'credential_phish',
        label: 'Asks you to verify/reset credentials or unlock an account',
        severity: 'medium',
      });
    }
  }
  if (countMatches(haystack, INVOICE).length >= 1) {
    signals.push({
      id: 'fake_invoice',
      label: 'Invoice / payment / billing language (possible fake billing scam)',
      severity: 'low',
    });
  }

  // Fake document/e-signature notification that drives you to an external site,
  // on mail that isn't authenticated+aligned. (Legit DocuSign etc. is signed.)
  var docHits = countMatches(haystack, DOCUMENT_PHISH);
  if (docHits.length >= 1 && hasExternalLink && !trustedAuth) {
    signals.push({
      id: 'document_phish',
      label: 'Fake "document to review/sign" notification linking to an external site',
      severity: 'high',
    });
  }

  // Body-based brand impersonation: the message presents a known brand (DocuSign,
  // PayPal, a bank…) with an action lure, but the sender ISN'T that brand and a
  // link points off to an unrelated domain. Gated on lack of authentication and
  // on the From not being the brand, so real (signed) brand mail is never hit.
  var brand = domains.claimedBrand(haystack);
  function sld(d) { var b = domains.baseDomain(d); return b ? b.split('.')[0] : null; }
  if (brand && !trustedAuth) {
    var fromIsBrand = ctx.fromDomain && sld(ctx.fromDomain) === brand;
    var lure = docHits.length >= 1 || credHits.length >= 1;
    var offBrandLink = linkDomains.some(function (d) {
      var trusted = trustedList.some(function (t) { return domains.sameBaseDomain(d, t); });
      return !trusted && sld(d) !== brand;
    });
    if (!fromIsBrand && lure && offBrandLink) {
      signals.push({
        id: 'brand_impersonation',
        label: 'Impersonates "' + brand + '" but the sender (' + (ctx.fromDomain || 'unknown') +
          ') and links are unrelated',
        severity: 'high',
      });
    }
  }

  // --- bulk spam (adult / miracle-cure / clickbait) ---------------------------
  // NOT gated on authentication: a domain that signs its own spam is still spam.
  var spamHits = countMatches(haystack, SPAM_PHRASES);
  if (spamHits.length >= 3) {
    signals.push({
      id: 'spam_content',
      label: 'Reads like bulk spam (' + spamHits.length + ' adult / miracle-cure / clickbait phrases)',
      severity: spamHits.length >= 5 ? 'critical' : 'high',
    });
  }

  // --- advance-fee / unsolicited investment, esp. with a name/address mismatch -
  var invHits = countMatches(haystack, INVESTMENT_LURE);
  if (invHits.length >= 1) {
    var fromEmail2 = domains.extractEmail(ctx.from);
    var localPart = fromEmail2 ? fromEmail2.split('@')[0] : '';
    var lpName = domains.normalizeName(localPart.replace(/[._\-]+/g, ' '));
    var dispN = domains.normalizeName(ctx.displayName);
    var nameMismatch = dispN && lpName &&
      dispN.split(' ').filter(Boolean).length >= 2 &&
      lpName.split(' ').filter(Boolean).length >= 2 &&
      !domains.namesMatch(dispN, lpName);
    if (nameMismatch) {
      signals.push({
        id: 'advance_fee_lure',
        label: 'Unsolicited investment/funding offer, and the display name ("' + ctx.displayName +
          '") doesn’t match the address',
        severity: 'medium',
      });
    } else if (invHits.length >= 2 && !trustedAuth) {
      signals.push({
        id: 'advance_fee_lure',
        label: 'Unsolicited investment / capital-raising offer from an unverified sender',
        severity: 'medium',
      });
    }
  }

  // A QR code drawn with table cells or block characters instead of an image.
  var darkCells = (html.match(/<td\b[^>]*(?:bgcolor\s*=\s*["']?(?:#0{3}(?:0{3})?|black)\b|background(?:-color)?\s*:\s*(?:#0{3}(?:0{3})?|black|rgb\(\s*0\s*,\s*0\s*,\s*0\s*\)))/gi) || []).length;
  var blockChars = ((subject + text).match(/[\u2580-\u259F]/g) || []).length;
  var drawnQr = darkCells >= 120 || blockChars >= 60;

  // --- quishing (QR-code phishing) --------------------------------------------
  // QR codes hit ~12% of phishing in 2025. Legit mail rarely tells you to scan
  // a code to "verify"/"unlock". Flag QR + action language, esp. with an image.
  var hasImage = /<img\b/i.test(html) ||
    (parts.attachments || []).some(function (n) { return /\.(png|jpe?g|gif|bmp|svg)$/i.test(n); });
  // (When the QR image itself was read, the decoded-QR checks below judge the
  // actual destination instead of the wording.)
  if (!qrLinks.length && /\b(scan (the )?(qr|code|barcode)|qr[\s-]?code)\b/i.test(haystack) &&
      (hasImage || credHits.length || countMatches(haystack, URGENCY).length || drawnQr)) {
    signals.push({
      id: 'qr_phishing',
      label: 'Asks you to scan a QR code (common phishing / "quishing" technique)',
      severity: 'medium',
    });
  }

  var lure = credHits.length >= 1 || docHits.length >= 1;
  var fromDomain = ctx.fromDomain;

  // --- ClickFix ("press Win+R and paste") ----------------------------------------
  if (countMatches(haystack, CLICKFIX).length >= 1 &&
      /\b(paste|ctrl|control\s*\+|run|terminal|powershell|verify|captcha|human)\b/i.test(haystack)) {
    signals.push({
      id: 'clickfix_lure',
      label: 'Tells you to open Run/Terminal and paste a command ("ClickFix" malware lure)',
      severity: 'high',
    });
  }

  // --- OAuth device-code phishing -------------------------------------------------
  var deviceHit = countMatches(haystack + '\n' + allUrls.join('\n'), DEVICE_CODE).length >= 1 ||
    (/\b(device (?:login|code|authori[sz]ation)|enter (?:the|this) code)\b/i.test(haystack) &&
     /\b(?:devicelogin|device login|device code)\b/i.test(haystack) &&
     /microsoft|office|outlook|teams|google|github/i.test(haystack));
  var fromVendor = fromDomain && trustedAuth &&
    (domains.isBrandDomain('microsoft', fromDomain) || domains.isBrandDomain('google', fromDomain) || /(^|\.)github\.com$/.test(fromDomain));
  if (deviceHit && !fromVendor) {
    signals.push({
      id: 'device_code_phish',
      label: 'Asks you to enter a code on a Microsoft/Google "device login" page, which hands your account to whoever sent it',
      severity: 'high',
    });
  }

  // --- callback phishing (fake receipt + phone number) -----------------------------
  // Real callback scams usually come from free-mail accounts that PASS
  // authentication, so "authenticated" alone doesn't clear this one: it is
  // cleared only by a non-freemail sender that is the brand it names (or any
  // authenticated non-freemail sender when no brand is named).
  var phone = haystack.match(PHONE_RE);
  var brandC = domains.claimedBrand(haystack);
  var senderFree = !!fromDomain && domains.isFreemail(fromDomain);
  var senderIsBrand = !!(brandC && fromDomain && domains.isBrandDomain(brandC, fromDomain));
  var callbackSuspect = !trustedAuth || senderFree || (brandC && !senderIsBrand);
  if (phone && callbackSuspect && !senderIsBrand && countMatches(haystack, CALLBACK_CONTEXT).length >= 1 &&
      countMatches(haystack, CALLBACK_CTA).length >= 1) {
    var externalLinks = linkDomains.filter(function (d) {
      return !trustedList.some(function (t) { return domains.sameBaseDomain(d, t); });
    });
    if (externalLinks.length <= 3 && (brandC || /\$\s?\d|\busd\b|\d+\.\d{2}\b/i.test(haystack))) {
      signals.push({
        id: 'callback_scam',
        label: 'Fake charge/renewal notice that pushes you to call a phone number (' + phone[0].trim() + '): callback scam',
        severity: 'high',
      });
    }
  }

  function relatedToSender(d) {
    return (fromDomain && domains.sameBaseDomain(d, fromDomain)) ||
      trustedList.some(function (t) { return domains.sameBaseDomain(d, t); });
  }
  var unrelatedLinks = linkDomains.filter(function (d) { return !relatedToSender(d); });
  // The user's own domains and the company hosting their mailbox are the only
  // senders that may legitimately talk about "your mailbox".
  var fromOwnSide = !!fromDomain && trustedAuth && (
    trustedList.some(function (t) { return domains.sameBaseDomain(fromDomain, t); }) ||
    (ctx.mailHost && domains.sameBaseDomain(fromDomain, ctx.mailHost)));

  // --- fake mailbox / webmail / storage notices -------------------------------------
  var mbWord = countMatches(haystack, MAILBOX_WORDS).length >= 1;
  var mbThreat = countMatches(haystack, MAILBOX_THREAT).length >= 1;
  var mbAction = countMatches(haystack, MAILBOX_ACTION).length >= 1;
  var adminName = !!(ctx.displayName && ADMIN_NAME.test(ctx.displayName));
  if (!fromOwnSide && mbWord && mbThreat && mbAction && unrelatedLinks.length >= 1) {
    signals.push({
      id: 'mailbox_phish',
      label: 'Claims your mailbox or storage will be shut down, deleted or "upgraded" and sends you to ' +
        unrelatedLinks[0] + ' to sign in. Your real mail provider would not send this from ' + (fromDomain || 'an unknown domain'),
      severity: 'high',
    });
  }
  if (!fromOwnSide && adminName && (unrelatedLinks.length >= 1 || (mbWord && mbThreat))) {
    signals.push({
      id: 'admin_impersonation',
      label: 'Sender calls itself "' + ctx.displayName + '" but writes from ' + (fromDomain || 'an unknown domain') +
        ', which is not your mail provider',
      severity: 'medium',
    });
  }

  // "Dear carl@example.com": addressing you by your email address is what a
  // phishing kit does when it only has the list it bought.
  var myAddrs = (ctx.myEmails || []).filter(Boolean);
  var greetRe = /\b(?:dear|hello|hi|hey|attention|attn)\b[\s,:]*(?:mr\.?|mrs\.?|ms\.?)?\s*<?([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})/i;
  var greet = text.slice(0, 600).match(greetRe) || subject.match(greetRe);
  if (greet && (!myAddrs.length || myAddrs.indexOf(greet[1].toLowerCase()) !== -1) && !fromOwnSide) {
    signals.push({
      id: 'greeting_uses_address',
      label: 'Greets you by your email address ("' + greet[0].trim() + '") instead of your name, typical of mass phishing',
      severity: 'low',
    });
  }

  // --- advance-fee / loan scams --------------------------------------------------------
  var afHits = countMatches(haystack, ADVANCE_FEE);
  var replyElsewhere = !!(ctx.replyEmail && ctx.fromEmail && ctx.replyEmail !== ctx.fromEmail &&
    ctx.replyDomain && !domains.sameBaseDomain(ctx.replyDomain, fromDomain || ''));
  if (afHits.length >= 2 || (afHits.length === 1 && replyElsewhere)) {
    signals.push({
      id: 'advance_fee_scam',
      label: 'Reads like an advance-fee / loan scam (' + afHits.slice(0, 3).map(function (h) {
        return h.replace(/\\[a-z]|[\\()?:\[\]{}+*|^$]/g, '').replace(/\s+/g, ' ').trim();
      }).join(', ') + ')' + (replyElsewhere ? ', and replies go to a different address' : ''),
      severity: 'high',
    });
  }

  // --- gift-card "survey" scams ("You've been given $1,000 to use at McDonalds") ----
  var gift = haystack.match(/\$\s?([\d,]{3,})\s+([a-z][\w'’]*(?:\s[a-z][\w'’]*)?)\s+gift\s?card/i) ||
    haystack.match(/\$\s?([\d,]{3,})\s+(?:to use )?at\s+([a-z][\w'’]*)/i);
  if (gift && /\b(survey|questionnaire|feedback|quiz)\b/i.test(haystack)) {
    var giftBrand = gift[2].toLowerCase().replace(/[^a-z]/g, '');
    var amount = parseInt(gift[1].replace(/,/g, ''), 10);
    var brandSender = giftBrand.length >= 4 && fromDomain && fromDomain.replace(/[^a-z]/g, '').indexOf(giftBrand.slice(0, 6)) !== -1;
    if (amount >= 100 && !brandSender) {
      signals.push({
        id: 'reward_scam',
        label: 'Promises a $' + gift[1] + ' gift card for a survey, from ' + (fromDomain || 'an unknown sender') +
          ', which is not the store it names',
        severity: 'high',
      });
    }
  }

  // --- reply to a different free-mail account ------------------------------------------
  if (ctx.replyEmail && ctx.fromEmail && ctx.replyEmail !== ctx.fromEmail && senderFree &&
      ctx.replyDomain && domains.isFreemail(ctx.replyDomain) && !ctx.isList) {
    signals.push({
      id: 'reply_to_other_freemail',
      label: 'Sent from one free-mail account (' + ctx.fromEmail + ') but replies go to another (' + ctx.replyEmail + ')',
      severity: 'medium',
    });
  }

  // --- "reply YES" SEO / web-design pitches from free-mail accounts ---------------
  if (senderFree && countMatches(haystack, SEO_TOPIC).length >= 1 && countMatches(haystack, SEO_ASK).length >= 1 &&
      !ctx.knownSender) {
    signals.push({
      id: 'cold_pitch_spam',
      label: 'Unsolicited "can I send you a quote?" SEO / website pitch from a free-mail account (spam)',
      severity: 'medium',
    });
  }

  // --- hidden text: salting and AI prompt injection -------------------------------
  var hiddenNorm = textUtil.normalizeForMatch(hidden.hiddenText);
  if (hiddenNorm && countMatches(hiddenNorm, AI_INJECTION).length >= 1) {
    signals.push({
      id: 'ai_prompt_injection',
      label: 'Hidden text carries instructions aimed at AI assistants (prompt injection)',
      severity: 'high',
    });
  } else if (countMatches(haystack, AI_INJECTION).length >= 1) {
    signals.push({
      id: 'ai_instructions_visible',
      label: 'Contains instructions aimed at AI assistants / summarizers',
      severity: 'medium',
    });
  }
  if (hidden.hiddenWords >= 80 && hidden.hiddenWords >= hidden.visibleWords * 0.5) {
    signals.push({
      id: 'hidden_text',
      label: 'Contains ' + hidden.hiddenWords + ' words of invisible text (filter-evasion "text salting")',
      severity: 'medium',
    });
  }
  // Zero-width characters wedged inside words to break up trigger phrases.
  var splitWords = (subject + '\n' + text).match(/[A-Za-z][\u00AD\u200B-\u200D\u2060\uFEFF]+[A-Za-z]/g);
  if (splitWords && splitWords.length >= 3) {
    signals.push({
      id: 'obfuscated_text',
      label: 'Words are broken up with invisible characters to dodge spam filters',
      severity: 'medium',
    });
  }

  // --- QR code drawn with HTML (no image for scanners to find) ----------------------
  if (drawnQr) {
    signals.push({
      id: 'qr_code_drawn',
      label: 'Contains a QR code built from table cells or text blocks (hides the link from scanners)',
      severity: 'medium',
    });
  }

  // --- QR codes read from images ---------------------------------------------------------
  // The destination of a QR image is judged like a link, but harder: a phone
  // camera opens it outside every mail-filter and browser protection.
  var qrHit = null;
  qrLinks.forEach(function (q) {
    var host = urlDomain(q.url);
    if (!host) return;
    var bare = host.replace(/^www\./, '');
    if (fromDomain && domains.sameBaseDomain(bare, fromDomain)) return; // the sender's own site
    if (trustedList.some(function (t) { return domains.sameBaseDomain(bare, t); })) return;
    var path = (String(q.url).replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]+/i, '').match(/^\/[^?#]*/) || [''])[0];
    var redir = redirectTarget(q.url);
    var why = /^\d{1,3}(\.\d{1,3}){3}$/.test(bare) ? 'a raw IP address'
      : domains.isPunycode(bare) ? 'a punycode look-alike domain'
        : domains.lookalikeBrand(bare) ? 'a look-alike of ' + domains.lookalikeBrand(bare).real
          : domains.freeHostingMatch(bare, path) ? 'a free hosting platform'
            : domains.suspiciousTld(bare) ? 'a frequently-abused domain ending'
              : redir && urlDomain(redir) && !domains.sameBaseDomain(urlDomain(redir), bare) ? 'a redirect to ' + urlDomain(redir)
                : null;
    var score = (why ? 2 : 0) + (lure ? 2 : 0) + (!trustedAuth ? 1 : 0);
    if (!qrHit || score > qrHit.score) qrHit = { host: host, why: why, score: score, source: q.source };
  });
  if (qrHit) {
    var where = qrHit.source === 'attachment' ? 'An attached image' : 'An image in this message';
    if (qrHit.why || (lure && !trustedAuth) || (lure && countMatches(haystack, URGENCY).length)) {
      signals.push({
        id: 'qr_code_phish',
        label: where + ' is a QR code that opens ' + qrHit.host +
          (qrHit.why ? ' (' + qrHit.why + ')' : '') + ' — QR phishing ("quishing")',
        severity: 'high',
      });
    } else {
      signals.push({
        id: 'qr_code_link',
        label: where + ' is a QR code that opens ' + qrHit.host + ', which is not the sender\'s site',
        severity: 'medium',
      });
    }
  }

  // --- links to free hosting / abused platforms --------------------------------------
  var hostHit = null;
  allUrls.forEach(function (u) {
    if (hostHit) return;
    var host = urlDomain(u);
    var path = (String(u).replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]+/i, '').match(/^\/[^?#]*/) || [''])[0];
    var f = host && domains.freeHostingMatch(host, path);
    if (f) hostHit = { host: host, platform: f };
  });
  if (hostHit && !trustedAuth) {
    if (lure) {
      signals.push({
        id: 'free_hosting_phish',
        label: 'Login/document lure links to a page on a free hosting platform (' + hostHit.host + ')',
        severity: 'high',
      });
    } else {
      signals.push({
        id: 'free_hosting_link',
        label: 'Links to a site on a free hosting platform often used for phishing (' + hostHit.platform + ')',
        severity: 'low',
      });
    }
  }

  // --- open redirects through reputable domains -------------------------------------
  var redirectHit = null;
  allUrls.forEach(function (u) {
    if (redirectHit) return;
    var t = redirectTarget(u);
    var outer = urlDomain(u);
    var inner = t && urlDomain(t);
    if (inner && outer && !domains.sameBaseDomain(inner, outer) &&
        !trustedList.some(function (x) { return domains.sameBaseDomain(inner, x); })) {
      redirectHit = { outer: outer, inner: inner };
    }
  });
  if (redirectHit && !trustedAuth) {
    signals.push({
      id: 'open_redirect',
      label: 'A link goes through ' + redirectHit.outer + ' but redirects to ' + redirectHit.inner,
      severity: 'medium',
    });
  }

  // --- dangerous link schemes ---------------------------------------------------------
  var badScheme = null;
  anchors.forEach(function (a) {
    if (badScheme) return;
    var h = textUtil.decodeEntities(String(a.rawHref || '')).trim().toLowerCase();
    if (/^(javascript|vbscript|data|file|search-ms|search|ms-msdt|ms-officecmd|ms-excel|ms-word|ms-powerpoint|ms-appinstaller|ms-settings|smb|mk):/.test(h) &&
        !/^data:image\//.test(h)) {
      badScheme = h.split(':')[0];
    } else if (/^\\\\[a-z0-9.-]+\\/.test(h)) {
      badScheme = 'network share';
    }
  });
  if (badScheme) {
    signals.push({
      id: 'dangerous_link_scheme',
      label: 'A link uses a "' + badScheme + '" address that can run code or open files instead of a web page',
      severity: 'high',
    });
  }

  // --- link look-alikes of known brands / your domains --------------------------------
  var lookLink = null;
  linkDomains.forEach(function (d) {
    if (lookLink) return;
    var la = domains.lookalikeBrand(d);
    if (la) lookLink = { host: d, real: la.real };
    trustedList.forEach(function (t) {
      if (lookLink) return;
      var tb = domains.baseDomain(t);
      var db = domains.baseDomain(d);
      if (tb && db && tb !== db && tb.length >= 5 &&
          (domains.levenshtein(db, tb) <= 2 || domains.skeleton(domains.sld(db)) === domains.skeleton(domains.sld(tb)))) {
        lookLink = { host: d, real: tb };
      }
    });
  });
  if (lookLink) {
    signals.push({
      id: 'lookalike_link',
      label: 'A link goes to ' + lookLink.host + ', a look-alike of ' + lookLink.real,
      severity: 'high',
    });
  }

  // --- link analysis ----------------------------------------------------------
  var reportedMismatch = false;
  anchors.forEach(function (a) {
    var hrefDomain = urlDomain(a.href);
    var textDomain = domains.extractDomain(a.text) ||
      (a.text && /\b[a-z0-9.-]+\.[a-z]{2,}\b/i.test(a.text)
        ? (a.text.match(/\b([a-z0-9.-]+\.[a-z]{2,})\b/i) || [])[1]
        : null);
    // Only text that really reads as a domain: "leopc.lin" (a Flickr username)
    // is not one. Last label must be a country code or a common generic TLD.
    if (textDomain && !/\.(?:[a-z]{2}|com|net|org|info|biz|edu|gov|mil|int|io|app|dev|ai|xyz|top|shop|site|online|store|club|live|link|click|cloud|tech|pro|page|blog|news|email|support|help|services|tv|me|cc|ws)$/i.test(textDomain.replace(/\.$/, ''))) {
      textDomain = null;
    }
    if (!reportedMismatch && hrefDomain && textDomain &&
        !domains.sameBaseDomain(hrefDomain.replace(/^www\./, ''), textDomain.toLowerCase().replace(/^www\./, ''))) {
      signals.push({
        id: 'link_text_mismatch',
        label: 'A link shows "' + textDomain + '" but actually points to ' + hrefDomain,
        severity: 'high',
      });
      reportedMismatch = true;
    }
  });

  var sawIp = false, sawPuny = false, sawObf = false, sawShort = false, sawLinkTld = false;
  var SHORTENERS = ['bit.ly', 't.co', 'goo.gl', 'tinyurl.com', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rb.gy'];
  allUrls.forEach(function (u) {
    var host = urlDomain(u);
    if (!host) return;
    // The authority is everything between the scheme and the first /?# — only an
    // "@" HERE is real userinfo obfuscation (not one in a path/query/fragment).
    var authority = u.replace(/^[a-z]+:\/\//i, '').split(/[\/?#]/)[0];
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !sawIp) {
      signals.push({ id: 'ip_url', label: 'Link points to a raw IP address: ' + host, severity: 'high' });
      sawIp = true;
    }
    if (/(^|\.)xn--/i.test(host) && !sawPuny) {
      signals.push({ id: 'punycode_url', label: 'Link uses punycode/IDN domain: ' + host, severity: 'high' });
      sawPuny = true;
    }
    if (/@/.test(authority) && !sawObf) {
      signals.push({ id: 'obfuscated_url', label: 'Link uses an embedded "@" to disguise its real destination', severity: 'high' });
      sawObf = true;
    }
    if (SHORTENERS.indexOf(host.replace(/^www\./, '')) !== -1 && !sawShort) {
      signals.push({ id: 'shortener_url', label: 'Uses a URL shortener that hides the real destination', severity: 'low' });
      sawShort = true;
    }
    if (!sawLinkTld && domains.suspiciousTld(host.replace(/^www\./, ''))) {
      signals.push({ id: 'link_suspicious_tld', label: 'A link points to a frequently-abused top-level domain: ' + host, severity: 'medium' });
      sawLinkTld = true;
    }
  });

  // --- attachments ------------------------------------------------------------
  // Markup attachments (HTML/SVG/MHTML) are the fast-rising 2026 phishing vector:
  // the fake login page rides along as a file, so there's no link to scan. These
  // are almost never legitimate as an emailed attachment.
  var RISKY_MARKUP = ['html', 'htm', 'shtml', 'xhtml', 'mht', 'mhtml', 'svg', 'svgz'];
  var mentionsPassword = /\b(password|passcode|pass code|pwd|kennwort|contrase.a|mot de passe)\b/i.test(haystack);
  var sawArchive = false;
  function checkFile(name, isInline) {
    if (textUtil.hasBidiControl(name)) {
      signals.push({ id: 'bidi_filename', label: 'Attachment name hides its real extension with a right-to-left override: ' + name.replace(/[\u202A-\u202E\u2066-\u2069]/g, '\u2423'), severity: 'critical' });
      return;
    }
    var lower = textUtil.normalizeForMatch(name).toLowerCase().replace(/[\s.]+$/, '');
    var ext = lower.split('.').pop();
    if (!isInline && ARCHIVE_EXT.indexOf(ext) !== -1) sawArchive = true;
    if (!isInline && MACRO_EXT.indexOf(ext) !== -1) {
      signals.push({ id: 'macro_attachment', label: 'Office document that can run macros: ' + name, severity: 'medium' });
      return;
    }
    // double extension: invoice.pdf.exe, scan.jpg   .js (padding spaces)
    if (/\.[a-z0-9]{2,4}\s*\.(exe|scr|js|jse|vbs|vbe|bat|cmd|com|pif|jar|hta|iso|img|lnk|msi|ps1|wsf|one|cpl)$/i.test(lower)) {
      signals.push({ id: 'double_extension', label: 'Attachment has a deceptive double extension: ' + name, severity: 'critical' });
    } else if (DANGEROUS_EXT.indexOf(ext) !== -1) {
      signals.push({ id: 'dangerous_attachment', label: 'Potentially dangerous attachment type: ' + name, severity: 'high' });
    } else if (!isInline && RISKY_MARKUP.indexOf(ext) !== -1) {
      // Only TRUE attachments — an inline cid: SVG/HTML asset is just part of
      // the message body (e.g. a newsletter logo), not a page-as-a-file lure.
      signals.push({ id: 'markup_attachment', label: 'Attachment is a web-page file often used to deliver phishing: ' + name, severity: 'high' });
    }
  }
  (parts.attachments || []).forEach(function (n) { checkFile(n, false); });
  (parts.inlineFiles || []).forEach(function (n) { checkFile(n, true); });

  // Password-protected archive: the password in the body is there so the
  // malware inside gets past the mail server's scanner.
  if (sawArchive && mentionsPassword && !trustedAuth) {
    signals.push({
      id: 'encrypted_archive',
      label: 'Archive attachment with its password in the message (hides the contents from scanners)',
      severity: 'high',
    });
  }

  return signals;
}

module.exports = {
  contentSignals: contentSignals,
  extractAnchors: extractAnchors,
  urlDomain: urlDomain,
  unwrapUrl: unwrapUrl,
  redirectTarget: redirectTarget,
};
