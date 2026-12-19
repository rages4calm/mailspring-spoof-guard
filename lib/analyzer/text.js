// text.js
// Text normalisation shared by the analyzer: HTML entity decoding, invisible
// character stripping, Unicode compatibility folding, and hidden-text detection.
//
// Spammers break up trigger words with zero-width characters ("pass\u200Bword"),
// HTML entities ("&#112;assword") and full-width letters, and pad messages with
// hidden text so filters see something harmless ("text salting"). Matching on
// normalised text defeats the first group; hiddenText() measures the second.

'use strict';

// Characters that render as nothing: zero-width space/joiners, word joiner,
// BOM, soft hyphen, Mongolian vowel separator, invisible operators.
var INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFEFF\uFFA0]/g;

// Bidirectional override / isolate controls. Legitimate in RTL text, but in a
// file name or sender name they are used to reverse what you see
// ("invoice\u202Efdp.exe" displays as "invoiceexe.pdf").
var BIDI_CONTROL = /[\u202A-\u202E\u2066-\u2069]/;

var NAMED_ENTITIES = {
  nbsp: ' ', amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'",
  zwnj: '\u200C', zwj: '\u200D', shy: '\u00AD', ensp: ' ', emsp: ' ', thinsp: ' ',
  ndash: '-', mdash: '-', lsquo: "'", rsquo: "'", ldquo: '"', rdquo: '"',
  hellip: '...', copy: '(c)', reg: '(r)', trade: '(tm)', euro: 'EUR', pound: 'GBP',
};

function decodeEntities(s) {
  return String(s || '').replace(/&(#x[0-9a-f]+|#\d+|[a-z][a-z0-9]{1,7});?/gi, function (m, ent) {
    var e = ent.toLowerCase();
    if (e.charAt(0) === '#') {
      var code = e.charAt(1) === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      if (!isFinite(code) || code < 0 || code > 0x10FFFF) return m;
      try { return String.fromCodePoint(code); } catch (err) { return m; }
    }
    return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, e) ? NAMED_ENTITIES[e] : m;
  });
}

// Normalises text for phrase matching: drops invisible characters, folds
// compatibility forms (full-width "ｐａｙｐａｌ" -> "paypal", ligatures), and
// collapses whitespace. Never used for display.
function normalizeForMatch(s) {
  var out = String(s || '').replace(INVISIBLE, '');
  try { out = out.normalize('NFKC'); } catch (e) { /* very old runtime */ }
  return out.replace(/[ \t\u00A0\u2000-\u200A\u202F\u205F\u3000]+/g, ' ');
}

function hasBidiControl(s) {
  return BIDI_CONTROL.test(String(s || ''));
}

function countInvisible(s) {
  var m = String(s || '').match(INVISIBLE);
  return m ? m.length : 0;
}

function htmlToText(html) {
  return decodeEntities(String(html || '')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(style|script|head|title)\b[\s\S]*?<\/\1\s*>/gi, ' ')
    .replace(/<\/(p|div|br|tr|li|h[1-6]|table|blockquote)\s*>/gi, '\n')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, ' '))
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n\s*(\n\s*)+/g, '\n\n')
    .trim();
}

// --- hidden-text detection ---------------------------------------------------
//
// Finds elements styled to be invisible and measures the words inside them.
// Regex-based (no DOM in the analyzer), so it handles the common inline-style
// tricks rather than every possible CSS cascade:
//   display:none, visibility:hidden, font-size:0, opacity:0, max-height:0 /
//   height:0 with overflow hidden, color matching a white/near-white or
//   transparent foreground, and the `hidden` attribute.
//
// Newsletters legitimately hide a short "preheader" and Outlook-only (mso-hide)
// blocks, so callers apply word-count thresholds rather than flagging any hit.

var HIDDEN_STYLE = new RegExp([
  'display\\s*:\\s*none',
  'visibility\\s*:\\s*hidden',
  'font-size\\s*:\\s*0(?:\\.0+)?(?:px|pt|em|rem|%)?\\s*(?:;|"|\'|!|$)',
  'opacity\\s*:\\s*0(?:\\.0+)?\\s*(?:;|"|\'|!|$)',
  '(?:max-)?height\\s*:\\s*0(?:px)?\\s*;[^"\']*overflow\\s*:\\s*hidden',
  'overflow\\s*:\\s*hidden\\s*;[^"\']*(?:max-)?height\\s*:\\s*0(?:px)?\\s*(?:;|"|\'|$)',
  '(?:^|[;"\'\\s])color\\s*:\\s*(?:#fff(?:fff)?|white|transparent|rgba\\([^)]*,\\s*0(?:\\.0+)?\\s*\\))\\s*(?:;|"|\'|!|$)',
].join('|'), 'i');

var VOID_TAGS = { br: 1, img: 1, hr: 1, input: 1, meta: 1, link: 1, wbr: 1, col: 1, area: 1, base: 1, source: 1, track: 1 };

function isHiddenTag(attrs) {
  if (/\shidden(?:\s|=|\/|$)/i.test(' ' + attrs)) return true;
  var styleM = attrs.match(/style\s*=\s*("([^"]*)"|'([^']*)')/i);
  var style = styleM ? (styleM[2] != null ? styleM[2] : styleM[3]) : '';
  if (!style) return false;
  // mso-hide is Outlook-only alternate content, not an evasion trick.
  if (/mso-hide\s*:\s*all/i.test(style) && /display\s*:\s*none/i.test(style)) return false;
  // White text on an explicitly dark background is visible.
  if (/(?:^|;)\s*color\s*:\s*(?:#fff|white)/i.test(style) &&
      /background(?:-color)?\s*:\s*(?:#[0-8]|black|rgb\(\s*\d{1,2}\s*,)/i.test(style)) return false;
  return HIDDEN_STYLE.test(style);
}

function wordsIn(s) {
  var t = normalizeForMatch(decodeEntities(s)).replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  return t ? t.split(' ').length : 0;
}

// Returns { hiddenText, hiddenWords, visibleWords }.
function hiddenText(html) {
  html = String(html || '')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(style|script|head|title)\b[\s\S]*?<\/\1\s*>/gi, ' ');
  if (!html) return { hiddenText: '', hiddenWords: 0, visibleWords: 0 };

  var re = /<(\/?)([a-z][a-z0-9]*)\b([^>]*)>|([^<]+)/gi;
  var stack = [];      // [{ tag, hidden }]
  var hiddenDepth = 0;
  var hiddenBuf = [];
  var visibleBuf = [];
  var m;
  while ((m = re.exec(html)) !== null) {
    if (m[4] != null) {
      (hiddenDepth > 0 ? hiddenBuf : visibleBuf).push(m[4]);
      continue;
    }
    var closing = m[1] === '/';
    var tag = m[2].toLowerCase();
    var attrs = m[3] || '';
    if (VOID_TAGS[tag] || /\/\s*$/.test(attrs)) continue;
    if (!closing) {
      var hid = isHiddenTag(attrs);
      stack.push({ tag: tag, hidden: hid });
      if (hid) hiddenDepth++;
    } else {
      // Pop to the matching open tag (tolerates sloppy HTML).
      for (var i = stack.length - 1; i >= 0; i--) {
        if (stack[i].tag === tag) {
          for (var j = stack.length - 1; j >= i; j--) if (stack[j].hidden) hiddenDepth--;
          stack.length = i;
          break;
        }
      }
    }
  }
  var hidden = decodeEntities(hiddenBuf.join(' ')).replace(/\s+/g, ' ').trim();
  return {
    hiddenText: hidden,
    hiddenWords: wordsIn(hidden),
    visibleWords: wordsIn(visibleBuf.join(' ')),
  };
}

module.exports = {
  decodeEntities: decodeEntities,
  normalizeForMatch: normalizeForMatch,
  hasBidiControl: hasBidiControl,
  countInvisible: countInvisible,
  htmlToText: htmlToText,
  hiddenText: hiddenText,
  INVISIBLE: INVISIBLE,
};
