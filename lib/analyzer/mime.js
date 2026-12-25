// mime.js
// Lightweight, dependency-free RFC 5322 / MIME reader.
//
// Mailspring hands us the raw .eml source (via GetMessageRFC2822Task). For
// spoof/phishing analysis we need:
//   1. The headers, unfolded and with RFC 2047 encoded-words decoded
//      ("=?UTF-8?B?...?=" subjects and display names).
//   2. The raw header fields exactly as received (for DKIM verification).
//   3. The decoded human-readable body (plain + a text version of HTML), using
//      each part's declared charset.
//   4. The raw HTML (anchor text vs. real link targets, hidden text) and the
//      list of attachment filenames.
//
// INPUT CONVENTION: the raw message is a "byte string" — one JS char per octet
// (what Buffer#toString('latin1') produces). That keeps DKIM hashing exact. If a
// caller passes an already-decoded Unicode string (tests, older callers), it is
// re-encoded as UTF-8 bytes first, so both forms work.
//
// This is intentionally NOT a full MIME implementation. It handles what matters
// for detection (multipart/*, message/rfc822, base64, quoted-printable, charsets)
// and degrades gracefully on anything else.

'use strict';

var text = require('./text');

// --- bytes & charsets --------------------------------------------------------

function toByteString(raw) {
  if (raw == null) return '';
  if (typeof raw !== 'string') {
    if (typeof Buffer !== 'undefined' && Buffer.isBuffer(raw)) return raw.toString('latin1');
    raw = String(raw);
  }
  // Any code unit above 0xFF means this is already-decoded Unicode text.
  if (/[^\x00-\xFF]/.test(raw)) return Buffer.from(raw, 'utf8').toString('latin1');
  return raw;
}

var CHARSET_ALIASES = {
  'utf8': 'utf-8', 'latin1': 'iso-8859-1', 'latin-1': 'iso-8859-1', 'ascii': 'utf-8',
  'us-ascii': 'utf-8', 'cp1252': 'windows-1252', 'ks_c_5601-1987': 'euc-kr',
  'x-sjis': 'shift_jis', 'unicode-1-1-utf-7': 'utf-8', 'utf-7': 'utf-8',
};

// Decodes a byte string in the given charset to Unicode.
function decodeBytes(byteStr, charset) {
  var cs = String(charset || 'utf-8').toLowerCase().trim().replace(/^["']|["']$/g, '');
  cs = CHARSET_ALIASES[cs] || cs;
  var buf = Buffer.from(byteStr, 'latin1');
  if (cs === 'utf-8') return buf.toString('utf8');
  try {
    return new TextDecoder(cs, { fatal: false }).decode(buf);
  } catch (e) {
    // Unknown label: assume UTF-8, then Windows-1252 if UTF-8 is clearly wrong.
    var u = buf.toString('utf8');
    return /\uFFFD/.test(u) ? buf.toString('latin1') : u;
  }
}

// --- transfer-encoding decoders (byte string -> byte string) -----------------

function decodeQuotedPrintable(input) {
  return String(input)
    .replace(/[ \t]+(\r?\n)/g, '$1')       // trailing whitespace is not content
    .replace(/=\r?\n/g, '')                // soft line breaks
    .replace(/=([0-9A-Fa-f]{2})/g, function (_, hex) {
      return String.fromCharCode(parseInt(hex, 16));
    });
}

function decodeBase64Bytes(input) {
  try {
    return Buffer.from(String(input).replace(/[^A-Za-z0-9+/=]/g, ''), 'base64').toString('latin1');
  } catch (e) {
    return String(input);
  }
}

// Kept for backwards compatibility: base64 -> UTF-8 text.
function decodeBase64(input) {
  return Buffer.from(decodeBase64Bytes(input), 'latin1').toString('utf8');
}

function decodeTransfer(body, encoding) {
  var enc = String(encoding || '').toLowerCase().trim();
  if (enc === 'base64') return decodeBase64Bytes(body);
  if (enc === 'quoted-printable') return decodeQuotedPrintable(body);
  return body;
}

// --- RFC 2047 encoded-words --------------------------------------------------

function decodeEncodedWords(value) {
  var s = String(value || '');
  if (s.indexOf('=?') === -1) return s;
  // Whitespace between two adjacent encoded-words is not displayed.
  s = s.replace(/(\?=)\s+(?==\?)/g, '$1');
  // Senders often split one character's bytes across two words ("Zo" + half
  // of "ë" in one, the other half in the next), so neighbouring words in the
  // same charset are joined as bytes first and decoded together.
  return s.replace(/(?:=\?[^?\s]+\?[bBqQ]\?[^?]*\?=)+/g, function (run) {
    var out = '', cs = null, bytes = '';
    function flush() { if (cs !== null) out += decodeBytes(bytes, cs); cs = null; bytes = ''; }
    var word = /=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=/g, m;
    try {
      while ((m = word.exec(run))) {
        var charset = m[1].split('*')[0].toLowerCase(); // RFC 2231 language suffix
        var b = m[2].toUpperCase() === 'B'
          ? decodeBase64Bytes(m[3])
          : m[3].replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g, function (_, h) {
            return String.fromCharCode(parseInt(h, 16));
          });
        if (charset !== cs) flush();
        cs = charset;
        bytes += b;
      }
      flush();
      return out;
    } catch (e) {
      return run;
    }
  });
}

// A header value that carries raw 8-bit bytes (RFC 6532 / SMTPUTF8) is UTF-8.
function decodeHeaderValue(byteValue, isAddress) {
  var v = /[\x80-\xFF]/.test(byteValue) ? decodeBytes(byteValue, 'utf-8') : byteValue;
  if (!isAddress) return decodeEncodedWords(v);
  // In an address header an encoded word is only ever a name (RFC 2047 5), so
  // quotes and brackets inside it must not be read as part of the address.
  return v.replace(/=\?[^?\s]+\?[bBqQ]\?[^?]*\?=(?:\s*=\?[^?\s]+\?[bBqQ]\?[^?]*\?=)*/g, function (run) {
    return decodeEncodedWords(run).replace(/["\\<>()]/g, ' ');
  });
}

var ADDRESS_HEADER = /^(?:from|sender|reply-to|to|cc|bcc)$/i;

// --- header parsing ----------------------------------------------------------

// Splits a header block into raw fields: [{ name, raw }] in order, where `raw`
// is the complete field including folding (lines joined with CRLF).
function splitHeaderFields(headerText) {
  var lines = String(headerText || '').split(/\r?\n/);
  var fields = [];
  lines.forEach(function (line) {
    if (/^[ \t]/.test(line) && fields.length) {
      fields[fields.length - 1].raw += '\r\n' + line;
      return;
    }
    var idx = line.indexOf(':');
    if (idx <= 0) return;
    fields.push({ name: line.slice(0, idx).trim(), raw: line });
  });
  return fields;
}

// Header block -> case-preserving map { Name: [decoded values...] }.
function parseHeaderBlock(headerText) {
  var headers = {};
  splitHeaderFields(toByteString(headerText)).forEach(function (f) {
    var value = f.raw.slice(f.raw.indexOf(':') + 1).replace(/\r?\n[ \t]+/g, ' ').trim();
    if (!headers[f.name]) headers[f.name] = [];
    headers[f.name].push(decodeHeaderValue(value, ADDRESS_HEADER.test(f.name)));
  });
  return headers;
}

// Case-insensitive header lookup. Returns array of values (possibly empty).
function getHeaderValues(headers, name) {
  var target = name.toLowerCase();
  var out = [];
  Object.keys(headers || {}).forEach(function (k) {
    if (k.toLowerCase() === target) out = out.concat(headers[k]);
  });
  return out;
}

// Reads a MIME parameter, including RFC 2231 continuations/encoding
// (filename*=UTF-8''r%C3%A9sum%C3%A9.pdf, filename*0=..., filename*1=...).
function getParam(headerValue, param) {
  if (!headerValue) return null;
  var hv = String(headerValue);
  var esc = param.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  var ext = hv.match(new RegExp('(?:^|;)\\s*' + esc + '\\*\\s*=\\s*([^;]+)', 'i'));
  if (ext) return decodeRfc2231(ext[1].trim());

  var parts = [];
  var re = new RegExp('(?:^|;)\\s*' + esc + '\\*(\\d+)(\\*?)\\s*=\\s*("([^"]*)"|[^;]+)', 'gi');
  var m;
  while ((m = re.exec(hv)) !== null) {
    parts[Number(m[1])] = { enc: m[2] === '*', v: m[4] != null ? m[4] : m[3].trim() };
  }
  if (parts.length) {
    var joined = parts.map(function (p) { return p ? p.v : ''; }).join('');
    return parts[0] && parts[0].enc ? decodeRfc2231(joined) : decodeEncodedWords(joined);
  }

  var plain = hv.match(new RegExp('(?:^|;)\\s*' + esc + '\\s*=\\s*("((?:[^"\\\\]|\\\\.)*)"|[^;\\s]+)', 'i'));
  if (!plain) return null;
  var val = plain[2] != null ? plain[2].replace(/\\(.)/g, '$1') : plain[1];
  return decodeEncodedWords(val.trim());
}

function decodeRfc2231(v) {
  var m = String(v).replace(/^"|"$/g, '').match(/^([^']*)'[^']*'(.*)$/);
  if (!m) return v;
  try {
    var bytes = m[2].replace(/%([0-9A-Fa-f]{2})/g, function (_, h) { return String.fromCharCode(parseInt(h, 16)); });
    return decodeBytes(bytes, m[1] || 'utf-8');
  } catch (e) {
    return m[2];
  }
}

// --- body / part walking -----------------------------------------------------

function splitHeaderAndBody(raw) {
  var sep = raw.indexOf('\r\n\r\n');
  var sepLen = 4;
  var lf = raw.indexOf('\n\n');
  if (sep === -1 || (lf !== -1 && lf < sep)) {
    sep = lf;
    sepLen = 2;
  }
  // A message that starts with a blank line has no headers.
  if (/^\r?\n/.test(raw)) return { headerText: '', body: raw.replace(/^\r?\n/, '') };
  if (sep === -1) return { headerText: raw, body: '' };
  return { headerText: raw.slice(0, sep), body: raw.slice(sep + sepLen) };
}

var MAX_IMAGES = 8;
var MAX_IMAGE_ENCODED = 7 * 1024 * 1024; // ~5 MB once base64 is decoded

// Recursively walks a MIME entity, collecting text/plain, text/html and
// attachment filenames into `acc`.
function walkEntity(rawEntity, acc, depth) {
  if (depth > 12) return; // guard against pathological nesting
  var parsed = splitHeaderAndBody(rawEntity);
  var headers = parseHeaderBlock(parsed.headerText);
  var contentType = (getHeaderValues(headers, 'Content-Type')[0] || 'text/plain').trim();
  var ctLower = contentType.toLowerCase();
  var encoding = getHeaderValues(headers, 'Content-Transfer-Encoding')[0] || '';
  var disposition = getHeaderValues(headers, 'Content-Disposition')[0] || '';

  // Attachment? record the filename (used for dangerous-extension checks).
  // Parts referenced from the HTML via Content-ID (cid: images, logos) are
  // INLINE assets, not attachments — they go in a separate list so, e.g., a
  // newsletter's embedded SVG logo isn't treated like an attached .svg file.
  var filename = getParam(disposition, 'filename') || getParam(contentType, 'name');
  var contentId = getHeaderValues(headers, 'Content-ID')[0] || '';
  var isInline = /^\s*inline/i.test(disposition) || (!!contentId && !/attachment/i.test(disposition));

  // Keep the bytes of raster images (attachments and inline) so QR codes in
  // them can be read (lib/qr). Capped in count and size; SVG is not raster.
  if (/^image\//.test(ctLower) && !/^image\/svg/.test(ctLower) && acc.images.length < MAX_IMAGES &&
      parsed.body.length <= MAX_IMAGE_ENCODED) {
    acc.images.push({
      filename: filename || null,
      contentType: ctLower.split(';')[0].trim(),
      inline: isInline,
      bytes: decodeTransfer(parsed.body, encoding),
    });
  }

  if (filename && /^\s*attachment/i.test(disposition)) {
    acc.attachments.push(filename);
    return;
  }

  if (ctLower.indexOf('multipart/') === 0) {
    var boundary = getParam(contentType, 'boundary');
    if (!boundary) return;
    var marker = '--' + boundary;
    var segments = parsed.body.split(marker);
    // skip the preamble (segment 0); stop at the closing "--boundary--"
    for (var i = 1; i < segments.length; i++) {
      var seg = segments[i];
      if (/^--/.test(seg)) break;
      seg = seg.replace(/^[ \t]*\r?\n/, '').replace(/\r?\n$/, '');
      walkEntity(seg, acc, depth + 1);
    }
    return;
  }

  // A forwarded message: walk it too, but record that it was attached.
  if (ctLower.indexOf('message/rfc822') === 0) {
    acc.attachments.push(filename || 'forwarded-message.eml');
    walkEntity(decodeTransfer(parsed.body, encoding), acc, depth + 1);
    return;
  }

  var charset = getParam(contentType, 'charset') || 'utf-8';
  if (ctLower.indexOf('text/html') === 0 && !filename) {
    acc.html += decodeBytes(decodeTransfer(parsed.body, encoding), charset);
  } else if (ctLower.indexOf('text/plain') === 0 && !filename) {
    acc.text += decodeBytes(decodeTransfer(parsed.body, encoding), charset);
  } else if (ctLower.indexOf('text/calendar') === 0) {
    acc.calendar += decodeBytes(decodeTransfer(parsed.body, encoding), charset);
    if (filename) acc.attachments.push(filename);
  } else if (filename) {
    (isInline ? acc.inlineFiles : acc.attachments).push(filename);
  }
}

// parseMessage(raw) ->
//   { headers, rawHeaders:[{name,raw}], headerText, bodyRaw, text, html,
//     attachments, inlineFiles, calendar,
//     images:[{ filename, contentType, inline, bytes(byte string) }] }
function parseMessage(raw) {
  raw = toByteString(raw);
  var top = splitHeaderAndBody(raw);
  var headers = parseHeaderBlock(top.headerText);

  var acc = { text: '', html: '', calendar: '', attachments: [], inlineFiles: [], images: [] };
  walkEntity(raw, acc, 0);

  // If we only got HTML, derive readable text from it.
  if (!acc.text && acc.html) acc.text = text.htmlToText(acc.html);

  return {
    headers: headers,
    rawHeaders: splitHeaderFields(top.headerText),
    headerText: top.headerText,
    bodyRaw: top.body,
    text: acc.text,
    html: acc.html,
    calendar: acc.calendar,
    attachments: acc.attachments,
    inlineFiles: acc.inlineFiles,
    images: acc.images,
  };
}

module.exports = {
  parseMessage: parseMessage,
  parseHeaderBlock: parseHeaderBlock,
  splitHeaderFields: splitHeaderFields,
  splitHeaderAndBody: splitHeaderAndBody,
  getHeaderValues: getHeaderValues,
  getParam: getParam,
  htmlToText: text.htmlToText,
  decodeQuotedPrintable: decodeQuotedPrintable,
  decodeBase64: decodeBase64,
  decodeEncodedWords: decodeEncodedWords,
  decodeBytes: decodeBytes,
  toByteString: toByteString,
};
