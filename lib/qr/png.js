// png.js
// A small PNG decoder (RFC 2083 / PNG spec, 2nd ed.) that returns RGBA pixels.
//
// Why: QR codes are scanned from pixels, and Node has no image decoder. In
// Mailspring the browser's own decoder is used first (lib/qr/scan.js); this one
// is the fallback, and it is what lets the QR path run in plain-Node tests.
//
// Handles every standard colour type and bit depth, palettes, tRNS and Adam7
// interlacing. Transparent pixels are composited onto WHITE, because QR codes
// are often black modules on a transparent background, and a transparent pixel
// read as RGB(0,0,0) would turn the whole code black.

'use strict';

var zlib = require('zlib');

var SIGNATURE = '89504e470d0a1a0a';
var MAX_PIXELS = 25e6;
var CHANNELS = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
var ADAM7 = [
  [0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4],
  [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2],
]; // [xStart, yStart, xStep, yStep]

function toBuffer(bytes) {
  if (Buffer.isBuffer(bytes)) return bytes;
  if (bytes instanceof Uint8Array) return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return Buffer.from(String(bytes || ''), 'latin1');
}

function isPng(bytes) {
  var b = toBuffer(bytes);
  return b.length > 8 && b.slice(0, 8).toString('hex') === SIGNATURE;
}

function paeth(a, b, c) {
  var p = a + b - c;
  var pa = Math.abs(p - a);
  var pb = Math.abs(p - b);
  var pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  return pb <= pc ? b : c;
}

// Reverses the per-scanline filters in place. Returns the unfiltered rows.
function unfilter(data, offset, width, height, bpp, rowBytes) {
  var out = Buffer.alloc(rowBytes * height);
  var pos = offset;
  for (var y = 0; y < height; y++) {
    if (pos >= data.length) throw new Error('truncated image data');
    var type = data[pos++];
    var row = y * rowBytes;
    var prev = row - rowBytes;
    for (var x = 0; x < rowBytes; x++) {
      var raw = data[pos + x] || 0;
      var a = x >= bpp ? out[row + x - bpp] : 0;
      var b = y > 0 ? out[prev + x] : 0;
      var c = (y > 0 && x >= bpp) ? out[prev + x - bpp] : 0;
      var v;
      switch (type) {
        case 0: v = raw; break;
        case 1: v = raw + a; break;
        case 2: v = raw + b; break;
        case 3: v = raw + ((a + b) >> 1); break;
        case 4: v = raw + paeth(a, b, c); break;
        default: throw new Error('bad filter type ' + type);
      }
      out[row + x] = v & 0xff;
    }
    pos += rowBytes;
  }
  return { rows: out, next: pos };
}

// Reads sample `i` (0-based, in channel units) from an unfiltered row.
function sample(rows, rowStart, i, depth) {
  if (depth === 8) return rows[rowStart + i];
  if (depth === 16) return rows[rowStart + i * 2]; // high byte is enough
  var perByte = 8 / depth;
  var byte = rows[rowStart + Math.floor(i / perByte)];
  var shift = 8 - depth * (i % perByte + 1);
  return (byte >> shift) & ((1 << depth) - 1);
}

// decode(bytes) -> { width, height, data: Uint8ClampedArray (RGBA, alpha 255) }
// Throws on anything that is not a valid PNG.
function decode(bytes) {
  var buf = toBuffer(bytes);
  if (!isPng(buf)) throw new Error('not a PNG');
  var pos = 8;
  var ihdr = null;
  var palette = null;
  var trns = null;
  var idat = [];
  while (pos + 8 <= buf.length) {
    var len = buf.readUInt32BE(pos);
    var type = buf.toString('latin1', pos + 4, pos + 8);
    var start = pos + 8;
    if (start + len > buf.length) break;
    var chunk = buf.slice(start, start + len);
    if (type === 'IHDR') {
      ihdr = {
        width: chunk.readUInt32BE(0),
        height: chunk.readUInt32BE(4),
        depth: chunk[8],
        colorType: chunk[9],
        interlace: chunk[12],
      };
    } else if (type === 'PLTE') {
      palette = chunk;
    } else if (type === 'tRNS') {
      trns = chunk;
    } else if (type === 'IDAT') {
      idat.push(chunk);
    } else if (type === 'IEND') {
      break;
    }
    pos = start + len + 4; // skip CRC
  }
  if (!ihdr) throw new Error('missing IHDR');
  var w = ihdr.width;
  var h = ihdr.height;
  var depth = ihdr.depth;
  var ct = ihdr.colorType;
  var channels = CHANNELS[ct];
  if (!channels || !w || !h) throw new Error('unsupported PNG');
  if (w * h > MAX_PIXELS) throw new Error('image too large');
  if (ct === 3 && !palette) throw new Error('missing palette');

  var bitsPerPixel = channels * depth;
  var bpp = Math.max(1, bitsPerPixel >> 3);
  var expected = 0;
  var passes = ihdr.interlace === 1 ? ADAM7 : [[0, 0, 1, 1]];
  passes.forEach(function (p) {
    var pw = Math.ceil((w - p[0]) / p[2]);
    var ph = Math.ceil((h - p[1]) / p[3]);
    if (pw > 0 && ph > 0) expected += ph * (1 + Math.ceil(pw * bitsPerPixel / 8));
  });
  var data = zlib.inflateSync(Buffer.concat(idat), { maxOutputLength: expected + 1024 });

  var maxVal = (1 << depth) - 1;
  var scale = depth === 16 ? 1 : 255 / maxVal;
  var transGray = (trns && ct === 0 && trns.length >= 2) ? trns.readUInt16BE(0) : null;
  var transRgb = (trns && ct === 2 && trns.length >= 6)
    ? [trns.readUInt16BE(0), trns.readUInt16BE(2), trns.readUInt16BE(4)] : null;
  var out = new Uint8ClampedArray(w * h * 4);

  var offset = 0;
  passes.forEach(function (p) {
    var pw = Math.ceil((w - p[0]) / p[2]);
    var ph = Math.ceil((h - p[1]) / p[3]);
    if (pw <= 0 || ph <= 0) return;
    var rowBytes = Math.ceil(pw * bitsPerPixel / 8);
    var res = unfilter(data, offset, pw, ph, bpp, rowBytes);
    offset = res.next;
    var rows = res.rows;
    for (var y = 0; y < ph; y++) {
      var rs = y * rowBytes;
      for (var x = 0; x < pw; x++) {
        var r, g, b, a = 255;
        var s0 = sample(rows, rs, x * channels, depth);
        if (ct === 3) {
          var pi = s0 * 3;
          r = palette[pi] || 0; g = palette[pi + 1] || 0; b = palette[pi + 2] || 0;
          if (trns && s0 < trns.length) a = trns[s0];
        } else if (ct === 0 || ct === 4) {
          var raw0 = depth === 16 ? null : s0;
          r = g = b = Math.round(s0 * scale);
          if (ct === 4) a = Math.round(sample(rows, rs, x * channels + 1, depth) * scale);
          else if (transGray !== null && raw0 !== null && raw0 === transGray) a = 0;
        } else {
          r = Math.round(s0 * scale);
          g = Math.round(sample(rows, rs, x * channels + 1, depth) * scale);
          b = Math.round(sample(rows, rs, x * channels + 2, depth) * scale);
          if (ct === 6) a = Math.round(sample(rows, rs, x * channels + 3, depth) * scale);
          else if (transRgb && depth === 8 && r === transRgb[0] && g === transRgb[1] && b === transRgb[2]) a = 0;
        }
        // Composite onto white.
        if (a < 255) {
          var k = a / 255;
          r = r * k + 255 * (1 - k);
          g = g * k + 255 * (1 - k);
          b = b * k + 255 * (1 - k);
        }
        var o = ((p[1] + y * p[3]) * w + (p[0] + x * p[2])) * 4;
        out[o] = r; out[o + 1] = g; out[o + 2] = b; out[o + 3] = 255;
      }
    }
  });
  return { width: w, height: h, data: out };
}

module.exports = { decode: decode, isPng: isPng };
