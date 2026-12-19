// scan.js
// Finds QR codes inside a message's IMAGES and returns what they encode.
//
// Why: "quishing" puts the phishing link in a picture of a QR code, so there is
// no clickable link for filters to check and the victim opens it on a phone,
// away from any protection. Reading the code locally turns that picture back
// into a URL that the normal link checks (free hosting, look-alikes, punycode,
// redirects, blocklists) can judge.
//
// What is scanned: image attachments, inline (cid:) images and base64 data:
// images embedded in the HTML — all already inside the message. Remote images
// are NEVER fetched: downloading them would tell the sender the mail was read.
//
// Decoding: in Mailspring the browser's own image decoder is used (PNG, JPEG,
// GIF, WebP, BMP); without it (plain Node, tests) PNG is decoded by lib/qr/png.
// jsQR (vendored, Apache-2.0) then locates and reads the code.

'use strict';

var png = require('./png');
var jsQR = require('../vendor/jsQR');
var qrUrl = require('./url').qrUrl;

var MAX_IMAGES = 6;
var MAX_IMAGE_BYTES = 5 * 1024 * 1024;
var MIN_IMAGE_BYTES = 200;
var MIN_SIDE = 40;
var MAX_SIDE = 1600; // larger images are scaled down before scanning
var SCANNABLE = /^image\/(png|jpe?g|pjpeg|gif|webp|bmp|x-png)$/;

// Base64 data: images inside the HTML (<img src="data:image/png;base64,...">).
function dataUriImages(html) {
  var out = [];
  var re = /data:(image\/[a-z0-9.+-]+);base64,([a-z0-9+\/=\s]{200,})/gi;
  var m;
  while ((m = re.exec(String(html || ''))) !== null && out.length < MAX_IMAGES) {
    var bytes;
    try { bytes = Buffer.from(m[2].replace(/\s+/g, ''), 'base64').toString('latin1'); } catch (e) { continue; }
    out.push({ contentType: m[1].toLowerCase(), bytes: bytes, filename: null, source: 'embedded' });
  }
  return out;
}

// The candidate images of a parsed message (mime.parseMessage output).
function candidates(parsed) {
  var list = (parsed.images || []).map(function (img) {
    return {
      contentType: img.contentType,
      bytes: img.bytes,
      filename: img.filename || null,
      source: img.inline ? 'inline' : 'attachment',
    };
  }).concat(dataUriImages(parsed.html));
  return list.filter(function (img) {
    var n = img.bytes ? img.bytes.length : 0;
    return SCANNABLE.test(img.contentType || '') && n >= MIN_IMAGE_BYTES && n <= MAX_IMAGE_BYTES;
  }).slice(0, MAX_IMAGES);
}

// Node / fallback decoder: PNG only.
function decodeInNode(img) {
  if (!png.isPng(img.bytes)) return Promise.resolve(null);
  try { return Promise.resolve(png.decode(img.bytes)); } catch (e) { return Promise.resolve(null); }
}

// Browser decoder (Mailspring's renderer). Returns null when unavailable.
function decodeInBrowser(img) {
  if (typeof createImageBitmap !== 'function' || typeof Blob !== 'function') return Promise.resolve(null);
  var blob = new Blob([Buffer.from(img.bytes, 'latin1')], { type: img.contentType });
  return createImageBitmap(blob).then(function (bmp) {
    var w = bmp.width;
    var h = bmp.height;
    var scale = Math.min(1, MAX_SIDE / Math.max(w, h));
    if (scale >= 1) return { bmp: bmp, w: w, h: h };
    if (bmp.close) bmp.close();
    var rw = Math.max(1, Math.round(w * scale));
    var rh = Math.max(1, Math.round(h * scale));
    return createImageBitmap(blob, { resizeWidth: rw, resizeHeight: rh, resizeQuality: 'high' })
      .then(function (small) { return { bmp: small, w: rw, h: rh }; });
  }).then(function (r) {
    var canvas = typeof OffscreenCanvas === 'function'
      ? new OffscreenCanvas(r.w, r.h)
      : Object.assign(document.createElement('canvas'), { width: r.w, height: r.h });
    var ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff'; // transparent backgrounds read as white
    ctx.fillRect(0, 0, r.w, r.h);
    ctx.drawImage(r.bmp, 0, 0, r.w, r.h);
    if (r.bmp.close) r.bmp.close();
    var id = ctx.getImageData(0, 0, r.w, r.h);
    return { width: r.w, height: r.h, data: id.data };
  }).catch(function () { return null; });
}

function defaultDecoder(img) {
  return decodeInBrowser(img).then(function (px) { return px || decodeInNode(img); });
}

function readQr(px) {
  if (!px || px.width < MIN_SIDE || px.height < MIN_SIDE) return null;
  try {
    var code = jsQR(px.data, px.width, px.height, { inversionAttempts: 'attemptBoth' });
    return code && code.data ? String(code.data).trim() : null;
  } catch (e) {
    return null;
  }
}

function nextTick() { return new Promise(function (r) { setTimeout(r, 0); }); }

// scanMessage(parsed, { decodeImage, budgetMs }) -> Promise<[{ text, source, filename }]>
// Never rejects. Yields between images so the UI stays responsive, and stops
// after `budgetMs` (default 3 s).
function scanMessage(parsed, opts) {
  opts = opts || {};
  var decodeImage = opts.decodeImage || defaultDecoder;
  var deadline = Date.now() + (opts.budgetMs || 3000);
  var found = [];
  var seen = {};
  var imgs;
  try { imgs = candidates(parsed || {}); } catch (e) { return Promise.resolve([]); }

  return imgs.reduce(function (p, img) {
    return p.then(function () {
      if (Date.now() > deadline) return null;
      return nextTick()
        .then(function () { return decodeImage(img); })
        .then(function (px) {
          var text = readQr(px);
          if (text && !seen[text]) {
            seen[text] = true;
            found.push({ text: text.slice(0, 2000), source: img.source, filename: img.filename });
          }
        }, function () { /* undecodable image: skip */ });
    });
  }, Promise.resolve()).then(function () { return found; }, function () { return found; });
}

module.exports = {
  scanMessage: scanMessage,
  candidates: candidates,
  readQr: readQr,
  qrUrl: qrUrl,
  decodeInNode: decodeInNode,
  decodeInBrowser: decodeInBrowser,
};
