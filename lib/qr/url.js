// url.js
// The web address a QR payload opens, or null.
// Full http(s) URLs, plus bare "example.com/path" payloads: phone cameras open
// those as web addresses too. Wi-Fi configs, vCards, plain text and app
// schemes (otpauth:, tel:, ...) are not links and return null.

'use strict';

function qrUrl(text) {
  var t = String(text || '').trim();
  if (/^https?:\/\//i.test(t)) return t.split(/\s/)[0];
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(t) && /\.[a-z]{2,}(\/|$)/i.test(t)) return 'https://' + t;
  return null;
}

module.exports = { qrUrl: qrUrl };
