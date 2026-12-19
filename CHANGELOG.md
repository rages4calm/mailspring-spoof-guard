# Changelog

## 0.3.0 (2026-12-19)

- **QR codes in images are read.** The plugin scans attached, inline (`cid:`) and embedded
  base64 images, using Mailspring's own image decoder (PNG, JPEG, GIF, WebP, BMP) with a
  built-in PNG decoder as fallback, and jsQR. Decoded links go through every link check.
  New signals: `qr_code_phish`, `qr_code_link`. New setting: *Read QR codes in images*.
  Remote images are never downloaded.
- **ARC chains are verified (RFC 8617).** Every ARC-Seal and the newest
  ARC-Message-Signature are checked cryptographically. A trusted forwarder's record that the
  original passed authentication rescues forwarded and list mail from DMARC failure. Trusted
  forwarders are major providers, your domains, and domains on your allow-list. New signals:
  `arc_forwarded` (info), `arc_forged`, `arc_broken`.
- Fixed: the "asks you to scan a QR code" rule never saw HTML-drawn QR codes, because the
  check ran before they were counted.
- The badge shows ARC status (vouched / verified / broken), and *Copy report* includes ARC
  and any decoded QR codes.

## 0.2.0 (2026-12-19)

- Local SPF, DKIM (RSA + Ed25519) and DMARC verification over DNS. Only the receiving
  server's `Authentication-Results` are trusted, and forged results headers are flagged.
- DKIM `l=` abuse and replay detection.
- 2025–2026 techniques covered: ClickFix, device-code phishing, callback scams, AI prompt
  injection, hidden text and zero-width obfuscation, QR codes drawn in HTML, free-hosting
  phishing, open redirects, dangerous link schemes, RTLO filenames, macro documents and
  encrypted archives.
- Contact impersonation, skeleton look-alike brands, fake replies.
- Mailspring 2.0 support, thread-list warning icons, badge actions, and an optional
  on-device AI second opinion.
