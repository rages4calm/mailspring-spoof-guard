# Changelog

## 0.3.4 (2026-12-24)

- **Accented names no longer come out garbled.** Senders often split one character's bytes
  across two encoded words, so "Zoë Müller" showed as "Zo�� Müller". Neighbouring encoded
  words in the same character set are now joined before decoding, in names and subjects alike.
  Display only: no score changes.

New tests: 5 more in `test/v6.js` (38).

## 0.3.3 (2026-12-24)

More From-line fixes from the same outside reporter (pull request #2, by @g8x0), plus two
holes found while reviewing it.

- **An encoded display name could still hide the real sender.** Encoded words were decoded
  before the From line was read, so encoded quotes or brackets around the address made it look
  like part of the name, and a spoof of your own domain scored 0. The same happened with a
  quoted mailbox name (`<"boss"@mydomain.com>`).
- **Every sender in a From line is checked.** 0.3.2 judged only the last address and the
  pull request only the first, so whichever order the attacker chose, a sender on your own
  domain could ride along unchecked. Authentication only ever vouches for one domain, so any
  other sender on your own domain now raises `internal_spoof`, and listing more than one
  sender is a signal of its own (`multiple_from`).
- **"ann@example.com via Docs" from a mailing list is no longer flagged.** Lists write names this
  way, and `display_name_email_spoof` can fire since 0.3.2. Passing authentication is not
  enough for the exemption, because anyone can authenticate their own domain: the mail must
  come from a list (`List-Id`), and a name showing your own domain or a well-known brand is
  never excused. That check now also sees an address in brackets, as in
  `"Bank <alerts@bank.example>"`.
- **An IPv6 relay is recognised when its address is written in full** (`2001:db8:0:0:0:0:0:25`).

New tests: `test/v6.js` (33).

## 0.3.2 (2026-12-24)

Security fixes from an outside report, each reproduced with a test message first.

- **A display name could hide the real sender.** The From domain was taken from the first
  address anywhere in the From line, so `"x@evil.example" <boss@mydomain.com>` was judged as
  mail from evil.example: it passed authentication and scored 0 while every mail client showed
  boss@mydomain.com. The address in `<>` is now used, and quoted names and comments are
  ignored. This also brings back the display-name address check, which could never fire.
- **A forged mail could pick its own connecting server.** An internal relay was recognised
  by the names in its Received line, and the HELO name is chosen by the sender. Saying
  "mail.mydomain.com" made the plugin skip the real connection and judge SPF on a forged
  Received line below it (a forged mail went from 88 to 0). A hop is now skipped only when a
  name in the receiving organisation resolves back to that hop's IP.
- **Real mail turned "forged" over time.** DKIM expiry (`x=`) was checked against today, so a
  7-day signature failed on day 8. Signatures (and ARC seals) are now judged as of arrival,
  read from the newest Received header, which the user's own server writes.
- **SPF rejected a valid `include:` that ends in a dot.**

New tests: `test/v5.js` (17), with a 7-day DKIM signature made by mailauth.

## 0.3.1 (2026-12-20)

Authenticated scams. A phisher who owns the sending domain passes SPF, DKIM and DMARC, and
0.3.0 then treated the message as trustworthy: a fake "webmail deactivation" notice scored
0/100 and showed *Looks legitimate*. Authentication proves who sent a message, not that it is
safe, so these new checks judge what the message asks for and are not cleared by a pass.

- **Fake mailbox, webmail and storage notices** (`mailbox_phish`): "your mailbox is outdated
  and will be deactivated", "storage full, emails can't be received", with a sign-in or
  upgrade link to a site unrelated to the sender. Notices from your own domains and from the
  company that hosts your mailbox (read from the newest `Received` header) are exempt.
- **Posing as your mail provider or IT** (`admin_impersonation`): display names like
  "Webmail Support", "Mail Admin", "IT Help Desk" from a domain that isn't yours or your host's.
- **"Dear you@yourdomain.com"** (`greeting_uses_address`): greeting you by your email address.
- **Advance-fee and loan scams** (`advance_fee_scam`): fund beneficiary, pending fund, power
  of attorney, loan offers, "compensation program for scam victims".
- **Gift-card survey scams** (`reward_scam`): "$1,000 McDonald's gift card for a survey" from
  a domain that isn't the store.
- **Callback scams** now score high (48, was 38), and "contact (+1 983) 220-2577" counts
  as a call to action.
- **Replies diverted to a second free-mail account** (`reply_to_other_freemail`) and
  **"reply YES" SEO pitches from free-mail accounts** (`cold_pitch_spam`, spam rather than
  phishing).
- **Fixed false alarms:** the e-signature phrase matched inside "design"; crypto-exchange
  price alerts were called extortion (now needs a threat or a wallet address); a Flickr
  username with a dot ("leopc.lin") was read as a link domain.

New tests: `test/v4.js` (17), built from real mail that 0.3.0 missed or misjudged.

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
