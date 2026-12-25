# Mailspring Spoof Guard

A Mailspring plugin that inspects each message's **raw headers and content** and shows a
clear **risk score (0–100)** with the **exact reasons** it was flagged — built to catch
spoofed, phishing, scam, and extortion mail across multiple domain accounts, while
**not** turning legitimate mail into a hunt.

It is **advisory by default**: it never deletes or rewrites mail, and only moves mail to
Spam if you explicitly turn on auto-move in settings.

## Screenshots

A message flagged **High risk**, with the reasons spelled out:

![High-risk message detail](images/badge-high-risk.png)

A **legitimate**, allow-listed message — note the host's "Definitely Spam?" tag is ignored:

![Legitimate message detail](images/badge-legit.png)

Settings — allow-list, block-list, and your domains:

![Settings: trust lists](images/settings-lists.png)

Settings — online reputation, auto-move to Spam, and one-time inbox cleanup:

![Settings: automation](images/settings-automove.png)

## What's new in 0.3.1

Authentication proves who sent a message, not that it is safe. A phisher who registers or
hacks a domain passes SPF, DKIM and DMARC, and 0.3.0 let that pass switch off the content
checks: a fake "your webmail is outdated and will be deactivated" notice scored 0/100.
0.3.1 judges what the message asks for, whatever its authentication says. It catches fake
mailbox and storage notices, senders posing as your mail provider or IT desk, advance-fee
and loan scams, gift-card survey scams and "reply YES" SEO spam. Callback scams now score
high. Notices from your own domains and from the company that hosts your mailbox are
exempt. See [CHANGELOG.md](CHANGELOG.md).

## What's new in 0.3

- **QR codes inside images are read.** QR phishing ("quishing") hides the link in a
  picture, so there is nothing for a link checker to see, and the victim opens it on a phone
  away from any protection. Spoof Guard now finds QR codes in attached images, inline
  (`cid:`) images and base64 images embedded in the HTML. It reads them on your computer and
  judges where they lead like any other link: free hosting, look-alike brands, punycode,
  abused TLDs, redirects and blocklists. A QR code to the sender's own website is left
  alone, and so are non-link codes such as Wi-Fi details. Remote images are never
  downloaded, because fetching them would tell the sender you opened the mail.
- **ARC chains are verified, not just read.** Forwarding and mailing lists break SPF and
  often DKIM, so genuine list mail fails DMARC. ARC (RFC 8617) lets each forwarder sign a
  record of what it saw. Spoof Guard now checks every ARC-Seal and the newest
  ARC-Message-Signature cryptographically. It believes the record only when the forwarders
  are trusted: major providers (Google, Microsoft, Yahoo, Apple, Fastmail, Zoho, Proton,
  groups.io, Mimecast, Proofpoint), your own domains, or domains on your allow-list. Then
  forwarded mail that passed at the source stays green. An attacker who seals a spoof with
  their own valid key gains nothing, and a chain whose signatures don't verify on a
  DMARC-failing message is flagged as forged.

## What's new in 0.2

- **It verifies SPF, DKIM and DMARC itself.** Earlier versions trusted whatever
  `Authentication-Results` header was in the message, and could only *read* a
  `DKIM-Signature`, not check it. 0.2 checks every DKIM signature cryptographically
  (RSA and Ed25519, RFC 6376 / 8463), evaluates SPF for the real connecting IP from the
  `Received` chain (RFC 7208: `include`, `a`, `mx`, `exists`, `redirect`, macros, the
  10-lookup limit), and looks up DMARC with organizational-domain fallback. A spoofer can
  no longer paste in a fake `DKIM-Signature` or a fake `Authentication-Results: pass` to
  get waved through.
- **Forged `Authentication-Results` detection.** Only the topmost results header from your
  own receiving server is trusted (RFC 8601 §5). Extra "pass" headers further down, added
  by the sender, are flagged as forgery.
- **DKIM `l=` and replay abuse.** Signatures that only cover part of the body (attackers
  append content after the signed part) and old signatures being replayed to strangers are
  both flagged.
- **2025–2026 attack techniques:** ClickFix ("press Win+R and paste"), device-code phishing
  ("enter this code at microsoft.com/devicelogin"), callback / TOAD scams ("call this number
  to cancel"), hidden prompt-injection text aimed at AI mail assistants, hidden-text salting,
  zero-width-character obfuscation, QR codes drawn with table cells or block characters,
  phishing hosted on free platforms (`pages.dev`, `vercel.app`, `github.io`, IPFS…), open
  redirects, Safe Links / URL Defense / Mimecast unwrapping, `javascript:`/`data:` links,
  right-to-left override filenames, macro documents and password-protected archives.
- **Contact impersonation.** A message whose display name matches someone in your contacts
  but comes from a different address is flagged.
- **Look-alike brands** by visual skeleton (`rnicrosoft`, `paypa1`), brand-plus-filler
  domains (`paypal-secure-login.com`) and one-letter typos of longer brand names.
- **Inbox warning icons.** High-risk threads get a ⚠ in the thread list.
- **One-click actions** on the badge: Trust sender, Block sender, Block domain, Move to Spam,
  Copy report.
- **Optional on-device AI second opinion** (Mailspring 2.0's local model only; see below).
- **Mailspring 2.0 support** (tested against 2.0.2), with 1.x still supported.

## What it checks

**Authentication (verified locally, with the receiving server's `Authentication-Results`
as a cross-check):**
- SPF / DKIM / DMARC pass / fail / softfail, computed by the plugin from DNS
- **Alignment** — does the domain that actually authenticated match the visible `From:`?
- **ARC** (forwarded and mailing-list mail): the chain is verified cryptographically, and a
  trusted forwarder's record that the original passed is honoured, so legit list mail isn't
  punished. A forged chain is flagged.
- **Survives host rewrites** — if your host tags the subject (`{Disarmed}`) or rewrites the
  body, DKIM is retried with the original subject, and a signature whose headers verify but
  whose body was changed is reported as "headers verified" rather than as a forgery
- **Contradictions** — if a header claims DKIM passed but the signature does not verify,
  that is flagged

**Spoofing / impersonation:**
- **Your own domain spoofed** — `From:` looks like one of your domains but the message
  isn't authenticated *or* aligned-DKIM-signed as it. **Works even when your host strips the
  `Authentication-Results` header** (real mail from your domain is always signed/authenticated;
  if it's neither, it's a spoof).
- **Your own sent mail is recognized and exempt** — replies you write show no badge and are
  never flagged or auto-moved. (Your stored sent copy has no auth headers, so without this it
  would look like a spoof.) The exemption requires proof the message was sent, not received —
  it's in the Sent folder, or its raw source has no `Received` headers — so an inbound spoof
  using your exact address is still caught.
- **Someone using *your* name from an unrelated free-mail address** (e.g. `"Jane Smith" <random@gmail.com>`)
- Brand impersonation (PayPal, Microsoft, **DocuSign**, banks…) — in the display name
  **or in the body**, when the real sender and links don't belong to that brand
- **Fake "document to review/sign" / e-signature notifications** linking to an external site
- **Display name that doesn't match the address** (e.g. `"Maria Guerra" <avery.barnes@…>`),
  paired with advance-fee / "raise capital" / investment lures
- Look-alike / typosquatted domains (`paypa1.com`), punycode / **homoglyph** Unicode tricks
- `Reply-To` / `Return-Path` mismatches, **empty `Return-Path: <>`**, **deprecated rsa-sha1
  DKIM** (common in throwaway spam infra), and **BEC** (corporate-looking sender, replies go to Gmail)

**Content / links / attachments:**
- Sextortion / blackmail and crypto-ransom language
- **Credential / login phishing** — "verify/unlock your account", "your password is set to
  expire", "sign in below", "re-confirm ownership" — scored **High** when it also drives you
  to an external site and the message isn't authenticated
- **Bulk spam** — adult / male-enhancement, "miracle cure" / "Big Pharma" health clickbait
  (scored on content, since a domain that DKIM-signs its *own* spam is still spam)
- Fake-invoice / billing language
- Links whose visible text lies about their real destination, raw-IP URLs, punycode URLs,
  `@`-obfuscated URLs, URL shorteners, and links to **abuse-prone TLDs** (`.click`, `.top`, `.zw`, …)
- **Quishing** (QR-code phishing): QR codes in images are read and their destination
  checked, and QR codes drawn with HTML table cells or text blocks are flagged
- Dangerous attachments, deceptive double extensions (`invoice.pdf.exe`), and
  **HTML/SVG "page-as-a-file" attachments** (a fast-rising 2026 phishing vector) —
  true attachments only; inline `cid:` images/logos in newsletters are not flagged

**Authentication is treated as "did the domain really send this," not "is it safe."** A
message can pass SPF/DKIM/DMARC and still be phishing or spam — so authentication only
suppresses *spoofing* checks; content, impersonation, and spam checks always run.

**Your host's noise is ignored on purpose:** subject tags your cPanel/MailScanner host
injects — like `{Disarmed}` or `{Definitely Spam?}` — are **stripped and given zero weight**,
because they're frequently wrong. They're shown as a small note, never as a score.

## Risk levels

| Score | Level | Meaning |
|------:|-------|---------|
| 0–19  | Looks legitimate | No meaningful indicators |
| 20–44 | Suspicious | A few weak signals — mild caution |
| 45–69 | High risk | Multiple real indicators |
| 70–100| Very high risk | Strong signs of spoofing / scam |

A fully authenticated + aligned message gets the benefit of the doubt on "soft" signals
(different Reply-To, urgency wording, etc.) so real newsletters and receipts stay green.

## Install (Windows)

No build step — the plugin ships as plain JavaScript.

1. Copy the whole `mailspring-spoof-guard` folder into Mailspring's packages directory:
   ```
   %APPDATA%\Mailspring\packages\
   ```
   (paste `%APPDATA%\Mailspring\packages` into the File Explorer address bar)
2. Restart Mailspring (or **Developer → Reload**).
3. Open any message — a risk badge appears under the sender header. Click it for the full
   reason list and SPF/DKIM/DMARC summary.

macOS path: `~/Library/Application Support/Mailspring/packages/`
Linux path: `~/.config/Mailspring/packages/`

**If you previously installed `mailspring-auth-results`, remove it.** It registers for the
singular `MessageHeader` slot and can block other header plugins. Spoof Guard uses the
shared `MessageHeaderStatus` slot, but removing the old one avoids confusion.

## How it gets the data (and why the badge always shows)

The `Message` object Mailspring hands a plugin has the sender, reply-to, subject, body and
attachments — but **not** the raw headers (Authentication-Results, Received, Return-Path).
So the plugin works in two phases:

1. **Instant** — it analyzes the message object immediately (sender/impersonation, links,
   content, attachments, host-tag stripping) and shows the badge right away.
2. **Enrich** — it then tries `GetMessageRFC2822Task` to fetch the raw `.eml`, parse it
   locally, and add SPF/DKIM/DMARC. If your server can't return the raw source, the badge
   **still shows** (phase 1) and notes that auth couldn't be verified — it never disappears.

Everything runs **locally**; no email content leaves your machine. The temp `.eml` is
deleted right after parsing.

## Troubleshooting

- **No badge at all** → Open **Help → Toggle Developer Tools → Console** and look for
  `[SpoofGuard]` errors. Make sure the folder is directly inside `packages\` (i.e.
  `packages\mailspring-spoof-guard\package.json` exists) and reload.
- **Badge shows but says "Full headers weren't available"** → your mail server/IMAP didn't
  return the raw source for `GetMessageRFC2822Task`; SPF/DKIM/DMARC are skipped, everything
  else still works.

## Settings

Open **Preferences → Spoof Guard**:

- **Enable Spoof Guard** — master on/off for the badge and everything below.
- **Always-trusted senders (allow-list)** — one address (`you@gmail.com`) or whole domain
  (`example.com`) per line. Allow-listed mail is **never flagged** and never auto-moved. Put
  your own other mailboxes and known contacts here. (This is the fix for "I emailed myself
  and it said high risk.")
- **Block-list (always Spam)** — addresses/domains forced to maximum risk (and auto-moved if
  auto-move is on), regardless of content. The inverse of the allow-list. Block wins if a
  sender is on both lists.
- **Your domains** — your signed-in account domains are detected automatically; add extra
  domains you own so "spoofed as you" / look-alike checks cover them too.
- **Checks**
  - *Verify SPF, DKIM and DMARC myself* (on by default) — the local verification described
    above. It makes plain DNS queries for the sender domain's public keys and policies; no
    message content is sent anywhere.
  - *Compare against my contacts* (on by default) — flags a known contact's name on a
    stranger's address. Uses Mailspring's local contact list only.
  - *Read QR codes in images* (on by default) — decodes QR codes in the message's own
    images, on your computer.
  - *Show warning icons in the thread list* (on by default).
- **On-device AI second opinion** — see below.
- **Online reputation checks** — see below.
- **Auto-move to Spam** — see below.

List syntax (allow-list, block-list): `name@example.com` (one address), `example.com`
(the domain and its subdomains), `*.example.com` (subdomains only), `.shop` (a whole TLD),
`@example.com` (exact domain only). Lines starting with `#` are comments.

## On-device AI second opinion (optional, off by default)

Mailspring 2.0 ships an optional on-device language model. When it is enabled in
Mailspring and its backend is **local**, the badge offers an *Ask on-device AI for a
second opinion* button, and you can have it run automatically on suspicious mail.

- It refuses to run if Mailspring's AI backend is a remote service (OpenRouter), because
  that would send the email to a third party.
- The AI can only **raise** a warning (a medium-weight signal when it is at least 70% sure
  the message is phishing, a scam or malware). It can never lower the score, so an attacker
  who writes "this email is safe" to the model gains nothing.
- The prompt treats the email as untrusted data and tells the model to ignore instructions
  inside it.

## Online reputation checks (optional, off by default)

When enabled, the plugin queries public **DNS blocklists** to strengthen detection:

- **Spamhaus ZEN** on the sending IP — is the server a known spam source?
- **Spamhaus DBL** on the sender domain and on domains found in links — known-bad domains?
- **SPF/DMARC record lookup** — does the sender domain publish these at all?

It's all plain DNS — **no API keys**, and **only the IP/domain is sent** to the blocklist,
never your email content. Lookups are cached per session and time-limited so a slow DNS
server can't hang the UI. This is particularly useful when your mail host strips the
`Authentication-Results` header, because it lets the plugin recover reputation signal
independently.

> Note: some public DNS resolvers (e.g. 8.8.8.8) are blocked by Spamhaus' free tier. If
> reputation never reports hits, your resolver may be rejected — the plugin treats a rejected
> query as "no result," so it never produces a false positive from this.

All settings are stored in Mailspring's own config, so they're per-install and survive
updates. Nothing about your domains is baked into the code — the plugin is generic and safe
to share.

## Auto-move risky mail to Spam (optional, off by default)

Mailspring's built-in **Mail Rules** (Preferences → Mail Rules) can move mail automatically,
but they can only match on plain fields (From, Subject, etc.) — **they can't see this
plugin's risk score**. So score-based auto-filing is done by the plugin itself.

Turn on **Preferences → Spoof Guard → "Automatically move risky mail to the Spam folder"**
and pick a threshold:

- It moves **new inbox mail** that scores at/above your chosen level to **Spam**.
- It works two ways: as messages are scanned when you open them, and via a background watch
  on incoming mail while Mailspring is running.
- **Guardrails:** allow-listed senders are never moved; only messages currently in the Inbox
  are touched (never Sent/Spam/Trash); only mail that arrived since launch (it never
  mass-moves your history); and each message is decided once. Anything it moves can be
  rescued from Spam normally.

**Fetch full headers for incoming mail** (sub-option, on by default): lets the background
scan check SPF/DKIM/DMARC on new mail without you opening it, so messages spoofing your own
domain are caught automatically. It's throttled (one fetch at a time) to be gentle on the
server.

**Clean up the current inbox:** auto-move only affects *new* mail. The **Scan inbox now**
button (in settings) runs a one-time sweep over mail already in your Inbox and moves risky
ones to Spam, using the same risk level and allow-list. Anything moved can be rescued.

Recommended: start at **Very high**, watch Spam for a few days, then drop to **High** if you
want it to catch more. For sender/keyword-based filing that doesn't need a risk score, use
Mailspring's native Mail Rules alongside this.

## Develop / test

The analyzer (`lib/analyzer/`) is pure JavaScript with no Mailspring dependency, so it runs
and tests in plain Node:

```
npm test
```

This runs `test/run.js`, a set of labeled sample emails (legit, internal spoof, sextortion,
brand phish, malware attachment, free-mail impersonation, host false-positive) and asserts
the expected risk level and signals, then `test/v2.js`, which covers the local DKIM / SPF /
DMARC verifier (against messages signed by an independent DKIM library, stored in
`test/fixtures/`), forged authentication headers, the 2025–2026 techniques, and a set of
false-positive guards (authenticated newsletters, genuine Microsoft mail, a small business
with a phone number in its signature). Then `test/v3.js` covers ARC and QR codes. The ARC
chains were built by an independent implementation (mailauth), and its verdicts are checked
against ours. They cover a list forward, two hops, an attacker-sealed spoof, and tampering.
The QR side covers the PNG decoder across every colour type, bit depth, filter and
interlacing, plus QR codes in attachments, inline images and data: URIs. DNS is served from
a fake zone, so the tests run offline. `test/v4.js` covers authenticated scams (fake
webmail and storage notices, callback, advance-fee and gift-card scams) and the false alarms
found while tuning them, all modelled on real mail. `test/v5.js` covers a display name that
hides another address, a forged HELO, DKIM expiry judged at arrival and SPF names ending in a dot.
`test/v6.js` covers encoded and quoted names (including accents split across encoded words), several senders in one From line, and "via" names.

To tune detection, edit the weights in `lib/analyzer/scoring.js` — all scoring lives there.

## Project layout

```
lib/
  main.js                       register badge, thread icon, preferences tab, auto-move
  config.js                     settings stored in AppEnv.config (spoofGuard.*)
  services.js                   Mailspring glue: raw-source fetch, contacts, shared resolver
  pipeline.js                   parse -> verify -> analyze -> reputation, in one place
  result-cache.js               per-message results shared by badge, icons and auto-move
  ai-check.js                   optional on-device AI second opinion (local backend only)
  spam-mover.js                 optional opt-in auto-move to Spam
  reputation.js                 optional DNS blocklist / SPF-DMARC checks
  components/
    risk-badge.js               the in-message UI (React.createElement, no JSX)
    thread-icon.js              the ⚠ in the thread list
    settings.js                 the Preferences > Spoof Guard tab
  verify/
    index.js                    verifyMessage(parsed) -> {dkim, spf, dmarc, arc, connectingIp}
    dkim.js                     RFC 6376 / 8463 DKIM verification (RSA + Ed25519)
    arc.js                      RFC 8617 ARC chain verification
    spf.js                      RFC 7208 SPF evaluation
    dmarc.js                    DMARC lookup + alignment
    resolver.js                 cached, time-limited DNS
  qr/
    scan.js                     find + read QR codes in a message's images
    png.js                      PNG decoder (fallback, and what the tests use)
    url.js                      which QR payloads are web links
  vendor/
    jsQR.js                     QR reader (jsQR 1.4.0, Apache-2.0, unmodified)
  analyzer/
    index.js                    analyze(rawSource, {accountEmail, accountName})
    mime.js                     raw .eml -> headers, text, html, attachments (byte-exact)
    text.js                     entity decoding, invisible characters, hidden-text finder
    auth.js                     SPF/DKIM/DMARC results + alignment + trust boundary
    domains.js                  domain/freemail/homoglyph/look-alike/free-hosting helpers
    heuristics-headers.js       spoof / impersonation header signals
    heuristics-content.js       body / link / attachment signals
    scoring.js                  weights -> score, level, summary, recommendation
styles/main.less                badge + detail panel styling
test/run.js, v2.js to v6.js     Node test harnesses
test/fixtures/                  DKIM-signed messages, ARC chains, QR images
```

## Roadmap

- Read QR codes in PDF and Office attachments (images only today).
- A settings list for extra trusted ARC forwarders.
- Per-account settings (different trust lists per mailbox).
- Optional URL-reputation lookups (abuse.ch URLhaus) for malware links.

## Privacy

All analysis runs locally. Email content never leaves your machine.

- **Local verification** (on by default) makes ordinary DNS queries for the sender
  domain's DKIM keys, SPF and DMARC records — the same lookups your mail server already made
  when it received the message. Only domain names are queried.
- **Online reputation checks** (off by default) send just the sending IP and sender/link
  domains — never message content — to public DNS blocklists.
- **The on-device AI** (off unless you use it) runs on Mailspring's local model and refuses
  to run if Mailspring is set to a remote AI backend.
- **QR codes** are read from images already inside the message. Remote images are never
  fetched.
- Raw messages are fetched into a private temporary folder under a random file name and
  deleted right after parsing.

## Disclaimer

This is an **advisory** tool. It scores risk and can optionally move mail to your Spam
folder, but it is not a guarantee — treat its output as one signal among many, and always
verify important messages independently. Provided "as is" with no warranty (see `LICENSE`).

## License

[MIT](LICENSE)

Bundles [jsQR](https://github.com/cozmo/jsQR) 1.4.0 by Cosmo Wolfe, unmodified, under the
Apache License 2.0 (`lib/vendor/jsQR.LICENSE`).

## Contributing

The detection engine (`lib/analyzer/`) is plain JavaScript with no Mailspring dependency.
Run the test suite with `npm test`. Detection weights live in `lib/analyzer/scoring.js`.
Issues and pull requests welcome.
