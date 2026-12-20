// test/v4.js
// Authenticated scams: mail that PASSES SPF, DKIM and DMARC because the
// attacker owns (or has hacked) the sending domain. Authentication proves who
// sent a message, not that it is safe, so these rules judge what the message
// asks for. Every case below is modelled on real mail that scored 0-38 in
// v0.3.0. The false-positive cases are real legitimate mail that the first
// draft of these rules (or older rules) got wrong.

'use strict';

var analyzer = require('../lib/analyzer');

var pass = 0, fail = 0;
function check(name, ok, info) {
  if (ok) pass++; else fail++;
  console.log('[' + (ok ? 'PASS' : 'FAIL') + '] ' + name + (info ? '  ' + info : ''));
}
function ids(r) { return r.signals.map(function (s) { return s.id; }); }
function has(r, id) { return ids(r).indexOf(id) !== -1; }
function summary(r) { return '(score ' + r.score + ', ' + r.level + ') ' + ids(r).join(', '); }

var ME = 'me@mydomain.example';
var OPTS = { accountEmail: ME, accountName: 'Pat Example', trustedDomains: ['mydomain.example'] };

// A message that arrived at the user's host (mailhost.example) with passing,
// aligned authentication for its own From domain.
function mail(o) {
  var dom = o.from.split('@')[1].replace(/>.*/, '');
  var h = ['Received: from out.sender.example by mx1.mailhost.example with esmtps; Sun, 20 Dec 2026 14:08:41 +0000'];
  if (!o.noAuth) {
    h.push('Authentication-Results: mx1.mailhost.example; spf=pass smtp.mailfrom=' + dom +
      '; dkim=pass header.d=' + dom + '; dmarc=pass header.from=' + dom);
  }
  h.push('From: ' + (o.name ? '"' + o.name + '" ' : '') + '<' + o.from + '>',
    'To: ' + (o.to || '<' + ME + '>'));
  if (o.replyTo) h.push('Reply-To: <' + o.replyTo + '>');
  h.push('Subject: ' + o.subject, 'Date: Sun, 20 Dec 2026 14:56:40 +0100', 'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8');
  return analyzer.analyze(h.join('\r\n') + '\r\n\r\n' + o.html, OPTS);
}

// --- the message that started this: fake webmail "deactivation" -------------------
var webmail = mail({
  name: 'Webmail Support', from: 'iinfo@consulting-services.example',
  subject: 'Official Notice: Email Service Deactivation',
  html: '<p>Dear <strong>' + ME + '</strong>,</p><p>We are closing down all outdated versions of the webmail and you ' +
    'are on an old version as of Sunday, December 20, 2026.</p><p>Click the button below and sign in to get the ' +
    'latest version of the mailbox to avoid being <strong>De-Activated</strong> on the current version.</p>' +
    '<p><a href="https://xam1xod7cf.cloudimg.io/server-upgrade-index.html?vh=9081bc&amp;func=proxy">UPGRADE NOW</a></p>' +
    '<p>Sincerely,<br>Kita-Bueren Webmail Support</p>',
});
check('Authenticated webmail-deactivation phish is very high risk', webmail.level === 'very-high' &&
  has(webmail, 'mailbox_phish') && has(webmail, 'admin_impersonation') && has(webmail, 'greeting_uses_address'),
  summary(webmail));

var storage = mail({
  name: 'Cloud Drive', from: 'support@onepiece.example', subject: 'Final Notice: Capacity Limit Exceeded',
  html: '<p>Your Cloud Storage is full. Usage: 5 GB / 5 GB 100% Full.</p><p>You can\'t upload new files or receive ' +
    'emails because your storage is full.</p><p><a href="https://jmclds.s3.us-east-1.amazonaws.com/index.html">Upgrade Storage</a></p>',
});
check('"Storage full, upgrade here" lure linking to a bucket is high risk', storage.levelRank >= 2 &&
  has(storage, 'mailbox_phish'), summary(storage));

// --- callback scams from free-mail accounts --------------------------------------
var amazon = mail({
  name: 'Lorena O\'Conner', from: 'justyn28369922@outlook.com', subject: 'Your Purchase Receipt From Amazon.com ($578.99)',
  html: '<p>Dear Amazon Customer, thank you for your order.</p><p>Apple AirPods Pro 2 $249.00<br>Apple iPad 11-inch $329.99' +
    '<br>Subtotal $578.99</p><p>If you did not make this purchase, call our billing team at +1 (808) 555-0143 to cancel.</p>',
});
check('Fake Amazon receipt with a phone number, from Outlook.com, is high risk', amazon.levelRank >= 2 &&
  has(amazon, 'callback_scam'), summary(amazon));

var mcafee = mail({
  name: 'Customer', from: 'renewals2580@gmail.com', subject: 'Renewal process completed',
  html: '<p>McAfee</p><p>This message confirms that your McAfee Premium Protection membership for 3 Years has been ' +
    'successfully renewed. The renewal payment of USD 651.99 has been processed.</p><p>If you need assistance regarding ' +
    'this renewal, please contact (+1 983) 220-2577 within the next 12 hours.</p>',
});
check('"Contact (+1 983) 220-2577" counts as a call-to-action', has(mcafee, 'callback_scam') && mcafee.levelRank >= 2,
  summary(mcafee));

// --- advance-fee, loan and gift-card scams ---------------------------------------
var fund = mail({
  name: 'Mr Smith Anderson', from: 'lukesh.bhatia@hmil.example', replyTo: 'private0041@daum.net',
  to: 'Undisclosed recipients:;', subject: 'ATTENTION FUND BENEFICIARY (444)',
  html: '<p>Did you instruct one Ms. Donna K. Berliner to claim your US$20,700,000.00? She visited this office with a ' +
    'power of attorney given in her favour by your good self, to process and claim your pending fund.</p>',
});
check('"Fund beneficiary" 419 scam is high risk', has(fund, 'advance_fee_scam') && fund.levelRank >= 2, summary(fund));

var loan = mail({
  name: 'Paul Southcott Financial', from: '5729@coreit.example', replyTo: 'contact@whiterose.example',
  subject: 'LOAN OFFER',
  html: '<p>Attention: Sir/Madam, I am Paul Southcott from the United Kingdom. We grant loans to individuals and ' +
    'companies with an interest rate of 2% annually. Kindly get back to us for more details.</p>',
});
check('Loan-offer scam is high risk', has(loan, 'advance_fee_scam') && loan.levelRank >= 2, summary(loan));

var gift = mail({
  name: 'McDonald Surveys', from: 'msf7@samsom.example',
  subject: 'You\u2019ve been given $1,000 to use at McDonalds (yes, $1,000)',
  html: '<p>McDonalds Customer Questionnaire Invitation. If you complete the questionnaire, you receive a $1,000 ' +
    'McDonalds gift card as a thank-you item.</p><p><a href="https://survey-rewards.example/start">Start</a></p>',
});
check('Gift-card survey scam from a non-McDonald\'s domain is high risk', has(gift, 'reward_scam') && gift.levelRank >= 2,
  summary(gift));

var seo = mail({
  from: 'olliehudson118@gmail.com', subject: 'Google',
  html: '<p>Hi, your site is well put together, but it has an issue that may be preventing it from showing up on the ' +
    'first page. Can I send the quote by email?</p>',
});
check('"Can I send a quote?" SEO pitch from Gmail is flagged as spam', has(seo, 'cold_pitch_spam') && seo.levelRank >= 1,
  summary(seo));

var twoFree = mail({
  name: 'The Holiday Selection', from: 'gyannarobb11071993@outlook.com', replyTo: 'brennahdasia08121998@outlook.com',
  to: '<support@group-relay.example>', subject: 'Your Christmas Gift List Just Got a Whole Lot Better',
  html: '<p>Discover practical picks worth adding to your list.</p>',
});
check('Replies diverted to a second free-mail account are flagged', has(twoFree, 'reply_to_other_freemail'),
  summary(twoFree));

// --- false positives -------------------------------------------------------------------
var hostNotice = mail({
  name: 'Webmail Support', from: 'help@mailhost.example', subject: 'Scheduled maintenance: webmail upgrade',
  html: '<p>Your mailbox will be upgraded to the new webmail version on Sunday. Sign in at ' +
    '<a href="https://status-page.example/mailhost">our status page</a> to see details.</p>',
});
check('A notice from the company that actually hosts the mailbox is not flagged',
  !has(hostNotice, 'mailbox_phish') && !has(hostNotice, 'admin_impersonation'), summary(hostNotice));

var ownDomain = mail({
  name: 'Mail Admin', from: 'postmaster@mydomain.example', subject: 'Your mailbox is almost full',
  html: '<p>Your mailbox is 95% full and will stop receiving mail. Sign in to clean up: ' +
    '<a href="https://webmail.othervendor.example/">webmail</a></p>',
});
check('A storage notice from the user\'s own domain is not flagged', !has(ownDomain, 'mailbox_phish') &&
  !has(ownDomain, 'admin_impersonation'), summary(ownDomain));

var google = mail({
  name: 'Google', from: 'no-reply@accounts.google.com', subject: 'Your Google storage is full',
  html: '<p>Your Google Account storage is full. You can\'t send or receive emails in Gmail. ' +
    '<a href="https://one.google.com/storage">Upgrade storage</a></p>',
});
check('A real storage notice that links to the sender\'s own site is not flagged', !has(google, 'mailbox_phish') &&
  google.level === 'low', summary(google));

var coinbase = mail({
  name: 'Coinbase', from: 'no-reply@mail.coinbase.com', subject: 'Price Alert: Bitcoin (BTC) is Up 6.15%',
  html: '<p>Bitcoin is up 6.15% in the last 24 hours. Check your wallet to see your balance.</p>',
});
check('An exchange\'s bitcoin price alert is not extortion', !has(coinbase, 'extortion_crypto') && coinbase.level === 'low',
  summary(coinbase));

var extortion = mail({
  from: 'anon@hostile.example', subject: 'I know your password',
  html: '<p>I recorded you through your webcam. Send $1500 in bitcoin to my BTC address ' +
    '1BoatSLRHtKNngkdXEeobR76b53LETtpyT within 48 hours or I will send the video to your contacts.</p>',
});
check('Real crypto extortion is still flagged', has(extortion, 'extortion_crypto') && extortion.level === 'very-high',
  summary(extortion));

var design = mail({
  name: 'Aniimo Team', from: 'yimo@mail.aniimo.example', noAuth: true, subject: 'Co-Dev Contest: Design a costume',
  html: '<p>Join the co-dev contest and design a new costume! <a href="https://contest.partner.example/">Enter</a></p>',
});
check('"Design" no longer matches the e-signature phrase (unauthenticated, where it used to fire)', !has(design, 'document_phish'), summary(design));

var flickr = mail({
  name: 'Flickr Mail', from: 'flickrteam@arrow.flickr.com', subject: '[Flickr] New photo from leopc.lin',
  html: '<p>New photo from <a href="https://links.flickr.com/u/abc">leopc.lin</a></p>',
});
check('A username with a dot ("leopc.lin") is not treated as a link domain', !has(flickr, 'link_text_mismatch'),
  summary(flickr));

var ticket = mail({
  name: 'DeviantArt', from: 'notifications@support-desk.example', replyTo: 'accountrecovery@deviantart.com',
  subject: '"Account Deactivated" has a reply',
  html: '<p>Please choose the recovery form that best matches your situation. Once you submit the form, our team ' +
    'will review your case. There is no need to reply to this email.</p>',
});
check('"No need to reply to this email" in a support ticket is not an advance-fee phrase',
  !has(ticket, 'advance_fee_scam'), summary(ticket));

console.log('\n' + pass + ' passed, ' + fail + ' failed.');
if (fail) process.exit(1);
