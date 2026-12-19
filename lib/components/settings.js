// settings.js
// The "Spoof Guard" tab in Mailspring Preferences. Plain React.createElement so
// no build step is needed. Reads/writes AppEnv.config via lib/config.js.

'use strict';

var mailspring = require('mailspring-exports');
var React = mailspring.React;
var config = require('../config');
var spamMover = require('../spam-mover');
var ai = require('../ai-check');

var h = React.createElement;

class SpoofGuardSettings extends React.Component {
  constructor(props) {
    super(props);
    this.state = this._read();
    this.state.confirmScan = false;
    this.state.scanning = false;
    this.state.scanStatus = null;
    this.state.aiStatus = null;
  }

  componentDidMount() {
    var self = this;
    this._mounted = true;
    ai.availability().then(function (a) { if (self._mounted) self.setState({ aiStatus: a }); });
  }

  componentWillUnmount() {
    this._mounted = false;
  }

  _read() {
    return {
      enabled: config.getRaw('enabled', true) !== false,
      trustedSendersText: config.getRaw('trustedSendersText', ''),
      // These two were missing before v0.2, so the block list always looked
      // empty and the online-checks box always looked unticked.
      blockSendersText: config.getRaw('blockSendersText', ''),
      onlineChecks: config.getRaw('onlineChecks', false) === true,
      myDomainsText: config.getRaw('myDomainsText', ''),
      verifyAuth: config.getRaw('verifyAuth', true) !== false,
      checkContacts: config.getRaw('checkContacts', true) !== false,
      scanQr: config.getRaw('scanQr', true) !== false,
      threadIcons: config.getRaw('threadIcons', true) !== false,
      aiAuto: config.getRaw('aiAuto', false) === true,
      autoSpam: config.getRaw('autoSpam', false) === true,
      autoSpamLevel: config.getRaw('autoSpamLevel', 'very-high'),
      deepScan: config.getRaw('deepScan', true) !== false,
    };
  }

  _runScan() {
    var self = this;
    this.setState({ confirmScan: false, scanning: true, scanStatus: 'Scanning your inbox…' });
    Promise.resolve()
      .then(function () { return spamMover.scanInboxNow(); })
      .then(function (r) {
        self.setState({
          scanning: false,
          scanStatus: 'Done — scanned ' + r.scanned + ' message' + (r.scanned === 1 ? '' : 's') +
            ', moved ' + r.moved + ' to Spam.',
        });
      })
      .catch(function (e) {
        self.setState({ scanning: false, scanStatus: 'Scan failed: ' + (e && e.message ? e.message : e) });
      });
  }

  _update(key, value) {
    config.set(key, value);
    var s = {};
    s[key] = value;
    this.setState(s);
  }

  _section(title, children) {
    // Spread arrays as positional children so React doesn't need keys.
    var kids = Array.isArray(children) ? children : [children];
    return h.apply(null, ['section', { className: 'sg-pref-section', key: title }, h('h2', null, title)].concat(kids));
  }

  _check(key, label, help) {
    var self = this;
    return h('div', { className: 'sg-pref-row' },
      h('label', { className: 'sg-pref-check' },
        h('input', {
          type: 'checkbox',
          checked: !!this.state[key],
          onChange: function (e) { self._update(key, e.target.checked); },
        }),
        ' ', label
      ),
      help ? h('div', { className: 'sg-pref-help' }, help) : null
    );
  }

  _textarea(key, label, help, placeholder) {
    var self = this;
    return h('div', { className: 'sg-pref-row' },
      h('label', { className: 'sg-pref-label' }, label),
      h('textarea', {
        className: 'sg-pref-textarea',
        rows: 4,
        value: this.state[key] || '',
        spellCheck: false,
        placeholder: placeholder || '',
        onChange: function (e) { self._update(key, e.target.value); },
      }),
      help ? h('div', { className: 'sg-pref-help' }, help) : null
    );
  }

  render() {
    var self = this;
    return h('div', { className: 'container-spoofguard sg-prefs' },

      this._section('Spoof Guard', [
        this._check('enabled', 'Enable Spoof Guard',
          'Shows a risk badge on each message and powers everything below.'),
      ]),

      this._section('Checks', [
        this._check('verifyAuth', 'Verify SPF, DKIM and DMARC myself',
          'Checks each message’s DKIM signature cryptographically and evaluates SPF and DMARC using DNS, ' +
          'instead of trusting whatever headers the message carries. This is what catches a forged ' +
          '"signed by your domain" header, and it works even when your mail host strips its own results. ' +
          'Only DNS lookups (signing keys and policy records) leave your computer; never message content. ' +
          'Forwarded and mailing-list mail is checked through its ARC chain, and believed only when the ' +
          'forwarder is a major provider, one of your domains, or a domain on your allow-list.'),
        this._check('scanQr', 'Read QR codes in images',
          'Finds QR codes in attached and embedded images and checks where they lead, like any other link. ' +
          'Runs on your computer; remote images are never downloaded.'),
        this._check('checkContacts', 'Warn when someone uses a contact’s name from a different address',
          'Compares the sender’s name with people in your Mailspring contacts you’ve emailed before. ' +
          'Runs entirely on your computer.'),
        this._check('threadIcons', 'Show a warning icon in the message list',
          'Marks conversations already judged high risk (ones you opened, and new mail as it arrives).'),
      ]),

      this._section('On-device AI second opinion', [
        h('div', { className: 'sg-pref-help', style: { marginTop: 0 } },
          'Uses Mailspring’s built-in AI model running on your computer to read a message and say whether it ' +
          'looks like phishing or a scam. The AI can only raise a message’s risk, never lower it, so text in ' +
          'an email that tries to talk the AI into "this is safe" has no effect. If Mailspring’s AI is set to ' +
          'a cloud provider, Spoof Guard won’t use it.'),
        h('div', { className: 'sg-pref-help', style: { fontWeight: 600 } },
          this.state.aiStatus == null ? 'Checking Mailspring AI…'
            : this.state.aiStatus.usable ? 'On-device AI is available. Use the button in any message’s details.'
              : 'Not available: ' + this.state.aiStatus.reason + '.'),
        this._check('aiAuto', 'Ask automatically for suspicious and riskier messages',
          'Off by default. When off, you can still ask from the message details.'),
      ]),

      this._section('Always-trusted senders (allow-list)',
        this._textarea('trustedSendersText', 'Never flag mail from these',
          'One per line: a full address (you@gmail.com), a domain and its subdomains (example.com), ' +
          'only subdomains (*.example.com). Lines starting with # are notes. Useful for your other ' +
          'mailboxes and people you know; they always score clean. Tip: the "Trust sender" button in a ' +
          'message’s details adds to this list.',
          'you@gmail.com\nexample.com')
      ),

      this._section('Block-list (always Spam)',
        this._textarea('blockSendersText', 'Always treat mail from these as spam',
          'One per line: an address, a domain, *.subdomain, or a whole ending such as .shop or .xyz to ' +
          'block every sender under it. These are forced to maximum risk (and auto-moved if auto-move is on), ' +
          'no matter what else the message looks like.',
          'spammer@example.com\nbad-domain.tk\n.shop')
      ),

      this._section('Your domains',
        this._textarea('myDomainsText', 'Domains you own',
          'One per line. Your signed-in account domains are detected automatically; add any ' +
          'extras here so look-alike and "spoofed as you" detection covers them too.',
          'mydomain.com\nmy-other-domain.com')
      ),

      this._section('Online reputation checks', [
        this._check('onlineChecks', 'Check sender IP and domains against DNS blocklists',
          'Off by default. When on, the plugin asks public DNS blocklists (Spamhaus) whether ' +
          'the sending IP or domains are known-bad, and whether the sender domain publishes ' +
          'SPF/DMARC. Only the IP/domain is sent to the blocklist — never your email content. ' +
          'Especially useful here, since your mail host strips the SPF/DKIM/DMARC results.'),
      ]),

      this._section('Auto-move to Spam', [
        this._check('autoSpam', 'Automatically move risky mail to the Spam folder',
          'Off by default. When on, new inbox mail at or above the level below is moved to ' +
          'Spam automatically. Allow-listed senders are never moved. Only affects mail that ' +
          'arrives while Mailspring is running and is currently in your Inbox.'),
        h('div', { className: 'sg-pref-row' },
          h('label', { className: 'sg-pref-label' }, 'Move when risk is at least'),
          h('select', {
            className: 'sg-pref-select',
            value: this.state.autoSpamLevel,
            disabled: !this.state.autoSpam,
            onChange: function (e) { self._update('autoSpamLevel', e.target.value); },
          },
            h('option', { value: 'very-high' }, 'Very high risk (safest — fewest false moves)'),
            h('option', { value: 'high' }, 'High risk (catches more spam, slightly riskier)')
          ),
          h('div', { className: 'sg-pref-help' },
            'Tip: start with “Very high”, watch your Spam folder for a few days, then lower it ' +
            'to “High” if you’re comfortable. You can always rescue anything from Spam.')
        ),
        h('div', { className: 'sg-pref-row', style: { opacity: this.state.autoSpam ? 1 : 0.5 } },
          h('label', { className: 'sg-pref-check' },
            h('input', {
              type: 'checkbox',
              checked: !!this.state.deepScan,
              disabled: !this.state.autoSpam,
              onChange: function (e) { self._update('deepScan', e.target.checked); },
            }),
            ' Fetch full headers for incoming mail (better spoof detection)'
          ),
          h('div', { className: 'sg-pref-help' },
            'Lets the background scan check SPF/DKIM/DMARC on new mail without you opening it, ' +
            'so messages spoofing your own domain can be caught automatically. Slightly more ' +
            'network use; throttled to be gentle on your server.')
        ),
      ]),

      this._section('Clean up the current inbox', [
        h('div', { className: 'sg-pref-help', style: { marginTop: 0 } },
          'Auto-move only affects new mail. Run this once to scan messages already sitting in ' +
          'your Inbox and move risky ones to Spam (uses the same risk level and allow-list above). ' +
          'Anything moved can be rescued from Spam.'),
        this.state.confirmScan
          ? h('div', { className: 'sg-pref-row' },
              h('span', { style: { marginRight: 8 } }, 'Scan the inbox and move risky mail to Spam?'),
              h('button', {
                className: 'btn btn-emphasis', style: { marginRight: 6 },
                onClick: function () { self._runScan(); },
              }, 'Yes, scan now'),
              h('button', { className: 'btn', onClick: function () { self.setState({ confirmScan: false }); } }, 'Cancel')
            )
          : h('div', { className: 'sg-pref-row' },
              h('button', {
                className: 'btn',
                disabled: this.state.scanning || !this.state.enabled,
                onClick: function () { self.setState({ confirmScan: true, scanStatus: null }); },
              }, this.state.scanning ? 'Scanning…' : 'Scan inbox now')
            ),
        this.state.scanStatus
          ? h('div', { className: 'sg-pref-help', style: { marginTop: 4 } }, this.state.scanStatus)
          : null,
      ])
    );
  }
}

SpoofGuardSettings.displayName = 'SpoofGuardSettings';

module.exports = SpoofGuardSettings;
module.exports.default = SpoofGuardSettings;
