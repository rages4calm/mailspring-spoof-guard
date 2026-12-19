// risk-badge.js
// The in-message UI. Registered for the 'MessageHeaderStatus' role, so
// Mailspring renders one instance per message (in the header, by the sender)
// and passes { message, thread, detailedHeaders }.
// (No `account` prop is provided, so accounts are looked up via AccountStore.)
//
// Analysis runs in phases so the badge ALWAYS appears quickly:
//   1. instant  — the Message object we already have (sender, links, content)
//   2. contacts — the same, plus the address-book impersonation check
//   3. full     — raw .eml: SPF/DKIM/DMARC verified locally over DNS, the
//                 receiving server's Authentication-Results, optional blocklists
// A full result is cached, so re-opening a message shows it immediately.
//
// Written with React.createElement (no JSX) so the plugin runs with no build.

'use strict';

var mailspring = require('mailspring-exports');
var React = mailspring.React;
var Actions = mailspring.Actions;
var TaskFactory = mailspring.TaskFactory;

var analyzer = require('../analyzer');
var config = require('../config');
var cache = require('../result-cache');
var services = require('../services');
var spamMover = require('../spam-mover');
var ai = require('../ai-check');
var domains = require('../analyzer/domains');

var h = React.createElement;

var LEVEL_META = {
  'low':       { color: '#2e9e5b', bg: 'rgba(46,158,91,0.12)',  icon: '✓', text: 'Looks legitimate' },
  'suspicious':{ color: '#b9810a', bg: 'rgba(240,173,78,0.16)', icon: '!', text: 'Suspicious' },
  'high':      { color: '#e8590c', bg: 'rgba(232,89,12,0.16)',  icon: '!', text: 'High risk' },
  'very-high': { color: '#d92d20', bg: 'rgba(217,45,32,0.16)',  icon: '✕', text: 'Very high risk' },
};

// Brightened so they stay legible on the solid dark detail card.
var SEVERITY_COLOR = {
  critical: '#ff6b6b', high: '#ff9d5c', medium: '#f0c54e', low: '#aeb6c2', info: '#aeb6c2',
};

var AUTH_COLOR = { pass: '#3ddc97', 'pass-headers': '#9fdcbf', fail: '#ff6b6b', softfail: '#f0c54e', permerror: '#ff9d5c' };

class SpoofGuardBadge extends React.Component {
  constructor(props) {
    super(props);
    this.state = this._initialState();
    this._mounted = false;
    this._token = 0;
    this._toggle = this._toggle.bind(this);
  }

  _initialState() {
    return {
      result: null, expanded: false, fetchFailed: false, verifying: false,
      ai: null, aiBusy: false, aiAvailable: null, confirmTrust: false, notice: null,
    };
  }

  componentDidMount() {
    this._mounted = true;
    this._run();
  }

  componentWillUnmount() {
    this._mounted = false;
    this._token++;
  }

  componentDidUpdate(prevProps) {
    var a = prevProps.message ? prevProps.message.id : null;
    var b = this.props.message ? this.props.message.id : null;
    if (a !== b) {
      this._token++;
      this.setState(this._initialState(), () => this._run());
    }
  }

  // setState only if this run is still current (message unchanged, mounted).
  _safeSet(token, s) {
    if (this._mounted && token === this._token) this.setState(s);
  }

  _afterResult(result) {
    // Optional, opt-in auto-move (no-op unless enabled in settings).
    try { spamMover.maybeMove(this.props.message, this.props.thread, result); }
    catch (e) { console.error('[SpoofGuard] auto-move', e); }
  }

  _run() {
    var msg = this.props.message;
    if (!msg) return;
    var token = ++this._token;

    // Respect the master on/off switch; never analyze drafts.
    if (!config.get().enabled || msg.draft) {
      this.setState({ result: null });
      return;
    }
    var opts = services.optionsForMessage(msg);

    var cached = cache.get(msg.id);
    if (cached && cached.full) {
      this.setState({ result: cached.result, fetchFailed: false });
      this._afterResult(cached.result);
      this._maybeAutoAI(token, cached.result);
      return;
    }

    // Phase 1: instant, synchronous, never throws fatally.
    try {
      var quick = analyzer.analyzeMessage(msg, opts);
      this.setState({ result: quick, verifying: true });
      this._afterResult(quick);
    } catch (e) {
      console.error('[SpoofGuard] phase1', e);
    }

    // Phase 2: address book (fast, local DB).
    services.analyzeQuick(msg, opts).then((r) => {
      if (this.state.verifying) this._safeSet(token, { result: r });
    }).catch((e) => console.error('[SpoofGuard] contacts', e));

    // Phase 3: raw source + verification.
    services.analyzeFull(msg, opts).then((full) => {
      this._safeSet(token, { result: full, fetchFailed: false, verifying: false });
      if (token === this._token) {
        this._afterResult(full);
        this._maybeAutoAI(token, full);
      }
    }, (err) => {
      console.warn('[SpoofGuard] full analysis unavailable:', err && err.message);
      this._safeSet(token, { fetchFailed: true, verifying: false });
    });
  }

  // --- on-device AI -------------------------------------------------------------

  _checkAIAvailable() {
    if (this.state.aiAvailable !== null) return;
    ai.availability().then((a) => { if (this._mounted) this.setState({ aiAvailable: a }); });
  }

  _maybeAutoAI(token, result) {
    if (!config.get().aiAuto || !result || result.levelRank < 1) return;
    this._askAI(token, result);
  }

  _askAI(token, base) {
    var msg = this.props.message;
    token = token || this._token;
    base = base || this.state.result;
    if (!msg || !base || this.state.aiBusy) return;
    this.setState({ aiBusy: true });
    ai.secondOpinion(msg, base).then((opinion) => {
      if (!this._mounted || token !== this._token) return;
      var sig = ai.signalFor(opinion);
      var next = { ai: opinion, aiBusy: false };
      if (sig) {
        var merged = analyzer.rescore(this.state.result || base, [sig]);
        next.result = merged;
        cache.put(msg.id, msg.threadId, merged, true);
        this._afterResult(merged);
      }
      this.setState(next);
    });
  }

  // --- actions --------------------------------------------------------------------

  _senderEmail() {
    var d = this.state.result && this.state.result.details;
    return d ? domains.extractEmail(d.from) : null;
  }

  _trustSender() {
    var r = this.state.result;
    var email = this._senderEmail();
    if (!email) return;
    if (r && r.levelRank >= 2 && !this.state.confirmTrust) {
      this.setState({ confirmTrust: true });
      return;
    }
    config.removeFromList('blockSendersText', email);
    config.addToList('trustedSendersText', email);
    this.setState({ confirmTrust: false, notice: email + ' is now always trusted.' });
  }

  _block(entry) {
    if (!entry) return;
    config.removeFromList('trustedSendersText', entry);
    config.addToList('blockSendersText', entry);
    this.setState({ notice: entry + ' added to your block list.' });
  }

  _moveToSpam() {
    var thread = this.props.thread;
    if (!thread || !TaskFactory || !TaskFactory.tasksForMarkingAsSpam) return;
    try {
      var tasks = TaskFactory.tasksForMarkingAsSpam({ threads: [thread], source: 'Spoof Guard' });
      if (tasks && tasks.length) {
        Actions.queueTasks(tasks);
        this.setState({ notice: 'Moved to Spam.' });
      } else {
        this.setState({ notice: 'This account has no Spam folder.' });
      }
    } catch (e) {
      console.error('[SpoofGuard] move to spam', e);
    }
  }

  _copyReport() {
    var r = this.state.result;
    if (!r) return;
    var d = r.details || {};
    var a = d.auth || {};
    var lines = [
      'Spoof Guard report: ' + (LEVEL_META[r.level] || {}).text + ' (risk ' + r.score + '/100)',
      'From: ' + (d.from || ''),
      'Subject: ' + (d.subject || '').replace(/\s+/g, ' '),
      'SPF ' + a.spf + ', DKIM ' + a.dkim + (a.dkimDomain ? ' (' + a.dkimDomain + ')' : '') + ', DMARC ' + a.dmarc +
        (a.source === 'local' ? ' [verified locally]' : a.source === 'header' ? ' [from ' + (a.authservId || 'mail server') + ']' : ''),
      a.arc && a.arc.result !== 'none'
        ? 'ARC ' + a.arc.result + (a.arc.sealers.length ? ' (sealed by ' + a.arc.sealers.join(', ') + ')' : '') +
          (a.arcRescued ? ', vouched by ' + a.arc.vouchedBy : '')
        : null,
      d.senderIp ? 'Sending IP: ' + d.senderIp : null,
      (d.qrCodes || []).length ? 'QR codes: ' + d.qrCodes.map(function (q) { return q.text; }).join(' | ') : null,
      '',
      'Reasons:',
    ].concat(r.signals.map(function (s) { return '  - [' + s.severity + '] ' + s.label; }))
      .concat(['', r.recommendation]).filter(function (x) { return x !== null; });
    try {
      require('electron').clipboard.writeText(lines.join('\n'));
      this.setState({ notice: 'Report copied to the clipboard.' });
    } catch (e) {
      console.error('[SpoofGuard] copy', e);
    }
  }

  _toggle(e) {
    if (e && e.stopPropagation) e.stopPropagation(); // don't toggle Mailspring's header
    var expanded = !this.state.expanded;
    this.setState({ expanded: expanded, notice: null, confirmTrust: false });
    if (expanded) this._checkAIAvailable();
  }

  // --- rendering --------------------------------------------------------------------

  _authChip(label, value, title) {
    var ok = value === 'pass';
    var color = AUTH_COLOR[value] || '#aeb6c2';
    var shown = ok ? '✓' : value === 'pass-headers' ? '✓ (body changed)' : (value || 'none');
    return h('span', { className: 'sg-auth-chip', style: { color: color }, key: label, title: title || '' },
      h('b', null, label), ' ', shown);
  }

  _renderAuthLine(d) {
    var a = d.auth || {};
    if (d.authStatus === 'pending') {
      return h('div', { className: 'sg-note', key: 'authpending' },
        this.state.fetchFailed
          ? 'ℹ Full headers weren’t available from this server, so SPF/DKIM/DMARC couldn’t be verified. This score is based on the sender, links, and content only.'
          : 'Checking SPF/DKIM/DMARC…');
    }
    if (!a.present) {
      return h('div', { className: 'sg-note', key: 'authna' },
        'ℹ No authentication results, and local verification was off or unreachable. This score is based on the sender, links, and content only.');
    }
    var source = a.source === 'local'
      ? 'Verified by Spoof Guard (DNS)'
      : 'Reported by ' + (a.authservId || 'your mail server');
    var dkimTitle = a.dkimDomain ? 'signed by ' + a.dkimDomain : '';
    return h('div', { key: 'auth' },
      h('div', { className: 'sg-auth-row' },
        this._authChip('SPF', a.spf, a.spfDomain ? 'envelope domain ' + a.spfDomain : ''),
        this._authChip('DKIM', a.dkim, dkimTitle),
        this._authChip('DMARC', a.dmarc, a.dmarcPolicy ? 'policy: ' + a.dmarcPolicy : ''),
        a.trusted ? h('span', { className: 'sg-auth-chip', style: { color: '#3ddc97' } }, 'aligned ✓') : null,
        this._arcChip(a)
      ),
      h('div', { className: 'sg-auth-source' },
        source + (a.dkimDomain ? ' · signed by ' + a.dkimDomain : '') +
        (a.source === 'header' && a.local ? ' · cross-checked locally' : ''))
    );
  }

  // ARC chip: blue when a trusted forwarder vouched, plain when the chain merely
  // verified, orange when it is broken. Header-only claims show as before.
  _arcChip(a) {
    var arc = a.arc;
    if (!arc) {
      return a.arcPass ? h('span', { className: 'sg-auth-chip', style: { color: '#5ab0e8' }, title: 'reported by your mail server' }, 'ARC') : null;
    }
    if (arc.result === 'none') return null;
    var sealers = arc.sealers.join(' → ');
    if (a.arcRescued) {
      return h('span', { className: 'sg-auth-chip', style: { color: '#5ab0e8' },
        title: 'Forwarded via ' + sealers + '; ' + arc.vouchedBy + ' recorded that it passed ' + arc.vouchedMethod.toUpperCase() },
      'ARC ✓ via ' + arc.vouchedBy);
    }
    if (arc.result === 'pass') {
      return h('span', { className: 'sg-auth-chip', style: { color: '#c2c8d2' },
        title: 'Chain verifies (' + sealers + '), but no trusted forwarder vouched for the sender' }, 'ARC');
    }
    return h('span', { className: 'sg-auth-chip', style: { color: '#ff9d5c' }, title: arc.reason || '' }, 'ARC ' + arc.result);
  }

  _renderAI() {
    var av = this.state.aiAvailable;
    var op = this.state.ai;
    if (op && !op.error) {
      var bad = ['phishing', 'scam', 'malware'].indexOf(op.verdict) !== -1;
      return h('div', { className: 'sg-ai', key: 'ai' },
        h('span', { className: 'sg-ai-label' }, 'On-device AI'),
        h('span', { style: { color: bad ? '#ff9d5c' : '#c2c8d2' } },
          op.verdict + ' (' + op.confidence + '%) — ' + op.reason),
        !bad ? h('div', { className: 'sg-ai-fine' }, 'The AI can only raise the risk, never lower it.') : null);
    }
    if (op && op.error) {
      return h('div', { className: 'sg-ai', key: 'ai' }, h('span', { className: 'sg-ai-label' }, 'On-device AI'), op.error);
    }
    if (!av || !av.usable) return null;
    return h('div', { className: 'sg-ai', key: 'ai' },
      h('button', {
        className: 'sg-btn', disabled: this.state.aiBusy,
        onClick: (e) => { e.stopPropagation(); this._askAI(); },
      }, this.state.aiBusy ? 'Asking the on-device AI…' : 'Ask on-device AI for a second opinion'));
  }

  _renderActions(d) {
    var email = this._senderEmail();
    var dom = d.fromDomain ? domains.baseDomain(d.fromDomain) : null;
    var stop = function (fn) { return function (e) { e.stopPropagation(); fn(); }; };
    var r = this.state.result;
    var buttons = [];
    if (email && !d.allowListed) {
      buttons.push(h('button', { className: 'sg-btn', key: 'trust', onClick: stop(() => this._trustSender()) },
        this.state.confirmTrust ? 'Really trust this sender?' : 'Trust sender'));
    }
    if (email && !d.blocked) {
      buttons.push(h('button', { className: 'sg-btn', key: 'block', onClick: stop(() => this._block(email)) }, 'Block sender'));
      if (dom && !domains.isFreemail(dom) && !(d.accountDomain && domains.sameBaseDomain(dom, d.accountDomain))) {
        buttons.push(h('button', { className: 'sg-btn', key: 'blockd', onClick: stop(() => this._block(dom)) }, 'Block ' + dom));
      }
    }
    if (r && r.levelRank >= 1 && this.props.thread) {
      buttons.push(h('button', { className: 'sg-btn sg-btn-danger', key: 'spam', onClick: stop(() => this._moveToSpam()) }, 'Move to Spam'));
    }
    buttons.push(h('button', { className: 'sg-btn', key: 'copy', onClick: stop(() => this._copyReport()) }, 'Copy report'));
    return h('div', { className: 'sg-actions', key: 'actions' }, buttons,
      this.state.notice ? h('span', { className: 'sg-notice' }, this.state.notice) : null);
  }

  _renderDetails() {
    var r = this.state.result;
    var d = r.details;
    var rows = [];

    rows.push(h('div', { className: 'sg-summary', key: 'sum' }, r.summary));

    if (d.allowListed) {
      rows.push(h('div', { className: 'sg-note', key: 'allow' },
        '✓ This sender is on your always-trusted list, so it is never flagged.'));
    }
    if (d.blocked) {
      rows.push(h('div', { className: 'sg-note', key: 'blocked', style: { color: '#ff6b6b' } },
        '⛔ This sender is on your block list.'));
    }
    if (d.reputation) {
      var rep = d.reputation;
      var bits = [];
      if (rep.ipListed) bits.push('IP blocklisted');
      if (rep.domainListed) bits.push('domain blocklisted');
      if (rep.listedLinks && rep.listedLinks.length) bits.push('bad link: ' + rep.listedLinks.join(', '));
      if (rep.spf === false && rep.dmarc === false) bits.push('no SPF/DMARC published');
      if (!bits.length) bits.push('no blocklist hits');
      rows.push(h('div', { className: 'sg-note', key: 'rep' }, 'Reputation: ' + bits.join(' • ')));
    }
    if (d.hostTags && d.hostTags.length) {
      rows.push(h('div', { className: 'sg-note', key: 'hosttags' },
        'ℹ Your mail host tagged this "' + d.hostTags.join(' ') +
        '". Host tags are often wrong, so they don’t affect this score.'));
    }

    rows.push(this._renderAuthLine(d));

    var facts = [];
    if (d.fromDomain) {
      var uni = d.toUnicodeFromDomain && d.toUnicodeFromDomain !== d.fromDomain ? ' (displays as ' + d.toUnicodeFromDomain + ')' : '';
      facts.push('From: ' + d.fromDomain + uni);
    }
    if (d.replyDomain && d.replyDomain !== d.fromDomain) facts.push('Reply-To: ' + d.replyDomain);
    if (d.returnDomain && d.returnDomain !== d.fromDomain) facts.push('Return-Path: ' + d.returnDomain);
    if (d.route && d.route.origin) facts.push('Origin: ' + d.route.origin);
    if (d.auth && d.auth.local && d.auth.local.connectingIp) facts.push('Sent from ' + d.auth.local.connectingIp);
    if (facts.length) rows.push(h('div', { className: 'sg-facts', key: 'facts' }, facts.join('   •   ')));

    if (r.signals.length) {
      rows.push(h('div', { className: 'sg-reasons', key: 'reasons' },
        r.signals.map(function (s, i) {
          return h('div', { className: 'sg-reason', key: i },
            h('span', { className: 'sg-dot', style: { background: SEVERITY_COLOR[s.severity] || '#aeb6c2' } }),
            h('span', { className: 'sg-reason-label' }, s.label),
            h('span', { className: 'sg-reason-sev', style: { color: SEVERITY_COLOR[s.severity] } }, s.severity)
          );
        })
      ));
    } else {
      rows.push(h('div', { className: 'sg-reasons', key: 'noreason' },
        h('div', { className: 'sg-reason' }, 'No suspicious indicators were found.')));
    }

    var aiRow = this._renderAI();
    if (aiRow) rows.push(aiRow);
    rows.push(h('div', { className: 'sg-reco', key: 'reco' }, r.recommendation));
    rows.push(this._renderActions(d));
    return h('div', { className: 'sg-details', onClick: function (e) { e.stopPropagation(); } }, rows);
  }

  render() {
    var r = this.state.result;
    if (!r) return null; // phase 1 sets this synchronously, so this is momentary
    if (r.details && r.details.sentByMe) return null; // your own sent mail — no badge

    var meta = LEVEL_META[r.level] || LEVEL_META.low;
    var count = r.signals.filter(function (x) { return x.severity !== 'info'; }).length;

    var badge = h('div', {
      className: 'sg-badge sg-level-' + r.level,
      style: { color: meta.color, background: meta.bg, borderColor: meta.color },
      onClick: this._toggle,
      role: 'button',
      'aria-expanded': this.state.expanded,
      title: 'Spoof Guard: click for details',
    },
      h('span', { className: 'sg-icon' }, meta.icon),
      h('span', { className: 'sg-label' }, meta.text),
      h('span', { className: 'sg-score' }, 'risk ' + r.score + '/100'),
      count ? h('span', { className: 'sg-count' }, count + (count === 1 ? ' reason' : ' reasons')) : null,
      this.state.verifying ? h('span', { className: 'sg-verifying', title: 'Verifying SPF/DKIM/DMARC' }, '…') : null,
      h('span', { className: 'sg-caret' }, this.state.expanded ? '▲' : '▼')
    );

    return h('div', { className: 'spoof-guard' }, badge, this.state.expanded ? this._renderDetails() : null);
  }
}

SpoofGuardBadge.displayName = 'SpoofGuardBadge';

module.exports = SpoofGuardBadge;
module.exports.default = SpoofGuardBadge;
