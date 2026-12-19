// thread-icon.js
// A small warning mark in the thread list for conversations Spoof Guard has
// already judged high risk. Registered for the 'ThreadListIcon' role, which
// Mailspring renders for every visible row with { thread } (verified against
// Mailspring 2.0.2's thread-list-columns).
//
// It only reads the in-memory result cache — it never triggers analysis
// itself, so scrolling a long list costs nothing. Results come from messages
// you open and from the background scan of new mail.

'use strict';

var mailspring = require('mailspring-exports');
var React = mailspring.React;
var cache = require('../result-cache');
var config = require('../config');

var h = React.createElement;

var COLORS = { high: '#e8590c', 'very-high': '#d92d20' };

class SpoofGuardThreadIcon extends React.Component {
  constructor(props) {
    super(props);
    this.state = { result: this._lookup(props) };
  }

  _lookup(props) {
    var t = props.thread;
    return t ? cache.worstForThread(t.id) : null;
  }

  componentDidMount() {
    this._unlisten = cache.listen(() => {
      var next = this._lookup(this.props);
      var prev = this.state.result;
      if ((next && next.score) !== (prev && prev.score)) this.setState({ result: next });
    });
  }

  componentDidUpdate(prevProps) {
    if (prevProps.thread !== this.props.thread) {
      var next = this._lookup(this.props);
      if (next !== this.state.result) this.setState({ result: next });
    }
  }

  componentWillUnmount() {
    if (this._unlisten) this._unlisten();
  }

  render() {
    var r = this.state.result;
    if (!r || r.levelRank < 2 || !config.get().threadIcons) return null;
    var top = r.signals && r.signals[0] ? ': ' + r.signals[0].label : '';
    return h('div', {
      className: 'spoof-guard-thread-icon sg-ti-' + r.level,
      style: { color: COLORS[r.level] },
      title: 'Spoof Guard: ' + (r.level === 'very-high' ? 'very high' : 'high') + ' risk (' + r.score + '/100)' + top,
    }, '⚠');
  }
}

SpoofGuardThreadIcon.displayName = 'SpoofGuardThreadIcon';

module.exports = SpoofGuardThreadIcon;
module.exports.default = SpoofGuardThreadIcon;
