// main.js — plugin entry point.
// Registers the Spoof Guard badge, the thread-list warning icon, a Preferences
// tab, and the background scanner / optional auto-move-to-Spam.

'use strict';

var mailspring = require('mailspring-exports');
var ComponentRegistry = mailspring.ComponentRegistry;
var PreferencesUIStore = mailspring.PreferencesUIStore;

var SpoofGuardBadge = require('./components/risk-badge');
var SpoofGuardThreadIcon = require('./components/thread-icon');
var SpoofGuardSettings = require('./components/settings');
var spamMover = require('./spam-mover');
var services = require('./services');
var cache = require('./result-cache');
var config = require('./config');

var configSub = null;

// We register for 'MessageHeaderStatus' rather than 'MessageHeader' on purpose:
// 'MessageHeader' is a SINGULAR injection point (only one plugin can occupy it),
// so another header plugin can block ours entirely. 'MessageHeaderStatus' is an
// InjectedComponentSet — every registered component renders, right next to the
// sender line — so the badge always shows and never conflicts.
// 'ThreadListIcon' is likewise a set (open-tracking and personal-level
// indicators share it).
function activate() {
  ComponentRegistry.register(SpoofGuardBadge, { role: 'MessageHeaderStatus' });
  ComponentRegistry.register(SpoofGuardThreadIcon, { role: 'ThreadListIcon' });

  if (PreferencesUIStore && PreferencesUIStore.registerPreferencesTab) {
    PreferencesUIStore.registerPreferencesTab(
      new PreferencesUIStore.TabItem({
        tabId: 'SpoofGuard',
        displayName: 'Spoof Guard',
        componentClassFn: function () { return SpoofGuardSettings; },
      })
    );
  }

  // A settings change (trust/block lists, your domains, thresholds) can change
  // any verdict, so cached results are dropped and recomputed on next view.
  configSub = config.observe(function () { cache.clear(); });

  spamMover.start();
}

function serialize() {}

function deactivate() {
  ComponentRegistry.unregister(SpoofGuardBadge);
  ComponentRegistry.unregister(SpoofGuardThreadIcon);
  if (PreferencesUIStore && PreferencesUIStore.unregisterPreferencesTab) {
    PreferencesUIStore.unregisterPreferencesTab('SpoofGuard');
  }
  try { if (configSub && configSub.dispose) configSub.dispose(); } catch (e) { /* ignore */ }
  configSub = null;
  spamMover.stop();
  services.cleanupTmp();
}

module.exports = {
  activate: activate,
  serialize: serialize,
  deactivate: deactivate,
};
