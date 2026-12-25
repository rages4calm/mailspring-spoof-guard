// spf.js
// A compact SPF evaluator (RFC 7208 check_host) for when the mail host doesn't
// supply a usable Authentication-Results header.
//
// Supports: all, include, a, mx, ptr (treated as no-match, as RFC 7208
// discourages it), ip4, ip6, exists, redirect=, qualifiers, the common macros,
// the 10-DNS-lookup limit and the 2-void-lookup limit.
//
// Results: pass | fail | softfail | neutral | none | permerror | temperror

'use strict';

var net = require('net');
var resolverMod = require('./resolver');

var MAX_LOOKUPS = 10;
var MAX_VOID = 2;

function ipVersion(ip) { return net.isIP(String(ip || '')); }

function ipInCidr(ip, base, prefix) {
  var v = ipVersion(ip);
  var bv = ipVersion(base);
  if (!v || v !== bv) return false;
  var type = v === 4 ? 'ipv4' : 'ipv6';
  var max = v === 4 ? 32 : 128;
  var p = prefix == null || prefix === '' ? max : Number(prefix);
  if (!isFinite(p) || p < 0 || p > max) return false;
  try {
    var bl = new net.BlockList();
    bl.addSubnet(base, p, type);
    return bl.check(ip, type);
  } catch (e) {
    return false;
  }
}

// --- macros (RFC 7208 §7) ----------------------------------------------------

function expandMacros(spec, ctx) {
  return String(spec).replace(/%(%|_|-|\{([a-z])(\d*)(r?)([.\-+,/_=]*)\})/gi, function (m, all, letter, digits, rev, delims) {
    if (all === '%') return '%';
    if (all === '_') return ' ';
    if (all === '-') return '%20';
    var L = letter.toLowerCase();
    var value;
    if (L === 's') value = ctx.sender;
    else if (L === 'l') value = ctx.sender.split('@')[0];
    else if (L === 'o') value = ctx.sender.split('@').pop();
    else if (L === 'd') value = ctx.domain;
    else if (L === 'i') value = ipVersion(ctx.ip) === 6 ? expandV6Nibbles(ctx.ip) : ctx.ip;
    else if (L === 'v') value = ipVersion(ctx.ip) === 6 ? 'ip6' : 'in-addr';
    else if (L === 'h') value = ctx.helo || ctx.domain;
    else if (L === 'p') value = 'unknown';
    else value = '';
    var parts = String(value).split(new RegExp('[' + (delims || '.').replace(/[-\]\\/]/g, '\\$&') + ']'));
    if (rev) parts.reverse();
    if (digits) parts = parts.slice(-Number(digits));
    return parts.join('.');
  });
}

function expandV6Nibbles(ip) {
  // Full nibble form, dot-separated: 2001:db8::1 -> 2.0.0.1.0.d.b.8....
  var halves = ip.split('::');
  var head = halves[0] ? halves[0].split(':') : [];
  var tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  var fill = 8 - head.length - tail.length;
  var groups = head.concat(new Array(Math.max(fill, 0)).fill('0')).concat(tail);
  return groups.map(function (g) { return ('0000' + g).slice(-4); }).join('').split('').join('.');
}

// --- evaluation ----------------------------------------------------------------

function SpfError(result, reason) {
  this.result = result;
  this.reason = reason;
}

function parseRecord(txt) {
  var terms = String(txt).trim().split(/\s+/).slice(1);
  var mechs = [];
  var mods = {};
  terms.forEach(function (t) {
    var mod = t.match(/^([a-z][a-z0-9_.-]*)=(.*)$/i);
    if (mod) {
      var name = mod[1].toLowerCase();
      if (name === 'redirect' || name === 'exp') {
        if (name in mods) throw new SpfError('permerror', 'duplicate ' + name + ' modifier');
        mods[name] = mod[2];
      }
      return;
    }
    var m = t.match(/^([+\-~?]?)([a-z0-9]+)(?::([^/]*))?((?:\/\d+)?(?:\/\/\d+)?)$/i);
    if (!m) throw new SpfError('permerror', 'unparseable term "' + t + '"');
    var cidr = (m[4] || '').match(/^(?:\/(\d+))?(?:\/\/(\d+))?$/) || [];
    mechs.push({
      qualifier: m[1] || '+',
      name: m[2].toLowerCase(),
      arg: m[3],
      cidr4: cidr[1],
      cidr6: cidr[2],
    });
  });
  return { mechs: mechs, mods: mods };
}

var QUALIFIER_RESULT = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' };

function create(resolver) {
  function lookupRecord(domain) {
    return resolver.resolveTxt(domain).then(function (recs) {
      var spf = resolverMod.txtStrings(recs).filter(function (s) { return /^v=spf1(\s|$)/i.test(s.trim()); });
      if (spf.length > 1) throw new SpfError('permerror', 'multiple SPF records');
      return spf[0] || null;
    }, function () { throw new SpfError('temperror', 'DNS error fetching SPF for ' + domain); });
  }

  function addresses(state, name, v) {
    state.lookups++;
    if (state.lookups > MAX_LOOKUPS) return Promise.reject(new SpfError('permerror', 'too many DNS lookups'));
    var fn = v === 6 ? resolver.resolve6 : resolver.resolve4;
    return fn.call(resolver, name).then(function (addrs) {
      if (!addrs.length) {
        state.voids++;
        if (state.voids > MAX_VOID) throw new SpfError('permerror', 'too many void lookups');
      }
      return addrs;
    }, function () { throw new SpfError('temperror', 'DNS error for ' + name); });
  }

  function matchAddrs(ip, addrs, mech) {
    var v = ipVersion(ip);
    var prefix = v === 4 ? mech.cidr4 : mech.cidr6;
    return addrs.some(function (a) { return ipInCidr(ip, a, prefix); });
  }

  function mechMatches(mech, ctx, state) {
    var v = ipVersion(ctx.ip);
    var target = mech.arg ? expandMacros(mech.arg, ctx) : ctx.domain;
    switch (mech.name) {
      case 'all':
        return Promise.resolve(true);
      case 'ip4':
        return Promise.resolve(v === 4 && ipInCidr(ctx.ip, mech.arg, mech.cidr4));
      case 'ip6':
        // ip6 prefixes are written with a single slash: ip6:2001:db8::/32
        return Promise.resolve(v === 6 && ipInCidr(ctx.ip, mech.arg, mech.cidr4 != null ? mech.cidr4 : mech.cidr6));
      case 'a':
        return addresses(state, target, v).then(function (addrs) { return matchAddrs(ctx.ip, addrs, mech); });
      case 'mx':
        state.lookups++;
        if (state.lookups > MAX_LOOKUPS) return Promise.reject(new SpfError('permerror', 'too many DNS lookups'));
        return resolver.resolveMx(target).then(function (mxs) {
          if (!mxs.length) {
            state.voids++;
            if (state.voids > MAX_VOID) throw new SpfError('permerror', 'too many void lookups');
            return false;
          }
          var hosts = mxs.slice(0, 10).map(function (m) { return m.exchange; });
          var fn = v === 6 ? resolver.resolve6 : resolver.resolve4;
          return Promise.all(hosts.map(function (h) {
            return fn.call(resolver, h).catch(function () { return []; });
          })).then(function (lists) {
            return lists.some(function (addrs) { return matchAddrs(ctx.ip, addrs, mech); });
          });
        }, function () { throw new SpfError('temperror', 'DNS error for MX ' + target); });
      case 'ptr':
        state.lookups++;
        return Promise.resolve(false);
      case 'exists':
        return addresses(state, target, 4).then(function (addrs) { return addrs.length > 0; });
      case 'include':
        if (!mech.arg) return Promise.reject(new SpfError('permerror', 'include without a domain'));
        state.lookups++;
        if (state.lookups > MAX_LOOKUPS) return Promise.reject(new SpfError('permerror', 'too many DNS lookups'));
        return checkHost(Object.assign({}, ctx, { domain: target }), state, true).then(function (r) {
          if (r.result === 'pass') return true;
          if (r.result === 'temperror') throw new SpfError('temperror', r.reason);
          if (r.result === 'permerror' || r.result === 'none') throw new SpfError('permerror', 'include:' + target + ' -> ' + r.result);
          return false;
        });
      default:
        return Promise.reject(new SpfError('permerror', 'unknown mechanism ' + mech.name));
    }
  }

  function checkHost(ctx, state, nested) {
    // A fully-qualified name may end in a dot ("include:_spf.example.com."):
    // it names the same domain.
    if (ctx.domain) ctx = Object.assign({}, ctx, { domain: String(ctx.domain).replace(/\.$/, '') });
    if (!/^[a-z0-9_.-]+\.[a-z0-9-]{2,}$/i.test(ctx.domain || '')) {
      return Promise.resolve({ result: 'none', reason: 'no valid domain' });
    }
    return lookupRecord(ctx.domain).then(function (txt) {
      if (!txt) return { result: 'none', reason: 'no SPF record for ' + ctx.domain };
      var rec = parseRecord(txt);
      var i = 0;
      function next() {
        if (i >= rec.mechs.length) {
          if (rec.mods.redirect) {
            state.lookups++;
            if (state.lookups > MAX_LOOKUPS) throw new SpfError('permerror', 'too many DNS lookups');
            var target = expandMacros(rec.mods.redirect, ctx);
            return checkHost(Object.assign({}, ctx, { domain: target }), state, nested).then(function (r) {
              if (r.result === 'none') return { result: 'permerror', reason: 'redirect to a domain without SPF' };
              return r;
            });
          }
          return { result: 'neutral', reason: 'no mechanism matched' };
        }
        var mech = rec.mechs[i++];
        return mechMatches(mech, ctx, state).then(function (hit) {
          if (hit) {
            return { result: QUALIFIER_RESULT[mech.qualifier], reason: 'matched ' + mech.qualifier + mech.name + (mech.arg ? ':' + mech.arg : ''), domain: ctx.domain };
          }
          return next();
        });
      }
      return next();
    }).catch(function (e) {
      if (e instanceof SpfError) return { result: e.result, reason: e.reason };
      return { result: 'temperror', reason: String(e && e.message || e) };
    });
  }

  // check({ ip, sender, helo }) — sender is the envelope MAIL FROM address
  // (Return-Path). With a null sender, the HELO name is checked instead.
  function check(input) {
    var ip = String(input.ip || '');
    if (!ipVersion(ip)) return Promise.resolve({ result: 'none', reason: 'no connecting IP found' });
    var sender = String(input.sender || '').replace(/^<|>$/g, '').trim();
    var domain = sender.indexOf('@') !== -1 ? sender.split('@').pop() : (input.helo || '');
    if (!sender && input.helo) sender = 'postmaster@' + input.helo;
    var ctx = { ip: ip, sender: sender, domain: String(domain).toLowerCase(), helo: input.helo };
    return checkHost(ctx, { lookups: 0, voids: 0 }, false).then(function (r) {
      r.domain = ctx.domain;
      r.ip = ip;
      return r;
    });
  }

  return { check: check };
}

module.exports = { create: create, parseRecord: parseRecord, ipInCidr: ipInCidr, expandMacros: expandMacros };
