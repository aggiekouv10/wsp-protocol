'use strict';

/**
 * Helium WSP Request-Level Ad & Tracker Blocker
 *
 * Hooks into Chromium's `session.webRequest.onBeforeRequest` across every
 * isolated container session to block ad networks, telemetry/analytics beacons,
 * session replay trackers, and strip tracking query parameters (`utm_*`,
 * `fbclid`, `gclid`, etc.) with zero external dependencies.
 */

const BLOCKED_DOMAINS = new Set([
  // Google Ads & Analytics
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'google-analytics.com',
  'googletagmanager.com',
  'googletagservices.com',
  'adservice.google.com',
  'pagead2.googlesyndication.com',
  'tpc.googlesyndication.com',
  'ade.googlesyndication.com',
  'ads.youtube.com',
  'imasdk.googleapis.com',
  'fundingchoicesmessages.google.com',
  'analytics.google.com',
  'stats.g.doubleclick.net',

  // Meta / Social Trackers & Ad Pixels
  'connect.facebook.net',
  'pixel.facebook.com',
  'an.facebook.com',
  'graph.instagram.com',
  'ads.twitter.com',
  'analytics.twitter.com',
  'static.ads-twitter.com',
  'analytics.tiktok.com',
  'ads.tiktok.com',
  'ads.linkedin.com',
  'px.ads.linkedin.com',
  'snap.licdn.com',
  'tr.snapchat.com',
  'ct.pinterest.com',
  'trk.pinterest.com',
  'alb.reddit.com',
  'events.redditmedia.com',
  'pixel.redditmedia.com',

  // Microsoft / Bing / Telemetry
  'bat.bing.com',
  'clarity.ms',
  'c.bing.com',
  'events.data.microsoft.com',
  'vortex.data.microsoft.com',
  'telemetry.microsoft.com',

  // Amazon Advertising
  'amazon-adsystem.com',
  'aax.amazon-adsystem.com',
  's.amazon-adsystem.com',
  'fls-na.amazon.com',
  'unagi-na.amazon.com',

  // Programmatic Ad Exchanges & SSPs/DSPs
  'adnxs.com',
  'criteo.com',
  'criteo.net',
  'taboola.com',
  'outbrain.com',
  'pubmatic.com',
  'rubiconproject.com',
  'openx.net',
  'casalemedia.com',
  'indexww.com',
  'smartadserver.com',
  'adsrvr.org',
  'bidswitch.net',
  'contextweb.com',
  'gumgum.com',
  'kargo.com',
  'media.net',
  'revcontent.com',
  'mgid.com',
  'propellerads.com',
  'popads.net',
  'adroll.com',
  'perfectaudience.com',
  'sharethrough.com',
  'triplelift.com',
  '3lift.com',
  '33across.com',
  'sovrn.com',
  'lijit.com',
  'yieldmo.com',
  'teads.tv',
  'spotxchange.com',
  'springserve.com',
  'advertising.com',
  'adform.net',
  'flashtalking.com',
  'serving-sys.com',
  'sizmek.com',
  'mathtag.com',
  'turn.com',
  'rfihub.com',
  'undertone.com',
  'zedo.com',
  'connatix.com',
  'adskeeper.co.uk',
  'yandexadexchange.net',

  // Data Brokers, DMPs, Identity Sync & Attribution
  'demdex.net',
  'omtrdc.net',
  '2o7.net',
  'scorecardresearch.com',
  'quantserve.com',
  'krxd.net',
  'bluekai.com',
  'exelator.com',
  'rlcdn.com',
  'tapad.com',
  'eyeota.net',
  'lotame.com',
  'crwdcntrl.net',
  'agkn.com',
  'pippio.com',
  'liadm.com',
  'id5-sync.com',
  'everesttech.net',
  'branch.io',
  'adjust.com',
  'appsflyer.com',
  'kochava.com',
  'singular.net',

  // Session Replay, Heatmaps & Behavioral Analytics
  'hotjar.com',
  'hotjar.io',
  'fullstory.com',
  'mouseflow.com',
  'crazyegg.com',
  'mixpanel.com',
  'amplitude.com',
  'api.segment.io',
  'cdn.segment.com',
  'heapanalytics.com',
  'kissmetrics.com',
  'chartbeat.com',
  'chartbeat.net',
  'parsely.com',
  'p1.parsely.com',
  'logx.optimizely.com',
  'dev.visualwebsiteoptimizer.com',
  'mc.yandex.ru',
  'stats.wp.com',
  'pixel.wp.com',
  'bam.nr-data.net',
  'js-agent.newrelic.com',
  'browser-intake-datadoghq.com',
  'datadoghq-browser-agent.com',
  'jwpltx.com',

  // Ad Verification & Affiliate Click Trackers
  'moatads.com',
  'doubleverify.com',
  'adsafeprotected.com',
  'iasds01.com',
  'skimresources.com',
  'viglink.com',
  'awin1.com',
  'ojrq.net',
  'emjcd.com',
  'shareasale.com',
  'impactradius.com',
  'narrativ.com',

  // Browser / OS Telemetry Endpoints
  'telemetry.mozilla.org',
  'incoming.telemetry.mozilla.org',
  'metrics.icloud.com',
  'iadsdk.apple.com',
]);

// Subresource-only path patterns for ad/beacon/pixel scripts & endpoints
const BLOCKED_SUBRESOURCE_PATTERNS = [
  { re: /\/(pagead|adserver|adservice|doubleclick)\//i, reason: 'ad-endpoint' },
  { re: /\/(gtm|ga|fbevents|gtag|analytics|telemetry|beacon)\.js(\?|$)/i, reason: 'tracker-script' },
  { re: /\/__utm\.gif(\?|$)/i, reason: 'tracking-pixel' },
  { re: /\/1x1\.(gif|png)(\?|$)/i, reason: 'tracking-pixel' },
  { re: /\/(g|r|j)\/collect(\?|$)/i, reason: 'analytics-beacon' },
  { re: /\/(pixel|beacon|ad_status|adframe|adsense)\.(php|js|gif|png)(\?|$)/i, reason: 'ad-beacon' },
  { re: /\/prebid(\.min)?\.js(\?|$)/i, reason: 'header-bidding' },
];

// Query parameters stripped from navigation URLs to prevent cross-site click tracking
const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'utm_id',
  'utm_cid',
  'utm_reader',
  'utm_name',
  'utm_social',
  'utm_social-type',
  'fbclid',
  'gclid',
  'gclsrc',
  'dclid',
  'gbraid',
  'wbraid',
  'msclkid',
  'yclid',
  'mc_cid',
  'mc_eid',
  'igshid',
  'igsh',
  '_hsenc',
  '_hsmi',
  'hsctatracking',
  'mkt_tok',
  'vero_id',
  'oly_enc_id',
  'oly_anon_id',
  'wickedid',
  'twclid',
  'ttclid',
  'li_fat_id',
  '_gl',
  'rb_clickid',
]);

const MAX_RECENT_DOMAINS = 10;

function isLocalHost(hostname) {
  return (
    hostname === '127.0.0.1' ||
    hostname === 'localhost' ||
    hostname === '::1' ||
    hostname === '[::1]'
  );
}

function matchBlockedDomain(hostname) {
  if (!hostname) return null;
  let candidate = hostname.toLowerCase();
  if (candidate.endsWith('.')) {
    candidate = candidate.slice(0, -1);
  }
  if (BLOCKED_DOMAINS.has(candidate)) {
    return candidate;
  }
  let dotIdx = candidate.indexOf('.');
  while (dotIdx !== -1) {
    const parent = candidate.slice(dotIdx + 1);
    if (BLOCKED_DOMAINS.has(parent)) {
      return parent;
    }
    dotIdx = candidate.indexOf('.', dotIdx + 1);
  }
  return null;
}

class AdBlockEngine {
  constructor() {
    this.enabled = true;
    this.totalBlocked = 0;
    this.perTab = new Map();
    this.attachedSessions = new WeakSet();
  }

  setEnabled(enabled) {
    this.enabled = Boolean(enabled);
    return this.enabled;
  }

  isEnabled() {
    return this.enabled;
  }

  /**
   * Pure evaluation function for a URL + resourceType.
   * Returns `{ action: 'allow' | 'block' | 'redirect', domain?, reason?, redirectURL?, strippedParams? }`.
   */
  evaluateUrl(rawUrl, resourceType = 'other') {
    if (!this.enabled || !rawUrl || typeof rawUrl !== 'string') {
      return { action: 'allow' };
    }

    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return { action: 'allow' };
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { action: 'allow' };
    }

    // Never interfere with local WSP/1 server or localhost development servers
    if (isLocalHost(parsed.hostname)) {
      return { action: 'allow' };
    }

    const isMainFrame = resourceType === 'mainFrame';

    // 1. Domain-level blocklist (block subresources and known ad/tracker domains)
    const matchedDomain = matchBlockedDomain(parsed.hostname);
    if (matchedDomain && !isMainFrame) {
      return {
        action: 'block',
        domain: parsed.hostname.toLowerCase(),
        matchedRule: matchedDomain,
        reason: 'blocked-domain',
      };
    }

    // 2. Subresource path/script beacon patterns
    if (!isMainFrame) {
      const pathAndQuery = `${parsed.pathname}${parsed.search}`;
      for (const rule of BLOCKED_SUBRESOURCE_PATTERNS) {
        if (rule.re.test(pathAndQuery)) {
          return {
            action: 'block',
            domain: parsed.hostname.toLowerCase(),
            reason: rule.reason,
          };
        }
      }
    }

    // 3. Tracking URL parameter stripping on navigations (GET mainFrame/subFrame)
    if ((isMainFrame || resourceType === 'subFrame') && parsed.search) {
      const strippedParams = [];
      const keys = Array.from(parsed.searchParams.keys());
      for (const key of keys) {
        const lower = key.toLowerCase();
        if (TRACKING_PARAMS.has(lower) || lower.startsWith('utm_')) {
          parsed.searchParams.delete(key);
          strippedParams.push(key);
        }
      }
      if (strippedParams.length > 0) {
        return {
          action: 'redirect',
          domain: parsed.hostname.toLowerCase(),
          reason: `stripped:${strippedParams.join(',')}`,
          strippedParams,
          redirectURL: parsed.toString(),
        };
      }
    }

    return { action: 'allow' };
  }

  recordBlocked(webContentsId, domain, reason, url) {
    this.totalBlocked += 1;
    if (typeof webContentsId !== 'number' || webContentsId < 0) {
      return;
    }

    let entry = this.perTab.get(webContentsId);
    if (!entry) {
      entry = { count: 0, recentDomains: [], recentEvents: [] };
      this.perTab.set(webContentsId, entry);
    }

    entry.count += 1;
    if (domain) {
      const idx = entry.recentDomains.indexOf(domain);
      if (idx !== -1) {
        entry.recentDomains.splice(idx, 1);
      }
      entry.recentDomains.unshift(domain);
      if (entry.recentDomains.length > MAX_RECENT_DOMAINS) {
        entry.recentDomains.length = MAX_RECENT_DOMAINS;
      }
    }

    entry.recentEvents.unshift({
      domain: domain || 'unknown',
      reason: reason || 'blocked',
      url: typeof url === 'string' ? url.slice(0, 180) : '',
      timestamp: Date.now(),
    });
    if (entry.recentEvents.length > MAX_RECENT_DOMAINS) {
      entry.recentEvents.length = MAX_RECENT_DOMAINS;
    }
  }

  resetTab(webContentsId) {
    if (typeof webContentsId === 'number') {
      this.perTab.set(webContentsId, {
        count: 0,
        recentDomains: [],
        recentEvents: [],
      });
    }
  }

  removeTab(webContentsId) {
    if (typeof webContentsId === 'number') {
      this.perTab.delete(webContentsId);
    }
  }

  getTabStats(webContentsId) {
    const entry = this.perTab.get(webContentsId);
    if (!entry) {
      return { blockedCount: 0, blockedDomains: [], recentEvents: [] };
    }
    return {
      blockedCount: entry.count,
      blockedDomains: entry.recentDomains.slice(0, MAX_RECENT_DOMAINS),
      recentEvents: entry.recentEvents.slice(0, MAX_RECENT_DOMAINS),
    };
  }

  getSummary() {
    return {
      enabled: this.enabled,
      totalBlocked: this.totalBlocked,
      domainRuleCount: BLOCKED_DOMAINS.size,
      patternRuleCount: BLOCKED_SUBRESOURCE_PATTERNS.length,
      trackingParamCount: TRACKING_PARAMS.size,
    };
  }

  /**
   * Attach request-level interception to an Electron Session.
   * Safe to call multiple times per session (deduplicated via WeakSet).
   */
  attachToSession(ses, onBlocked) {
    if (!ses || !ses.webRequest || this.attachedSessions.has(ses)) {
      return;
    }
    this.attachedSessions.add(ses);

    ses.webRequest.onBeforeRequest(
      { urls: ['http://*/*', 'https://*/*'] },
      (details, callback) => {
        if (!this.enabled) {
          callback({ cancel: false });
          return;
        }

        // Only strip query parameters on GET requests to avoid interfering with POST forms
        const resourceType = details.resourceType || 'other';
        const result = this.evaluateUrl(details.url, resourceType);

        if (result.action === 'block') {
          this.recordBlocked(details.webContentsId, result.domain, result.reason, details.url);
          if (typeof onBlocked === 'function') {
            onBlocked(details.webContentsId, result);
          }
          callback({ cancel: true });
          return;
        }

        if (result.action === 'redirect' && details.method === 'GET' && result.redirectURL) {
          this.recordBlocked(
            details.webContentsId,
            `${result.domain} (${result.strippedParams.join(', ')})`,
            result.reason,
            details.url
          );
          if (typeof onBlocked === 'function') {
            onBlocked(details.webContentsId, result);
          }
          callback({ redirectURL: result.redirectURL });
          return;
        }

        callback({ cancel: false });
      }
    );
  }
}

module.exports = {
  AdBlockEngine,
  BLOCKED_DOMAINS,
  BLOCKED_SUBRESOURCE_PATTERNS,
  TRACKING_PARAMS,
  matchBlockedDomain,
};
