//! Anti-adblock stealth: neutralized 200 OK surrogates for blocked requests
//! and a document-start anti-adblock defuser script.
//!
//! Returning HTTP 403 for blocked ad scripts or XHR probes makes anti-adblock
//! detectors fire immediately (`script.onerror`, rejected `fetch`, missing
//! `window.adsbygoogle`). Responding with realistic 200 OK stubs and
//! neutralizing bait-element / modal checks keeps sites working while still
//! blocking every real ad network request.

use url::Url;

use crate::shield::ResourceType;

/// A 43-byte 1x1 transparent GIF returned for blocked ad images / pixels so
/// `img.onload` fires cleanly with `naturalWidth === 1`.
pub const TRANSPARENT_GIF_1X1: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B,
];

const ADSBYGOOGLE_STUB_JS: &[u8] = br#"(function(){try{var a=window.adsbygoogle=window.adsbygoogle||[];a.loaded=true;if(!a._boldStub){a._boldStub=1;a.push=function(){return 1;};}window.canRunAds=true;window.isAdBlockActive=false;}catch(e){}})();"#;

const GPT_STUB_JS: &[u8] = br#"(function(){try{var noop=function(){return slot;};var slot={addService:noop,clearCategoryExclusions:noop,clearTargeting:noop,defineSizeMapping:noop,get:function(){return null;},getAdUnitPath:function(){return '';},getAttributeKeys:function(){return [];},getCategoryExclusions:function(){return [];},getDomId:function(){return '';},getSlotElementId:function(){return '';},getTargeting:function(){return [];},getTargetingKeys:function(){return [];},set:noop,setCategoryExclusion:noop,setClickUrl:noop,setCollapseEmptyDiv:noop,setForceSafeFrame:noop,setSafeFrameConfig:noop,setTargeting:noop,updateTargetingFromMap:noop};var pub={addEventListener:function(){return pub;},clear:function(){},clearCategoryExclusions:function(){return pub;},clearTagForChildDirectedTreatment:function(){return pub;},clearTargeting:function(){return pub;},collapseEmptyDivs:function(){return true;},defineOutOfPagePassback:function(){return slot;},definePassback:function(){return slot;},disableInitialLoad:function(){},display:function(){},enableAsyncRendering:function(){return true;},enableSingleRequest:function(){return true;},enableSyncRendering:function(){return true;},enableVideoAds:function(){},get:function(){return null;},getAttributeKeys:function(){return [];},getSlots:function(){return [];},getTargeting:function(){return [];},getTargetingKeys:function(){return [];},isInitialLoadDisabled:function(){return false;},refresh:function(){},set:function(){return pub;},setCategoryExclusion:function(){return pub;},setCentering:function(){},setCookieOptions:function(){return pub;},setForceSafeFrame:function(){return pub;},setLocation:function(){return pub;},setPrivacySettings:function(){return pub;},setPublisherProvidedId:function(){return pub;},setRequestNonPersonalizedAds:function(){return pub;},setSafeFrameConfig:function(){return pub;},setTagForChildDirectedTreatment:function(){return pub;},setTagForUnderAgeOfConsent:function(){return pub;},setTargeting:function(){return pub;},setVideoContent:function(){return pub;},updateCorrelator:function(){}};var gt=window.googletag=window.googletag||{};gt.apiReady=true;gt.pubadsReady=true;gt.cmd=gt.cmd||[];var run=function(f){try{if(typeof f==='function')f();}catch(e){}};if(Array.isArray(gt.cmd)){var q=gt.cmd.slice();gt.cmd.length=0;q.forEach(run);}gt.cmd.push=function(){for(var i=0;i<arguments.length;i++)run(arguments[i]);return 1;};gt.defineSlot=function(){return slot;};gt.defineOutOfPageSlot=function(){return slot;};gt.destroySlots=function(){return true;};gt.display=function(){};gt.enableServices=function(){};gt.pubads=function(){return pub;};gt.sizeMapping=function(){var m={addSize:function(){return m;},build:function(){return [];}};return m;};gt.companionAds=function(){return {addEventListener:function(){},enableSyncLoading:function(){},setRefreshUnfilledSlots:function(){}};};gt.content=function(){return {addEventListener:function(){},setContent:function(){}};};}catch(e){}})();"#;

const IMA_STUB_JS: &[u8] = br#"(function(){try{window.google=window.google||{};if(!window.google.ima){var noop=function(){};window.google.ima={AdDisplayContainer:function(){this.initialize=noop;this.destroy=noop;},AdsLoader:function(){this.addEventListener=noop;this.removeEventListener=noop;this.requestAds=noop;this.contentComplete=noop;this.destroy=noop;this.getSettings=function(){return{setVpaidMode:noop,setLocale:noop,setPlayerType:noop,setPlayerVersion:noop,setAutoPlayAdBreaks:noop};};},AdsRequest:function(){},AdsRenderingSettings:function(){},AdEvent:{Type:{ALL_ADS_COMPLETED:'allAdsCompleted',COMPLETE:'complete',CONTENT_RESUME_REQUESTED:'contentResumeRequested',LOADED:'loaded'}},AdErrorEvent:{Type:{AD_ERROR:'adError'}},AdsManagerLoadedEvent:{Type:{ADS_MANAGER_LOADED:'adsManagerLoaded'}},ViewMode:{NORMAL:'normal',FULLSCREEN:'fullscreen'},settings:{setLocale:noop,setVpaidMode:noop,setPlayerType:noop,setPlayerVersion:noop}};}}catch(e){}})();"#;

const ANALYTICS_STUB_JS: &[u8] = br#"(function(){try{if(typeof window.ga!=='function'){var ga=function(){var a=arguments[arguments.length-1];if(a&&typeof a.hitCallback==='function')try{a.hitCallback();}catch(e){}};ga.l=+new Date();ga.q=[];window.ga=ga;}window.dataLayer=window.dataLayer||[];if(typeof window.gtag!=='function'){window.gtag=function(){window.dataLayer.push(arguments);};}}catch(e){}})();"#;

const ANTI_ADBLOCK_STUB_JS: &[u8] = br#"(function(){try{window.canRunAds=true;window.noAdBlock=true;window.isAdBlockActive=false;window.adblock=false;window.adBlockDetected=false;window.adblockDetected=false;window.adBlockEnabled=false;var Stub=function(){};Stub.prototype={check:function(){return false;},clearEvent:function(){return this;},emitEvent:function(){return this;},on:function(d,f){if(!d&&typeof f==='function')try{f();}catch(e){}return this;},onDetected:function(){return this;},onNotDetected:function(f){if(typeof f==='function')try{f();}catch(e){}return this;},setOption:function(){return this;}};var inst=new Stub();window.FuckAdBlock=Stub;window.BlockAdBlock=Stub;window.fuckAdBlock=inst;window.blockAdBlock=inst;window.sniffAdBlock=inst;}catch(e){}})();"#;

const EMPTY_JS: &[u8] = b"/* */\n";
const EMPTY_JSON: &[u8] = b"{}";
const EMPTY_CSS: &[u8] = b"/* */\n";
const EMPTY_HTML: &[u8] = b"<!doctype html><html><head></head><body></body></html>";

/// Synthetic HTTP response returned in place of a blocked network request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StealthSurrogate {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: &'static [u8],
}

/// Picks a neutralized surrogate response for a blocked request so adblock
/// detectors see a clean 200 OK instead of an abrupt 403 error.
pub fn surrogate_for_blocked(url: &Url, resource_type: ResourceType) -> StealthSurrogate {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let path = url.path().to_ascii_lowercase();

    match resource_type {
        ResourceType::Script => {
            if host.contains("googlesyndication")
                || path.contains("adsbygoogle")
                || path.contains("show_ads")
            {
                StealthSurrogate {
                    status: 200,
                    reason: "OK",
                    content_type: "application/javascript; charset=utf-8",
                    body: ADSBYGOOGLE_STUB_JS,
                }
            } else if host.contains("googletagservices")
                || (host.contains("doubleclick") && path.contains("gpt"))
                || path.ends_with("/gpt.js")
            {
                StealthSurrogate {
                    status: 200,
                    reason: "OK",
                    content_type: "application/javascript; charset=utf-8",
                    body: GPT_STUB_JS,
                }
            } else if host.contains("imasdk.googleapis.com") || path.contains("ima3.js") {
                StealthSurrogate {
                    status: 200,
                    reason: "OK",
                    content_type: "application/javascript; charset=utf-8",
                    body: IMA_STUB_JS,
                }
            } else if host.contains("google-analytics.com")
                || host.contains("googletagmanager.com")
                || path.contains("analytics.js")
                || path.contains("gtag/js")
            {
                StealthSurrogate {
                    status: 200,
                    reason: "OK",
                    content_type: "application/javascript; charset=utf-8",
                    body: ANALYTICS_STUB_JS,
                }
            } else if path.contains("fuckadblock")
                || path.contains("blockadblock")
                || path.contains("adblock")
                || path.contains("admiral")
                || path.ends_with("/ads.js")
                || path.ends_with("/ad.js")
                || path.ends_with("/prebid.js")
                || host.contains("getadmiral")
            {
                StealthSurrogate {
                    status: 200,
                    reason: "OK",
                    content_type: "application/javascript; charset=utf-8",
                    body: ANTI_ADBLOCK_STUB_JS,
                }
            } else {
                StealthSurrogate {
                    status: 200,
                    reason: "OK",
                    content_type: "application/javascript; charset=utf-8",
                    body: EMPTY_JS,
                }
            }
        }
        ResourceType::XmlHttpRequest => {
            if path.ends_with(".json") || path.contains("json") {
                StealthSurrogate {
                    status: 200,
                    reason: "OK",
                    content_type: "application/json; charset=utf-8",
                    body: EMPTY_JSON,
                }
            } else {
                StealthSurrogate {
                    status: 200,
                    reason: "OK",
                    content_type: "application/javascript; charset=utf-8",
                    body: EMPTY_JS,
                }
            }
        }
        ResourceType::Image => StealthSurrogate {
            status: 200,
            reason: "OK",
            content_type: "image/gif",
            body: TRANSPARENT_GIF_1X1,
        },
        ResourceType::Stylesheet => StealthSurrogate {
            status: 200,
            reason: "OK",
            content_type: "text/css; charset=utf-8",
            body: EMPTY_CSS,
        },
        ResourceType::Subdocument => StealthSurrogate {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: EMPTY_HTML,
        },
        ResourceType::Document => StealthSurrogate {
            status: 204,
            reason: "No Content",
            content_type: "text/plain",
            body: b"",
        },
        _ => StealthSurrogate {
            status: 200,
            reason: "OK",
            content_type: "text/plain",
            body: b"",
        },
    }
}

/// Document-start anti-adblock defuser injected whenever Bold Shield ad
/// blocking is active on a page.
///
/// Neutralizes:
/// 1. Global adblock-detection libraries and flags (`FuckAdBlock`,
///    `BlockAdBlock`, `canRunAds`, `isAdBlockActive`, `adsbygoogle`).
/// 2. Invisible ad-bait `<div>` probes (`adsbox`, `pub_300x250`, `ad-banner`,
///    etc.) checked via `offsetHeight` / `clientHeight` / `getComputedStyle`.
/// 3. `fetch()` probes to well-known ad endpoints that expect a resolved
///    response.
/// 4. Arabic & English anti-adblock wall overlays / modals (e.g. Anime3rb and
///    streaming sites) and restores scroll/blur locks without touching normal
///    site dialogs.
pub fn anti_adblock_defuser_script() -> &'static str {
    ANTI_ADBLOCK_DEFUSER_JS
}

const ANTI_ADBLOCK_DEFUSER_JS: &str = r#"(function () {
  if (window.__boldAntiAdblockDefuser) return;
  window.__boldAntiAdblockDefuser = true;

  // 1. Pre-define common ad-present flags & neutralize FuckAdBlock / BlockAdBlock.
  try {
    if (window.canRunAds === undefined) window.canRunAds = true;
    if (window.noAdBlock === undefined) window.noAdBlock = true;
    if (window.isAdBlockActive === undefined) window.isAdBlockActive = false;
    if (window.adblock === undefined) window.adblock = false;
    if (window.adBlockDetected === undefined) window.adBlockDetected = false;
    if (window.adblockDetected === undefined) window.adblockDetected = false;
    if (window.adBlockEnabled === undefined) window.adBlockEnabled = false;
    if (window.adsLoaded === undefined) window.adsLoaded = true;

    var abg = window.adsbygoogle;
    if (!abg) {
      abg = [];
      abg.loaded = true;
      abg.push = function () { return 1; };
      window.adsbygoogle = abg;
    } else if (abg.loaded === undefined) {
      abg.loaded = true;
    }

    var FakeDetector = function () {};
    FakeDetector.prototype = {
      check: function () { return false; },
      clearEvent: function () { return this; },
      emitEvent: function () { return this; },
      on: function (detected, fn) {
        if (!detected && typeof fn === 'function') { try { setTimeout(fn, 0); } catch (e) {} }
        return this;
      },
      onDetected: function () { return this; },
      onNotDetected: function (fn) {
        if (typeof fn === 'function') { try { setTimeout(fn, 0); } catch (e) {} }
        return this;
      },
      setOption: function () { return this; }
    };
    var fakeInst = new FakeDetector();
    ['FuckAdBlock', 'BlockAdBlock'].forEach(function (k) {
      try {
        Object.defineProperty(window, k, {
          configurable: true,
          get: function () { return FakeDetector; },
          set: function () {}
        });
      } catch (e) {}
    });
    ['fuckAdBlock', 'blockAdBlock', 'sniffAdBlock'].forEach(function (k) {
      try {
        Object.defineProperty(window, k, {
          configurable: true,
          get: function () { return fakeInst; },
          set: function () {}
        });
      } catch (e) {}
    });
  } catch (e) {}

  // 2. Bait-element stealth: keep real ads hidden, but make tiny empty ad-bait
  //    probes report normal dimensions and display:block so detectors pass.
  try {
    var BAIT_RE = /(?:^|[\s_-])(adsbox|adbox|pub_300x250|pub_728x90|text-ad|text_ad|textad|ad-banner|ad_banner|afs_ads|ad-unit|adsbygoogle|banner_ad|doubleclick|ad-placeholder|ad-slot-bait)(?:$|[\s_-])/i;
    function isEmptyBait(el) {
      if (!el || el.nodeType !== 1) return false;
      if (el.childElementCount > 0) return false;
      var txt = (el.textContent || '').trim();
      if (txt.length > 16) return false;
      var cls = typeof el.className === 'string' ? el.className : '';
      var id = el.id || '';
      return BAIT_RE.test(cls) || BAIT_RE.test(id);
    }

    var origOffsetH = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetHeight');
    var origClientH = Object.getOwnPropertyDescriptor(Element.prototype, 'clientHeight');
    var origOffsetW = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetWidth');
    var origOffsetParent = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetParent');

    if (origOffsetH && origOffsetH.get) {
      Object.defineProperty(HTMLElement.prototype, 'offsetHeight', {
        configurable: true,
        get: function () {
          var v = origOffsetH.get.call(this);
          return v === 0 && isEmptyBait(this) ? 1 : v;
        }
      });
    }
    if (origClientH && origClientH.get) {
      Object.defineProperty(Element.prototype, 'clientHeight', {
        configurable: true,
        get: function () {
          var v = origClientH.get.call(this);
          return v === 0 && isEmptyBait(this) ? 1 : v;
        }
      });
    }
    if (origOffsetW && origOffsetW.get) {
      Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
        configurable: true,
        get: function () {
          var v = origOffsetW.get.call(this);
          return v === 0 && isEmptyBait(this) ? 1 : v;
        }
      });
    }
    if (origOffsetParent && origOffsetParent.get) {
      Object.defineProperty(HTMLElement.prototype, 'offsetParent', {
        configurable: true,
        get: function () {
          var v = origOffsetParent.get.call(this);
          return v === null && isEmptyBait(this) ? (document.body || document.documentElement) : v;
        }
      });
    }

    var origGetCS = window.getComputedStyle;
    if (typeof origGetCS === 'function') {
      window.getComputedStyle = function (el, pseudo) {
        var cs = origGetCS.call(window, el, pseudo);
        try {
          if (cs && !pseudo && isEmptyBait(el) && (cs.display === 'none' || cs.visibility === 'hidden' || cs.height === '0px')) {
            return new Proxy(cs, {
              get: function (target, prop) {
                if (prop === 'display') return 'block';
                if (prop === 'visibility') return 'visible';
                if (prop === 'opacity') return '1';
                if (prop === 'height' || prop === 'width') return '1px';
                if (prop === 'getPropertyValue') {
                  return function (name) {
                    if (name === 'display') return 'block';
                    if (name === 'visibility') return 'visible';
                    if (name === 'height' || name === 'width') return '1px';
                    return target.getPropertyValue(name);
                  };
                }
                var val = target[prop];
                return typeof val === 'function' ? val.bind(target) : val;
              }
            });
          }
        } catch (e) {}
        return cs;
      };
    }
  } catch (e) {}

  // 3. Stealth fetch() fallback for known ad-probe URLs.
  try {
    var AD_PROBE_RE = /(?:googlesyndication\.com|doubleclick\.net|adservice\.google|googletagservices\.com|fuckadblock|blockadblock|getadmiral|\/pagead\/|\/ads\.js(?:\?|$))/i;
    if (typeof window.fetch === 'function') {
      var origFetch = window.fetch.bind(window);
      window.fetch = function (input, init) {
        var urlStr = '';
        try {
          urlStr = typeof input === 'string' ? input : (input && input.url ? String(input.url) : '');
        } catch (e) {}
        var p = origFetch(input, init);
        if (urlStr && AD_PROBE_RE.test(urlStr)) {
          return p.catch(function () {
            return new Response('/* */', {
              status: 200,
              statusText: 'OK',
              headers: { 'Content-Type': 'application/javascript' }
            });
          });
        }
        return p;
      };
    }
  } catch (e) {}

  // 4. Surgical anti-adblock modal / overlay remover (Arabic + English).
  //    Only removes high-z-index overlays / modals whose text explicitly asks
  //    the user to disable their ad blocker, then restores scroll & blur locks.
  try {
    var WALL_RE = new RegExp([
      'مانع الإعلانات', 'مانع الاعلانات', 'حاجب الإعلانات', 'حاجب الاعلانات',
      'إيقاف مانع', 'ايقاف مانع', 'أوقف مانع', 'اوقف مانع', 'تعطيل مانع', 'عطل مانع',
      'تم اكتشاف مانع', 'تستخدم مانع', 'اضافة مانع', 'إضافة مانع',
      'adblock detected', 'adblocker detected', 'ad blocker detected',
      'disable your ad blocker', 'disable your adblocker', 'disable adblock',
      'turn off your ad blocker', 'turn off adblock', 'turn off your adblocker',
      'please disable your ad', 'using an ad blocker', 'using an adblocker',
      'whitelist our site', 'whitelist this site', 'pause adblock'
    ].join('|'), 'i');

    function unlockPage() {
      try {
        var html = document.documentElement;
        var body = document.body;
        if (html) {
          if (html.style.overflow === 'hidden') html.style.setProperty('overflow', 'auto', 'important');
          html.classList.remove('swal2-shown', 'swal2-height-auto', 'modal-open', 'adblock-detected');
        }
        if (body) {
          if (body.style.overflow === 'hidden') body.style.setProperty('overflow', 'auto', 'important');
          if (body.style.position === 'fixed') body.style.setProperty('position', 'static', 'important');
          body.classList.remove('swal2-shown', 'swal2-height-auto', 'modal-open', 'adblock-detected');
          var kids = body.children;
          for (var i = 0; i < kids.length; i++) {
            var k = kids[i];
            if (k && k.style && k.style.filter && k.style.filter.indexOf('blur') !== -1) {
              k.style.setProperty('filter', 'none', 'important');
              k.style.setProperty('pointer-events', 'auto', 'important');
            }
          }
        }
      } catch (e) {}
    }

    function looksLikeOverlay(el) {
      if (!el || el.nodeType !== 1) return false;
      var tag = el.tagName;
      if (tag === 'HTML' || tag === 'BODY' || tag === 'HEAD' || tag === 'SCRIPT' || tag === 'STYLE' || tag === 'MAIN') return false;
      var cls = typeof el.className === 'string' ? el.className : '';
      var id = el.id || '';
      if (/(?:swal2-container|adblock|anti-ad|adb-modal|fc-ab-root|admiral)/i.test(cls + ' ' + id)) return true;
      try {
        var cs = window.getComputedStyle(el);
        if (!cs) return false;
        if (cs.position === 'fixed' || cs.position === 'sticky') {
          var z = parseInt(cs.zIndex, 10);
          if (!isNaN(z) && z >= 20) return true;
          var r = el.getBoundingClientRect();
          if (r.width >= window.innerWidth * 0.45 && r.height >= window.innerHeight * 0.35) return true;
        }
      } catch (e) {}
      return false;
    }

    function sweepOverlays() {
      if (!document.body) return;
      var removed = false;
      var candidates = document.querySelectorAll(
        'body > div, body > section, body > aside, .swal2-container, .modal, .modal-backdrop, .fc-ab-root, [id*="adblock" i], [class*="adblock" i], [id*="anti-ad" i], [class*="anti-ad" i]'
      );
      for (var i = 0; i < candidates.length; i++) {
        var el = candidates[i];
        if (!el || !el.isConnected) continue;
        var txt = (el.innerText || el.textContent || '').trim();
        if (!txt || txt.length > 1400) continue;
        if (WALL_RE.test(txt) && looksLikeOverlay(el)) {
          try {
            el.remove();
            removed = true;
          } catch (e) {}
        }
      }
      if (removed) {
        // Also clear any leftover modal backdrop.
        var backs = document.querySelectorAll('.modal-backdrop, .swal2-backdrop-show');
        for (var j = 0; j < backs.length; j++) {
          try { backs[j].remove(); } catch (e) {}
        }
        unlockPage();
      }
    }

    var sweepTimer = null;
    function scheduleSweep() {
      if (sweepTimer) return;
      sweepTimer = setTimeout(function () {
        sweepTimer = null;
        sweepOverlays();
      }, 150);
    }

    function startObserver() {
      sweepOverlays();
      setTimeout(sweepOverlays, 1200);
      setTimeout(sweepOverlays, 3000);
      try {
        var target = document.body || document.documentElement;
        if (target && window.MutationObserver) {
          var obs = new MutationObserver(function (muts) {
            for (var i = 0; i < muts.length; i++) {
              if (muts[i].addedNodes && muts[i].addedNodes.length) {
                scheduleSweep();
                return;
              }
            }
          });
          obs.observe(target, { childList: true, subtree: true });
        }
      } catch (e) {}
    }

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', startObserver, { once: true });
    } else {
      startObserver();
    }
  } catch (e) {}
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn u(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    #[test]
    fn blocked_ad_scripts_return_200_ok_surrogates() {
        let abg = surrogate_for_blocked(
            &u("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js"),
            ResourceType::Script,
        );
        assert_eq!(abg.status, 200);
        assert!(abg.content_type.contains("javascript"));
        assert!(std::str::from_utf8(abg.body).unwrap().contains("adsbygoogle"));

        let gpt = surrogate_for_blocked(
            &u("https://securepubads.g.doubleclick.net/tag/js/gpt.js"),
            ResourceType::Script,
        );
        assert_eq!(gpt.status, 200);
        assert!(std::str::from_utf8(gpt.body).unwrap().contains("googletag"));

        let fab = surrogate_for_blocked(
            &u("https://cdn.example.com/fuckadblock.min.js"),
            ResourceType::Script,
        );
        assert_eq!(fab.status, 200);
        assert!(std::str::from_utf8(fab.body).unwrap().contains("FuckAdBlock"));

        let generic = surrogate_for_blocked(
            &u("https://ads.example.net/banner.js"),
            ResourceType::Script,
        );
        assert_eq!(generic.status, 200);
        assert_eq!(generic.body, EMPTY_JS);
    }

    #[test]
    fn blocked_xhr_and_images_return_clean_200_ok() {
        let xhr = surrogate_for_blocked(
            &u("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js"),
            ResourceType::XmlHttpRequest,
        );
        assert_eq!(xhr.status, 200);

        let json = surrogate_for_blocked(
            &u("https://ads.example.com/config.json"),
            ResourceType::XmlHttpRequest,
        );
        assert_eq!(json.status, 200);
        assert!(json.content_type.contains("json"));
        assert_eq!(json.body, b"{}");

        let img = surrogate_for_blocked(
            &u("https://ad.doubleclick.net/pixel.gif"),
            ResourceType::Image,
        );
        assert_eq!(img.status, 200);
        assert_eq!(img.content_type, "image/gif");
        assert!(img.body.starts_with(b"GIF89a"));
    }

    #[test]
    fn blocked_top_level_document_uses_204() {
        let doc = surrogate_for_blocked(
            &u("https://popunder.ads.example/click"),
            ResourceType::Document,
        );
        assert_eq!(doc.status, 204);
    }

    #[test]
    fn defuser_script_covers_arabic_and_english_walls_and_baits() {
        let js = anti_adblock_defuser_script();
        assert!(js.contains("مانع الإعلانات"));
        assert!(js.contains("مانع الاعلانات"));
        assert!(js.contains("adblock detected"));
        assert!(js.contains("FuckAdBlock"));
        assert!(js.contains("isEmptyBait"));
        assert!(js.contains("window.adsbygoogle"));
    }
}
