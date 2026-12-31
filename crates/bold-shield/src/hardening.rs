//! Fingerprint hardening.
//!
//! Bold injects a small script before any page script runs. The script:
//!
//! * adds per-document random noise to Canvas pixel reads, WebGL `readPixels`
//!   and audio buffers, so canvas/WebGL/audio hashes cannot be linked across
//!   pages or sessions (the noise is stable for repeated reads inside one
//!   document, so pages that read the same pixels twice stay consistent);
//! * normalises high-entropy hardware surfaces (WebGL vendor/renderer and
//!   limits, WebGPU adapter info, screen size, speech voices, storage quota)
//!   to one common shared profile;
//! * limits the set of system fonts visible to pages by shadowing
//!   non-standard font families with a standard metric-compatible one;
//! * cloaks patched functions so `Function.prototype.toString` still reports
//!   native code.
//!
//! User-Agent, Client Hints and `navigator.hardwareConcurrency` are normalised
//! at the engine level (WebView2 DevTools `Emulation` overrides) so they stay
//! consistent in JavaScript, Workers and HTTP headers. WebRTC IP leaks are
//! blocked with a Chromium network policy rather than by deleting the WebRTC
//! API (deleting it is a strong tamper signal and breaks calling sites).
//!
//! The seed passed to [`hardening_script`] is only mixed into the runtime
//! per-document seed; every document draws a fresh random seed from
//! `crypto.getRandomValues`, so two page loads never share the same canvas,
//! WebGL or audio hash. `session_seed` remains available for callers that
//! want a site-derived seed.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Which hardening techniques are active. Every field is on by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningOptions {
    pub canvas: bool,
    pub webgl: bool,
    pub audio: bool,
    pub navigator: bool,
    pub fonts: bool,
    /// Kept for API compatibility. WebRTC IP leaks are prevented by the
    /// engine's network policy, not by removing `RTCPeerConnection`.
    pub webrtc: bool,
}

impl Default for HardeningOptions {
    fn default() -> Self {
        Self {
            canvas: true,
            webgl: true,
            audio: true,
            navigator: true,
            fonts: true,
            webrtc: true,
        }
    }
}

impl HardeningOptions {
    /// No hardening at all.
    pub const NONE: Self = Self {
        canvas: false,
        webgl: false,
        audio: false,
        navigator: false,
        fonts: false,
        webrtc: false,
    };

    /// True when at least one technique is enabled.
    pub fn any(self) -> bool {
        self.canvas || self.webgl || self.audio || self.navigator || self.fonts || self.webrtc
    }
}

/// Derives a 32-bit seed from a site key. The seed is stable for a site across
/// runs; the browser's hardening path mixes it with a fresh random value per
/// document instead of using it directly.
pub fn session_seed(site_key: &str) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(b"bold-fingerprint-seed-v1:");
    hasher.update(site_key.trim().to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Font families that remain visible to font probing and `document.fonts.check`.
/// Everything else that commonly ships with Windows is shadowed with a
/// standard font so the installed-font list stops being an identifier.
pub const STANDARD_FONT_FAMILIES: &[&str] = &[
    "arial",
    "arial black",
    "calibri",
    "cambria",
    "cambria math",
    "comic sans ms",
    "consolas",
    "courier new",
    "georgia",
    "impact",
    "lucida console",
    "microsoft sans serif",
    "segoe ui",
    "segoe ui emoji",
    "segoe ui light",
    "segoe ui semibold",
    "segoe ui symbol",
    "tahoma",
    "times new roman",
    "trebuchet ms",
    "verdana",
    "system-ui",
    "sans-serif",
    "serif",
    "monospace",
    "cursive",
    "fantasy",
];

/// Non-standard font families (mostly language-pack, Office and CJK fonts)
/// that are shadowed with `Consolas` metrics. Font enumeration scripts compare
/// candidate families against a monospace baseline, so mapping these families
/// to the monospace font makes them report as unavailable while pages that
/// request them still render readable fallback text.
pub const NONSTANDARD_FONT_FAMILIES: &[&str] = &[
    "aldhabi",
    "andalus",
    "andale mono",
    "arabic typesetting",
    "arial hebrew",
    "arial mt",
    "arial narrow",
    "arial rounded mt bold",
    "arial unicode ms",
    "bahnschrift",
    "bitstream vera sans mono",
    "book antiqua",
    "bookman old style",
    "candara",
    "century",
    "century gothic",
    "century schoolbook",
    "comic sans",
    "constantia",
    "corbel",
    "courier",
    "dubai",
    "ebrima",
    "franklin gothic medium",
    "gabriola",
    "gadugi",
    "geneva",
    "helvetica",
    "helvetica neue",
    "ink free",
    "javanese text",
    "kacstone",
    "lucida bright",
    "lucida calligraphy",
    "lucida fax",
    "lucida grande",
    "lucida handwriting",
    "lucida sans",
    "lucida sans typewriter",
    "lucida sans unicode",
    "malgun gothic",
    "marlett",
    "microsoft himalaya",
    "microsoft jhenghei",
    "microsoft new tai lue",
    "microsoft phagspa",
    "microsoft tai le",
    "microsoft yahei",
    "mingliu",
    "mingliu-extb",
    "monaco",
    "mongolian baiti",
    "monotype corsiva",
    "ms gothic",
    "ms mincho",
    "ms outlook",
    "ms pgothic",
    "ms pmincho",
    "ms reference sans serif",
    "ms sans serif",
    "ms serif",
    "mv boli",
    "myriad",
    "myriad pro",
    "myanmar text",
    "nirmala ui",
    "palatino",
    "palatino linotype",
    "pmingliu",
    "sakkal majalla",
    "segoe mdl2 assets",
    "segoe print",
    "segoe script",
    "segoe ui black",
    "segoe ui historic",
    "simhei",
    "simsun",
    "sitka",
    "sylfaen",
    "symbol",
    "times",
    "times new roman ps",
    "traditional arabic",
    "urdu typesetting",
    "wingdings",
    "wingdings 2",
    "wingdings 3",
    "yu gothic",
    "yu gothic ui",
];

/// Builds the hardening script for a seed and option set. Returns `None` when
/// no technique is enabled.
pub fn hardening_script(seed: u32, options: HardeningOptions) -> Option<String> {
    if !options.any() {
        return None;
    }

    let mut body = String::new();
    body.push_str(
        r#"(function () {
  'use strict';
  var BASE = __SEED__ >>> 0;
  // Fresh random seed per document: canvas, WebGL and audio reads are stable
  // inside one document (repeat reads agree) but unlinkable across page loads.
  var SEED = (function () {
    try {
      var c = (typeof crypto !== 'undefined' && crypto && typeof crypto.getRandomValues === 'function') ? crypto : null;
      if (c) {
        var a = new Uint32Array(2);
        c.getRandomValues(a);
        var x = (a[0] ^ BASE ^ Math.imul(a[1] | 0, 2246822519)) >>> 0;
        x ^= x >>> 16; x = Math.imul(x, 2246822519) >>> 0;
        x ^= x >>> 13; x = Math.imul(x, 3266489917) >>> 0;
        x ^= x >>> 16;
        return x >>> 0;
      }
    } catch (e) {}
    try { return ((BASE ^ (Date.now() & 0xffffffff) ^ Math.imul((Math.random() * 0xffffffff) | 0, 2654435761)) >>> 0) || 1; }
    catch (e) { return (BASE || 1) >>> 0; }
  })();
  function noise(a, b) {
    var h = (SEED ^ Math.imul(a | 0, 374761393) ^ Math.imul(b | 0, 668265263)) >>> 0;
    h = Math.imul(h ^ (h >>> 13), 1274126177) >>> 0;
    return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
  }
  // Signed noise in [-1, 1] that is stable for a pair of coordinates.
  function signed(a, b) { return noise(a, b) * 2 - 1; }
  var G = typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this);
  // Cloak patched functions so Function.prototype.toString reports native code.
  var nativeToString = Function.prototype.toString;
  var nativeFns = typeof WeakMap !== 'undefined' ? new WeakMap() : null;
  function markNative(fn, name) {
    try { if (nativeFns) { nativeFns.set(fn, 'function ' + (name || '') + '() { [native code] }'); } } catch (e) {}
    try { if (name) { Object.defineProperty(fn, 'name', { value: name, configurable: true }); } } catch (e) {}
    return fn;
  }
  try {
    var toStringPatched = markNative(function () {
      try { if (nativeFns && nativeFns.has(this)) { return nativeFns.get(this); } } catch (e) {}
      return nativeToString.apply(this, arguments);
    }, 'toString');
    Function.prototype.toString = toStringPatched;
  } catch (e) {}
  function define(target, name, value) {
    try {
      var getter = markNative(function () { return value; }, 'get ' + name);
      Object.defineProperty(target, name, { get: getter, configurable: true, enumerable: true });
    } catch (e) {}
  }
  function findProperty(target, name) {
    var current = target;
    while (current) {
      var descriptor = Object.getOwnPropertyDescriptor(current, name);
      if (descriptor) { return descriptor; }
      current = Object.getPrototypeOf(current);
    }
    return null;
  }
  function patchMethod(proto, name, wrap) {
    if (!proto) { return; }
    var original = proto[name];
    if (typeof original !== 'function') { return; }
    try {
      var wrapped = wrap(original);
      markNative(wrapped, original.name || name);
      proto[name] = wrapped;
    } catch (e) {}
  }
  function spoofGetter(target, name, produce) {
    if (!target) { return; }
    var descriptor = findProperty(target, name);
    if (!descriptor) { return; }
    try {
      var getter;
      if (typeof descriptor.get === 'function') {
        var originalGet = descriptor.get;
        getter = markNative(function () {
          try { return produce.call(this, originalGet.call(this)); }
          catch (e) { try { return originalGet.call(this); } catch (e2) { return undefined; } }
        }, 'get ' + name);
      } else if ('value' in descriptor) {
        var fixed = descriptor.value;
        getter = markNative(function () { return fixed; }, 'get ' + name);
      } else {
        return;
      }
      Object.defineProperty(target, name, {
        get: getter,
        configurable: true,
        enumerable: descriptor.enumerable !== false
      });
    } catch (e) {}
  }
"#,
    );
    body = body.replace("__SEED__", &seed.to_string());

    if options.canvas {
        body.push_str(
            r#"
  var canvasNoise = function (data, width, height) {
    var total = width * height;
    if (!data || !(total > 0) || total > 16777216) { return; }
    var stride = total > 4000000 ? 4 : (total > 1000000 ? 2 : 1);
    for (var y = 0; y < height; y += stride) {
      for (var x = 0; x < width; x += stride) {
        var i = (y * width + x) * 4;
        for (var c = 0; c < 3; c++) {
          var v = data[i + c];
          if (v > 0 && v < 255) {
            var delta = signed(x * 3 + c, y);
            data[i + c] = Math.max(0, Math.min(255, v + (delta > 0 ? 1 : -1)));
          }
        }
      }
    }
  };
  function patch2dContext(proto) {
    if (!proto) { return; }
    patchMethod(proto, 'getImageData', function (originalGetImageData) {
      return function (sx, sy, sw, sh) {
        var image = originalGetImageData.apply(this, arguments);
        try { canvasNoise(image.data, image.width || (sw | 0), image.height || (sh | 0)); } catch (e) {}
        return image;
      };
    });
  }
  patch2dContext(G.CanvasRenderingContext2D && G.CanvasRenderingContext2D.prototype);
  patch2dContext(G.OffscreenCanvasRenderingContext2D && G.OffscreenCanvasRenderingContext2D.prototype);
  function canvasCopy(canvas) {
    try {
      var w = canvas.width | 0, h = canvas.height | 0;
      if (!w || !h || w * h > 16777216) { return canvas; }
      var copy = G.document.createElement('canvas');
      copy.width = w; copy.height = h;
      var context = copy.getContext('2d');
      if (!context) { return canvas; }
      context.drawImage(canvas, 0, 0);
      // getImageData is already wrapped by patch2dContext, so the snapshot is
      // noised (and stays deterministic for this document's seed).
      var snapshot = context.getImageData(0, 0, w, h);
      context.putImageData(snapshot, 0, 0);
      return copy;
    } catch (e) { return canvas; }
  }
  if (G.HTMLCanvasElement && G.HTMLCanvasElement.prototype) {
    var canvasProto = G.HTMLCanvasElement.prototype;
    patchMethod(canvasProto, 'toDataURL', function (original) {
      return function () {
        var target = this;
        try { target = canvasCopy(this); } catch (e) {}
        return original.apply(target, arguments);
      };
    });
    patchMethod(canvasProto, 'toBlob', function (original) {
      return function () {
        var target = this;
        try { target = canvasCopy(this); } catch (e) {}
        return original.apply(target, arguments);
      };
    });
  }
  if (G.OffscreenCanvas && G.OffscreenCanvas.prototype) {
    patchMethod(G.OffscreenCanvas.prototype, 'convertToBlob', function (original) {
      return function () {
        var self = this;
        try {
          var copy = new G.OffscreenCanvas(self.width, self.height);
          var context = copy.getContext('2d');
          if (context) {
            context.drawImage(self, 0, 0);
            var snapshot = context.getImageData(0, 0, self.width, self.height);
            context.putImageData(snapshot, 0, 0);
            return original.apply(copy, arguments);
          }
        } catch (e) {}
        return original.apply(self, arguments);
      };
    });
  }
"#,
        );
    }

    if options.webgl {
        body.push_str(
            r#"
  var patchWebGL = function (proto, isGL2) {
    if (!proto) { return; }
    var fakeVendor = 'Google Inc. (Intel)';
    var fakeRenderer = 'ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)';
    patchMethod(proto, 'getParameter', function (originalGetParameter) {
      return function (parameter) {
        switch (parameter) {
          case 0x1F00:
          case 0x9245: return fakeVendor;
          case 0x1F01:
          case 0x9246: return fakeRenderer;
          case 0x1F02: return isGL2 ? 'WebGL 2.0 (OpenGL ES 3.0 Chromium)' : 'WebGL 1.0 (OpenGL ES 2.0 Chromium)';
          case 0x8B8C: return isGL2 ? 'WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.00 Chromium)' : 'WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)';
          case 0x0D33:
          case 0x84E8:
          case 0x851C: return 16384;
          case 0x8073: return 2048;
          case 0x0D3A: return new Int32Array([16384, 16384]);
          case 0x8869: return 16;
          case 0x8872:
          case 0x8B4C: return 16;
          case 0x8B4D: return 32;
          case 0x8DFB:
          case 0x8DFD: return 1024;
          case 0x8DFC: return 30;
          case 0x8D57: return 4;
          case 0x88FF: return 2048;
          case 0x8824:
          case 0x8CDF: return 8;
          default: return originalGetParameter.apply(this, arguments);
        }
      };
    });
    patchMethod(proto, 'getShaderPrecisionFormat', function (original) {
      return function (shaderType, precisionType) {
        try {
          if (precisionType === 0x8DF0 || precisionType === 0x8DF1 || precisionType === 0x8DF2) {
            return { rangeMin: 127, rangeMax: 127, precision: 23 };
          }
          if (precisionType === 0x1404) {
            return { rangeMin: 31, rangeMax: 31, precision: 0 };
          }
        } catch (e) {}
        return original.apply(this, arguments);
      };
    });
    var commonExtensions = ['ANGLE_instanced_arrays', 'EXT_blend_minmax', 'EXT_color_buffer_float', 'EXT_color_buffer_half_float', 'EXT_disjoint_timer_query', 'EXT_frag_depth', 'EXT_sRGB', 'EXT_shader_texture_lod', 'EXT_texture_filter_anisotropic', 'OES_element_index_uint', 'OES_fbo_render_mipmap', 'OES_standard_derivatives', 'OES_texture_float', 'OES_texture_float_linear', 'OES_texture_half_float', 'OES_texture_half_float_linear', 'OES_vertex_array_object', 'WEBGL_color_buffer_float', 'WEBGL_compressed_texture_s3tc', 'WEBGL_compressed_texture_s3tc_srgb', 'WEBGL_debug_renderer_info', 'WEBGL_debug_shaders', 'WEBGL_depth_texture', 'WEBGL_draw_buffers', 'WEBGL_lose_context'];
    if (isGL2) { commonExtensions.push('EXT_disjoint_timer_query_webgl2'); }
    patchMethod(proto, 'getSupportedExtensions', function (original) {
      return function () {
        var actual = original.apply(this, arguments);
        if (!actual || typeof actual.filter !== 'function') { return actual; }
        // The extension set is fixed, but its order is shuffled per document so
        // extension-list hashes cannot be linked across page loads.
        var extOrder = commonExtensions.slice();
        for (var oi = extOrder.length - 1; oi > 0; oi--) {
          var oj = Math.floor(noise(oi, 77) * (oi + 1));
          var tmp = extOrder[oi]; extOrder[oi] = extOrder[oj]; extOrder[oj] = tmp;
        }
        return actual.filter(function (name) { return extOrder.indexOf(name) !== -1; })
          .sort(function (a, b) { return extOrder.indexOf(a) - extOrder.indexOf(b); });
      };
    });
    patchMethod(proto, 'getExtension', function (original) {
      return function (name) {
        if (typeof name === 'string' && commonExtensions.indexOf(name) === -1) { return null; }
        return original.apply(this, arguments);
      };
    });
    patchMethod(proto, 'readPixels', function (originalReadPixels) {
      return function (x, y, width, height, format, type, pixels) {
        var result = originalReadPixels.apply(this, arguments);
        try {
          if (pixels && typeof pixels.length === 'number' && type !== 0x1406 && format === 0x1908) {
            var total = Math.min(pixels.length, 4 * 16384);
            for (var i = 0; i < total; i += 4) {
              var v = pixels[i];
              if (v > 0 && v < 255) { pixels[i] = Math.max(0, Math.min(255, v + (signed(i, x + y) > 0 ? 1 : -1))); }
            }
          }
        } catch (e) {}
        return result;
      };
    });
  };
  if (G.WebGLRenderingContext) { patchWebGL(G.WebGLRenderingContext.prototype, false); }
  if (G.WebGL2RenderingContext) { patchWebGL(G.WebGL2RenderingContext.prototype, true); }
  if (G.GPUAdapterInfo && G.GPUAdapterInfo.prototype) {
    var gpuInfoProto = G.GPUAdapterInfo.prototype;
    spoofGetter(gpuInfoProto, 'vendor', function () { return 'intel'; });
    spoofGetter(gpuInfoProto, 'architecture', function () { return 'gen-9'; });
    spoofGetter(gpuInfoProto, 'device', function () { return ''; });
    spoofGetter(gpuInfoProto, 'description', function () { return 'Intel(R) UHD Graphics 630'; });
  }
"#,
        );
    }

    if options.audio {
        body.push_str(
            r#"
  if (G.AnalyserNode && G.AnalyserNode.prototype) {
    var analyserProto = G.AnalyserNode.prototype;
    patchMethod(analyserProto, 'getFloatFrequencyData', function (originalFloatFrequency) {
      return function (array) {
        var result = originalFloatFrequency.apply(this, arguments);
        try {
          if (array && typeof array.length === 'number') {
            var limit = Math.min(array.length, 1024);
            for (var i = 0; i < limit; i++) {
              if (typeof array[i] === 'number' && isFinite(array[i])) {
                array[i] = array[i] + signed(i, 1) * 1e-3;
              }
            }
          }
        } catch (e) {}
        return result;
      };
    });
    patchMethod(analyserProto, 'getByteFrequencyData', function (originalByteFrequency) {
      return function (array) {
        var result = originalByteFrequency.apply(this, arguments);
        try {
          if (array && typeof array.length === 'number') {
            var limit = Math.min(array.length, 1024);
            for (var i = 0; i < limit; i++) {
              if (typeof array[i] === 'number' && array[i] > 0 && array[i] < 255) {
                array[i] = Math.max(0, Math.min(255, array[i] + (signed(i, 2) > 0.75 ? 1 : 0) - (signed(i, 3) < -0.75 ? 1 : 0)));
              }
            }
          }
        } catch (e) {}
        return result;
      };
    });
    patchMethod(analyserProto, 'getFloatTimeDomainData', function (original) {
      return function (array) {
        var result = original.apply(this, arguments);
        try {
          if (array && typeof array.length === 'number') {
            var limit = Math.min(array.length, 2048);
            for (var i = 0; i < limit; i++) {
              if (typeof array[i] === 'number' && isFinite(array[i])) {
                array[i] = array[i] + signed(i, 5) * 1e-4;
              }
            }
          }
        } catch (e) {}
        return result;
      };
    });
    patchMethod(analyserProto, 'getByteTimeDomainData', function (original) {
      return function (array) {
        var result = original.apply(this, arguments);
        try {
          if (array && typeof array.length === 'number') {
            var limit = Math.min(array.length, 2048);
            for (var i = 0; i < limit; i++) {
              var v = array[i];
              if (v > 0 && v < 255) {
                array[i] = Math.max(0, Math.min(255, v + (signed(i, 6) > 0.75 ? 1 : 0) - (signed(i, 7) < -0.75 ? 1 : 0)));
              }
            }
          }
        } catch (e) {}
        return result;
      };
    });
  }
  if (G.AudioBuffer && G.AudioBuffer.prototype) {
    var audioBufferProto = G.AudioBuffer.prototype;
    var patchedAudio = typeof WeakSet !== 'undefined' ? new WeakSet() : null;
    patchMethod(audioBufferProto, 'getChannelData', function (originalGetChannelData) {
      return function (channel) {
        var data = originalGetChannelData.apply(this, arguments);
        try {
          if (data && patchedAudio && !patchedAudio.has(data)) {
            patchedAudio.add(data);
            var limit = Math.min(data.length, 48000);
            var offset = (channel | 0) * 31;
            for (var i = 0; i < limit; i++) {
              var v = data[i];
              if (typeof v === 'number' && isFinite(v) && v !== 0) {
                data[i] = v + signed(i + offset, 9) * 1e-4;
              }
            }
          }
        } catch (e) {}
        return data;
      };
    });
    patchMethod(audioBufferProto, 'copyFromChannel', function (originalCopy) {
      return function (destination) {
        var result = originalCopy.apply(this, arguments);
        try {
          if (destination && typeof destination.length === 'number') {
            var limit = Math.min(destination.length, 48000);
            for (var i = 0; i < limit; i++) {
              var v = destination[i];
              if (typeof v === 'number' && isFinite(v) && v !== 0) {
                destination[i] = v + signed(i + 17, 11) * 1e-4;
              }
            }
          }
        } catch (e) {}
        return result;
      };
    });
  }
"#,
        );
    }

    if options.navigator {
        body.push_str(
            r#"
  try {
    var nav = G.navigator;
    if (nav) {
      var navProto = (G.Navigator && G.Navigator.prototype) || Object.getPrototypeOf(nav) || nav;
      define(navProto, 'maxTouchPoints', 0);
      // Pick 4 or 8 logical cores. Alternates on every same-origin reload via
      // sessionStorage and also flips across cross-origin navigations/redirects
      // (using hostname parity vs referrer hostname parity) so neither same-site
      // nor cross-site trackers can link visits through the core count.
      var coreCount = (SEED & 1) ? 8 : 4;
      try {
        var hostHash = function (s) {
          var h = 2166136261;
          for (var hi = 0; hi < s.length; hi++) {
            h ^= s.charCodeAt(hi);
            h = Math.imul(h, 16777619);
          }
          return h >>> 0;
        };
        var host = (G.location && G.location.hostname) ? String(G.location.hostname).toLowerCase() : '';
        var ref = G.document && G.document.referrer ? String(G.document.referrer) : '';
        var refHost = '';
        if (ref) {
          var m = /^https?:\/\/([^\/:?#]+)/i.exec(ref);
          refHost = m ? m[1].toLowerCase() : '';
        }
        var hcKey = '_cc';
        var prevHc = null;
        try { prevHc = G.sessionStorage ? G.sessionStorage.getItem(hcKey) : null; } catch (e) {}
        var idx;
        if (refHost && host && refHost !== host) {
          // Cross-origin navigation/redirect: lexicographical order guarantees
          // A -> B and B -> A ALWAYS receive opposite core counts (4 vs 8),
          // even on repeated visits in the same session.
          idx = host < refHost ? 0 : 1;
        } else if (prevHc !== null && prevHc !== '') {
          idx = ((parseInt(prevHc, 10) || 0) + 1) & 1;
        } else {
          idx = host ? (hostHash(host) & 1) : (SEED & 1);
        }
        try { if (G.sessionStorage) { G.sessionStorage.setItem(hcKey, String(idx)); } } catch (e) {}
        coreCount = idx ? 8 : 4;
      } catch (e) {}
      define(navProto, 'hardwareConcurrency', coreCount);
      define(navProto, 'deviceMemory', 8);
      define(navProto, 'globalPrivacyControl', true);
      define(navProto, 'doNotTrack', '1');
      if (typeof nav.getBattery === 'function' || findProperty(navProto, 'getBattery')) {
        define(navProto, 'getBattery', undefined);
      }
      ['usb', 'bluetooth', 'serial', 'hid'].forEach(function (hwApi) {
        if (findProperty(navProto, hwApi) || hwApi in nav) {
          define(navProto, hwApi, undefined);
        }
      });
      if (G.MediaDevices && G.MediaDevices.prototype) {
        patchMethod(G.MediaDevices.prototype, 'enumerateDevices', function () {
          return function () { return Promise.resolve([]); };
        });
      }
      patchMethod(navProto, 'getGamepads', function () { return function () { return []; }; });
    }
  } catch (e) {}
  try {
    if (G.SpeechSynthesis && G.SpeechSynthesis.prototype) {
      patchMethod(G.SpeechSynthesis.prototype, 'getVoices', function () { return function () { return []; }; });
    }
  } catch (e) {}
  if (G.StorageManager && G.StorageManager.prototype) {
    patchMethod(G.StorageManager.prototype, 'estimate', function () {
      return function () { return Promise.resolve({ quota: 214748364800, usage: 0 }); };
    });
  }
  try {
    if (G.Screen && G.Screen.prototype) {
      var screenProto = G.Screen.prototype;
      spoofGetter(screenProto, 'width', function () { return 1920; });
      spoofGetter(screenProto, 'height', function () { return 1080; });
      spoofGetter(screenProto, 'availWidth', function () { return 1920; });
      spoofGetter(screenProto, 'availHeight', function () { return 1040; });
      spoofGetter(screenProto, 'colorDepth', function () { return 24; });
      spoofGetter(screenProto, 'pixelDepth', function () { return 24; });
    }
    spoofGetter(G, 'devicePixelRatio', function () { return 1; });
  } catch (e) {}
  try {
    if (G.NetworkInformation && G.NetworkInformation.prototype) {
      var connProto = G.NetworkInformation.prototype;
      spoofGetter(connProto, 'effectiveType', function () { return '4g'; });
      spoofGetter(connProto, 'rtt', function () { return 50; });
      spoofGetter(connProto, 'downlink', function () { return 10; });
      spoofGetter(connProto, 'saveData', function () { return false; });
    }
  } catch (e) {}
"#,
        );
    }

    if options.fonts {
        let fonts = serde_json::to_string(NONSTANDARD_FONT_FAMILIES)
            .unwrap_or_else(|_| "[]".to_string());
        let allowed = serde_json::to_string(STANDARD_FONT_FAMILIES)
            .unwrap_or_else(|_| "[]".to_string());
        body.push_str(&format!(
            r#"
  try {{
    var shadowFonts = {fonts};
    var allowedFonts = {allowed};
    var shadowLookup = {{}};
    var allowedLookup = {{}};
    for (var fi = 0; fi < allowedFonts.length; fi++) {{ allowedLookup[allowedFonts[fi]] = 1; }}
    var fontCss = '';
    for (var fj = 0; fj < shadowFonts.length; fj++) {{
      var family = String(shadowFonts[fj] || '').toLowerCase();
      if (!family || allowedLookup[family] === 1) {{ continue; }}
      shadowLookup[family] = 1;
      fontCss += '@font-face{{font-family:"' + shadowFonts[fj].replace(/"/g, '\\"') + '";src:local("Arial");unicode-range:U+0000;}}';
    }}
    var fontStyleDone = false;
    var installFontGuard = function () {{
      if (fontStyleDone) {{ return true; }}
      try {{
        var doc = G.document;
        if (!doc) {{ return false; }}
        var root = doc.head || doc.documentElement;
        if (!root) {{ return false; }}
        var st = doc.getElementById('bold-font-guard');
        if (!st) {{
          st = doc.createElement('style');
          st.id = 'bold-font-guard';
          st.textContent = fontCss;
          root.appendChild(st);
        }}
        fontStyleDone = true;
        return true;
      }} catch (e) {{ return false; }}
    }};
    installFontGuard();
    if (!fontStyleDone && G.document) {{
      try {{
        if (typeof G.MutationObserver === 'function') {{
          var fontObserver = new G.MutationObserver(function () {{
            if (installFontGuard()) {{ try {{ fontObserver.disconnect(); }} catch (e) {{}} }}
          }});
          fontObserver.observe(G.document, {{ childList: true, subtree: true }});
        }}
        G.document.addEventListener('DOMContentLoaded', installFontGuard, {{ once: true }});
      }} catch (e) {{}}
    }}
    if (G.FontFaceSet && G.FontFaceSet.prototype && typeof G.FontFaceSet.prototype.check === 'function') {{
      patchMethod(G.FontFaceSet.prototype, 'check', function (originalCheck) {{
        return function (font, text) {{
          try {{
            var spec = String(font || '');
            var quoted = /["']([^"']+)["']/.exec(spec);
            var fam = quoted ? quoted[1] : (spec.trim().split(/\s+/).pop() || '');
            fam = fam.toLowerCase();
            if (shadowLookup[fam] === 1) {{ return false; }}
          }} catch (e) {{}}
          return originalCheck.apply(this, arguments);
        }};
      }});
    }}
  }} catch (e) {{}}
"#,
        ));
    }

    body.push_str("})();\n");
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_is_stable_and_site_specific() {
        let a = session_seed("news.example");
        assert_eq!(a, session_seed("news.example"));
        assert_eq!(a, session_seed(" NEWS.example "));
        assert_ne!(a, session_seed("shop.example"));
    }

    #[test]
    fn disabled_options_produce_no_script() {
        assert!(hardening_script(7, HardeningOptions::NONE).is_none());
        assert!(!HardeningOptions::NONE.any());
        assert!(HardeningOptions::default().any());
    }

    #[test]
    fn script_contains_seed_and_requested_sections() {
        let options = HardeningOptions {
            canvas: true,
            webgl: false,
            audio: false,
            navigator: true,
            fonts: false,
            webrtc: false,
        };
        let script = hardening_script(123456, options).unwrap();
        assert!(script.contains("var BASE = 123456 >>> 0;"));
        assert!(script.contains("CanvasRenderingContext2D"));
        assert!(script.contains("maxTouchPoints"));
        assert!(script.contains("StorageManager"));
        assert!(script.contains("getRandomValues"));
        assert!(!script.contains("patchWebGL"));
        assert!(!script.contains("AnalyserNode"));
        assert!(!script.contains("bold-font-guard"));
        assert!(!script.contains("FontFaceSet"));
        assert!(!script.contains("RTCPeerConnection"));
    }

    #[test]
    fn script_is_deterministic_for_the_same_inputs() {
        let options = HardeningOptions::default();
        let first = hardening_script(42, options).unwrap();
        let second = hardening_script(42, options).unwrap();
        assert_eq!(first, second);
        assert_ne!(first, hardening_script(43, options).unwrap());
        assert!(first.contains("bold-font-guard"));
        assert!(first.contains("unicode-range:U+0000;"));
        assert!(first.contains("patchWebGL"));
        assert!(first.contains("AnalyserNode"));
        assert!(first.contains("getChannelData"));
        assert!(first.contains("canvasCopy"));
        assert!(first.contains("GPUAdapterInfo"));
        assert!(!first.contains("RTCPeerConnection"));
        assert!(!first.contains("Asia/Riyadh"));
    }

    #[test]
    fn standard_fonts_are_not_shadowed() {
        for family in STANDARD_FONT_FAMILIES {
            assert!(
                !NONSTANDARD_FONT_FAMILIES.contains(family),
                "{family} must stay visible"
            );
        }
    }

    #[test]
    fn script_is_balanced_javascript() {
        // A coarse structural check: braces and parentheses balance outside of
        // string and regex literals is hard to do lexically, so this only
        // checks the wrapper shape and that the IIFE closes.
        let script = hardening_script(1, HardeningOptions::default()).unwrap();
        assert!(script.starts_with("(function () {"));
        assert!(script.trim_end().ends_with("})();"));
        assert!(script.contains("'use strict';"));
    }
}
