'use strict';
// AndroWall Layer 4 - fixed Frida hook set (baseline v0.3). ASCII only.
// Output: one line per event: EVT {"t":..., "capability":..., "api":..., "detail":...}
// v0.2: network_connect only for http/https/ftp URLs (jar:/file: are local reads);
//       hide_icon only when a LAUNCHER activity is disabled, other disabled
//       components become the neutral event component_disable.
// v0.3: dynamic_code_loading also from PathClassLoader.$init and DexFile.loadDex.
//       detail = the dex path list (':'-separated, up to 600 chars) so the runner can
//       pull and YARA-scan the loaded files (sandbox/dropped_files.py splits on ':').
//       PathClassLoader / loadDex paths under /system, /system_ext, /apex, /vendor,
//       /product and /data/app are dropped: every app gets a PathClassLoader for its
//       own installed base.apk (and the WebView provider); that is not runtime loading.
//       DexClassLoader keeps every path.
// v0.4: WebView: loadUrl / postUrl of remote http(s) pages -> webview_remote (detail = URL),
//       addJavascriptInterface -> js_bridge (detail = JS name). Phishing/banking droppers
//       often show their screens as a remote WebView, which java.net.URL hooks never see.
// v0.5: milestones MARK <NAME> run=<id> t=<ms> so the runner can tell where a session stopped.
//       The runner puts L4_RUN_ID in front of this file; without it run= stays empty.
var HOOKS_VERSION = '0.5';
var HOOKS_EXPECTED = 30;   // hookAll() calls below; checked by tests/test_hooks_js.cjs
var RUN_ID = typeof L4_RUN_ID === 'string' ? L4_RUN_ID : '';
var INSTALLED_DEX_RE = /^\/(system|system_ext|apex|vendor|product|data\/app)\//;

function mark(name, extra) {
  console.log('MARK ' + name + ' run=' + RUN_ID + ' t=' + Date.now() + (extra || ''));
}

function emit(capability, api, detail) {
  var evt = { t: Date.now(), capability: capability, api: api, detail: detail || '' };
  console.log('EVT ' + JSON.stringify(evt));
}

function brief(v) {
  try {
    if (v === null || v === undefined) return '';
    var s = String(v);
    return s.length > 200 ? s.substring(0, 200) : s;
  } catch (e) {
    return '?';
  }
}

// dexPath list -> detail string. keepInstalled=false drops system / installed-APK paths;
// returns '' when nothing is left.
function dexPaths(v, keepInstalled) {
  var s;
  try {
    s = (v === null || v === undefined) ? '' : String(v);
  } catch (e) {
    return '';
  }
  var parts = s.split(':').filter(function (p) {
    return p.length > 0 && (keepInstalled || !INSTALLED_DEX_RE.test(p));
  });
  var out = parts.join(':');
  return out.length > 600 ? out.substring(0, 600) : out;
}

// Hook every overload of className.methodName.
// pick(args, self) returns the detail string, null to drop the event,
// or { capability: ..., detail: ... } to override the capability for this call.
function hookAll(className, methodName, capability, pick) {
  try {
    var cls = Java.use(className);
    var m = cls[methodName];
    if (!m) {
      console.log('SKIP ' + className + '.' + methodName + ' (no such method)');
      return;
    }
    m.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var detail = '';
        var cap = capability;
        try {
          detail = pick ? pick(arguments, this) : brief(arguments[0]);
        } catch (e) {
          detail = '';
        }
        if (detail !== null && typeof detail === 'object') {
          cap = detail.capability || capability;
          detail = detail.detail;
        }
        if (detail !== null) emit(cap, className + '.' + methodName, detail);
        return ov.apply(this, arguments);
      };
    });
    console.log('HOOKED ' + className + '.' + methodName + ' x' + m.overloads.length);
  } catch (e) {
    console.log('SKIP ' + className + '.' + methodName + ' (' + brief(e) + ')');
  }
}

// True if comp (a ComponentName) is one of the LAUNCHER activities of its package.
// 512 = PackageManager.MATCH_DISABLED_COMPONENTS. Throws if the query fails.
function isLauncherActivity(pm, comp) {
  var Intent = Java.use('android.content.Intent');
  var ResolveInfo = Java.use('android.content.pm.ResolveInfo');
  var it = Intent.$new('android.intent.action.MAIN');
  it.addCategory('android.intent.category.LAUNCHER');
  it.setPackage(comp.getPackageName());
  var list = pm.queryIntentActivities.overload('android.content.Intent', 'int').call(pm, it, 512);
  var cls = String(comp.getClassName());
  var n = list.size();
  for (var i = 0; i < n; i++) {
    var ri = Java.cast(list.get(i), ResolveInfo);
    if (String(ri.activityInfo.value.name.value) === cls) return true;
  }
  return false;
}

mark('SCRIPT_LOADED');

function installHooks() {
  mark('JAVA_READY', ' expected=' + HOOKS_EXPECTED);
  var first = function (a) { return brief(a[0]); };
  var none = function () { return ''; };

  hookAll('android.telephony.SmsManager', 'sendTextMessage', 'sms_send',
    function (a) { return 'to=' + brief(a[0]); });
  hookAll('android.telephony.SmsManager', 'sendMultipartTextMessage', 'sms_send',
    function (a) { return 'to=' + brief(a[0]); });

  var appDex = function (a) { var p = dexPaths(a[0], false); return p ? p : null; };
  hookAll('dalvik.system.DexClassLoader', '$init', 'dynamic_code_loading',
    function (a) { return dexPaths(a[0], true); });
  hookAll('dalvik.system.PathClassLoader', '$init', 'dynamic_code_loading', appDex);
  hookAll('dalvik.system.DexFile', 'loadDex', 'dynamic_code_loading', appDex);
  hookAll('dalvik.system.InMemoryDexClassLoader', '$init', 'dynamic_code_loading',
    function () { return 'in-memory dex'; });

  hookAll('java.lang.Runtime', 'exec', 'shell_exec', first);

  hookAll('java.net.URL', 'openConnection', 'network_connect',
    function (a, self) {
      var proto = String(self.getProtocol()).toLowerCase();
      if (proto !== 'http' && proto !== 'https' && proto !== 'ftp') return null;
      return brief(self.toString());
    });
  hookAll('java.net.Socket', 'connect', 'network_connect', first);

  var remoteUrl = function (a) {
    var u = brief(a[0]);
    return /^https?:\/\//i.test(u) ? u : null;
  };
  hookAll('android.webkit.WebView', 'loadUrl', 'webview_remote', remoteUrl);
  hookAll('android.webkit.WebView', 'postUrl', 'webview_remote', remoteUrl);
  hookAll('android.webkit.WebView', 'addJavascriptInterface', 'js_bridge',
    function (a) { return 'name=' + brief(a[1]); });

  hookAll('android.content.ContentResolver', 'query', 'sensitive_data_read',
    function (a) {
      var u = brief(a[0]);
      return /sms|mms|contacts|call_log/.test(u) ? u : null;
    });

  ['getDeviceId', 'getImei', 'getSubscriberId', 'getLine1Number', 'getSimSerialNumber']
    .forEach(function (name) {
      hookAll('android.telephony.TelephonyManager', name, 'device_id_read', none);
    });

  hookAll('android.app.admin.DevicePolicyManager', 'lockNow', 'device_admin', none);
  hookAll('android.app.admin.DevicePolicyManager', 'resetPassword', 'device_admin', none);

  hookAll('android.view.WindowManagerImpl', 'addView', 'overlay',
    function (a) {
      var t = -1;
      try {
        var LP = Java.use('android.view.WindowManager$LayoutParams');
        t = Java.cast(a[1], LP).type.value;
      } catch (e) {
        t = -1;
      }
      return (t === 2038 || t === 2002 || t === 2003 || t === 2010) ? 'type=' + t : null;
    });

  hookAll('android.app.ApplicationPackageManager', 'setComponentEnabledSetting', 'hide_icon',
    function (a, self) {
      if (a[1] !== 2) return null;
      var name = brief(a[0]);
      var launcher;
      try {
        launcher = isLauncherActivity(self, a[0]);
      } catch (e) {
        return { capability: 'component_disable', detail: name + ' launcher=unknown' };
      }
      if (launcher) return name;
      return { capability: 'component_disable', detail: name + ' launcher=no' };
    });

  hookAll('android.accessibilityservice.AccessibilityService', 'performGlobalAction',
    'accessibility_abuse', function (a) { return 'action=' + brief(a[0]); });
  hookAll('android.accessibilityservice.AccessibilityService', 'dispatchGesture',
    'accessibility_abuse', function () { return 'gesture'; });

  hookAll('android.content.ClipboardManager', 'getPrimaryClip', 'clipboard_read', none);

  hookAll('android.location.LocationManager', 'getLastKnownLocation', 'location_read', first);
  hookAll('android.location.LocationManager', 'requestLocationUpdates', 'location_read', first);

  hookAll('android.hardware.camera2.CameraManager', 'openCamera', 'camera_use', first);
  hookAll('android.media.MediaRecorder', 'start', 'audio_record', none);
  hookAll('android.media.AudioRecord', 'startRecording', 'audio_record', none);

  mark('HOOKS_DONE');
  console.log('VERSION ' + HOOKS_VERSION);
  console.log('READY');
}

try {
  Java.perform(installHooks);
} catch (e) {
  mark('JAVA_ERROR');
  console.log('Error: ' + brief(e));
}
