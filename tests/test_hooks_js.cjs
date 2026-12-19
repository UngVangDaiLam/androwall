// sandbox/vm101/hooks.js (v0.4) chay voi Java/Frida GIA trong node: khong can thiet bi.
// Chay: node tests\test_hooks_js.cjs
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'sandbox', 'vm101', 'hooks.js'), 'utf8');

function makeJava() {
  const classes = {};
  const calls = [];
  // Moi phuong thuc co 2 overload; apply() goi "ban goc" va ghi lai.
  function method(cls, name) {
    const m = {
      overloads: [0, 1].map(i => ({
        implementation: null,
        apply(self, args) { calls.push([cls, name, i, Array.from(args)]); return 'goc:' + name; },
      })),
    };
    return m;
  }
  const Java = {
    perform(fn) { fn(); },
    use(name) {
      if (!classes[name]) {
        classes[name] = new Proxy({}, {
          get(target, prop) {
            if (typeof prop !== 'string') return undefined;
            if (!(prop in target)) target[prop] = method(name, prop);
            return target[prop];
          },
        });
      }
      return classes[name];
    },
    cast(v) { return v; },
  };
  return { Java, classes, calls };
}

function load(extra, perform) {
  const out = [];
  const fake = makeJava();
  if (perform) fake.Java.perform = perform;
  const ctx = { ...extra, Java: fake.Java, console: { log: s => out.push(String(s)) }, JSON, Date, String };
  vm.createContext(ctx);
  vm.runInContext(SRC, ctx, { filename: 'hooks.js' });
  const events = () => out.filter(l => l.startsWith('EVT ')).map(l => JSON.parse(l.slice(4)));
  // goi overload thu i cua cls.name nhu app goi (this = doi tuong gia)
  const call = (cls, name, args, i = 0, self = {}) => {
    const ov = fake.classes[cls][name].overloads[i];
    assert.strictEqual(typeof ov.implementation, 'function', cls + '.' + name + ' chua bi hook');
    return ov.implementation.apply(self, args);
  };
  return { out, events, call, fake };
}

// 1) phien ban, READY, cac hook nap DEX
{
  const h = load();
  assert.ok(h.out.includes('VERSION 0.5'), 'thieu VERSION 0.5');
  assert.strictEqual(h.out[h.out.length - 1], 'READY');
  for (const n of ['dalvik.system.DexClassLoader.$init', 'dalvik.system.PathClassLoader.$init',
                   'dalvik.system.DexFile.loadDex', 'dalvik.system.InMemoryDexClassLoader.$init']) {
    assert.ok(h.out.includes('HOOKED ' + n + ' x2'), 'chua hook ' + n);
  }
  assert.ok(!h.out.some(l => l.startsWith('SKIP ')), 'co hook bi SKIP: ' + h.out.filter(l => l.startsWith('SKIP ')));
}

// 1a) v0.5 moc: SCRIPT_LOADED truoc callback Java, so hook du kien dung voi so lenh hook
{
  const h = load({ L4_RUN_ID: 'abc123' });
  assert.match(h.out[0], /^MARK SCRIPT_LOADED run=abc123 t=\d+$/);
  const m = /^MARK JAVA_READY run=abc123 t=\d+ expected=(\d+)$/.exec(h.out[1]);
  assert.strictEqual(Number(m[1]), h.out.filter(l => /^(HOOKED|SKIP) /.test(l)).length);
  assert.match(h.out[h.out.length - 3], /^MARK HOOKS_DONE run=abc123 t=\d+$/);
  assert.match(load().out[0], /^MARK SCRIPT_LOADED run= t=\d+$/);
  // Java khong bao gio san sang: chi co moc dau; loi Java: moc loi + nguyen van loi
  const wait = load({}, () => {});
  assert.deepStrictEqual(wait.out.map(l => l.split(' ')[1]), ['SCRIPT_LOADED']);
  const bad = load({}, () => { throw new Error('Java API not available'); });
  assert.match(bad.out[1], /^MARK JAVA_ERROR /);
  assert.ok(bad.out[2].includes('Java API not available'));
  assert.ok(!bad.out.includes('READY'));
}

// 1b) v0.4 WebView: chi trang tu xa http(s); cau noi JS ghi ten
{
  const h = load();
  h.call('android.webkit.WebView', 'loadUrl', ['file:///android_asset/index.html']);
  h.call('android.webkit.WebView', 'loadUrl', ['https://phish.example/login']);
  h.call('android.webkit.WebView', 'addJavascriptInterface', [{}, 'Android']);
  const ev = h.events();
  assert.deepStrictEqual(ev.map(e => [e.capability, e.detail]),
    [['webview_remote', 'https://phish.example/login'], ['js_bridge', 'name=Android']]);
}

// 2) DexClassLoader: giu MOI duong dan (ke ca nhieu duong dan noi ':'), ban goc van chay
{
  const h = load();
  const r = h.call('dalvik.system.DexClassLoader', '$init',
    ['/data/data/com.x/files/a.dex:/data/app/~~q/com.x-1/base.apk', '/data/data/com.x/odex', null, null]);
  assert.strictEqual(r, 'goc:$init');
  const e = h.events();
  assert.strictEqual(e.length, 1);
  assert.strictEqual(e[0].capability, 'dynamic_code_loading');
  assert.strictEqual(e[0].api, 'dalvik.system.DexClassLoader.$init');
  assert.strictEqual(e[0].detail, '/data/data/com.x/files/a.dex:/data/app/~~q/com.x-1/base.apk');
  assert.deepStrictEqual(h.fake.calls[0].slice(0, 3), ['dalvik.system.DexClassLoader', '$init', 0]);
}

// 3) PathClassLoader: bo APK da cai / thu vien he thong, giu tep cua app, tach ':'
{
  const h = load();
  h.call('dalvik.system.PathClassLoader', '$init', ['/data/app/~~abc==/com.x-def==/base.apk', null], 0);
  h.call('dalvik.system.PathClassLoader', '$init', ['/system/framework/org.apache.http.legacy.jar:/apex/com.android.art/javalib/core.jar', null], 1);
  assert.strictEqual(h.events().length, 0, 'PathClassLoader cua chinh app/he thong khong phai nap dong');
  h.call('dalvik.system.PathClassLoader', '$init',
    ['/data/user/0/com.x/app_dex/p.jar:/system/framework/x.jar:/sdcard/Download/q.apk', null], 1);
  const e = h.events();
  assert.strictEqual(e.length, 1);
  assert.strictEqual(e[0].detail, '/data/user/0/com.x/app_dex/p.jar:/sdcard/Download/q.apk');
  assert.strictEqual(h.fake.calls.length, 3, 'ban goc phai chay o ca 3 lan goi');
}

// 4) DexFile.loadDex (static): detail = duong dan nguon
{
  const h = load();
  const r = h.call('dalvik.system.DexFile', 'loadDex', ['/data/data/com.x/cache/x.dex', '/data/data/com.x/cache/x.odex', 0], 0, undefined);
  assert.strictEqual(r, 'goc:loadDex');
  const e = h.events();
  assert.strictEqual(e.length, 1);
  assert.strictEqual(e[0].api, 'dalvik.system.DexFile.loadDex');
  assert.strictEqual(e[0].detail, '/data/data/com.x/cache/x.dex');
}

// 5) duong dan rat dai bi cat o 600 ky tu; doi so null khong lam vo hook
//    (loadDex khong co duong dan -> khong co gi de keo ve -> khong phat su kien; ban goc van chay)
{
  const h = load();
  const long = '/data/data/com.x/' + 'a'.repeat(1000) + '.dex';
  h.call('dalvik.system.DexClassLoader', '$init', [long, null, null, null]);
  h.call('dalvik.system.DexFile', 'loadDex', [null, null, 0]);
  h.call('dalvik.system.DexClassLoader', '$init', [null, null, null, null]);
  const e = h.events();
  assert.strictEqual(e.length, 2);
  assert.strictEqual(e[0].detail.length, 600);
  assert.strictEqual(e[1].detail, '');            // DexClassLoader giu hanh vi v0.2: luon phat
  assert.strictEqual(h.fake.calls.length, 3);
}

// 6) cac hook v0.2 van con (khong doi ten capability)
{
  const h = load();
  h.call('android.content.ContentResolver', 'query', ['content://sms/inbox']);
  h.call('android.content.ContentResolver', 'query', ['content://media/external']);
  h.call('android.telephony.SmsManager', 'sendTextMessage', ['+841', null, 'x', null, null]);
  assert.deepStrictEqual(h.events().map(e => e.capability), ['sensitive_data_read', 'sms_send']);
}

console.log('PASS: hooks.js v0.3 (PathClassLoader/DexFile.loadDex, duong dan noi ":", bo APK da cai, ban goc van chay)');
