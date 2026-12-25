/* Mô hình 3D của "Quá trình xử lý mẫu" và Trang chủ. Chỉ hiển thị: trạng thái lấy từ sự kiện
   flowchange của process_flow.js, tức là từ mốc máy chủ gửi về. Khung [data-s3d] ẩn sẵn trong HTML,
   dựng được cảnh mới hiện; hỏng WebGL hoặc mất mạng thì sơ đồ chín bước phía dưới vẫn dùng bình thường. */
import * as T from 'https://cdn.jsdelivr.net/npm/three@0.170.0/build/three.module.min.js';

const R = 6.5, GAP = Math.PI * 2 / 9, TAU = Math.PI * 2, still = matchMedia('(prefers-reduced-motion:reduce)');
const css = n => getComputedStyle(document.documentElement).getPropertyValue('--' + n).trim();
const M = {}, mat = (n, o = {}) => M[n + JSON.stringify(o)] ||= Object.assign(new T.MeshStandardMaterial({color: css(n), roughness: .36, transparent: 'opacity' in o, ...o}), {token: n});
const damp = (a, b, s, dt) => b + (a - b) * Math.exp(-s * dt), clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v)), ease = v => 1 - (1 - clamp(v)) ** 3;

const turn = a => Math.atan2(Math.sin(a), Math.cos(a)); // góc ngắn nhất
function mesh(geo, m, x = 0, y = 0, z = 0, p) { const o = new T.Mesh(geo, m); o.position.set(x, y, z); o.castShadow = !m.transparent; o.receiveShadow = true; p?.add(o); return o; }
function rgeo(w, h, d, r = .08) {
  const b = Math.min(.03, d / 3), x = w / 2 - b, y = h / 2 - b, s = new T.Shape();
  r = Math.min(r, x, y);
  s.absarc(x - r, y - r, r, 0, TAU / 4); s.absarc(r - x, y - r, r, TAU / 4, TAU / 2); s.absarc(r - x, r - y, r, TAU / 2, TAU * .75); s.absarc(x - r, r - y, r, TAU * .75, TAU);
  return new T.ExtrudeGeometry(s, {depth: d - 2 * b, bevelSize: b, bevelThickness: b, bevelSegments: 2, curveSegments: 6}).translate(0, 0, b - d / 2);
}
const cyl = (r, h, n = 48) => new T.CylinderGeometry(r, r, h, n), ring = (r, w = .03) => new T.TorusGeometry(r, w, 10, 64).rotateX(TAU / 4), ball = r => new T.SphereGeometry(r, 24, 16);
function text(s, disc) {
  const c = document.createElement('canvas'), g = c.getContext('2d'); c.width = c.height = 128; g.fillStyle = '#fff';
  if (disc) { g.arc(64, 64, 60, 0, 7); g.fill(); g.globalCompositeOperation = 'destination-out'; }
  g.font = `700 ${disc ? 76 : s.length > 1 ? 52 : 92}px "Be Vietnam Pro",sans-serif`; g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillText(s, 64, 70);
  return Object.assign(new T.CanvasTexture(c), {colorSpace: T.SRGBColorSpace});
}
const sprite = (s, token, size, x, y, z, p, disc) => { const m = new T.SpriteMaterial({map: text(s, disc), color: css(token)}); m.token = token; m.toneMapped = false; M['s' + Object.keys(M).length] = m; const o = new T.Sprite(m); o.scale.setScalar(size); o.position.set(x, y, z); p.add(o); return o; };

const glass = (n, opacity) => mat(n, {opacity, roughness: .04, side: T.DoubleSide, depthWrite: false});
const face = (s, size, x, y, z, p, color = '#fff') => mesh(new T.PlaneGeometry(size, size), new T.MeshBasicMaterial({map: text(s), transparent: true, color, toneMapped: false}), x, y, z, p);
// cửa sổ có thanh tiêu đề và ba nút tròn
function win(w, h, p, bar = 'accent') { mesh(rgeo(w, h, .1, .12), mat('surface'), 0, 0, 0, p); mesh(rgeo(w - .1, .2, .04, .07), mat(bar), 0, h / 2 - .16, .05, p); [0, 1, 2].forEach(i => mesh(ball(.035), mat('surface'), .22 - w / 2 + i * .12, h / 2 - .16, .08, p)); }

/* Mỗi trạm trả về hàm tick(t, s): t là giờ chung, s là số giây từ lúc trạm bắt đầu. Trục z hướng ra người xem. */
const STATIONS = [
  g => { const w = new T.Group(), up = new T.Group(); w.position.set(0, 1.12, -.85); w.rotation.x = -.06; g.add(w); win(2.1, 1.7, w); w.add(up); mesh(rgeo(.16, .5, .1, .05), mat('accent'), 0, -.14, .1, up); [-1, 1].forEach(i => mesh(rgeo(.16, .46, .1, .05), mat('accent'), i * .125, .1, .1, up).rotation.z = i * TAU / 8); mesh(rgeo(.9, .1, .1, .04), mat('line-strong'), 0, -.6, .08, w);
    const r = [0, 1, 2].map(() => mesh(ring(.75, .025), new T.MeshBasicMaterial({color: css('accent'), transparent: true}), 0, 0, 0, g));
    return t => { up.position.y = Math.sin(t * 2.4) * .07; r.forEach((o, i) => { const v = (t * .45 + i / 3) % 1; o.position.y = 2.7 - v * 2.4; o.scale.setScalar(1.15 - v * .25); o.material.opacity = Math.sin(v * Math.PI); }); }; },
  g => { // tủ máy chủ, đèn báo chạy lần lượt
    const c = new T.Group(); c.position.set(0, 0, -.8); g.add(c); mesh(rgeo(1.7, 2.1, .7, .12), mat('text-2'), 0, 1.07, 0, c);
    const led = [0, 1, 2, 3].flatMap(i => { const y = .42 + i * .44; mesh(rgeo(1.48, .34, .08, .06), mat('surface'), 0, y, .35, c); mesh(rgeo(.62, .07, .03, .03), mat('line-strong'), -.34, y, .4, c); return [0, 1, 2].map(k => mesh(ball(.045), mat('safe'), .25 + k * .17, y, .41, c)); });
    const l = mesh(ring(.85, .035), mat('accent'), 0, .4, .1, g);
    return t => { led.forEach((o, i) => o.material = mat((Math.floor(t * 5) + i * 5) % 7 < 3 ? 'line-strong' : i % 3 === 2 ? 'c-adware' : 'safe')); l.position.y = .5 + Math.sin(t * 2) * .42; }; },
  g => { const p = ['accent', 'safe', 'c-adware', 'c-spyware'].map(c => { const o = new T.Group(); mesh(rgeo(.5, .64, .05, .06), mat('surface'), 0, 0, 0, o); mesh(rgeo(.34, .16, .03, .03), mat(c), 0, .14, .035, o); [0, 1].forEach(i => mesh(rgeo(.34, .045, .03, .02), mat('line-strong'), 0, -.06 - i * .1, .035, o)); g.add(o); return o; }), k = new T.Group(); g.add(k); mesh(new T.TorusGeometry(.42, .06, 14, 48), mat('text-2'), 0, 0, 0, k); mesh(new T.CircleGeometry(.4, 40), glass('info', .28), 0, 0, 0, k); const h = mesh(cyl(.065, .62, 20), mat('accent'), .5, -.5, 0, k); h.rotation.z = TAU / 8;
    return (t, s) => { k.position.set(Math.sin(t * .8) * .95, 1.5 + Math.cos(t * 1.6) * .12, .75); k.rotation.y = -Math.sin(t * .8) * .3; p.forEach((o, i) => { const e = ease(s / 1 - i * .18), a = (i - 1.5) * .72; o.position.set(a * e, .35 + e * (1.35 + Math.sin(t * 1.6 + i) * .06), -.1 * e); o.scale.setScalar(.2 + .8 * e); o.rotation.y = Math.sin(t * .9 + i) * .25; }); }; },
  g => { // 71 đặc trưng bay từ gói sang 9 cột lớp
    const H = [.06, .07, 1.5, .28, .08, .1, .12, .2, .06], K = ['benign', 'adware', 'banking', 'sms', 'riskware', 'spyware', 'rat', 'dropper', 'ransomware'];
    mesh(rgeo(2.7, .1, .5, .05), mat('line-strong'), 0, .05, -.75, g); const b = H.map((h, i) => mesh(rgeo(.22, 1, .26, .06), mat('c-' + K[i]), (i - 4) * .28, 0, -.75, g)), f = new T.InstancedMesh(new T.BoxGeometry(.07, .07, .07), mat('accent'), 71), o = new T.Object3D(); f.frustumCulled = false; g.add(f);
    return (t, s) => { b.forEach((m, i) => { const h = Math.max(.04, H[i] * ease((s - .5) / 1.4)); m.scale.y = h; m.position.y = .1 + h / 2; });
      for (let i = 0; i < 71; i++) { const v = (t * .38 + i * .618) % 1, c = i % 3 ? 2 : i % 9, a = i * 2.4; o.position.set(T.MathUtils.lerp(Math.cos(a) * .15 - 1, (c - 4) * .28, v), .4 + Math.sin(v * Math.PI) * (1.1 + (i % 7) * .08) + v * H[c] * .6, T.MathUtils.lerp(.55 + Math.sin(a) * .15, -.75, v)); o.rotation.set(t + i, t * 1.3 + i, 0); o.scale.setScalar(Math.sin(v * Math.PI)); o.updateMatrix(); f.setMatrixAt(i, o.matrix); }
      f.instanceMatrix.needsUpdate = true; }; },
  g => { // tia quét qua bytecode, dòng khớp luật chuyển đỏ
    const p = new T.Group(); p.position.set(0, 1.15, -.65); p.rotation.x = -.08; g.add(p); const w = new T.Group(); w.position.y = .12; p.add(w); win(2.36, 2.2, w, 'lb');
    const L = []; for (let y = 0; y < 8; y++) { let x = -1 + (y % 3) * .14; for (let i = 0; i < 3; i++) { const w = .22 + ((y * 7 + i * 5) % 6) * .07; if (x + w > 1.02) break; L.push([mesh(rgeo(w, .09, .04, .03), mat('line-strong'), x + w / 2, .74 - y * .21, .06, p), (y * 3 + i) % 7 === 4]); x += w + .1; } }
    const z = mesh(new T.BoxGeometry(2.4, .025, .025), mat('accent', {emissive: css('accent'), emissiveIntensity: .8}), 0, 0, .12, p), h = mesh(new T.PlaneGeometry(2.3, .3), mat('accent', {opacity: .16}), 0, 0, .11, p);
    return (t, s) => { const v = (s * .5) % 2, y = .85 - (v > 1 ? 2 - v : v) * 1.7; z.position.y = y; h.position.y = y + (v > 1 ? -.15 : .15);
      L.forEach(([o, bad]) => { const hit = bad && (s > 2 || o.position.y > y); o.material = mat(hit ? 'danger' : 'line-strong'); o.position.z = hit ? .1 + Math.abs(Math.sin(t * 3 + o.position.x)) * .06 : .06; }); }; },
  g => { // nguồn nhạy cảm bên trái, đích mạng bên phải
    const src = [['SMS', 'c-rat', 1.85], ['GPS', 'c-dropper', 1.15], ['Gọi', 'c-spyware', .45]].map(([n, c, y]) => { mesh(rgeo(.62, .5, .16, .13), mat(c), -1.4, y, -.2, g); face(n, .46, -1.4, y, -.11, g); return [new T.CubicBezierCurve3(new T.Vector3(-1.35, y, -.2), new T.Vector3(-.5, y, -.2), new T.Vector3(.4, 1.5, -.2), new T.Vector3(1.35, 1.15, -.2)), c]; });
    const net = new T.Group(); net.position.set(1.35, 1.15, -.2); g.add(net); mesh(ball(.42), mat('danger'), 0, 0, 0, net); [0, 1, 2].forEach(i => mesh(new T.TorusGeometry(.43, .014, 8, 48), mat('surface'), 0, 0, 0, net).rotation.y = i * TAU / 6); [-.2, 0, .2].forEach(y => mesh(ring(Math.sqrt(.43 ** 2 - y * y), .014), mat('surface'), 0, y, 0, net)); mesh(ring(.62, .02), mat('danger'), 1.35, 1.15, -.2, g).rotation.x = .35;
    const dots = src.flatMap(([c, k], j) => { mesh(new T.TubeGeometry(c, 32, .018, 6), mat('line-strong'), 0, 0, 0, g); return [0, 1, 2].map(i => [mesh(ball(.065), mat(k), 0, 0, 0, g), c, i / 3 + j * .11]); });
    return t => { net.rotation.set(.25, t * .6, 0); dots.forEach(([o, c, d]) => { const v = (t * .35 + d) % 1; c.getPoint(v, o.position); o.scale.setScalar(Math.sin(v * Math.PI) * .7 + .5); }); }; },
  g => { // điện thoại trong lồng kính: sandbox tách mạng
    const d = new T.Mesh(new T.SphereGeometry(1.45, 40, 20, 0, TAU, 0, TAU / 4), glass('info', .16)); d.renderOrder = 2; g.add(d); mesh(ring(1.45, .055), mat('lc'), 0, .04, 0, g); mesh(ring(1.03, .012), mat('info'), 0, 1.02, 0, g);
    const p = new T.Group(); p.position.y = .72; g.add(p); mesh(rgeo(.72, 1.25, .09, .12), mat('text'), 0, 0, 0, p); mesh(rgeo(.62, 1.13, .03, .09), mat('surface'), 0, 0, .045, p);
    [['danger', .36, .2], ['line-strong', .1, .13], ['line-strong', -.08, .13], ['accent', -.34, .16]].forEach(([c, y, h]) => mesh(rgeo(.5, h, .02, .04), mat(c), 0, y, .066, p));
    const f = mesh(ball(.05), mat('c-adware'), 0, 0, .13, p), w = mesh(new T.TorusGeometry(.1, .012, 8, 32), new T.MeshBasicMaterial({color: css('c-adware'), transparent: true}), 0, 0, .1, p), at = [[0, -.34], [.15, .1], [-.15, -.08], [0, .36]];
    return t => { const n = Math.floor(t / .9), v = (t / .9) % 1, a = at[n % 4], b = at[(n + 1) % 4], m = ease((v - .45) / .5); f.position.x = w.position.x = a[0] + (b[0] - a[0]) * m; f.position.y = a[1] + (b[1] - a[1]) * m; w.position.y = a[1]; w.position.x = a[0]; w.scale.setScalar(.4 + v * 2); w.material.opacity = Math.max(0, 1 - v * 2); p.rotation.y = Math.sin(t * .6) * .3; }; },
  g => { // ba họ bằng chứng, vòng xanh là ngưỡng
    const P = [['A', .99, .8933], ['B', .41, .3646], ['C', .52, .39]].map(([n, v, th], i) => { const x = (i - 1) * .95, o = mesh(cyl(.25, 1, 40), mat('accent'), x, 0, -.5, g); mesh(cyl(.32, 2.1, 40), glass('info', .16), x, 1.06, -.5, g).renderOrder = 2; mesh(cyl(.38, .1, 40), mat('text-2'), x, .05, -.5, g); mesh(ring(.35, .03), mat('text'), x, th * 2, -.5, g); return [o, v * 2, sprite(n, 'text', .5, x, 2.42, -.5, g)]; });
    return (t, s) => P.forEach(([o, v], i) => { const h = Math.max(.03, v * ease((s - i * .25) / 1.1)); o.scale.y = h; o.position.y = h / 2; }); },
  g => { const p = new T.Group(); g.add(p); mesh(rgeo(1.35, 1.8, .07, .1), mat('surface'), 0, 0, 0, p); mesh(rgeo(1.05, .3, .04, .05), mat('accent'), 0, .6, .04, p); const k = new T.Group(); p.add(k); mesh(cyl(.3, .1, 48).rotateX(TAU / 4), mat('accent'), 0, 0, 0, k); mesh(new T.TorusGeometry(.24, .014, 8, 48), mat('surface'), 0, 0, .055, k); face('✓', .42, 0, 0, .06, k);
    const l = [.95, 1.05, .8, 1, .6].map((w, i) => [mesh(rgeo(w, .07, .03, .03), mat('line-strong'), 0, .26 - i * .2, .045, p), w]);
    return (t, s) => { const e = ease(s / 1.1); p.position.set(0, .4 + e * .85, -.35); p.scale.setScalar(.25 + .75 * e); p.rotation.y = Math.sin(t * .8) * .22; const z = ease((s - 1.6) / .5); k.position.set(.48, -.66, .12 + (1 - z) * .8); k.scale.setScalar(Math.max(.001, z)); k.rotation.z = -.2; l.forEach(([o, w], i) => { const v = Math.max(.01, ease((s - .8 - i * .15) / .4)); o.scale.x = v; o.position.x = -.525 + w * v / 2; }); }; }
];
/* gói APK ở từng trạm: cỡ, góc mở nắp, x, z */
const PACK = [[1, 0, 0, 0], [1, 0, 0, 0], [1, 1, 0, .2], [.55, 1, -1, .55], [.5, 0, 1, .55], [.5, 0, 0, .55], [.001, 0, 0, 0], [.45, 0, -1, .65], [.5, 0, -1, .6]];

let el, ren, scene, cam, sun, sts, pack, lid, done, track, dots, ro, seen = false, last = 0, clock = 0, paused = false, over = false, sig = '', side = null;
const C = {a: 0, r: 14, h: 4, y: 1, box: 0, yaw: 0, tilt: 0};
const cur = () => (side && window.flowState) || {mode: 'done', at: 9, node: null};
const stateOf = i => cur().states?.[i] ?? 'completed';

const LINE = 'accent accent accent la lb lb lc accent accent'.split(' '); // màu tuyến của từng trạm, khớp mau.css
// phòng chụp ảnh: ba tấm đèn để bề mặt có vệt sáng phản chiếu
function studio() {
  const e = new T.Scene(), m = (c, k) => new T.MeshBasicMaterial({color: new T.Color(c).multiplyScalar(k), side: T.DoubleSide}); e.add(new T.Mesh(new T.BoxGeometry(20, 12, 20), m('#dfe6f2', .75)));
  [[0, 5.8, 0, 9, 9, 5], [-9.5, 2, 3, 6, 5, 4], [9.5, 1, -4, 4, 6, 2.5]].forEach(([x, y, z, w, h, k]) => { const o = new T.Mesh(new T.PlaneGeometry(w, h), m('#ffffff', k)); o.position.set(x, y, z); o.lookAt(0, 0, 0); e.add(o); });
  const g = new T.PMREMGenerator(ren), t = g.fromScene(e, .03).texture; g.dispose(); return t;
}
const DISC = new T.LatheGeometry([[1.7, .06], [1.7, .155], [1.665, .19], [1.6, .2], [0, .2]].map(p => new T.Vector2(...p)), 72), DOTS = 16, dotAt = new T.Object3D();
function build() {
  el = document.createElement('div'); el.className = 's3d';
  ren = new T.WebGLRenderer({antialias: true, alpha: true}); ren.setPixelRatio(Math.min(devicePixelRatio, 2)); ren.shadowMap.enabled = true; ren.shadowMap.type = T.PCFSoftShadowMap; ren.toneMapping = T.NeutralToneMapping;
  ren.domElement.setAttribute('aria-hidden', 'true'); el.append(ren.domElement);
  el.insertAdjacentHTML('beforeend', '<div class="s3d-ctl"><button type="button" data-s3="over" aria-pressed="false">Toàn cảnh</button><button type="button" data-s3="pause" aria-pressed="false" aria-label="Tạm dừng chuyển động"><i class="fas fa-pause" aria-hidden="true"></i></button></div><p class="s3d-note">Hình minh họa, không phải số liệu của file</p>');
  scene = new T.Scene(); scene.fog = new T.Fog(css('s3d'), 9, 19); cam = new T.PerspectiveCamera(30, 2, .1, 80);
  scene.environment = studio(); scene.add(new T.HemisphereLight('#ffffff', '#b9c6dc', .9)); sun = new T.DirectionalLight('#fff6e8', 2.2); sun.castShadow = true; sun.shadow.mapSize.set(2048, 2048); sun.shadow.radius = 4; sun.shadow.bias = -.0006; sun.shadow.normalBias = .03;
  Object.assign(sun.shadow.camera, {left: -9, right: 9, top: 9, bottom: -9, far: 40}); scene.add(sun, sun.target);
  const arc = new T.Curve(); arc.getPoint = v => { const a = v * GAP * 8; return new T.Vector3(Math.sin(a) * R, .02, Math.cos(a) * R); };
  mesh(new T.TubeGeometry(arc, 240, .07, 8), mat('line-strong'), 0, 0, 0, scene); track = mesh(new T.TubeGeometry(arc, 240, .1, 8), LINE.slice(0, 8).map(k => mat(k)), 0, .01, 0, scene);
  for (let k = 0; k < 8; k++) track.geometry.addGroup(k * 30 * 48, 30 * 48, k);
  dots = new T.InstancedMesh(ball(.13), new T.MeshStandardMaterial({roughness: .36}), DOTS); dots.frustumCulled = false; scene.add(dots);
  const floor = mesh(new T.CircleGeometry(30, 64).rotateX(-TAU / 4), new T.ShadowMaterial({opacity: .13}), 0, -.02, 0, scene); floor.castShadow = false;
  sts = STATIONS.map((make, i) => { const g = new T.Group(), a = i * GAP; g.position.set(Math.sin(a) * R, 0, Math.cos(a) * R); g.rotation.y = a; scene.add(g);
    const base = mesh(DISC, mat('surface'), 0, 0, 0, g); base.userData.i = i; const rim = [mesh(cyl(1.84, .08, 72), mat('line-strong'), 0, .04, 0, g), mesh(ring(1.5, .016), mat('line-strong'), 0, .206, 0, g)], tint = mesh(new T.CircleGeometry(1.5, 72).rotateX(-TAU / 4), mat('line-strong'), 0, .204, 0, g), num = sprite(String(i + 1), 'line-strong', .62, 0, .75, 0, g, true), d = new T.Group(); d.position.y = .2; g.add(d);
    tint.castShadow = false; return {base, rim, tint, num, d, tick: make(d), k: 0, s: 0}; });
  pack = new T.Group(); done = new T.Group(); pack.add(done); scene.add(pack);
  mesh(rgeo(.95, .7, .95, .08), mat('accent'), 0, .35, 0, done); mesh(rgeo(.6, .34, .97, .06), mat('accent-soft'), 0, .32, 0, done); M.apk = Object.assign(new T.MeshBasicMaterial({map: text('APK'), transparent: true, toneMapped: false}), {token: 'text'}); mesh(new T.PlaneGeometry(.62, .62), M.apk, 0, .32, .49, done);
  lid = new T.Group(); lid.position.set(0, .7, -.47); done.add(lid); mesh(rgeo(1.02, .12, 1.02, .05), mat('accent-h'), 0, .06, .47, lid);
  drag(); ro = new ResizeObserver(size); ro.observe(el); new IntersectionObserver(e => { seen = e.at(-1).isIntersecting; wake(); }).observe(el);
  document.addEventListener('visibilitychange', wake); still.addEventListener('change', wake);
}
function drag() {
  const c = ren.domElement, ray = new T.Raycaster(); let p = null, moved = 0;
  c.onpointerdown = e => { p = [e.clientX, e.clientY]; moved = 0; c.setPointerCapture(e.pointerId); };
  c.onpointermove = e => { if (!p) return; const x = e.clientX - p[0], y = e.clientY - p[1]; moved += Math.abs(x) + Math.abs(y); C.yaw -= x * .006; C.tilt = clamp(C.tilt + y * .012, -1.2, 5); p = [e.clientX, e.clientY]; wake(); };
  c.onpointercancel = () => p = null;
  c.onpointerup = e => { p = null; if (moved > 6) return; const b = c.getBoundingClientRect(); ray.setFromCamera(new T.Vector2((e.clientX - b.left) / b.width * 2 - 1, 1 - (e.clientY - b.top) / b.height * 2), cam);
    const h = ray.intersectObjects(sts.map(s => s.base))[0]; if (h) el.closest('.pf')?.querySelectorAll('.pf-btn')[h.object.userData.i]?.click(); };
  el.onclick = e => { const b = e.target.closest('[data-s3]'); if (!b) return; if (b.dataset.s3 === 'over') { over = !over; C.yaw = C.tilt = 0; } else paused = !paused; ui(); wake(); };
}
function ui() { const [o, p] = el.querySelectorAll('[data-s3]'), {mode, node} = cur(); o.hidden = mode === 'done' && node === null; o.setAttribute('aria-pressed', over); p.setAttribute('aria-pressed', paused); p.setAttribute('aria-label', paused ? 'Chạy tiếp chuyển động' : 'Tạm dừng chuyển động'); p.innerHTML = `<i class="fas fa-${paused ? 'play' : 'pause'}" aria-hidden="true"></i>`; p.hidden = still.matches; }
function size() { const w = el.clientWidth, h = el.clientHeight; if (!w || !h) return; ren.setSize(w, h, false); cam.aspect = w / h; w > 620 && side ? cam.setViewOffset(w, h, -w * (w < 900 ? .16 : .13), 0, w, h) : cam.clearViewOffset(); cam.updateProjectionMatrix(); draw(0, true); }
function wake() { last = 0; ren.setAnimationLoop(seen && !document.hidden && el.isConnected ? now => { const dt = last ? Math.min(.05, (now - last) / 1000) : 0; last = now; draw(dt, false); if (paused || still.matches) { draw(0, true); ren.setAnimationLoop(null); } } : null); }

function draw(dt, snap) {
  const {mode, at, node} = cur(), end = Math.min(at, 8), f = node ?? (mode === 'done' ? null : end), wide = over || f === null, go = !paused && !still.matches;
  if (go) clock += dt; const D = (a, b, s) => snap ? b : damp(a, b, s, dt), t = clock;
  sts.forEach((s, i) => { const v = stateOf(i), on = v !== 'waiting' && v !== 'skipped', st = !on ? 'line-strong' : v === 'failed' || v === 'stopped' ? 'danger' : LINE[i];
    s.s = !on ? 0 : snap && !go ? 9 : s.s + (go ? dt : 0); s.k = D(s.k, on ? 1 : 0, 5); s.d.visible = s.k > .02; s.d.scale.setScalar(Math.max(.001, s.k)); s.d.rotation.y = D(s.d.rotation.y, wide ? turn(C.yaw + (f ?? 0) * GAP - i * GAP) : 0, 4); s.rim.forEach(o => o.material = mat(st)); s.tint.material = mat(st, {opacity: on ? .2 : .08, depthWrite: false}); s.num.material.token = st; s.num.material.color.set(css(st));
    const e = wide ? 1.8 : 0, u = s.d.rotation.y; s.num.position.set(D(s.num.position.x, Math.sin(u) * e, 5), D(s.num.position.y, wide ? .42 : .75, 5), D(s.num.position.z, Math.cos(u) * e, 5)); s.num.visible = wide || !on; if (s.d.visible) s.tick(t, s.s); });
  const b = f ?? 8, q = PACK[b], s0 = sts[b].s; C.box = D(C.box, b, 3.2); const mv = Math.min(1, Math.abs(C.box - b) * 2), a = C.box * GAP;
  pack.position.set(Math.sin(a) * R, .2, Math.cos(a) * R); pack.rotation.y = a + sts[Math.round(C.box)].d.rotation.y;
  done.scale.setScalar(D(done.scale.x, mv > .15 ? .7 : q[0], 6)); done.position.x = D(done.position.x, q[2], 6); done.position.z = D(done.position.z, q[3], 6);
  done.position.y = mv * .35 + (b === 0 && mode === 'run' ? (1 - ease(s0 / .7)) * 2.6 : 0); done.rotation.y = mode === 'err' && go ? Math.sin(t * 22) * .05 * Math.max(0, Math.sin(t * 2)) : 0; lid.rotation.x = D(lid.rotation.x, q[1] && mv < .3 ? -2.4 : 0, 5);
  track.geometry.setDrawRange(0, Math.floor(clamp(mode === 'done' ? 1 : C.box / 8) * 240) * 48);
  for (let i = 0; i < DOTS; i++) { const v = (i / DOTS + t * .02) % 1, x = v * GAP * 8; dotAt.position.set(Math.sin(x) * R, .06, Math.cos(x) * R); dotAt.scale.setScalar(v < (mode === 'done' ? 1 : C.box / 8) ? 1 : .001); dotAt.updateMatrix(); dots.setMatrixAt(i, dotAt.matrix); } dots.instanceMatrix.needsUpdate = true;
  if (wide && go) C.yaw += dt * .09;
  const fit = Math.max(1, (side ? wide ? 2.35 : 1.75 : 1.45) / cam.aspect), ta = f === null ? 0 : f * GAP; C.a = D(C.a, ta, 3); C.r = D(C.r, wide ? 19.5 * fit : R + 8.6 * fit, 3); C.h = D(C.h, wide ? 12.2 * fit : 3.9, 3); C.y = D(C.y, wide ? .4 : 1.15, 3); C.look = D(C.look ?? 0, wide ? 1.3 : R, 3); const la = wide ? C.a + C.yaw : C.a;
  const y = C.a + (wide ? C.yaw : clamp(C.yaw, -1.1, 1.1) * .5); cam.position.set(Math.sin(y) * C.r, C.h + C.tilt, Math.cos(y) * C.r); cam.lookAt(Math.sin(la) * C.look, C.y, Math.cos(la) * C.look);
  scene.fog.near = wide ? 60 : 8 * fit; scene.fog.far = wide ? 90 : 17 * fit; sun.position.set(Math.sin(C.a - .6) * 10, 14, Math.cos(C.a - .6) * 10); ren.render(scene, cam);
}

/* Chữ bên trái cảnh: bước đang chạy hoặc bước đang chọn */
function hud(host) {
  let h = host.querySelector('.hud'); if (!h) { h = document.createElement('div'); h.className = 'hud'; host.append(h); }
  const P = window.ProcessFlow, {mode, at, node} = cur(), i = node ?? (mode === 'done' ? null : at), put = (t, s) => { const e = document.createElement(t); e.textContent = s; return e; };
  h.replaceChildren(...(i === null ? [put('span', 'Đã xử lý xong'), put('b', 'Chọn một bước'), put('p', 'Bấm trạm trong hình hoặc biểu tượng bên dưới để xem lại.')]
    : [put('span', `Bước ${i + 1}/9`), put('b', P.NODES[i].title), put('p', P.STATE_TEXT[stateOf(i)])]));
}
/* Gắn đúng một canvas vào khung đang có trên trang; không tạo WebGL mới mỗi lần sơ đồ vẽ lại */
function sync() {
  const host = document.querySelector('[data-s3d]'); if (!host) { ren?.setAnimationLoop(null); return; }
  if (!ren) build();
  if (el.parentElement !== host) { host.hidden = false; host.prepend(el); }
  const f = !!host.closest('.pf'); if (f !== side) { side = f; size(); } // chỉ sơ đồ có chữ bên trái, cần dịch cảnh sang phải
  if (f) hud(host);
  const {mode, at, node} = cur(), n = [mode, at, node].join();
  if (n !== sig) { const [pm, pa] = sig.split(','); if (mode === 'run' && (pm !== 'run' || at < +pa)) sts.forEach((s, i) => { if (i >= at) s.k = s.s = 0; }); if (node !== null) { over = false; sts[node].s = 0; } sig = n; C.yaw = C.tilt = 0; }
  ui(); wake();
}
function paint() {
  Object.values(M).forEach(m => m.color.set(css(m.token))); scene.fog.color.set(css('s3d'));
  scene.environmentIntensity = document.documentElement.dataset.bsTheme === 'dark' ? .55 : .8; wake();
}
await document.fonts.load('700 64px "Be Vietnam Pro"').catch(() => {});
try {
  sync(); if (ren) paint();
  document.addEventListener('flowchange', () => { const first = !ren; sync(); if (first && ren) paint(); });
  window.addEventListener('themechange', () => ren && paint());
} catch (e) { console.warn('Không mở được mô hình 3D:', e.message); }
