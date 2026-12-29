// Kiem tra so do qua trinh xu ly (web/static/js/process_flow.js) khong can trinh duyet.
// Chay:  node tests\test_process_flow_ui.cjs
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const PF = require(path.join(__dirname, '../web/static/js/process_flow.js'));

const ev = (node, state, extra = {}) => ({ stage: extra.stage || node + '_' + state, message: extra.message || '',
    t: extra.t ?? 0, node, step: extra.step || null, state, data: extra.data || {} });

// 1. Rong / rac -> 9 nut "Cho", khong nem loi
for (const bad of [[], null, undefined, 'x', [null, 1, 'a', {}, { stage: 5 }]]) {
    const s = PF.summarize(bad, false);
    assert.equal(Object.keys(s.nodes).length, 9);
    assert.ok(Object.values(s.nodes).every(n => n.state === 'waiting'));
    assert.equal(s.active, null);
}

// 2. Luot quet thanh cong day du
const ok = [
    ev('file', 'completed', { t: 0 }),
    ev('receive', 'started', { t: 0.01 }), ev('receive', 'completed', { t: 0.05, step: 'save', data: { size_mb: 24.19 } }),
    ev('receive', 'completed', { t: 0.06 }),
    ev('preflight', 'started', { t: 0.1 }), ev('preflight', 'completed', { t: 0.12, data: { zip_entries: 4556 } }),
    ev('layer1', 'started', { t: 0.5 }),
    ev('layer1', 'started', { t: 0.6, step: 'features' }), ev('layer1', 'completed', { t: 34.6, step: 'features', data: { permissions: 45 } }),
    ev('layer1', 'completed', { t: 34.7, data: { label: 'Benign', confidence: 37.79 } }),
    ev('layer2', 'started', { t: 34.7 }), ev('layer2', 'started', { t: 34.7, step: 'yara' }),
    ev('layer2', 'completed', { t: 75.6, step: 'yara', data: { yara_matches: 24, truncated: true } }),
    ev('layer2', 'completed', { t: 77.2 }),
    ev('layer3', 'started', { t: 75.6, step: 'flows' }), ev('layer3', 'completed', { t: 77.2, step: 'flows' }),
    ev('layer3', 'completed', { t: 77.2 }),
    ev('layer4', 'skipped', { t: 77.3, message: 'Tầng 4 chưa đưa vào sử dụng' }),
    ev('layer5', 'completed', { t: 77.3, step: 'family' }), ev('layer5', 'completed', { t: 77.4 }),
    ev('report', 'started', { t: 77.4 }), ev('report', 'completed', { t: 77.5 }),
];
let s = PF.summarize(ok, true);
assert.equal(s.nodes.layer1.state, 'completed');
assert.equal(s.nodes.layer4.state, 'skipped');
assert.equal(s.nodes.layer1.steps[0].title, 'Trích đặc trưng');
assert.ok(Math.abs(s.nodes.layer1.duration - 34.0) < 1e-6);   // tong buoc con
assert.ok(Math.abs(s.nodes.layer1.span - 34.2) < 1e-6);       // khoang dau-cuoi
assert.ok(Math.abs(s.nodes.preflight.duration - 0.02) < 1e-6); // khong co buoc con -> khoang
assert.equal(s.nodes.receive.steps[0].duration, null);         // buoc con chi co moc ket thuc
assert.ok(Math.abs(s.nodes.receive.duration - 0.05) < 1e-6);  // -> dung khoang dau-cuoi cua nut
assert.ok(Math.abs(s.nodes.layer1.steps[0].duration - 34.0) < 1e-6);
assert.equal(s.counts.completed, 8);
assert.equal(s.total, 77.5);
let html = PF.renderFlow(s, { selected: 'layer2', id: 'x' });
assert.equal((html.match(/class="pf-btn"/g) || []).length, 9);
assert.ok(html.includes('aria-expanded="true"'));
assert.equal((html.match(/aria-expanded="true"/g) || []).length, 1);
assert.ok(html.includes('is-skipped'));
let detail = PF.renderDetail(s, 'layer2');
assert.ok(detail.includes('Quét YARA tài nguyên'));
assert.ok(detail.includes('Số khớp YARA') && detail.includes('24'));
assert.ok(detail.includes('Bị cắt bớt') && detail.includes('Có'));
assert.ok(PF.renderDetail(PF.summarize([ev('layer3', 'completed', { data: { status: 'partial' } })], true), 'layer3').includes('một phần'));
assert.ok(PF.renderDetail(s, 'layer4', { notes: { layer4: 'Chưa dùng <b>' } }).includes('Chưa dùng &lt;b&gt;'));
assert.equal(PF.renderDetail(s, 'khong-co'), '');
for (const key of PF.NODES.map(n => n.key)) {
    const d = PF.renderDetail(s, key);
    assert.ok(!d.includes('undefined') && !d.includes('NaN'), key);
}

// 3. Dang chay: nut dang chay la active, cac nut sau la waiting
s = PF.summarize(ok.slice(0, 8), false);
assert.equal(s.active, 'layer1');
assert.equal(s.nodes.layer1.state, 'active');
assert.equal(s.nodes.layer1.steps[0].state, 'active');
assert.equal(s.nodes.layer2.state, 'waiting');
assert.equal(s.nodes.layer1.duration, null);

// 4. Het gio giua Tang 2: Tang 2 do, buoc con dang do bi dung; Tang 3 da bat dau buoc con -> bi dung
const timeout = [...ok.slice(0, 12), ev('layer3', 'started', { t: 75, step: 'flows' }),
    ev('layer2', 'failed', { t: 180, stage: 'worker_timeout', message: 'Worker bị dừng sau 180 giây' })];
s = PF.summarize(timeout, true);
assert.equal(s.nodes.layer2.state, 'failed');
assert.equal(s.nodes.layer2.steps[0].state, 'stopped');
assert.equal(s.nodes.layer3.state, 'stopped');
assert.equal(s.nodes.report.state, 'waiting');
assert.equal(s.active, null);

// 5. Buoc con loi ma nut khong co moc ket thuc -> nut loi khi da xong
s = PF.summarize([ev('layer2', 'started'), ev('layer2', 'failed', { step: 'parse' })], true);
assert.equal(s.nodes.layer2.state, 'failed');
assert.ok(PF.renderDetail(s, 'layer2').includes('<details open>'));

// 6. Tang 4 chay nen: xong luot quet tinh nhung Tang 4 van "dang chay"
const queued = [...ok.slice(0, -5), ev('layer4', 'started', { t: 77.3 }), ...ok.slice(-4)];
s = PF.summarize(queued, true, ['layer4']);
assert.equal(s.nodes.layer4.state, 'active');
assert.equal(PF.summarize(queued, true).nodes.layer4.state, 'stopped');
s = PF.summarize([...queued, ev('layer4', 'completed', { t: null, data: { events: 12 } })], true, ['layer4']);
assert.equal(s.nodes.layer4.state, 'completed');

// 6b. Moc bat dau cua ba buoc cuoi den chong nhau: chi mot buoc "Dang chay", xong roi thi giu "Xong"
const tail = [ev('layer4', 'started'), ev('layer5', 'started', { step: 'family' }), ev('report', 'started')];
const states = (events, done, bg) => { const n = PF.summarize(events, done, bg).nodes; return [n.layer4.state, n.layer5.state, n.report.state]; };
assert.deepEqual(states(tail, false), ['active', 'waiting', 'waiting']);
assert.deepEqual(states(tail.slice(1), false), ['waiting', 'waiting', 'waiting']);   // Tang 4 chua co moc: khong nhay truoc
assert.deepEqual(states([...tail.slice(1), ev('layer4', 'skipped')], false), ['skipped', 'active', 'waiting']);
assert.deepEqual(states([...tail, ev('layer5', 'completed'), ev('report', 'completed')], true, ['layer4']), ['active', 'completed', 'completed']);
assert.deepEqual(states(tail, true), ['stopped', 'stopped', 'stopped']);
assert.deepEqual(states(tail, true, ['layer4', 'layer5', 'report']), ['active', 'waiting', 'waiting']);

// 6c. Ket luan moi la so bo khi Tang 4 con chay: Tong hop hien cho, thanh tien do chua day
const fakeEl = () => {
    const kids = {};
    const node = () => ({ style: {}, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, classList: { toggle() {} }, firstElementChild: { style: {} } });
    return { id: 'x', kids, addEventListener() {}, querySelector(q) { return kids[q] = kids[q] || node(); } };
};
const waiting = [...ok.slice(0, -5), ev('layer5', 'started', { t: 77.4 }), ev('layer4', 'started', { t: 77.4 }), ...ok.slice(-2)];
const box = fakeEl();
const flow = PF.mount(box, { background: ['layer4', 'layer5'] });
const width = () => box.kids['[data-pf-progress]'].firstElementChild.style.width;
flow.update(waiting, true);
s = PF.summarize(waiting, true, ['layer4', 'layer5']);
assert.deepEqual([s.nodes.layer4.state, s.nodes.layer5.state], ['active', 'waiting']);
assert.notEqual(width(), '100.0%');
flow.append([ev('layer4', 'completed', { t: null }), ev('layer5', 'completed', { t: null })], true);
flow.setBackground([]);
assert.equal(width(), '100.0%');
assert.ok(fs.readFileSync(path.join(__dirname, '../web/templates/scan.html'), 'utf8')
    .includes("background: layer4TaskId ? ['layer4', 'layer5', 'report'] : []"));

// 6d. Khoang trong giua Tang 3 va Tang 4: thanh trang thai van hien, chi an khi da xong
const live = box.kids['[data-pf-live]'];
const gap = [ev('layer3', 'started'), ev('layer3', 'completed'), ev('layer5', 'started'), ev('report', 'started')];
flow.update(gap, false);
assert.equal(live.hidden, false);
assert.ok(live.innerHTML.includes('chuẩn bị Tầng 4'));
flow.append([ev('layer4', 'started', { message: 'Mo sandbox' })], false);
assert.equal(live.hidden, false);
assert.ok(live.innerHTML.includes('Mo sandbox') && !live.innerHTML.includes('chuẩn bị Tầng 4'));
flow.update([ev('layer1', 'started'), ev('layer1', 'completed')], false);
assert.ok(live.innerHTML.includes('Đang chuyển sang bước tiếp theo'));
flow.update(gap, true);
assert.equal(live.hidden, true);

// 6e. Tang 2 va Tang 3 chung mot luot duyet ham: chi Tang 2 sang, Tang 3 ghi 'Cung luot Tang 2'
const both = [ev('layer2', 'started'), ev('layer2', 'started', { step: 'methods' }), ev('layer3', 'started', { step: 'flows' })];
s = PF.summarize(both, false);
assert.deepEqual([s.active, s.nodes.layer2.state, s.nodes.layer3.state], ['layer2', 'active', 'waiting']);
assert.ok(PF.renderFlow(s).includes('Cùng lượt Tầng 2'));
s = PF.summarize([...both, ev('layer2', 'completed')], false);
assert.deepEqual([s.active, s.nodes.layer3.state], ['layer3', 'active']);
assert.ok(!PF.renderFlow(s).includes('Cùng lượt Tầng 2'));
assert.equal(PF.summarize(both, true).nodes.layer3.state, 'stopped');

// 7. Escape HTML moi chuoi tu may chu (message, data, step la)
const evil = [ev('layer2', 'completed', { step: '<img src=x>', message: '<script>alert(1)</script>',
    data: { '<b>k</b>': '<i>v</i>', label: '"><svg onload=1>' } })];
s = PF.summarize(evil, true);
const all = PF.renderFlow(s, { selected: 'layer2' }) + PF.renderDetail(s, 'layer2');
for (const bad of ['<script>', '<img', '<b>k', '<i>v', '"><svg']) assert.ok(!all.includes(bad), bad);
assert.ok(all.includes('&lt;script&gt;'));

// 8. Nut/state la -> bo qua, khong lam hong
s = PF.summarize([{ stage: 'x', node: 'layer9', state: 'started' }, { stage: 'y', node: 'layer1', state: 'boom' }], false);
assert.equal(s.nodes.layer1.state, 'active');
assert.equal(s.eventCount, 2);

// 9. Dinh dang thoi gian
assert.equal(PF.fmtSeconds(0.25), '250 ms');
assert.equal(PF.fmtSeconds(34.2), '34.2 giây');
assert.equal(PF.fmtSeconds(125), '2 phút 5 giây');
for (const v of [null, -1, NaN, Infinity, '3']) assert.equal(PF.fmtSeconds(v), '—');

// 10. scan.html nap process_flow.js va gui scan_id; khong con ma "hanh trinh" cu
const page = fs.readFileSync(path.join(__dirname, '../web/templates/scan.html'), 'utf8');
assert.ok(page.includes("js/process_flow.js"));
assert.ok(page.includes("formData.append('scan_id', scanId)"));
assert.ok(page.includes('/api/scan-progress/'));
assert.ok(!page.includes('layoutJourney'));
// moi doan script trong trang phai parse duoc
const vm = require('node:vm');
[...page.matchAll(/<script>([\s\S]*?)<\/script>/g)].forEach((m, i) => new vm.Script(m[1], { filename: 'scan.html#' + i }));

console.log('PASS: so do qua trinh xu ly (trang thai, buoc con, het gio, Tang 4 chay nen, escape HTML)');
