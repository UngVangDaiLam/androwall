// Canh bao thieu bang chung Tang 4 tren web + PDF, va thu tu so bo -> cuoi.
// Chay:  node tests\test_layer4_notice_ui.cjs
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const html = fs.readFileSync(path.join(__dirname, '../web/templates/scan.html'), 'utf8');
const script = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1])
    .find(s => s.includes('function renderArbiterSummary'));
const cut = (a, b) => {
    const i = script.indexOf(a), j = script.indexOf(b, i);
    assert.ok(i > 0 && j > i, 'khong tim thay ' + a);
    return script.slice(i, j);
};
const parts = [cut('const SEV =', 'function renderDeepSummary'),
    cut('    function showTang5Final', '    // ===== POLLING MOBSF'),
    cut('    function getRecommendation', '    // Đổi chủ đề'),
    script.match(/    function escapeHtml\(str\) \{[^\n]+/)[0]].join('\n');

function page(data) {
    const nodes = {}, store = {};
    const context = vm.createContext({window: {_lastScanData: data, _lastScanEnvelope: {ai_result: data}},
        document: {getElementById: id => nodes[id] ||= {innerHTML: '', textContent: ''}},
        sessionStorage: {setItem: (k, v) => { store[k] = v; }, removeItem: k => { delete store[k]; }}});
    vm.runInContext(parts, context);
    return {c: context, nodes, store};
}
const C = (available, partial = false) => ({key: 'C', label: 'Họ C', available, partial, score: available ? 0 : null,
    raw_score: available ? 0 : null, threshold: 0.5, strong_threshold: 0.75, over: false, strength: null,
    evidence: [], notes: ['x']});
const arb = (c, level = 'safe') => ({level, verdict: 'V', action: 'A', families: [c], families_over: [], reasons: []});
const dyn = over => ({status: 'skipped', execution: 'not_attempted', coverage: 'none', reason: 'NO_LAUNCHER',
    frida_status: null, warning: 'Chưa chạy thử ứng dụng vì không tìm thấy điểm mở từ giao diện.', ...over});
const benign = over => ({class: '1', name: 'Benign (An toàn)', arbiter: arb(C(false)), dynamic: dyn(),
    verdict_stage: 'final', ...over});

// Tinh lanh tinh + chua chay thu: canh bao co chu, ly do va ma, tren ca web va PDF
{
    const {c} = page();
    const d = benign();
    const web = c.renderDynamicNotice(d), pdf = c.pdfVerdictSection(d, '', '');
    for (const out of [web, pdf]) {
        assert.ok(out.includes('không tìm thấy điểm mở'), out);
        assert.ok(out.includes('NO_LAUNCHER'));
        assert.ok(out.includes('chưa thể xác nhận an toàn'));
        assert.ok(/cảnh báo/i.test(out));
    }
    assert.ok(web.includes('callout--caution'));
    assert.ok(pdf.includes('Kết luận cuối'));
    assert.ok(!/an toàn\)/i.test(c.resultName(d)));
    assert.ok(!c.getRecommendation('1', d).includes('Ứng dụng an toàn'));
    assert.ok(!c.renderArbiterSummary(d).includes('AN TOÀN'));
}
// Tinh doc + thieu Tang 4: van canh bao thieu bang chung, khong noi ve "an toan"
{
    const out = page().c.renderDynamicNotice(benign({class: '3', arbiter: arb(C(false), 'danger')}));
    assert.ok(out.includes('callout--caution') && !out.includes('xác nhận an toàn'));
}
// Dang cho: noi ro so bo, khong phai canh bao cam
{
    const d = benign({verdict_stage: 'preliminary', dynamic: dyn({status: 'pending', execution: 'pending', reason: null,
        warning: 'Kết luận sơ bộ từ Tầng 1–3. Đang chờ phân tích hành vi.'})});
    const {c} = page();
    const web = c.renderDynamicNotice(d);
    assert.ok(web.includes('Đang chờ phân tích hành vi') && !web.includes('callout--caution'));
    assert.ok(c.pdfVerdictSection(d, '', '').includes('Kết luận sơ bộ'));
    assert.ok(!c.getRecommendation('1', d).includes('Ứng dụng an toàn'));
}
// Chay day du + ho C day du: khong canh bao, duoc phep noi an toan
{
    const d = benign({arbiter: arb(C(true)),
        dynamic: dyn({status: 'completed', execution: 'confirmed', coverage: 'full', reason: null, warning: null})});
    const {c} = page();
    assert.equal(c.renderDynamicNotice(d), '');
    assert.ok(c.renderArbiterSummary(d).includes('AN TOÀN'));
    assert.ok(c.getRecommendation('1', d).includes('Ứng dụng an toàn'));
    // Tang 1 sach nhung ho khac vuot nguong: khong khang dinh an toan
    assert.ok(!c.getRecommendation('1', {...d, arbiter: arb(C(true), 'warning')}).includes('Ứng dụng an toàn'));
}
// Mau the theo muc rui ro cua nhom: chi "Thap" moi xanh (Adware "Trung binh" tung bi to xanh)
{
    const {c} = page();
    const tones = {'Rất cao': 'danger', 'Cao': 'danger', 'Trung bình': 'caution', 'Không xác định': 'caution', 'Thấp': 'safe'};
    for (const [level, tone] of Object.entries(tones)) assert.equal(c.riskTone(level), tone, level);
    assert.equal(c.riskTone(undefined), 'caution');
    assert.ok(script.includes("incomplete ? 'caution' : riskTone(data.risk_level)"), 'the ket qua phai dung riskTone');
    assert.ok(script.includes('[riskTone(d.risk_level)]'), 'PDF phai dung riskTone');
}
// Ho C chi co mot phan: khong in AN TOAN
assert.ok(!page().c.renderArbiterSummary(benign({arbiter: arb(C(true, true))})).includes('AN TOÀN'));
// Du lieu cu (khong co truong moi) va ky tu HTML la
{
    const {c} = page();
    assert.ok(c.renderDynamicNotice({class: '1'}).includes('chưa thể xác nhận an toàn'));
    const bad = benign({dynamic: dyn({warning: '<img src=x>'})});
    assert.ok(!c.renderDynamicNotice(bad).includes('<img'));
    assert.ok(!c.pdfVerdictSection(bad, '', '').includes('<img'));
}
// PDF: diem ho C + hanh vi Tang 4, toi da 10, da escape; khong co du lieu dong thi khong in
{
    const {c} = page();
    const events = Array.from({length: 12}, (_, i) => ({capability: 'cap' + i, api: 'a.b', detail: '<img src=x>'}));
    const pdf = c.pdfVerdictSection(benign({arbiter: arb({...C(true), score: 0.62, over: true}, 'danger'),
        layer4_state: {report: {event_count: 40, events}}}), '', '');
    assert.ok(pdf.includes('0.62 / ngưỡng 0.50 — vượt ngưỡng') && pdf.includes('(10/40)'));
    assert.ok(pdf.includes('cap9') && !pdf.includes('cap10') && !pdf.includes('<img'));
    assert.equal(c.pdfLayer4Evidence(benign()), '');
    assert.ok(!c.pdfLayer4Evidence(benign({arbiter: {}, layer4_state: {report: {events: [{capability: 'x', api: 'y', detail: ''}]}}})).includes('—'));
}
// Phien ban: ban cuoi ap mot lan; so bo den muon, ban trung, job khac bi bo qua
{
    const d = benign({job_id: 'j1', revision: 1, verdict_stage: 'preliminary'});
    const p = page(d);
    const final = {job_id: 'j1', revision: 2, verdict_stage: 'final', dynamic: dyn(), arbiter: arb(C(false), 'warning')};
    assert.equal(p.c.showTang5Final({...final, job_id: 'j2'}), false);
    assert.equal(p.c.showTang5Final({...final, revision: 1, arbiter: arb(C(false), 'danger')}), false);
    assert.equal(p.c.showTang5Final(final), true);
    assert.equal(d.arbiter.level, 'warning');
    assert.ok(p.nodes['dynamic-notice-area'].innerHTML.includes('NO_LAUNCHER'));
    assert.ok(p.nodes['family-arbiter-area'].innerHTML.includes('ĐÁNG NGỜ'));
    assert.ok(p.store['androwall-last-apk'].includes('"revision":2'));      // tai lai trang doc ban moi nhat
    assert.equal(p.c.showTang5Final({...final, arbiter: arb(C(false), 'danger')}), false);
    assert.equal(p.c.showTang5Final({...final, revision: 1, verdict_stage: 'preliminary'}), false);
    assert.deepEqual([d.arbiter.level, d.revision, d.verdict_stage], ['warning', 2, 'final']);
}
// PDF: anh bieu do phai co kich thuoc san, neu khong ngat trang lech va mat phan cuoi bao cao (thay tren PDF that)
{
    const src = cut('window.exportToPDF = function', '    function getRecommendation');
    let html = '', opt = null;
    const c = vm.createContext({window: {_lastScanData: benign({risk_level: 'Trung bình'})}, alert: m => { throw new Error(m); }, Date,
        resultName: d => d.name, riskTone: page().c.riskTone, getRecommendation: () => 'KN', pdfVerdictSection: () => '[KET LUAN]',
        document: {querySelector: () => null,
            getElementById: () => ({width: 240, height: 218, toDataURL: () => 'data:image/png;base64,AA'}),
            createElement: () => ({style: {}, set innerHTML(v) { html = v; }})},
        html2pdf: () => { const w = {set: o => { opt = o; return w; }, from: () => w, save: () => Promise.resolve()}; return w; }});
    vm.runInContext(src, c);
    c.window.exportToPDF();
    const size = html.match(/<img[^>]*style="width:([\d.]+)px;height:([\d.]+)px;/);
    assert.ok(size, 'anh bieu do khong co kich thuoc');
    assert.ok(Math.abs(size[2] - 140) < 0.01 && size[1] <= 300);
    assert.ok(html.includes('[KET LUAN]'));
    assert.ok(/color:#b45309;[^>]*>Trung bình</.test(html), 'PDF: Trung binh phai mau cam');
    assert.ok(opt.pagebreak.mode.includes('avoid-all'));
}
console.log('PASS: canh bao thieu bang chung Tang 4 (web, PDF) va thu tu phien ban');
