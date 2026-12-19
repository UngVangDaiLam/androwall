// Kiem tra polling Tang 4 tren scan.html: mau khong chay duoc la trung tinh, chi sandbox hong moi do.
// Chay:  node tests\test_layer4_ui.cjs
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const html = fs.readFileSync(path.join(__dirname, '../web/templates/scan.html'), 'utf8');
const poll = html.slice(html.indexOf('function startLayer4Polling'), html.indexOf('// Tang 4 xong sau Tang 5'));
const escape = html.match(/    function escapeHtml\(str\) \{[^\n]+/)[0];

async function show(state) {
    const status = {textContent: ''}, evidence = {innerHTML: '', insertAdjacentHTML(_, h) { this.innerHTML += h; }};
    const out = {flow: [], tang5: [], timers: 0};
    const card = {isConnected: true, querySelector: s => s === '[role="status"]' ? status : evidence};
    const context = vm.createContext({
        window: {_resultFlow: {append: e => out.flow.push(...e), setBackground() {}}},
        document: {getElementById: () => card}, setTimeout() { out.timers++; },
        fetch: async () => {
            if (state === 'offline') throw new Error('net');
            return typeof state === 'number' ? {ok: false, status: state} : {ok: true, status: 200, json: async () => state};
        },
        showTang5Final: s => out.tang5.push(s),
    });
    vm.runInContext(poll + '\n' + escape + '\nstartLayer4Polling("t")', context);
    await new Promise(r => setImmediate(r));
    return {...out, status: status.textContent, evidence: evidence.innerHTML};
}

(async () => {
    const event = {capability: 'dynamic_code_loading', api: 'InMemoryDexClassLoader', detail: '<img src=x>'};
    const crash = await show({status: 'no_data', message: 'Ứng dụng chạy rồi crash.',
        report: {event_count: 1, events: [event]}});
    assert.equal(crash.flow[0].state, 'skipped');
    assert.equal(crash.flow[0].data.events, 1);
    assert.equal(crash.flow[1].stage, 'layer5_updated'); // so do ghi nhan Tang 5 duoc cap nhat
    assert.ok(crash.evidence.includes('InMemoryDexClassLoader') && !crash.evidence.includes('<img'));
    assert.equal(crash.tang5.length, 1);                 // Tang 5 cap nhat voi moi ket cuc
    assert.equal(crash.timers, 0);                       // job ket thuc: dung hoi may chu

    const empty = await show({status: 'no_data', message: 'Không khởi động được.', report: {event_count: 0, events: []}});
    assert.equal(empty.flow[0].state, 'skipped');
    assert.equal(empty.evidence, '');

    const error = await show({status: 'error', message: 'Lỗi SSH.'});
    assert.equal(error.flow[0].state, 'failed');
    assert.equal(error.tang5[0].status, 'error');

    const running = await show({status: 'running', message: 'Đang chạy.', revision: 1});
    assert.deepEqual([running.tang5.length, running.timers], [0, 1]);
    for (const broken of ['offline', 502]) {             // loi tam thoi: thu lai, chua ket luan
        const out = await show(broken);
        assert.deepEqual([out.tang5.length, out.timers], [0, 1]);
    }
    const lost = await show(404);                        // may chu khong con giu job: dung hoi, noi ro
    assert.equal(lost.timers, 0);
    assert.equal(lost.tang5[0].dynamic.reason, 'STATE_LOST');

    // Hai luot rieng, 0 su kien khac voi khong co du lieu
    const src = (status, events) => ({status, events, error: null});
    const sourced = await show({status: 'no_data', message: 'x', report: {event_count: 0, events: [], run_id: 'r1',
        sources: {log: src('ok', 0), api: src('error', null)},
        no_frida_run: {run_id: 'r2', sources: {log: src('ok', 4)}}}});
    assert.ok(sourced.evidence.includes('Nhật ký: đủ, 0 sự kiện'));
    assert.ok(sourced.evidence.includes('API (Frida): không có dữ liệu'));
    assert.ok(sourced.evidence.includes('r1') && sourced.evidence.includes('r2'));

    const run = launch => show({status: 'completed', message: 'x', report: {event_count: 0, events: [], run_id: 'r1', launch, sources: {}}});
    assert.ok((await run({execution: 'confirmed', evidence: ['activity_callback', 'network']})).evidence
        .includes('Bằng chứng mã ứng dụng đã chạy: vòng đời Activity, kết nối mạng'));
    assert.ok((await run({execution: 'unconfirmed', evidence: []})).evidence.includes('Bằng chứng mã ứng dụng đã chạy: chưa có'));
    assert.ok(!(await run({execution: null, evidence: []})).evidence.includes('Bằng chứng mã'));   // báo cáo cũ

    const ok = await show({status: 'completed', message: 'Xong.', report: {event_count: 1, events: [event]}});
    assert.equal(ok.flow[0].state, 'completed');
    assert.ok(ok.status.includes('1 sự kiện') && ok.evidence.includes('InMemoryDexClassLoader'));
    console.log('PASS: Tang 4 (crash som, khong co du lieu, loi sandbox, hoan tat)');
})().catch(e => { console.error(e); process.exit(1); });
