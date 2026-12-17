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
    const status = {textContent: ''}, evidence = {innerHTML: ''}, out = {flow: [], tang5: []};
    const card = {isConnected: true, querySelector: s => s === '[role="status"]' ? status : evidence};
    const context = vm.createContext({
        window: {_heldFlowEvents: [{node: 'report'}],
                 _resultFlow: {append: e => out.flow.push(...e), setBackground() {}}},
        document: {getElementById: () => card}, setTimeout() {},
        fetch: async () => ({ok: true, json: async () => state}),
        showTang5Final: s => out.tang5.push(s), refreshTang5AfterLayer4: s => out.tang5.push(s),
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
    assert.equal(crash.flow[1].node, 'report');          // moc Tang 5 + bao cao duoc tha ra
    assert.ok(crash.evidence.includes('InMemoryDexClassLoader') && !crash.evidence.includes('<img'));
    assert.deepEqual(crash.tang5, [null]);               // Tang 5 chi dung bang chung tinh

    const empty = await show({status: 'no_data', message: 'Không khởi động được.', report: {event_count: 0, events: []}});
    assert.equal(empty.flow[0].state, 'skipped');
    assert.equal(empty.evidence, '');

    const error = await show({status: 'error', message: 'Lỗi SSH.'});
    assert.equal(error.flow[0].state, 'failed');
    assert.deepEqual(error.tang5, [null]);

    const ok = await show({status: 'completed', message: 'Xong.', report: {event_count: 1, events: [event]}});
    assert.equal(ok.flow[0].state, 'completed');
    assert.ok(ok.status.includes('1 sự kiện') && ok.evidence.includes('InMemoryDexClassLoader'));
    console.log('PASS: Tang 4 (crash som, khong co du lieu, loi sandbox, hoan tat)');
})().catch(e => { console.error(e); process.exit(1); });
