// Bao cao APK chi hien khi Tang 4 da ket thuc (scan.html: showApkWhenDone).
// Chay:  node tests\test_report_waits_layer4_ui.cjs
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const html = fs.readFileSync(path.join(__dirname, '../web/templates/scan.html'), 'utf8');
const from = html.indexOf('async function showApkWhenDone');
const code = html.slice(from, html.indexOf('function displayApkResult'));

// replies: tra loi lan luot cua /api/status; 'offline' = loi mang, so = ma HTTP
async function run(envelope, replies, opts = {}) {
    const out = {shown: [], asked: 0, saved: 0, shell: 0, flow: []};
    const el = {isConnected: true};
    const flow = {update: (e, done) => out.flow.push(['update', done]), append: (e, done) => out.flow.push([e[0].node, e[0].state, done])};
    const context = vm.createContext({
        window: {}, encodeURIComponent, setTimeout: f => setImmediate(f),
        document: {getElementById: () => el}, rememberScan: () => out.saved++,
        ProcessFlow: {renderShell: () => { out.shell++; return ''; }, mount: () => flow},
        displayApkResult: d => out.shown.push({asked: out.asked, state: d.ai_result.layer4_state}),
        fetch: async () => {
            const r = replies[Math.min(out.asked++, replies.length - 1)];
            if (opts.leaveAt === out.asked) el.isConnected = false;
            if (r === 'offline') throw new Error('net');
            return typeof r === 'number' ? {ok: false, status: r} : {ok: true, status: 200, json: async () => r};
        },
    });
    vm.runInContext(code, context);
    await context.showApkWhenDone(envelope, opts.reload ? undefined : flow);
    return out;
}
const scan = (extra = {}) => ({layer4_task_id: 'job1', ai_result: {timeline: [], ...extra}});
const running = {status: 'running', message: 'Đang chạy.'};

(async () => {
    assert.ok(from > 0, 'thieu showApkWhenDone');
    for (const status of ['completed', 'no_data', 'error']) {          // moi ket cuc deu phai ra bao cao
        const out = await run(scan(), [{status: 'queued', message: 'Chờ.'}, running, running, {status, revision: 2}]);
        assert.equal(out.shown.length, 1);
        assert.deepEqual([out.shown[0].asked, out.shown[0].state.status], [4, status]);   // khong hien som
        assert.ok(out.flow.every(x => x[x.length - 1] === false), 'so do van dang chay khi cho');
        assert.equal(out.saved, 1);
    }
    const none = await run({layer4_task_id: null, ai_result: {}}, []);      // Tang 4 tat: hien ngay
    assert.deepEqual([none.shown.length, none.asked], [1, 0]);
    const done = await run(scan({verdict_stage: 'final', layer4_state: {status: 'completed'}}), []);   // tai lai trang
    assert.deepEqual([done.shown.length, done.asked], [1, 0]);
    const reload = await run(scan(), [running, {status: 'completed'}], {reload: true});
    assert.deepEqual([reload.shell, reload.shown.length, reload.asked], [1, 1, 2]);
    const blip = await run(scan(), ['offline', 502, {status: 'completed'}]);
    assert.equal(blip.shown[0].asked, 3);
    const lost = await run(scan(), [404]);                             // may chu mat job: khong cho mai
    assert.deepEqual([lost.shown.length, lost.shown[0].state], [1, undefined]);
    const dead = await run(scan(), ['offline']);
    assert.deepEqual([dead.shown.length, dead.asked], [1, 20]);
    const left = await run(scan(), [running, {status: 'completed'}], {leaveAt: 2});   // da mo luot quet khac
    assert.equal(left.shown.length, 0);
    assert.equal((html.match(/displayApkResult\(/g) || []).length, 3, 'chi showApkWhenDone va file manager duoc goi truc tiep');
    console.log('PASS: bao cao cho Tang 4 (moi ket cuc, tai lai trang, mat mang, mat job)');
})().catch(e => { console.error(e); process.exit(1); });
