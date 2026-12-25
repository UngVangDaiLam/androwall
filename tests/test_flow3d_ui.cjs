// Kiem tra trang thai process_flow.js gui cho mo hinh 3D (web/static/js/flow3d.js).
// Chay:  node tests\test_flow3d_ui.cjs
const assert = require('node:assert/strict');
const path = require('node:path');
const PF = require(path.join(__dirname, '../web/static/js/process_flow.js'));

const ev = (node, state, t = 0) => ({ stage: node + '_' + state, message: '', t, node, step: null, state, data: {} });
const upTo = n => PF.NODES.slice(0, n).map((d, i) => ev(d.key, 'completed', i));
const scene = (events, done, selected, bg) => PF.scene(PF.summarize(events, done, bg), selected, done);

// Chua co moc: dung o tram dau, khong bao xong
let s = scene([], false);
assert.deepEqual([s.mode, s.at, s.node], ['run', 0, null]);

// Dang chay Tang 2
s = scene([...upTo(4), ev('layer2', 'started', 5)], false);
assert.deepEqual([s.mode, s.at], ['run', 4]);

// Tang 4 chay nen sau khi da co bao cao: canh van dung o Tang 4
s = scene([...upTo(6), ev('layer4', 'started', 7)], true, null, ['layer4', 'layer5', 'report']);
assert.deepEqual([s.mode, s.at], ['run', 6]);

// Quet xong, Tang 4 bi bo qua: xong, nhung tram do khong phai "completed"
s = scene([...upTo(6), ev('layer4', 'skipped', 7), ev('layer5', 'completed', 8), ev('report', 'completed', 9)], true, 'layer4');
assert.deepEqual([s.mode, s.at, s.node, s.states[6]], ['done', 9, 6, 'skipped']);

// Mot tang loi nhung van ra bao cao: xong, tram do van la loi
s = scene([...upTo(6), ev('layer4', 'failed', 7), ev('layer5', 'completed', 8), ev('report', 'completed', 9)], true);
assert.deepEqual([s.mode, s.states[6]], ['done', 'failed']);

// File hong: dung ngay tai buoc loi
s = scene([...upTo(2), ev('preflight', 'failed', 3)], true);
assert.deepEqual([s.mode, s.at, s.states[2]], ['err', 2, 'failed']);
console.log('flow3d: OK');
