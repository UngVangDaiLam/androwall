const assert = require('node:assert/strict');
const journey = require('../web/static/js/analysis_journey.js');
const file = {name: '<img src=x onerror=alert(1)>.apk', size: 123};
const report = {sha256: 'a'.repeat(64), analysis_status: 'partial',
    analysis_incomplete: false, all_probabilities: {Benign: 90},
    apk_inventory: {status: 'completed', entry_count: 200, truncated: true,
        entries: [{path: 'assets/<script>.dex', size: 20}]},
    deep: {layer2: {status: 'partial', score: null}, layer3: {status: 'unavailable'}}};
assert.deepEqual(journey.finalStates(report), ['done','done','done','done','skipped','skipped','skipped']);
assert.deepEqual(journey.finalStates({}).slice(2), Array(5).fill('skipped'));
const input = journey.panelHtml(0, 'active', report, file, []);
assert(input.includes('&lt;img'));
assert(!input.includes('<img'));
assert(input.includes('a'.repeat(64)));
const tree = journey.inventoryHtml(report.apk_inventory);
assert(tree.includes('&lt;script&gt;.dex'));
assert(tree.includes('danh sách đã giới hạn'));
assert(!tree.includes('<script>'));
const layer = journey.panelHtml(4, 'skipped', report, file, [{stage: 'layers_started', message: '<svg onload=x>'}]);
assert(layer.includes('Chưa có dữ liệu'));
assert(!layer.includes('<svg'));
assert(journey.panelHtml(5, 'waiting', null, file, []).includes('sendTextMessage'));
assert(journey.panelHtml(3, 'done', report, file, []).includes('VirusTotal chưa được tích hợp'));
// A chosen node remains selected when progress changes; native buttons handle keyboard activation.
const nodes = Array.from({length: 7}, (_, i) => ({dataset: {step: String(i)},
    classList: {toggle(name, value) { this[name] = value; }},
    setAttribute(name, value) { this[name] = value; }}));
const panel = {innerHTML: '', querySelectorAll: () => []};
const graph = {innerHTML: ''};
const inspectorFold = {open: false};
let click;
const element = {querySelector: selector => selector === '.evidence-network' ? null : selector === '.journey-adaptive' ? graph : selector === '#journeyInspectorFold' ? inspectorFold : panel, querySelectorAll: () => nodes,
    addEventListener: (_, handler) => {click = handler;}, contains: () => true};
const controller = journey.attach(element, file);
click({target: {closest: () => nodes[4]}});
assert.equal(inspectorFold.open, true);
inspectorFold.open = false;
controller.update(['done','done','done','active','waiting','waiting','waiting']);
assert.equal(inspectorFold.open, false);
assert.equal(nodes[4]['aria-pressed'], 'true');
controller.complete(report);
assert.equal(inspectorFold.open, false);
assert.equal(nodes[4]['aria-pressed'], 'true');
assert(panel.innerHTML.includes('partial'));
console.log('Analysis journey: state, selection, evidence, ZIP bounds and escaping passed.');
const states = ['done','done','done','done','done','done','done'];
const withDex = {apk_inventory: {groups: {dex: {count: 2, samples: ['classes.dex','classes2.dex']}}}};
const withNative = {apk_inventory: {groups: {native: {count: 1, samples: ['lib/arm64-v8a/<x>.so']}}},
    deep: {layer2: {status: 'partial', truncated: true, findings: [
        {rule_id: 'reflection', title: 'Reflection <script>', method_name: 'x'},
        {rule_id: 'reflection', title: 'Reflection <script>', method_name: 'y'}]}}};
assert(journey.buildBranches(withDex, states).some(b => b.id === 'zip-dex'));
assert(!journey.buildBranches(withDex, states).some(b => b.id === 'zip-native'));
const nativeBranches = journey.buildBranches(withNative, states);
assert(!nativeBranches.some(b => b.id === 'zip-dex'));
assert(nativeBranches.some(b => b.id === 'coverage-4' && b.state === 'skipped'));
assert.equal(nativeBranches.find(b => b.id === 'rule-4-reflection').findings.length, 2);
assert(!journey.branchesHtml(nativeBranches, null).includes('<script>'));
const legacy = journey.buildBranches({apk_inventory: {entries: []}}, states);
assert(legacy.some(b => b.id === 'zip-unknown'));
assert(journey.buildBranches({deep: {layer3: {status: 'completed', findings: [], finding_count: 0}}}, states)
    .some(b => b.id === 'coverage-5' && b.state === 'done'));
controller.snapshot(withDex);
assert(graph.innerHTML.includes('Bytecode DEX'));
click({target: {closest: selector => selector === 'button[data-branch]' ? {dataset: {branch: 'zip-dex'}} : null}});
assert.equal(inspectorFold.open, true);
assert(panel.innerHTML.includes('classes2.dex'));
controller.update(states);
assert(graph.innerHTML.includes('data-branch="zip-dex" aria-controls="journeyInspector" aria-pressed="true"'));
assert(panel.innerHTML.includes('classes2.dex'));
controller.complete({...withNative, analysis_status: 'completed', all_probabilities: {Benign: 99}});
assert(!graph.innerHTML.includes('Bytecode DEX'));
assert(graph.innerHTML.includes('native'));
assert(graph.innerHTML.includes('Reflection &lt;script&gt;'));
controller.failure({analysis_status: 'timeout'});
assert(journey.buildBranches({analysis_status: 'timeout'}, states).some(b => b.id === 'stopped'));
console.log('Adaptive graph: APK-specific structure, grouped rules, coverage, legacy, timeout and escaping passed.');
