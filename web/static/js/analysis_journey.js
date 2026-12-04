/* Interactive inspection of the local pipeline. No APK execution or extra requests. */
(function (root) {
    'use strict';
    const esc = value => String(value ?? 'Chưa có dữ liệu').replace(/[&<>"']/g,
        c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
    const labels = {waiting: 'Chờ xử lý', active: 'Đang xử lý', done: 'Đã xử lý',
        skipped: 'Chưa đầy đủ / không khả dụng', error: 'Đã dừng do lỗi'};
    const steps = [
        ['Tệp APK', 'Tệp bạn chọn trên trình duyệt', 'Tên và dung lượng tệp',
            ['Chọn APK → gửi bằng biểu mẫu tải lên.', 'Chưa cài đặt hoặc thực thi ứng dụng.']],
        ['Máy phân tích', 'APK được gửi lên máy chạy web', 'Flask → worker Python riêng',
            ['Lưu tệp vào vùng quét cục bộ.', 'Worker kiểm tra đầu vào trước khi nạp mô hình và đọc mã.',
             'Luồng phân tích tĩnh có thời hạn xử lý; không chạy ứng dụng Android.']],
        ['Kiểm tra gói', 'APK dưới dạng ZIP', 'ZIP preflight / thư viện zipfile',
            ['Kiểm tra kích thước, số mục và tổng dung lượng giải nén khai báo.',
             'Kiểm tra mục AndroidManifest.xml tồn tại.',
             'Đọc danh sách mục ZIP; không giải nén ra thư mục. Đây chưa phải kiểm tra toàn vẹn mọi nội dung.']],
        ['Tầng 1 · AI', 'Manifest và đặc trưng tĩnh', 'Bộ trích đặc trưng → schema → XGBoost',
            ['Đọc quyền và thuộc tính cấu trúc APK.', 'Sắp đặc trưng theo schema của mô hình.',
             'Mô hình trả nhãn và phân bố xác suất; thiếu mô hình/dữ liệu được ghi là chưa xác định.']],
        ['Tầng 2 · Kỹ thuật', 'Bytecode DEX và tài nguyên', 'Androguard → luật kỹ thuật / bộ quét tài nguyên',
            ['Đối chiếu API nạp mã, reflection, mã hóa, native và chuỗi.',
             'Kiểm tra payload nhúng và các chỉ báo làm rối.',
             'Gắn bằng chứng với lớp, hàm hoặc tệp. Điểm luật không phải xác suất malware.']],
        ['Tầng 3 · API', 'Tham chiếu API từ cùng lượt đọc mã với Tầng 2', 'Androguard → luật nguồn nhạy cảm + đích mạng IP',
            ['Tìm API truy cập dữ liệu nhạy cảm và HTTP/socket/WebView trong cùng hàm.',
             'SMS được tách riêng; sendTextMessage không tính là đích mạng IP.',
             'Đồng xuất hiện API chưa chứng minh dữ liệu đã truyền hoặc có luồng dữ liệu thực thi.']],
        ['Báo cáo', 'Kết quả mô hình và bằng chứng các tầng', 'Tổng hợp kết quả / trọng tài theo họ bằng chứng',
            ['Giữ trạng thái thiếu, lỗi hoặc bằng chứng bị giới hạn.',
             'Tầng 2 và 3 cùng họ B, không phải hai nguồn xác nhận độc lập.',
             'Đối chiếu kết luận và bằng chứng trong báo cáo bên dưới.']]
    ];
    function facts(rows) {
        return `<dl class="journey-facts">${rows.map(([key, value]) =>
            `<div><dt>${esc(key)}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>`;
    }
    function inventoryHtml(inventory) {
        if (!inventory || !Array.isArray(inventory.entries)) return '<p>Danh sách mục ZIP chưa được trả về.</p>';
        const groups = new Map();
        inventory.entries.slice(0, 150).forEach(item => {
            const path = String(item.path ?? '');
            const folder = path.includes('/') ? path.split('/')[0] + '/' : '(Gốc APK)';
            if (!groups.has(folder)) groups.set(folder, []);
            groups.get(folder).push(item);
        });
        return `<p>${esc(inventory.entry_count)} mục trong gói · hiển thị ${Math.min(150, inventory.entries.length)} mục${inventory.truncated ? ' · danh sách đã giới hạn' : ''}.</p>
            <div class="journey-tree">${[...groups].map(([folder, items]) => `<details><summary><i class="fas fa-folder" aria-hidden="true"></i> ${esc(folder)} <small>(${items.length} mục hiển thị)</small></summary>
                <ul>${items.map(item => `<li><code>${esc(item.path)}</code><small>${esc(item.size)} byte</small></li>`).join('')}</ul></details>`).join('')}</div>`;
    }
    function evidenceHtml(layer) {
        const findings = Array.isArray(layer.findings) ? layer.findings : [];
        return facts([['Trạng thái phân tích', layer.status], ['Phiên bản luật', layer.version],
            ['Số hàm đã đọc', layer.methods_scanned], ['Số bằng chứng phát hiện', layer.finding_count],
            ['Điểm chỉ báo (không phải xác suất)', layer.score],
            ['Bằng chứng bị giới hạn', layer.truncated == null ? null : layer.truncated ? 'Có' : 'Không']]) +
            (findings.length ? `<details class="journey-evidence"><summary>Xem ${Math.min(8, findings.length)} bằng chứng đầu tiên</summary><ol>${findings.slice(0, 8).map(f =>
                `<li><strong>${esc(f.title || f.rule_id)}</strong><code>${esc(f.file || f.path || [f.class_name, f.method_name].filter(Boolean).join(' → ') || f.evidence_id)}</code>${(f.calls || f.sinks || []).slice(0, 3).map(c => `<code>${esc(c.class_name)} → ${esc(c.method_name)} · offset ${esc(c.offset)}</code>`).join('')}</li>`).join('')}</ol><p>Báo cáo bên dưới chứa phần bằng chứng đầy đủ hơn.</p></details>` : '<p>Chưa có bằng chứng để hiển thị ở bước này. Trạng thái phân tích ở trên quyết định mức độ đầy đủ.</p>') +
            `<p class="journey-note">${esc((layer.limitations || []).join(' '))}</p>`;
    }
    function outputHtml(index, report, file) {
        const deep = report?.deep || {}, info = deep.info || {};
        if (index === 0) return facts([['Tên tệp', file.name], ['Dung lượng tệp', `${file.size} byte`],
            ['SHA-256 (máy phân tích tính)', report?.sha256 || info.sha256]]);
        if (index === 1) return facts([['Trạng thái toàn luồng', report?.analysis_status],
            ['Thời gian phân tích (giây)', report?.analysis_seconds],
            ['APK đã thực thi trong worker tĩnh', report?.apk_executed == null ? null : report.apk_executed ? 'Có' : 'Không']]);
        if (index === 2) return inventoryHtml(report?.apk_inventory);
        if (!report) return '<p>Chưa nhận kết quả từ worker. Chọn bước khác để xem quy trình trong lúc chờ.</p>';
        if (index === 3) return facts([['Package', report.package_name || info.package_name],
            ['Nguồn manifest', report.manifest_source], ['Nhãn mô hình', report.label],
            ['Độ tin cậy (%)', report.confidence], ['Số đặc trưng khác 0', report.feature_count]]) +
            (Array.isArray(report.feature_column_names) ? `<details><summary>Vector đặc trưng mẫu được báo cáo (${report.feature_column_names.length} cột)</summary>${facts(report.feature_column_names.map((name, i) => [name, report.binary_vector_sample?.[i]]))}</details>` : '') +
            '<p class="journey-note">VirusTotal chưa được tích hợp trong luồng này; không có kết quả tra cứu hoặc gửi APK lên VirusTotal.</p>';
        if (index === 4 || index === 5) return evidenceHtml(deep[index === 4 ? 'layer2' : 'layer3'] || {});
        return facts([['SHA-256', report.sha256 || info.sha256],
            ['Trạng thái', report.analysis_status], ['Trọng tài theo họ', report.arbiter?.verdict],
            ['Kết luận kết hợp cũ', report.verdict?.verdict]]) +
            '<p>Chi tiết các tầng, giới hạn và các khối kết luận nằm ngay dưới hành trình.</p>';
    }
    function panelHtml(index, state, report, file, events) {
        const step = steps[index];
        return `<div class="journey-detail-head"><div><span class="scan-kicker">Bước ${index + 1} / 7 · ${esc(labels[state] || labels.waiting)}</span><h3>${esc(step[0])}</h3></div><span class="journey-detail-hint">Bấm một bước để khám phá</span></div>
            <div class="journey-detail-grid"><div>${facts([['Đầu vào', step[1]], ['Công cụ / bộ xử lý', step[2]]])}
            <details open><summary>Quy trình xử lý</summary><ol>${step[3].map(text => `<li>${esc(text)}</li>`).join('')}</ol></details></div>
            <div><h4>Đầu ra thực tế</h4>${outputHtml(index, report, file)}</div></div>
            <details class="journey-events"><summary>Nhật ký mốc xử lý (${events.length})</summary>${events.length ? `<ol>${events.map(e => `<li><strong>${esc(e.stage)}</strong> · ${esc(e.message)}</li>`).join('')}</ol>` : '<p>Đang chờ mốc xử lý đầu tiên từ máy phân tích.</p>'}</details>`;
    }
    function finalStates(report) {
        const layerState = layer => layer?.status === 'completed' ? 'done' : 'skipped';
        return ['done', 'done', report.apk_inventory?.status === 'completed' ? 'done' : 'skipped',
            report.analysis_incomplete || !report.all_probabilities || !Object.keys(report.all_probabilities).length ? 'skipped' : 'done',
            layerState(report.deep?.layer2), layerState(report.deep?.layer3),
            report.analysis_status === 'completed' ? 'done' : 'skipped'];
    }
    const groupNames = {manifest: 'Android Manifest', dex: 'Bytecode DEX', native: 'Thư viện native (.so)',
        assets: 'Tài nguyên assets', resources: 'Tài nguyên Android', signatures: 'Metadata META-INF', other: 'Các tệp khác'};
    function buildBranches(report, states) {
        const branches = [];
        const groups = report?.apk_inventory?.groups;
        if (groups) Object.entries(groupNames).forEach(([kind, label]) => {
            const group = groups[kind];
            if (group?.count > 0) branches.push({id: 'zip-' + kind, step: 2, label,
                state: 'done', description: `${group.count} tệp trong gói`,
                rows: [['Loại dữ liệu', 'Phân nhóm theo đường dẫn/phần mở rộng, không phải phán quyết mã độc'],
                    ['Số tệp (toàn gói)', group.count]], samples: group.samples || []});
        });
        // Legacy inventories are bounded previews: never infer absence from them.
        if (!groups && report?.apk_inventory) branches.push({id: 'zip-unknown', step: 2,
            label: 'Chưa có phân nhóm toàn gói', state: 'skipped', description: 'Chỉ có danh sách xem trước', rows: [], samples: []});
        if (states[3] !== 'waiting') branches.push({id: 'model', step: 3, label: 'Mô hình phân loại',
            state: states[3], description: report?.label || labels[states[3]],
            rows: [['Nhãn', report?.label], ['Độ tin cậy (%)', report?.confidence],
                ['Số đặc trưng khác 0', report?.feature_count]], samples: []});
        [4, 5].forEach(step => {
            const layer = report?.deep?.[step === 4 ? 'layer2' : 'layer3'];
            if (!layer) {
                if (states[step] === 'active' || states[step] === 'error') branches.push({id: 'pending-' + step,
                    step, label: 'Đọc mã và đối chiếu API', state: states[step],
                    description: labels[states[step]], rows: [], samples: []});
                return;
            }
            const rules = new Map();
            (layer.findings || []).forEach(finding => {
                const key = String(finding.rule_id || 'other');
                if (!rules.has(key)) rules.set(key, []);
                rules.get(key).push(finding);
            });
            [...rules.entries()].slice(0, 24).forEach(([rule, findings]) => branches.push({
                id: `rule-${step}-${rule}`, step, label: findings[0].title || rule,
                state: layer.status === 'completed' ? 'done' : 'skipped',
                description: `${findings.length} bằng chứng trong phần báo cáo đã lưu`,
                rows: [['Mã luật', rule], ['Trạng thái tầng', layer.status],
                    ['Số bằng chứng cùng luật đã lưu', findings.length],
                    ['Báo cáo tầng bị giới hạn', layer.truncated ? 'Có; số trên không phải tổng toàn bộ' : 'Không']],
                findings, samples: []}));
            if (!rules.size || layer.status !== 'completed' || layer.truncated || rules.size > 24) branches.push({
                id: 'coverage-' + step, step,
                label: layer.status !== 'completed' ? 'Phân tích chưa đầy đủ' : layer.truncated ? 'Bằng chứng đã giới hạn' : rules.size > 24 ? 'Nhóm luật khác trong báo cáo' : 'Không có phát hiện trong phạm vi luật',
                state: layer.status !== 'completed' || layer.truncated || rules.size > 24 ? 'skipped' : 'done',
                description: 'Xem trạng thái và giới hạn trước khi kết luận',
                rows: [['Trạng thái', layer.status], ['Số hàm đã đọc', layer.methods_scanned],
                    ['Số phát hiện tầng trả về', layer.finding_count],
                    ['Giới hạn', (layer.limitations || []).join(' ')]], samples: []});
        });
        if (['timeout', 'rejected', 'interrupted'].includes(report?.analysis_status)) branches.push({
            id: 'stopped', step: 6, label: 'Dừng phân tích', state: 'error', description: report.analysis_status,
            rows: [['Trạng thái', report.analysis_status], ['Lý do', report.error]], samples: []});
        return branches;
    }
    function branchesHtml(branches, selected) {
        if (!branches.length) return '<h3>Sơ đồ theo APK</h3><p>Chờ worker đọc cấu trúc để tạo các nhánh thực tế.</p>';
        return `<div class="journey-detail-head"><h3>Sơ đồ theo APK</h3><span class="journey-detail-hint">${branches.length} nhánh từ dữ liệu hiện có</span></div><p>Các đường nối thể hiện nhóm dữ liệu/bằng chứng, không chứng minh luồng thực thi Android.</p><div class="journey-branches">${[2, 3, 4, 5, 6].map(step => {
            const children = branches.filter(b => b.step === step);
            return children.length ? `<section class="journey-branch-group"><h4>${esc(steps[step][0])}</h4><div>${children.map(b => `<button type="button" class="journey-branch is-${esc(b.state)}" data-branch="${esc(b.id)}" aria-controls="journeyInspector" aria-pressed="${b.id === selected}"><strong>${esc(b.label)}</strong><small>${esc(b.description)}</small><span>${esc(labels[b.state])}</span></button>`).join('')}</div></section>` : '';
        }).join('')}</div>`;
    }
    function branchPanelHtml(branch) {
        return `<div class="journey-detail-head"><div><span class="scan-kicker">${esc(steps[branch.step][0])} · ${esc(labels[branch.state])}</span><h3>${esc(branch.label)}</h3></div></div>${facts(branch.rows)}${branch.samples.length ? `<h4>Đường dẫn mẫu (tối đa 3)</h4><ul>${branch.samples.map(path => `<li><code>${esc(path)}</code></li>`).join('')}</ul>` : ''}${branch.findings ? evidenceHtml({status: branch.state === 'done' ? 'completed' : 'partial', findings: branch.findings, finding_count: branch.findings.length, limitations: ['Nhánh chỉ hiển thị bằng chứng cùng luật trong phần báo cáo đã lưu; không suy ra không có malware.']}) : ''}`;
    }
    function attach(element, file) {
        let selected = 1, report = null, states = Array(7).fill('waiting');
        let selectedBranch = null;
        const events = [], panel = element.querySelector('.journey-inspector');
        const graph = element.querySelector('.journey-adaptive');
        const inspectorFold = element.querySelector('#journeyInspectorFold');
        const networkContainer = element.querySelector('.evidence-network');
        const network = networkContainer && root.EvidenceNetwork ? root.EvidenceNetwork.mount(networkContainer) : null;
        function render() {
            const branches = buildBranches(report, states);
            network?.update({report, states, branches, file});
            let branch = branches.find(b => b.id === selectedBranch);
            if (!branch) selectedBranch = null;
            if (graph) {
                const focusedBranch = typeof document !== 'undefined' ? document.activeElement?.dataset?.branch : null;
                graph.innerHTML = branchesHtml(branches, selectedBranch);
                if (focusedBranch) [...graph.querySelectorAll('button')].find(b => b.dataset.branch === focusedBranch)?.focus({preventScroll: true});
            }
            element.querySelectorAll('.scan-node').forEach((node, i) => {
                node.classList.toggle('is-selected', i === selected);
                node.setAttribute('aria-pressed', String(i === selected));
                node.setAttribute('aria-label', `${steps[i][0]} · ${labels[states[i]]}`);
            });
            // Preserve manually expanded branches when progress has not changed.
            const opened = [...panel.querySelectorAll('details')].map(d => d.open);
            panel.innerHTML = branch ? branchPanelHtml(branch) : panelHtml(selected, states[selected], report, file, events);
            panel.querySelectorAll('details').forEach((d, i) => { if (i < opened.length) d.open = opened[i]; });
        }
        element.addEventListener('click', event => {
            const branchButton = event.target.closest('button[data-branch]');
            if (branchButton?.dataset.branch && element.contains(branchButton)) {
                selectedBranch = branchButton.dataset.branch;
                if (inspectorFold) inspectorFold.open = true;
                panel.innerHTML = '';
                render();
                return;
            }
            const button = event.target.closest('button.scan-node');
            if (!button || !element.contains(button)) return;
            selected = Number(button.dataset.step);
            if (inspectorFold) inspectorFold.open = true;
            selectedBranch = null;
            panel.innerHTML = ''; // Use the new step's default expanded sections.
            render();
        });
        render();
        return {
            update(nextStates) { states = nextStates; render(); },
            event(stage, message) { if (events.length < 50) events.push({stage, message}); render(); },
            snapshot(value) { report = {...report, ...value}; render(); },
            failure(value) { report = {...report, ...value}; render(); },
            complete(value) { report = value; states = finalStates(value); render(); },
            states: () => states.slice(),
            destroy() { network?.destroy(); }
        };
    }
    root.AnalysisJourney = {attach, panelHtml, finalStates, inventoryHtml, buildBranches, branchesHtml};
    if (typeof module !== 'undefined') module.exports = root.AnalysisJourney;
})(typeof window !== 'undefined' ? window : globalThis);
