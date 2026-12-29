/* AndroWall — sơ đồ quá trình xử lý có thể bấm mở từng bước.
 *
 * Dữ liệu vào: danh sách mốc (event) do máy chủ trả (result.timeline hoặc /api/scan-progress):
 *   {stage, message, t, seq, node, step, state, data}
 * node ∈ NODES; step = bước con trong node (null = mốc của cả node);
 * state ∈ started | completed | failed | skipped | info.
 *
 * Phần thuần (summarize, renderFlow, renderDetail) không đụng DOM nên test được bằng node.
 * Phần điều khiển (mount) gắn sự kiện bấm/bàn phím và cập nhật khi có mốc mới.
 */
(function (root) {
    'use strict';

    const NODES = [
        { key: 'file', icon: 'fa-file-zipper', title: 'Tệp APK', short: 'Tải lên',
          about: 'Trình duyệt gửi tệp lên máy chủ AndroWall chạy trên máy của bạn.' },
        { key: 'receive', icon: 'fa-inbox', title: 'Tiếp nhận', short: 'Lưu và cấp worker',
          about: 'Tệp được lưu với tên ngẫu nhiên, rồi giao cho một tiến trình con riêng có giới hạn thời gian. APK không được cài hay chạy ở bước này.' },
        { key: 'preflight', icon: 'fa-box-open', title: 'Kiểm tra gói', short: 'Cấu trúc ZIP',
          about: 'Đọc thư mục ZIP và chặn tệp quá lớn, quá nhiều mục hoặc thiếu AndroidManifest.xml trước khi đưa cho bộ phân tích.' },
        { key: 'layer1', icon: 'fa-brain', title: 'Tầng 1', short: 'Phân loại tĩnh',
          about: 'Trích quyền, thành phần exported, entropy DEX và tần suất opcode, rồi mô hình XGBoost phân loại. Thuộc họ bằng chứng A.' },
        { key: 'layer2', icon: 'fa-magnifying-glass-chart', title: 'Tầng 2', short: 'Làm rối, nạp mã',
          about: 'Duyệt từng hàm để tìm DexClassLoader, reflection, chuỗi mã hóa; quét DEX, thư viện native và tài nguyên bằng luật YARA. Thuộc họ bằng chứng B.' },
        { key: 'layer3', icon: 'fa-code-branch', title: 'Tầng 3', short: 'Luồng dữ liệu',
          about: 'Tìm API đọc dữ liệu nhạy cảm (SMS, vị trí, danh bạ...) nằm cùng hàm với API gửi dữ liệu qua mạng. Thuộc họ bằng chứng B.' },
        { key: 'layer4', icon: 'fa-mobile-screen-button', title: 'Tầng 4', short: 'Hành vi động',
          about: 'Chạy APK trong sandbox Android cô lập, ghi lời gọi API bằng Frida. Thuộc họ bằng chứng C.' },
        { key: 'layer5', icon: 'fa-scale-balanced', title: 'Tổng hợp', short: 'Kết quả các tầng',
          about: 'Gom bằng chứng theo họ A/B/C, xác nhận chéo giữa các họ và so với cách bỏ phiếu có trọng số.' },
        { key: 'report', icon: 'fa-file-circle-check', title: 'Báo cáo', short: 'Kết quả',
          about: 'Tổng hợp kết luận, bằng chứng và thời gian từng bước.' },
    ];
    const NODE_KEYS = NODES.map(n => n.key);

    const STEP_TITLES = {
        save: 'Lưu tệp', worker: 'Khởi động worker',
        load: 'Nạp mô hình', features: 'Trích đặc trưng', model: 'Chạy mô hình',
        parse: 'Androguard đọc DEX', reference: 'Điểm luật tham khảo', obfuscation: 'Đo che giấu mã',
        yara: 'Quét YARA tài nguyên', methods: 'Duyệt hàm', flows: 'Ghép API nhạy cảm và mạng',
        family: 'Xác nhận chéo theo họ', vote: 'Bỏ phiếu có trọng số',
        monkey: 'Monkey', agent: 'Agent', frida: 'Hook Frida', yara_dynamic: 'YARA file sinh ra',
    };

    const DATA_LABELS = {
        size_mb: 'Kích thước (MB)', stored_as: 'Lưu thành', timeout_seconds: 'Hạn thời gian (giây)',
        zip_entries: 'Số mục ZIP', dex_files: 'Số tệp DEX', native_libs: 'Thư viện native',
        unpacked_mb: 'Giải nén (MB)', features_in_schema: 'Số đặc trưng trong lược đồ', classes: 'Số lớp',
        manifest_source: 'Nguồn đọc manifest', manifest_tampered: 'Manifest bị làm méo',
        zip_tampered: 'ZIP bị làm méo', permissions: 'Số quyền', dex_entropy: 'Entropy DEX',
        label: 'Nhãn', confidence: 'Độ tin cậy (%)', features_present: 'Đặc trưng khác 0',
        findings: 'Số phát hiện', class_count: 'Số lớp Java', obfuscated_class_ratio: 'Tỉ lệ lớp tên ngắn',
        yara_status: 'Trạng thái YARA', members_scanned: 'Mục đã quét', yara_matches: 'Số khớp YARA',
        embedded_payloads: 'Payload nhúng', methods_scanned: 'Số hàm đã duyệt',
        finding_count: 'Số phát hiện', status: 'Trạng thái', analysis_errors: 'Lỗi phân tích',
        truncated: 'Bị cắt bớt', level: 'Mức', families_over: 'Họ vượt ngưỡng',
        families_absent: 'Họ vắng mặt', p_malicious: 'P(độc)', layers_present: 'Tầng có mặt',
        analysis_seconds: 'Thời gian phân tích (giây)', analysis_status: 'Trạng thái phân tích',
        error_type: 'Loại lỗi', events: 'Số sự kiện', steps: 'Số bước',
    };

    const STATE_TEXT = {
        waiting: 'Chờ', active: 'Đang chạy', completed: 'Xong', failed: 'Lỗi',
        skipped: 'Bỏ qua / chưa đủ', stopped: 'Bị dừng giữa chừng',
    };
    const TERMINAL = new Set(['completed', 'failed', 'skipped']);

    function esc(value) {
        return value == null ? '' : String(value).replace(/[&<>"']/g,
            m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
    }

    function fmtSeconds(s) {
        if (typeof s !== 'number' || !isFinite(s) || s < 0) return '—';
        if (s < 1) return Math.round(s * 1000) + ' ms';
        if (s < 60) return s.toFixed(s < 10 ? 2 : 1) + ' giây';
        return Math.floor(s / 60) + ' phút ' + Math.round(s % 60) + ' giây';
    }

    const VALUE_TEXT = { completed: 'hoàn tất', partial: 'một phần', unavailable: 'không khả dụng',
        skipped: 'bỏ qua', failed: 'lỗi', timeout: 'quá thời gian', rejected: 'bị từ chối',
        safe: 'chưa vượt ngưỡng', caution: 'cần lưu ý', warning: 'đáng ngờ', danger: 'nguy hiểm', unknown: 'chưa đủ bằng chứng' };

    function fmtValue(v) {
        if (typeof v === 'string' && Object.prototype.hasOwnProperty.call(VALUE_TEXT, v)) return VALUE_TEXT[v];
        if (v === true) return 'Có';
        if (v === false) return 'Không';
        if (v === null || v === undefined) return '—';
        if (typeof v === 'number') {
            if (!isFinite(v)) return '—';
            return Number.isInteger(v) ? v.toLocaleString('vi-VN') : String(Math.round(v * 10000) / 10000);
        }
        return String(v);
    }

    function cleanEvents(events) {
        if (!Array.isArray(events)) return [];
        return events.filter(e => e && typeof e === 'object' && typeof e.stage === 'string')
            .map((e, i) => ({
                stage: e.stage, message: typeof e.message === 'string' ? e.message : '',
                t: typeof e.t === 'number' && isFinite(e.t) ? e.t : null,
                seq: typeof e.seq === 'number' ? e.seq : i,
                node: NODE_KEYS.includes(e.node) ? e.node : null,
                step: typeof e.step === 'string' && e.step ? e.step : null,
                state: ['started', 'completed', 'failed', 'skipped', 'info'].includes(e.state) ? e.state : 'info',
                data: e.data && typeof e.data === 'object' && !Array.isArray(e.data) ? e.data : {},
            }));
    }

    // done = lượt quét đã kết thúc: bước nào còn "đang chạy" lúc đó là bị dừng giữa chừng,
    // trừ các nút trong background (vd Tầng 4 đã xếp hàng, chạy tiếp sau khi báo cáo tĩnh xong).
    function summarize(rawEvents, done, background) {
        const bg = new Set(Array.isArray(background) ? background : []);
        const events = cleanEvents(rawEvents);
        const nodes = {};
        NODES.forEach(n => { nodes[n.key] = { key: n.key, state: 'waiting', events: [], steps: [], data: {}, start: null, end: null, message: '' }; });
        const stepIndex = {};
        events.forEach(e => {
            if (!e.node) return;
            const n = nodes[e.node];
            n.events.push(e);
            if (e.t !== null && n.start === null) n.start = e.t;
            if (e.message) n.message = e.message;
            if (e.step) {
                const id = e.node + '/' + e.step;
                let s = stepIndex[id];
                if (!s) {
                    s = { key: e.step, title: STEP_TITLES[e.step] || e.step, state: 'active', start: e.t, end: null,
                          started: e.state === 'started', data: {}, message: '' };
                    stepIndex[id] = s; n.steps.push(s);
                }
                if (TERMINAL.has(e.state)) { s.state = e.state; s.end = e.t; }
                if (e.message) s.message = e.message;
                Object.assign(s.data, e.data);
                if (n.state === 'waiting') n.state = 'active';
            } else {
                Object.assign(n.data, e.data);
                if (TERMINAL.has(e.state)) { n.state = e.state; n.end = e.t; }
                else if (n.state === 'waiting') n.state = 'active';
            }
        });
        NODES.forEach(def => {
            const n = nodes[def.key];
            // Một bước con lỗi mà cả nút chưa có mốc kết thúc -> nút lỗi.
            const ended = done && !bg.has(def.key);
            if (n.state === 'active' && n.steps.some(s => s.state === 'failed') && ended) n.state = 'failed';
            if (ended) {
                if (n.state === 'active') n.state = 'stopped';
                n.steps.forEach(s => { if (s.state === 'active') s.state = 'stopped'; });
            }
            if (n.end === null && n.events.length) {
                const last = n.events[n.events.length - 1];
                if (ended || TERMINAL.has(n.state)) n.end = last.t;
            }
            // Bước con chỉ có một mốc kết thúc (không có mốc bắt đầu) thì không đo được thời lượng.
            n.steps.forEach(s => { s.duration = s.started && s.start !== null && s.end !== null ? Math.max(0, s.end - s.start) : null; });
            n.span = n.start !== null && n.end !== null ? Math.max(0, n.end - n.start) : null;
            // Thời gian xử lý = tổng các bước con khi tất cả đã kết thúc (không tính lúc chờ chuyển
            // báo cáo giữa worker và máy chủ); không có bước con thì dùng khoảng đầu-cuối.
            const timed = n.steps.length && n.steps.every(s => s.duration !== null);
            n.duration = timed ? n.steps.reduce((sum, s) => sum + s.duration, 0) : n.span;
        });
        // Ba bước cuối chạy nối tiếp nhưng mốc bắt đầu đến chồng nhau: chỉ bước đầu tiên là "đang chạy".
        // Worker tổng hợp sơ bộ trước khi Tầng 4 có mốc: giữ hai bước sau ở "chờ" để sơ đồ không nhảy tới rồi lùi lại.
        const beforeLayer4 = !done && nodes.layer4.state === 'waiting';
        ['layer4', 'layer5', 'report'].filter(k => nodes[k].state === 'active').slice(beforeLayer4 ? 0 : 1)
            .forEach(k => { nodes[k].state = 'waiting'; });
        // Tầng 2 và Tầng 3 dùng chung một lượt duyệt hàm: chỉ sáng Tầng 2, Tầng 3 ghi rõ là chạy cùng lượt.
        if (nodes.layer2.state === 'active' && nodes.layer3.state === 'active') {
            nodes.layer3.state = 'waiting';
            nodes.layer3.shared = true;
        }
        let active = null;
        NODES.forEach(def => { if (nodes[def.key].state === 'active') active = def.key; });
        const total = events.reduce((m, e) => (e.t !== null && e.t > m ? e.t : m), 0);
        const counts = {};
        NODES.forEach(def => { const s = nodes[def.key].state; counts[s] = (counts[s] || 0) + 1; });
        return { nodes, active, total, counts, eventCount: events.length };
    }

    function badgeFor(state, index) {
        return { completed: '✓', failed: '!', skipped: '–', stopped: '■' }[state] || String(index + 1);
    }

    function renderFlow(summary, opts) {
        opts = opts || {};
        const selected = opts.selected || null;
        const id = opts.id || 'pf';
        const items = NODES.map((def, i) => {
            const n = summary.nodes[def.key];
            const isSel = selected === def.key;
            const sub = n.shared ? 'Cùng lượt Tầng 2' : n.state === 'waiting' ? def.short
                : n.duration !== null ? fmtSeconds(n.duration) : STATE_TEXT[n.state];
            return `<li class="pf-node is-${n.state}${isSel ? ' is-selected' : ''}" data-node="${def.key}">
                <button type="button" class="pf-btn" data-node="${def.key}" aria-expanded="${isSel}"
                    aria-controls="${id}-detail" title="${esc(def.title + ' — ' + STATE_TEXT[n.state] + '. Bấm để xem chi tiết')}">
                    <span class="pf-icon"><i class="fas ${def.icon}" aria-hidden="true"></i><b>${badgeFor(n.state, i)}</b></span>
                    <strong>${esc(def.title)}</strong><small>${esc(sub)}</small>
                </button></li>`;
        }).join('');
        return `<ol class="pf-flow" role="list">${items}</ol>`;
    }

    function dataList(data) {
        const keys = Object.keys(data || {});
        if (!keys.length) return '';
        return `<dl class="pf-data">${keys.map(k => `<div><dt>${esc(DATA_LABELS[k] || k)}</dt><dd>${esc(fmtValue(data[k]))}</dd></div>`).join('')}</dl>`;
    }

    function renderDetail(summary, key, opts) {
        opts = opts || {};
        const def = NODES.find(n => n.key === key);
        if (!def) return '';
        const n = summary.nodes[key];
        const extra = (opts.notes && opts.notes[key]) || '';
        const steps = n.steps.length ? `<h4 class="pf-sub">Các bước bên trong (${n.steps.length})</h4>
            <ol class="pf-steps">${n.steps.map(s => `
                <li class="pf-step is-${s.state}">
                    <details${s.state === 'failed' ? ' open' : ''}>
                        <summary><span class="pf-dot" aria-hidden="true"></span>
                            <span class="pf-step-title">${esc(s.title)}</span>
                            <span class="pf-step-state">${esc(STATE_TEXT[s.state] || s.state)}</span>
                            <span class="pf-step-time">${s.duration !== null ? esc(fmtSeconds(s.duration)) : ''}</span></summary>
                        ${s.message ? `<p class="pf-msg">${esc(s.message)}</p>` : ''}
                        ${dataList(s.data) || (s.message ? '' : '<p class="pf-msg">Không có số liệu thêm.</p>')}
                    </details>
                </li>`).join('')}</ol>` : '';
        const log = n.events.length ? `<details class="pf-log"><summary>Nhật ký mốc của bước này (${n.events.length})</summary>
            <ol>${n.events.map(e => `<li><code>${e.t !== null ? esc(e.t.toFixed(2)) + 's' : '—'}</code>
                <span class="pf-tag is-${e.state}">${esc(e.state)}</span> ${esc(e.message || e.stage)}</li>`).join('')}</ol></details>` : '';
        const empty = n.events.length ? '' : `<p class="pf-msg">${n.state === 'waiting' ? 'Chưa tới bước này.' : 'Không có mốc nào.'}</p>`;
        return `<div class="pf-detail-head">
                <span class="pf-icon is-${n.state}"><i class="fas ${def.icon}" aria-hidden="true"></i></span>
                <div><h3>${esc(def.title)} · ${esc(def.short)}</h3>
                    <span class="pf-chip is-${n.state}">${esc(STATE_TEXT[n.state])}</span>
                    ${n.start !== null ? `<span class="pf-time">bắt đầu ${esc(fmtSeconds(n.start))}${n.duration !== null ? ' · xử lý ' + esc(fmtSeconds(n.duration)) : ''}${n.span !== null && n.duration !== null && n.span - n.duration > 0.5 ? ' (tính cả chờ: ' + esc(fmtSeconds(n.span)) + ')' : ''}</span>` : ''}
                </div>
                <button type="button" class="pf-close" data-close aria-label="Đóng chi tiết"><i class="fas fa-xmark"></i></button>
            </div>
            <p class="pf-about">${esc(def.about)}</p>
            ${extra ? `<div class="pf-note">${esc(extra)}</div>` : ''}
            ${n.message && !n.steps.length && n.message !== extra ? `<p class="pf-msg"><strong>Mốc cuối:</strong> ${esc(n.message)}</p>` : ''}
            ${dataList(n.data)}
            ${steps}${empty}${log}`;
    }

    function renderShell(id, title) {
        return `<section class="pf" id="${id}" aria-label="${esc(title)}">
            <div class="pf-head"><h2><span class="pf-head-icon" aria-hidden="true"><i class="fas fa-route"></i></span>${esc(title)}</h2><span class="pf-meta" data-pf-meta></span></div>
            <div class="pf-progress" role="progressbar" aria-label="Tiến độ xử lý" aria-valuemin="0" aria-valuemax="${NODES.length}" aria-valuenow="0" data-pf-progress><span data-pf-bar></span></div>
            <div class="s3dbox" data-s3d hidden></div>
            <div data-pf-flow></div>
            <div class="pf-live" data-pf-live hidden></div>
            <div class="pf-detail" id="${id}-detail" data-pf-detail hidden></div>
        </section>`;
    }

    /* Trạng thái gửi cho mô hình 3D: trạng thái từng trạm, trạm đang đứng, trạm được chọn.
       Chỉ báo 'err' khi quá trình dừng hẳn; một tầng lỗi mà vẫn ra báo cáo thì vẫn là 'done'. */
    function scene(summary, selected, done) {
        const states = NODES.map(n => summary.nodes[n.key].state);
        const index = key => key ? NODES.findIndex(n => n.key === key) : -1;
        const bad = states.findIndex(s => s === 'failed' || s === 'stopped');
        const active = index(summary.active);
        const reported = states[NODES.length - 1] === 'completed';
        const node = index(selected);
        const mode = active >= 0 ? 'run' : bad >= 0 && !reported ? 'err' : done ? 'done' : 'run';
        const reached = states.reduce((last, s, i) => s === 'waiting' ? last : i, 0);
        const at = mode === 'done' ? NODES.length : mode === 'err' ? bad : active >= 0 ? active : reached;
        return { mode, at, node: node < 0 ? null : node, states };
    }

    /* Điều khiển: gắn vào phần tử đã chứa renderShell(id). Trả {update(events, done), select(key)}.
       Chưa bấm gì thì khung chi tiết đi theo bước đang chạy; đã bấm thì giữ bước được chọn. */
    function mount(el, opts) {
        opts = opts || {};
        let events = [], done = false, pinned = opts.selected || null, open = !!opts.selected;
        let background = opts.background || [];
        const flowEl = el.querySelector('[data-pf-flow]');
        const detailEl = el.querySelector('[data-pf-detail]');
        const liveEl = el.querySelector('[data-pf-live]');
        const metaEl = el.querySelector('[data-pf-meta]');
        const progEl = el.querySelector('[data-pf-progress]');

        function current(summary) { return pinned || summary.active; }

        function paint() {
            const summary = summarize(events, done, background);
            const sel = open ? current(summary) : null;
            flowEl.innerHTML = renderFlow(summary, { selected: sel, id: el.id });
            const doneCount = summary.counts.completed || 0;
            metaEl.textContent = `${doneCount}/${NODES.length} bước xong · ${fmtSeconds(summary.total)} · ${summary.eventCount} mốc`;
            if (progEl) {
                /* Bước đã kết thúc (xong, lỗi, bỏ qua) tính vào tiến độ; bước đang chạy tính nửa bước */
                const c = summary.counts;
                const finished = (c.completed || 0) + (c.failed || 0) + (c.skipped || 0);
                const pct = (done && !summary.active && !(c.failed || c.stopped)) ? 100 : Math.min(100, ((finished + (summary.active ? 0.5 : 0)) / NODES.length) * 100);
                progEl.setAttribute('aria-valuenow', String(finished));
                progEl.classList.toggle('is-running', !done && !!summary.active);
                progEl.classList.toggle('is-bad', !!(c.failed || c.stopped));
                progEl.firstElementChild.style.width = pct.toFixed(1) + '%';
            }
            if (liveEl) {
                const a = summary.active && summary.nodes[summary.active];
                liveEl.hidden = done;   // giữ thanh cả lúc chuyển bước để trang không giật
                if (!done) {
                    const def = NODES.find(n => n.key === summary.active);
                    const beforeLayer4 = summary.nodes.layer4.state === 'waiting' && ['completed', 'failed', 'skipped'].includes(summary.nodes.layer3.state);
                    const text = a ? `<strong>${esc(def.title)}</strong> ${esc(a.message || STATE_TEXT.active)}`
                        : beforeLayer4 ? 'Đang gom kết quả Tầng 1–3, chuẩn bị Tầng 4' : 'Đang chuyển sang bước tiếp theo';
                    liveEl.innerHTML = `<i class="fas fa-circle-notch fa-spin" aria-hidden="true"></i> ${text}`;
                }
            }
            if (sel) {
                detailEl.hidden = false;
                detailEl.innerHTML = renderDetail(summary, sel, opts) +
                    (pinned && !done && summary.active && summary.active !== pinned
                        ? '<button type="button" class="pf-follow" data-follow>Theo dõi bước đang chạy</button>' : '');
            } else {
                detailEl.hidden = true;
                detailEl.innerHTML = '';
            }
            if (typeof CustomEvent === 'function' && el.dispatchEvent) {
                root.flowState = scene(summary, sel, done);
                el.dispatchEvent(new CustomEvent('flowchange', { bubbles: true, detail: root.flowState }));
            }
        }

        el.addEventListener('click', ev => {
            const t = ev.target.closest('[data-node],[data-close],[data-follow]');
            if (!t || !el.contains(t)) return;
            if (t.hasAttribute('data-close')) { open = false; pinned = null; }
            else if (t.hasAttribute('data-follow')) { pinned = null; open = true; }
            else {
                const key = t.getAttribute('data-node');
                if (open && pinned === key) { open = false; pinned = null; }
                else { pinned = key; open = true; }
            }
            paint();
            if (open) {
                const btn = flowEl.querySelector(`.pf-btn[data-node="${pinned || ''}"]`);
                if (btn && ev.detail === 0) btn.focus();   // giữ tiêu điểm khi dùng bàn phím
            }
        });
        el.addEventListener('keydown', ev => {
            if (ev.key === 'Escape' && open) { open = false; pinned = null; paint(); return; }
            const btn = ev.target.closest && ev.target.closest('.pf-btn');
            if (!btn || !['ArrowRight', 'ArrowLeft', 'ArrowDown', 'ArrowUp'].includes(ev.key)) return;
            const all = [...flowEl.querySelectorAll('.pf-btn')];
            const i = all.indexOf(btn), step = ev.key === 'ArrowRight' || ev.key === 'ArrowDown' ? 1 : -1;
            const next = all[(i + step + all.length) % all.length];
            if (next) { ev.preventDefault(); next.focus(); }
        });

        paint();
        return {
            update(newEvents, isDone) { events = Array.isArray(newEvents) ? newEvents : events; done = !!isDone; paint(); },
            append(more, isDone) { if (Array.isArray(more)) events = events.concat(more); done = !!isDone; paint(); },
            select(key) { pinned = key; open = !!key; paint(); },
            setBackground(keys) { background = Array.isArray(keys) ? keys : []; paint(); },
            get events() { return events; },
        };
    }

    const api = { NODES, STATE_TEXT, summarize, scene, renderFlow, renderDetail, renderShell, mount, fmtSeconds, esc };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    root.ProcessFlow = api;
})(typeof window !== 'undefined' ? window : globalThis);
