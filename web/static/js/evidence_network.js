/* A local view of the current scan report. No requests and no APK execution. */
(function (root) {
    'use strict';
    const stages = ['Tệp APK','Máy phân tích','Kiểm tra gói','Tầng 1 · AI','Tầng 2 · Kỹ thuật','Tầng 3 · API','Báo cáo'];
    const statusLabels = {waiting:'Chờ xử lý',active:'Đang xử lý',done:'Đã xử lý',skipped:'Chưa đầy đủ',error:'Lỗi / dừng'};
    const MAX_NODES = 140, MAX_EDGES = 220;
    function createModel({report, states, branches, file}) {
        const nodes = [], edges = [], ids = new Set(), edgeIds = new Set();
        let limited = false;
        function node(id,label,kind,state,detail) {
            if (ids.has(id)) return true;
            if (nodes.length >= MAX_NODES) { limited = true; return false; }
            ids.add(id); nodes.push({id,label:String(label || 'Bằng chứng'),kind,state,detail:String(detail || '')}); return true;
        }
        function edge(source,target,relation) {
            const key = JSON.stringify([source,target,relation]);
            if (!ids.has(source) || !ids.has(target) || edgeIds.has(key)) return;
            if (edges.length >= MAX_EDGES) { limited = true; return; }
            edgeIds.add(key); edges.push({source,target,relation});
        }
        node('apk', file.name, 'apk', ['timeout','rejected','interrupted'].includes(report?.analysis_status) ? 'error' : report?.analysis_status === 'completed' ? 'done' : report?.analysis_status === 'partial' ? 'skipped' : 'active',
            `Tệp: ${file.name}\nSHA-256: ${report?.sha256 || report?.deep?.info?.sha256 || 'Chưa có'}\nTrạng thái: ${report?.analysis_status || 'Đang chờ kết quả'}\nCác đường nối là quan hệ dữ liệu/tham chiếu tĩnh; không chứng minh đã thực thi hoặc truyền dữ liệu.`);
        // Reserve all groups before samples so previews cannot hide later layers.
        [...new Set(branches.map(b=>b.step))].forEach(step=>{
            node('stage:'+step,stages[step],'stage',states[step],statusLabels[states[step]]);
            edge('apk','stage:'+step,'có kết quả / bước phân tích');
        });
        branches.forEach(b=>{
            node('branch:'+b.id,b.label,'branch',b.state,b.description+'\n'+b.rows.map(([k,v])=>k+': '+(v ?? 'Chưa có')).join('\n'));
            edge('stage:'+b.step,'branch:'+b.id,'có nhóm dữ liệu / bằng chứng');
        });
        branches.forEach(b=>{
            (b.samples || []).slice(0,3).forEach((path,i)=>{
                const id='file:'+b.id+':'+i;
                node(id,String(path).split('/').pop() || path,'file',b.state,path);
                edge('branch:'+b.id,id,'chứa mục ZIP mẫu');
            });
            if ((b.findings || []).length > 3) limited = true;
            (b.findings || []).slice(0,3).forEach(f=>{
                const identity=f.evidence_id || JSON.stringify([f.class_name,f.method_name,f.descriptor,f.file_path,f.rule_id]);
                const id='finding:'+identity;
                const location=f.file_path || f.path || [f.class_name,f.method_name,f.descriptor].filter(Boolean).join(' → ');
                node(id,f.method_name || f.file_path || f.rule_id,'finding',b.state,
                    `${f.title || f.rule_id}\n${location}\nEvidence ID: ${f.evidence_id || 'Chưa có'}\nNguồn: ${f.origin || 'Chưa xác định'}\nĐây là bằng chứng tĩnh; không chứng minh hành vi đã xảy ra.`);
                edge('branch:'+b.id,id,'ghi nhận bằng chứng tại');
                const calls=[...(f.calls || []),...(f.sources || []),...(f.sinks || [])];
                if(calls.length>4)limited=true;
                calls.slice(0,4).forEach(c=>{
                    const symbol=[c.class_name,c.method_name,c.descriptor].filter(Boolean).join(' → '),api='api:'+symbol;
                    node(api,c.method_name || c.class_name,'api',b.state,symbol+'\nAPI được tham chiếu trong bằng chứng tĩnh. Offset nằm trong chi tiết liên kết.');
                    edge(id,api,'tham chiếu API · offset '+(c.offset ?? 'chưa có'));
                });
            });
        });
        const incomplete = ['layer2','layer3'].some(k=>report?.deep?.[k] && (report.deep[k].status !== 'completed' || report.deep[k].truncated));
        return {nodes,edges,limited,incomplete};
    }
    function layout(model,width,height,previous=new Map()) {
        const nodes=model.nodes.map((n,i)=>({...n,x:previous.get(n.id)?.x ?? width/2+Math.cos(i*2.399)*width*.32,
            y:previous.get(n.id)?.y ?? height/2+Math.sin(i*2.399)*height*.32,vx:0,vy:0}));
        const map=new Map(nodes.map(n=>[n.id,n]));
        const edges=model.edges.map(e=>({...e,a:map.get(e.source),b:map.get(e.target)}));
        for(let tick=0;tick<140;tick++) {
            for(let i=0;i<nodes.length;i++) for(let j=i+1;j<nodes.length;j++) {
                const a=nodes[i],b=nodes[j],dx=b.x-a.x,dy=b.y-a.y,d2=Math.max(30,dx*dx+dy*dy),d=Math.sqrt(d2),f=Math.min(5,1800/d2);
                a.vx-=dx/d*f;a.vy-=dy/d*f;b.vx+=dx/d*f;b.vy+=dy/d*f;
            }
            edges.forEach(e=>{const dx=e.b.x-e.a.x,dy=e.b.y-e.a.y,d=Math.max(1,Math.hypot(dx,dy)),f=(d-(e.source==='apk'?105:65))*.022;
                e.a.vx+=dx/d*f;e.a.vy+=dy/d*f;e.b.vx-=dx/d*f;e.b.vy-=dy/d*f;});
            nodes.forEach(n=>{n.vx+=(width/2-n.x)*.003;n.vy+=(height/2-n.y)*.003;
                if(previous.has(n.id)){n.x=Math.max(35,Math.min(width-35,n.x));n.y=Math.max(35,Math.min(height-35,n.y));n.vx=n.vy=0;return;}
                if(n.id==='apk'){n.vx+=(width/2-n.x)*.06;n.vy+=(height/2-n.y)*.06;}
                n.vx*=.7;n.vy*=.7;n.x=Math.max(35,Math.min(width-35,n.x+n.vx));n.y=Math.max(35,Math.min(height-35,n.y+n.vy));});
        }
        return {nodes,edges,map};
    }
    function visibleGraph(graph,collapsed) {
        const ids=new Set(['apk']),queue=['apk'];
        const children=new Map();graph.edges.forEach(e=>{if(!children.has(e.source))children.set(e.source,[]);children.get(e.source).push(e.target);});
        while(queue.length){const id=queue.shift();if(collapsed.has(id))continue;(children.get(id)||[]).forEach(target=>{if(!ids.has(target)){ids.add(target);queue.push(target);}});}
        return {nodes:graph.nodes.filter(n=>ids.has(n.id)),edges:graph.edges.filter(e=>ids.has(e.source)&&ids.has(e.target)&&!collapsed.has(e.source))};
    }
    function mount(container) {
        container.innerHTML=`<p class="network-note">Đường nối biểu thị quan hệ dữ liệu/bằng chứng tĩnh, không phải luồng thực thi đã được chứng minh.</p>
            <div class="network-toolbar"><label>Chọn nút <select data-network="picker" aria-label="Chọn nút bằng chứng"></select></label><div><button type="button" data-network="out" aria-label="Thu nhỏ mạng">−</button> <output data-network="zoom">100%</output> <button type="button" data-network="in" aria-label="Phóng to mạng">+</button> <button type="button" data-network="fit">Toàn cảnh</button></div></div>
            <svg class="network-canvas" role="img" aria-label="Mạng bằng chứng của lượt quét hiện tại"><title>Mạng bằng chứng APK</title><desc>Chọn nút bằng danh sách để xem chi tiết. Kéo nút hoặc nền, dùng nút zoom để phóng to và thu nhỏ.</desc><g data-network="edges"></g><g data-network="nodes"></g></svg>
            <p data-network="count" class="network-note" aria-live="polite"></p><p class="network-legend">● APK · ◆ Tầng / nhóm · ○ Tệp / hàm / API</p>
            <details class="network-info"><summary>Thông tin nút: <span data-network="name"></span></summary><pre data-network="detail"></pre><div data-network="relations" class="network-relations"></div></details>
            <button type="button" data-network="fold">Gập nhánh đang chọn</button>`;
        const q=name=>container.querySelector('[data-network="'+name+'"]'),svg=container.querySelector('svg'),info=container.querySelector('.network-info');
        let model=null,graph=null,signature='',width=700,height=460,selected='apk',zoom=1,panX=0,panY=0,drag=null,destroyed=false;
        const collapsed=new Set();
        function el(tag,attrs,parent){const n=document.createElementNS('http://www.w3.org/2000/svg',tag);Object.entries(attrs).forEach(([k,v])=>n.setAttribute(k,String(v)));parent.append(n);return n;}
        const screen=n=>({x:(n.x-width/2)*zoom+width/2+panX,y:(n.y-height/2)*zoom+height/2+panY});
        function draw(){
            if(!graph || destroyed)return;
            const visible=visibleGraph(graph,collapsed),neighbors=new Set([selected]);
            visible.edges.forEach(e=>{if(e.source===selected)neighbors.add(e.target);if(e.target===selected)neighbors.add(e.source);});
            q('edges').replaceChildren();q('nodes').replaceChildren();
            visible.edges.forEach(e=>{const a=screen(e.a),b=screen(e.b),line=el('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,class:e.source===selected||e.target===selected?'is-neighbor':''},q('edges'));el('title',{},line).textContent=e.relation;});
            visible.nodes.forEach(n=>{
                const p=screen(n),r=n.kind==='apk'?11:n.kind==='stage'?8:5;
                const g=el('g',{'data-node':n.id,'class':'network-node network-'+n.kind+' is-'+(n.state||'waiting'),transform:`translate(${p.x},${p.y})`},q('nodes'));
                el('title',{},g).textContent=n.label+' · '+(statusLabels[n.state]||'Chưa có trạng thái');
                el('circle',{r:18,class:'network-hit'},g);
                if(n.id===selected)el('circle',{r:r+9,class:'network-halo'},g);
                if(n.kind==='stage')el('rect',{x:-6,y:-6,width:12,height:12,transform:'rotate(45)'},g);else el('circle',{r,class:'network-dot'},g);
                if(neighbors.has(n.id)||['apk','stage'].includes(n.kind)||zoom>1.3){
                    const limit=width<480?14:24,label=n.label.length>limit?n.label.slice(0,limit-1)+'…':n.label;
                    el('text',{x:p.x>width-100?-r-5:p.x<100?r+5:0,y:p.x>width-100||p.x<100?4:r+17,'text-anchor':p.x>width-100?'end':p.x<100?'start':'middle'},g).textContent=label;
                }
            });
            q('count').textContent=`${visible.nodes.length}/${graph.nodes.length} nút · ${visible.edges.length} liên kết`+(model.limited?' · Mạng đã giới hạn mẫu, xem báo cáo đầy đủ bên dưới.':'')+(model.incomplete?' · Có tầng thiếu dữ liệu hoặc bằng chứng bị cắt.':'');
            q('zoom').textContent=Math.round(zoom*100)+'%';
        }
        function select(id,open=false){
            selected=graph.map.has(id)?id:'apk';if(!visibleGraph(graph,collapsed).nodes.some(n=>n.id===selected))collapsed.clear();
            const n=graph.map.get(selected);q('picker').value=selected;q('name').textContent=n.label;q('detail').textContent=n.detail+'\nTrạng thái: '+(statusLabels[n.state]||'Chưa có');
            q('fold').disabled=!graph.edges.some(e=>e.source===selected);q('fold').textContent=collapsed.has(selected)?'Mở nhánh đang chọn':'Gập nhánh đang chọn';
            q('relations').replaceChildren();graph.edges.filter(e=>e.source===selected||e.target===selected).slice(0,32).forEach(e=>{
                const target=e.source===selected?e.target:e.source,button=document.createElement('button');button.type='button';button.textContent=e.relation+' → '+graph.map.get(target).label;button.addEventListener('click',()=>select(target,true));q('relations').append(button);
            });
            if(open)info.open=true;draw();
        }
        function position(){if(!model||destroyed)return;const nextWidth=svg.clientWidth;if(nextWidth<1)return;width=Math.max(250,nextWidth);height=svg.clientHeight||460;svg.setAttribute('viewBox',`0 0 ${width} ${height}`);graph=layout(model,width,height,graph?.map);select(selected);}
        function update(value){model=createModel(value);const next=JSON.stringify(model);if(next===signature)return;signature=next;
            graph=layout(model,width,height,graph?.map);for(const id of collapsed)if(!graph.map.has(id))collapsed.delete(id);
            const focus=document.activeElement===q('picker');q('picker').replaceChildren();model.nodes.forEach(n=>{const option=document.createElement('option');option.value=n.id;option.textContent=n.label;q('picker').append(option);});
            select(selected);if(focus)q('picker').focus({preventScroll:true});if(svg.clientWidth>0 && svg.clientWidth!==width)position();
        }
        q('picker').addEventListener('change',()=>select(q('picker').value,true));
        q('fold').addEventListener('click',()=>{collapsed.has(selected)?collapsed.delete(selected):collapsed.add(selected);select(selected);});
        const setZoom=factor=>{zoom=Math.max(.5,Math.min(2.5,zoom*factor));draw();};
        q('in').addEventListener('click',()=>setZoom(1.2));q('out').addEventListener('click',()=>setZoom(1/1.2));
        q('fit').addEventListener('click',()=>{zoom=1;panX=panY=0;position();});
        svg.addEventListener('wheel',e=>{e.preventDefault();setZoom(e.deltaY<0?1.08:1/1.08);},{passive:false});
        svg.addEventListener('pointerdown',e=>{if(e.button!==0||!graph)return;drag={id:e.target.closest('[data-node]')?.getAttribute('data-node'),x:e.clientX,y:e.clientY,moved:false};svg.setPointerCapture(e.pointerId);});
        svg.addEventListener('pointermove',e=>{if(!drag||!graph)return;const dx=e.clientX-drag.x,dy=e.clientY-drag.y;if(Math.abs(dx)+Math.abs(dy)>2)drag.moved=true;
            if(drag.id&&graph.map.has(drag.id)){const n=graph.map.get(drag.id);n.x+=dx/zoom;n.y+=dy/zoom;}else{panX+=dx;panY+=dy;}drag.x=e.clientX;drag.y=e.clientY;draw();});
        svg.addEventListener('pointerup',e=>{if(drag?.id&&!drag.moved)select(drag.id,true);drag=null;if(svg.hasPointerCapture(e.pointerId))svg.releasePointerCapture(e.pointerId);});
        svg.addEventListener('pointercancel',()=>{drag=null;});
        const observer=typeof ResizeObserver==='undefined'?null:new ResizeObserver(()=>{if(svg.clientWidth>0&&svg.clientWidth!==width)position();});observer?.observe(svg);
        return {update,destroy(){destroyed=true;observer?.disconnect();drag=null;}};
    }
    root.EvidenceNetwork={createModel,layout,visibleGraph,mount};
    if(typeof module!=='undefined')module.exports=root.EvidenceNetwork;
})(typeof window!=='undefined'?window:globalThis);
