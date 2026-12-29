const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const history=require('../web/static/js/scan_history.js');
const values=new Map(),storage={getItem:key=>values.get(key)||null,setItem:(key,value)=>values.set(key,value)};
const save=(raw,type,context)=>history.save(raw,type,context,storage);
const pending=save({},'apk',{scanId:'scan1',filename:'bad.apk',status:'running'});
assert.equal(history.read(storage).length,1);assert(!history.hasClassification(pending));
const timeout=save({success:false,error:'Timeout',ai_result:{success:false,analysis_status:'timeout',confidence:null}},'apk',{scanId:'scan1',filename:'bad.apk',httpStatus:504});
assert.equal(history.read(storage).length,1);assert.equal(timeout.id,pending.id);
assert.equal(timeout.timestamp,pending.timestamp);assert.equal(timeout.filename,'bad.apk');
assert.equal(timeout.http_status,504);assert.equal(timeout.error,'Timeout');
assert.equal(history.label(timeout),'Quá thời gian');assert.deepEqual(Object.values(history.counts(timeout)),[0,0,0,0,0,0,0,0,0]);
const success=save({ai_result:{success:true,filename:'good.apk',class:'1',confidence:0,name:'Benign',analysis_status:'completed'}},'apk',{scanId:'scan2'});
assert.equal(history.read(storage).length,2);assert.equal(history.counts(success)['1'],1);
assert.equal(success.first_sample.confidence,0);
const interrupted=save({success:false,error:'Failed to fetch'},'apk',{scanId:'scan3',filename:'lost.apk',status:'interrupted',lastStage:4});
assert.equal(interrupted.last_stage,4);assert(!history.hasClassification(interrupted));
const rejected=save({success:false,error:'bad zip',ai_result:{analysis_status:'rejected',class:null}},'apk',{scanId:'scan4',filename:'notzip.apk'});
assert.equal(rejected.analysis_status,'rejected');assert(!history.hasClassification(rejected));
const partial=history.buildRecord({analysis_status:'completed',analysis_incomplete:true,class:'1'},'apk');
assert.equal(partial.analysis_status,'partial');assert(!history.hasClassification(partial));
const csv=save({first_sample:{class:'2'},statistics:{'1':{count:3},'2':{count:2}},total_samples:5},'csv',{scanId:'scan5'});
assert.equal(history.counts(csv)['1'],3);assert.equal(history.counts(csv)['2'],2);
const legacy={id:1,filename:'old.apk',total_samples:1,first_sample:{class:1,confidence:92}};
assert.equal(history.status(legacy),'completed');assert.equal(history.counts(legacy)['1'],1);
assert(!history.hasClassification({total_samples:1,first_sample:{}}));
values.set(history.KEY,JSON.stringify([legacy]));save({},'apk',{scanId:'next',filename:'next.apk',status:'running'});
assert(history.read(storage).some(v=>v.filename==='old.apk'));
for(let i=0;i<55;i++)save({},'apk',{scanId:'limit'+i,filename:'x.apk',status:'running'});
assert.equal(history.read(storage).length,50);
assert.match(history.createId(),/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
// Render history through its actual template functions, including untrusted error text.
const html=fs.readFileSync('web/templates/history.html','utf8');
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1];
const elements=Object.fromEntries(['historyLoading','historyTable','historyEmpty','historyBody'].map(k=>[k,{style:{},innerHTML:''}]));
const malicious={...timeout,error:'<img src=x onerror=alert(1)>',filename:'<script>.apk',id:'1" onclick="alert(1)'};
const renderStorage={getItem:()=>JSON.stringify([malicious,success,legacy])};
const ctx=vm.createContext({ScanHistory:{...history,read:()=>history.read(renderStorage)},localStorage:renderStorage,document:{addEventListener(){},getElementById:id=>elements[id]},window:{},console});
vm.runInContext(script,ctx);ctx.displayHistory();
assert(elements.historyBody.innerHTML.includes('Quá thời gian'));
assert(elements.historyBody.innerHTML.includes('Chưa có kết luận phân loại'));
assert(!elements.historyBody.innerHTML.includes('<img'));
assert(!elements.historyBody.innerHTML.includes('<script>'));
assert(!elements.historyBody.innerHTML.includes('" onclick="'));
const dashElements={},chartData=[];
const dashNode=()=>({innerHTML:'',innerText:0,appendChild(){},getContext:()=>({})});
function Chart(_,config){chartData.push(config.data.datasets[0].data);this.destroy=()=>{};}
Chart.defaults={font:{}};
const dashboard=fs.readFileSync('web/templates/dashboard.html','utf8').match(/<script>([\s\S]*?)<\/script>/)[1];
const dashContext=vm.createContext({ScanHistory:{...history,read:()=>[timeout,interrupted,success,legacy,csv]},
    document:{addEventListener(){},getElementById:id=>dashElements[id]??(dashElements[id]=dashNode()),createElement:dashNode},
    window:{},Chart,chartTheme:()=>({classes:[],grid:'',surface:'',text:'',muted:''})});
vm.runInContext(dashboard,dashContext);dashContext.window.refreshDash();
assert.equal(dashElements['dash-total-scans'].innerText,5);
assert.equal(dashElements['dash-total-samples'].innerText,7);
assert.equal(dashElements['dash-detection-rate'].innerText,29);
assert.deepEqual(Array.from(chartData[0]),[5,2,0,0,0,0,0,0,0]);
assert(chartData[1].includes(null)&&chartData[1].includes(0));
for(const path of ['web/templates/scan.html','web/templates/dashboard.html','web/templates/history.html']){
    const source=fs.readFileSync(path,'utf8');for(const match of source.matchAll(/<script>([\s\S]*?)<\/script>/g))new vm.Script(match[1]);
}
console.log('PASS: pending/upsert/timeout/rejection/interruption, old records, classification counts, 50-record cap, safe history rendering and template syntax.');
async function checkScanLifecycle(){
    const scan=fs.readFileSync('web/templates/scan.html','utf8');
    const fn=scan.slice(scan.indexOf('    async function scanFile('),scan.indexOf('    function displayCsvResult('));
    for(const mode of ['timeout','network','bad_json','success']){
        const memory=new Map(),local={getItem:k=>memory.get(k)||null,setItem:(k,v)=>memory.set(k,v)};
        let scrolls=0;const nodes={},node=()=>({scrollIntoView(){scrolls++;},querySelector:()=>node(),getBoundingClientRect:()=>({top:0,bottom:0}),innerHTML:'',textContent:'',disabled:false,dataset:{},classList:{remove(){},add(){}},querySelectorAll:()=>[],prepend(){},addEventListener(){}});
        const document={getElementById:id=>nodes[id]??(nodes[id]=node()),querySelector:()=>node()};
        let rendered=0;
        const sandbox=vm.createContext({document,window:{addEventListener(){},removeEventListener(){}},ScanHistory:history,
            saveToHistory:(raw,type,context)=>history.save(raw,type,context,local),
            AnalysisJourney:{attach:()=>({update(){},failure(){},complete(){},states:()=>Array(7).fill('done')})},
            // scan.html dung ProcessFlow (moc co cau truc qua /api/scan-progress) lam thanh tien trinh
            ProcessFlow:{NODES:['file','receive','preflight','layer1','layer2','layer3','layer4','layer5','report'].map(key=>({key})),
                renderShell:()=>'',mount:()=>({update(){},append(){},setBackground(){}}),
                summarize:()=>({nodes:Object.fromEntries(['file','receive','preflight','layer1','layer2','layer3','layer4','layer5','report'].map(k=>[k,{state:'waiting'}]))})},
            escapeHtml:v=>String(v),forgetScan(){},showApkWhenDone:async()=>{rendered++;},displayCsvResult(){},
            setInterval:()=>1,clearInterval(){},setTimeout:fn=>fn(),requestAnimationFrame:()=>1,cancelAnimationFrame(){},
            FormData:class{append(){}},console,
            postFile:async(url,body,onProgress)=>{onProgress(100);onProgress(100);const r=await sandbox.fetch(url);return{ok:r.ok,status:r.status,data:await r.json()};},paintUpload(){},
            fetch:async url=>{
                if(url==='/api/scan-log')return{json:async()=>({lines:[]})};
                if(String(url).startsWith('/api/scan-progress/'))return{ok:false,status:404,json:async()=>({})};
                assert.equal(history.read(local).length,1);assert.equal(history.read(local)[0].analysis_status,'running');
                if(mode==='network')throw new Error('Failed to fetch');
                return{ok:mode==='success',status:mode==='success'?200:504,json:async()=>{
                    if(mode==='bad_json')throw new SyntaxError('Invalid JSON');
                    return mode==='success'?{success:true,ai_result:{success:true,analysis_status:'completed',class:'1',confidence:98}}:{success:false,error:'worker deadline',ai_result:{success:false,analysis_status:'timeout'}};
                }};
            }});
        vm.runInContext(fn,sandbox);
        await sandbox.scanFile({name:'attempt.apk',size:42},'/scan/apk','apk');
        const records=history.read(local);assert.equal(records.length,1);
        assert.equal(records[0].analysis_status,mode==='success'?'completed':mode==='timeout'?'timeout':'interrupted');
        assert.equal(records[0].filename,'attempt.apk');assert.equal(rendered,mode==='success'?1:0);assert.equal(scrolls,mode==='success'?3:2);  // vao khung quet, tai len du 100%, bao cao hien ra
    }
    console.log('PASS: actual scanFile saves one attempt for HTTP timeout, network failure, invalid JSON and success.');
}
checkScanLifecycle().catch(error=>{console.error(error);process.exitCode=1;});
