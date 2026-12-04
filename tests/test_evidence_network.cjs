const assert = require('node:assert/strict');
const fs = require('node:fs');
const network = require('../web/static/js/evidence_network.js');
const journey = require('../web/static/js/analysis_journey.js');
const states=['done','done','done','done','done','done','done'];
const report={analysis_status:'completed',sha256:'a'.repeat(64),
    apk_inventory:{status:'completed',groups:{dex:{count:2,samples:['classes.dex','classes2.dex']}}},
    deep:{layer2:{status:'completed',findings:[{rule_id:'reflection',title:'Reflection <img>',method_name:'probe',class_name:'Lapp/Test;',evidence_id:'e1',calls:[{class_name:'Ljava/lang/Class;',method_name:'forName',offset:4}]}],finding_count:1},
          layer3:{status:'completed',finding_count:0,findings:[]}}};
const value={report,states,file:{name:'<img onerror=x>.apk'},branches:journey.buildBranches(report,states)};
const model=network.createModel(value);
const ids=new Set(model.nodes.map(n=>n.id));
assert(model.nodes.some(n=>n.kind==='api'));
assert(model.nodes.some(n=>n.label==='classes2.dex'));
assert(model.nodes.some(n=>n.id==='branch:coverage-5'));
assert(model.edges.some(e=>e.relation.includes('offset 4')));
model.edges.forEach(e=>assert(ids.has(e.source)&&ids.has(e.target)));
for(const width of [280,700,1024]) {
    const graph=network.layout(model,width,460);
    graph.nodes.forEach(n=>assert(Number.isFinite(n.x)&&Number.isFinite(n.y)&&n.x>=35&&n.x<=width-35));
    graph.map.get('apk').x=100;
    assert.equal(network.layout(model,width,460,graph.map).map.get('apk').x,100);
    assert.equal(network.visibleGraph(graph,new Set(['apk'])).nodes.length,1);
    assert.equal(network.visibleGraph(graph,new Set()).nodes.length,model.nodes.length);
}
const massive=network.createModel({...value,branches:Array.from({length:180},(_,i)=>({id:'b'+i,step:4,label:'Rule '+i,state:'done',description:'',rows:[],samples:[]}))});
assert(massive.limited&&massive.nodes.length<=140&&massive.edges.length<=220);
assert(network.createModel({...value,report:{deep:{layer2:{status:'partial',truncated:true}}}}).incomplete);
const waiting=network.createModel({file:{name:'new.apk'},report:null,states:Array(7).fill('waiting'),branches:[]});
assert.equal(waiting.nodes.length,1);
assert(!waiting.nodes.some(n=>n.id==='finding:e1'));
// Execute the mounted controller against a small DOM model: no browser is claimed.
class Element {
    constructor(){this.children=[];this.listeners={};this.attrs={};this.clientWidth=700;this.clientHeight=460;this.open=false;this.textContent='';this.value='';}
    setAttribute(k,v){this.attrs[k]=String(v);} getAttribute(k){return this.attrs[k];}
    append(n){this.children.push(n);} replaceChildren(...children){this.children=children;}
    addEventListener(k,fn){this.listeners[k]=fn;} focus(){}
    setPointerCapture(){} hasPointerCapture(){return false;}
}
const elements=Object.fromEntries(['picker','out','zoom','in','fit','edges','nodes','count','name','detail','relations','fold','svg','info'].map(k=>[k,new Element()]));
const container=new Element();container.querySelector=s=>s==='svg'?elements.svg:s==='.network-info'?elements.info:elements[s.match(/"(.*?)"/)[1]];
global.document={activeElement:null,createElement:()=>new Element(),createElementNS:()=>new Element()};
let disconnected=false;global.ResizeObserver=class {observe(){}disconnect(){disconnected=true;}};
const mounted=network.mount(container);mounted.update(value);
assert.equal(elements.name.textContent,'<img onerror=x>.apk');
assert.equal(elements.info.open,false);
elements.in.listeners.click();assert.equal(elements.zoom.textContent,'120%');
elements.picker.value='finding:e1';elements.picker.listeners.change();
assert(elements.detail.textContent.includes('Lapp/Test;'));
assert.equal(elements.info.open,true);
elements.info.open=false;mounted.update({...value,states:['done','done','done','done','active','waiting','waiting']});
assert.equal(elements.info.open,false);assert.equal(elements.picker.value,'finding:e1');
elements.picker.value='apk';elements.picker.listeners.change();elements.fold.listeners.click();
assert(elements.count.textContent.startsWith('1/'));
mounted.update({...value,file:{name:'same scan, changed display.apk'}});
assert(elements.count.textContent.startsWith('1/'));
elements.fold.listeners.click();assert(!elements.count.textContent.startsWith('1/'));
mounted.destroy();assert(disconnected);
// Both views receive the same in-memory snapshot/final response, not a second scan.
let forwarded=[],disposed=false;
const originalMount=network.mount;
network.mount=()=>({update:v=>forwarded.push(v),destroy:()=>{disposed=true;}});
const panel={innerHTML:'',querySelectorAll:()=>[]},branchList={innerHTML:''},fold={open:false};
const outer=new Element();outer.querySelector=s=>({'.evidence-network':container,'.journey-inspector':panel,'.journey-adaptive':branchList,'#journeyInspectorFold':fold}[s]);outer.querySelectorAll=()=>[];
const controller=journey.attach(outer,value.file);
controller.snapshot({apk_inventory:report.apk_inventory});
assert.equal(forwarded.at(-1).report.apk_inventory,report.apk_inventory);
controller.complete(report);
assert.equal(forwarded.at(-1).report,report);
assert(forwarded.at(-1).branches.some(b=>b.id==='rule-4-reflection'));
assert.equal(fold.open,false);
controller.destroy();assert(disposed);network.mount=originalMount;
assert(!/\b(fetch|XMLHttpRequest|WebSocket)\s*\(/.test(fs.readFileSync('web/static/js/evidence_network.js','utf8')));
console.log('PASS: evidence network model, limits, static relations, layout, live update, mounted controls, fold/selection preservation and cleanup.');
