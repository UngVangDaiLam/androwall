const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
let mode,last;
class XMLHttpRequest{
    constructor(){this.upload={};last=this;}
    open(method,url){this.method=method;this.url=url;}
    send(){
        this.upload.onprogress({lengthComputable:false,loaded:1,total:0});
        this.upload.onprogress({lengthComputable:true,loaded:1,total:4});
        this.upload.onprogress({lengthComputable:true,loaded:999,total:1000});
        if(mode==='network')return this.onerror();
        this.upload.onload();
        [this.status,this.responseText]={ok:[200,'{"success":true}'],error:[504,'{"error":"x"}'],html:[502,'<html>'],big:[413,'<html>'],nul:[200,'null']}[mode];
        this.onload();
    }
}
const context=vm.createContext({XMLHttpRequest});
vm.runInContext(fs.readFileSync('web/static/js/post_file.js','utf8'),context);
(async()=>{
    const seen=[];mode='ok';
    const result=await context.postFile('/scan/apk',{},p=>seen.push(p));
    assert.equal(last.method,'POST');assert.equal(last.url,'/scan/apk');
    assert.deepEqual(seen,[25,99,100]);
    assert.equal(result.ok,true);assert.equal(result.data.success,true);
    mode='error';const bad=await context.postFile('/x',{},()=>{});
    assert.equal(bad.ok,false);assert.equal(bad.status,504);assert.equal(bad.data.error,'x');
    for(const [m,text] of [['html',/502/],['big',/413/],['nul',/không đọc được/],['network',/Mất kết nối/]]){
        mode=m;await assert.rejects(context.postFile('/x',{},()=>{}),text);
    }
    const part={},host={hidden:true,querySelector:s=>part[s]??(part[s]={style:{},setAttribute(k,v){this[k]=v;}})};
    context.paintUpload(host,40,'Máy chủ đang phân tích');
    assert.equal(host.hidden,false);assert.equal(part['.bar > span'].style.width,'40%');assert.equal(part.b.textContent,'40%');
    assert.equal(part.span.textContent,'Đang tải tệp lên');
    context.paintUpload(host,100,'Máy chủ đang phân tích');assert.equal(part.span.textContent,'Máy chủ đang phân tích');
    console.log('PASS: real upload percent, HTTP error, non-JSON reply, 413, network failure.');
})().catch(e=>{console.error(e);process.exitCode=1;});
