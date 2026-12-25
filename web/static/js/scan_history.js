/* Browser-local history of attempts; a failed attempt is not a classification. */
(function(root){
    'use strict';
    const KEY='malware_scan_history', classes=['1','2','3','4','5','6','7','8','9'];
    const labels={running:'Chờ kết quả',completed:'Hoàn tất',partial:'Hoàn tất một phần',timeout:'Quá thời gian',
        rejected:'Tệp bị từ chối',unavailable:'Không khả dụng',interrupted:'Bị gián đoạn',failed:'Thất bại'};
    function read(storage=root.localStorage){try{const value=JSON.parse(storage.getItem(KEY)||'[]');return Array.isArray(value)?value.filter(v=>v&&typeof v==='object'):[];}catch(_){return [];}}
    function status(record){return record.analysis_status || 'completed';}
    function label(record){return labels[status(record)] || 'Chưa hoàn tất';}
    function counts(record){
        const result=Object.fromEntries(classes.map(k=>[k,0]));
        if(!['completed','partial'].includes(status(record)))return result;
        for(const k of classes){const n=Number(record.statistics?.[k]?.count);if(Number.isFinite(n)&&n>0)result[k]=n;}
        if(!Object.values(result).some(n=>n>0)&&classes.includes(String(record.first_sample?.class))){
            const n=Number(record.total_samples);result[String(record.first_sample.class)]=Number.isFinite(n)&&n>0?n:1;
        }
        return result;
    }
    function hasClassification(record){return Object.values(counts(record)).some(n=>n>0);}
    const kinds={'1':['Benign','benign','fa-shield-halved'],'2':['Adware','adware','fa-rectangle-ad'],'3':['Banking','banking','fa-building-columns'],
        '4':['SMS','sms','fa-comment-sms'],'5':['Riskware','riskware','fa-triangle-exclamation'],'6':['Spyware','spyware','fa-eye'],
        '7':['RAT','rat','fa-tower-broadcast'],'8':['Dropper','dropper','fa-box-open'],'9':['Ransomware','ransomware','fa-lock']};
    /* Lớp của mẫu đầu: ưu tiên first_sample.class, bản ghi cũ thiếu trường này thì lấy nhóm có mẫu. */
    function firstClass(record){
        const own=String(record.first_sample?.class);if(classes.includes(own))return own;
        const n=counts(record),found=classes.filter(k=>n[k]>0);return found.length===1?found[0]:null;
    }
    /* html: chữ đã được escape từ trước. */
    function kindHtml(key,html){
        const k=kinds[key]||['','','fa-circle-question'];
        return `<span class="kn"><span class="ki" style="--k:var(${k[1]?`--c-${k[1]}`:'--muted'})"><i class="fas ${k[2]}" aria-hidden="true"></i></span><span>${html??k[0]}</span></span>`;
    }
    function time(ts){
        const d=new Date(ts);
        return typeof ts==='string'&&ts.includes('T')&&!isNaN(d)?d.toLocaleString('vi-VN'):String(ts||'').slice(0,19);
    }
    function createId(){
        if(root.crypto?.randomUUID)return root.crypto.randomUUID();
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g,c=>{
            const bytes=new Uint8Array(1);if(root.crypto?.getRandomValues)root.crypto.getRandomValues(bytes);else bytes[0]=Math.floor(Math.random()*256);
            const v=bytes[0]&15;return(c==='x'?v:(v&3)|8).toString(16);
        });
    }
    function buildRecord(raw,type,context={},previous){
        const data=raw.ai_result || raw;
        const failed=raw.success===false || data.success===false;
        let state=context.status || data.analysis_status || (failed?'failed':data.analysis_incomplete||data.layers_incomplete?'partial':'completed');
        if(state==='completed'&&(data.analysis_incomplete||data.layers_incomplete))state='partial';
        const eligible=['completed','partial'].includes(state)&&!data.analysis_incomplete&&!data.unreliable;
        const sample=eligible?(data.first_sample || (classes.includes(String(data.class))?{
            class:String(data.class),name:data.name || data.label,confidence:data.confidence,icon:data.icon,risk_level:data.risk_level}:{})):{};
        let statistics=eligible?(data.statistics || {}):{};
        if(!Object.keys(statistics).length&&classes.includes(String(sample.class)))statistics={[String(sample.class)]:{count:1,percentage:100}};
        const scanId=context.scanId || previous?.scan_id || createId();
        return {id:previous?.id ?? scanId,scan_id:scanId,
            timestamp:previous?.timestamp || new Date().toISOString(),updated_at:new Date().toISOString(),
            filename:data.filename || context.filename || previous?.filename || 'Chưa rõ tệp',
            total_samples:data.total_samples ?? (type==='apk'?1:0),statistics,first_sample:sample,type,
            analysis_status:state,error:raw.error || data.error || context.error || '',
            error_code:raw.error_code || data.error_code || '',sha256:data.sha256 || raw.sha256 || previous?.sha256 || null,
            http_status:context.httpStatus ?? data.http_status ?? null,
            last_stage:context.lastStage || previous?.last_stage || null};
    }
    function save(raw,type,context={},storage=root.localStorage){
        try{
            const history=read(storage),previous=context.scanId?history.find(v=>v.scan_id===context.scanId):null;
            const record=buildRecord(raw,type,context,previous);
            storage.setItem(KEY,JSON.stringify([record,...history.filter(v=>v.scan_id!==record.scan_id)].slice(0,50)));
            if(root.dispatchEvent&&typeof Event!=='undefined')root.dispatchEvent(new Event('malware-history-updated'));
            return record;
        }catch(error){if(root.console)root.console.error('Không lưu được lịch sử trình duyệt:',error);return null;}
    }
    root.ScanHistory={KEY,read,status,label,counts,hasClassification,kinds,firstClass,kindHtml,time,createId,buildRecord,save};
    if(typeof module!=='undefined')module.exports=root.ScanHistory;
})(typeof window!=='undefined'?window:globalThis);
