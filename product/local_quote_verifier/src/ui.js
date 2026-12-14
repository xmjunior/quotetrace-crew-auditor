'use strict';
(function(){
 const E=window.MBQuoteEngine;
 const $=id=>document.getElementById(id);
 const fields=[['reference','Referencia'],['description','Descripción'],['quantity','Cantidad'],['unitPrice','Precio unitario'],['discount','Descuento (línea)'],['lineTotal','Total línea'],['currency','Moneda ISO'],['subtotal','Subtotal global'],['taxRate','Tipo impuesto'],['taxAmount','Importe impuesto'],['grandTotal','Total presupuesto'],['quoteId','ID presupuesto']];
 const state={file:null,contractFile:null,parsed:null,map:{},sha:null,contract:null,contractSha:null,report:null};
 const esc=t=>String(t??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 const setStatus=(text,bad=false)=>{$('fileStatus').textContent=text;$('fileStatus').className='note'+(bad?' bad':'');};
 const reset=()=>{state.parsed=null;state.report=null;state.sha=null;state.contract=null;state.contractSha=null;$('mappingSection').classList.add('hidden');$('result').classList.add('hidden');$('confirmed').checked=false;$('analyze').disabled=true;};
 async function readFile(file){if(!file)throw Error('ARCHIVO_NO_ELEGIDO');if(file.size<1||file.size>2000000)throw Error('TAMANO_INVALIDO');return new Uint8Array(await file.arrayBuffer());}
 function drawMapping(parsed){
  let map=E.proposeMapping(parsed.headers);state.map=map;
  $('mapping').replaceChildren();
  for(const [key,label] of fields){
   const wrapper=document.createElement('label');wrapper.className='field';wrapper.textContent=label;
   const select=document.createElement('select');select.dataset.field=key;
   const none=document.createElement('option');none.value='';none.textContent='No disponible / no usar';select.append(none);
   parsed.headers.forEach((h,i)=>{let opt=document.createElement('option');opt.value=String(i);opt.textContent=h;select.append(opt);});
   if(Number.isInteger(map[key]))select.value=String(map[key]);
   select.onchange=()=>{state.map[key]=select.value===''?null:Number(select.value);$('confirmed').checked=false;$('analyze').disabled=true;};
   wrapper.append(select);$('mapping').append(wrapper);
  }
  if(parsed.format==='CREW_JSON'){$('taxMode').value='fraction';$('taxMode').disabled=true;}else{$('taxMode').value='';$('taxMode').disabled=false;}
  let html='<table><thead><tr>'+parsed.headers.map(h=>'<th>'+esc(h)+'</th>').join('')+'</tr></thead><tbody>';
  for(const row of parsed.rows.slice(0,3))html+='<tr>'+row.map(c=>'<td>'+esc(c)+'</td>').join('')+'</tr>';
  $('preview').innerHTML=html+'</tbody></table>';
  $('mappingSection').classList.remove('hidden');
 }
 $('file').onchange=async()=>{
  reset();let file=$('file').files[0];if(!file){setStatus('Seleccione un archivo.');return;}
  try{
   const bytes=await readFile(file);const text=E.decodeUTF8(bytes);
   state.parsed=/\.json$/i.test(file.name)?E.strictJSON(text):/\.csv$/i.test(file.name)?E.parseCSV(text):(()=>{throw Error('FORMATO_NO_ADMITIDO');})();
   state.file=file;state.sha=await E.sha256(bytes);
   setStatus(file.name+' · '+state.parsed.rows.length+' líneas · SHA-256: '+state.sha);
   drawMapping(state.parsed);
  }catch(e){setStatus('No se puede abrir: '+(e.code||e.message||'ERROR'),true);}
 };
 $('contract').onchange=async()=>{
  state.contract=null;state.contractSha=null;state.report=null;$('result').classList.add('hidden');$('confirmed').checked=false;$('analyze').disabled=true;
  const f=$('contract').files[0];if(!f)return;
  try{const bytes=await readFile(f);const text=E.decodeUTF8(bytes);const parsed=E.strictJSONContract(text);state.contract=parsed;state.contractSha=await E.sha256(bytes);}
  catch(e){setStatus('Contrato no válido: '+(e.code||e.message),true);}
 };
 $('confirmed').onchange=()=>{$('analyze').disabled=!$('confirmed').checked;};
 function displayReport(report){
   state.report=report;$('verdict').textContent='Resultado: '+report.verdict;
   $('financial').textContent=report.financial_status;$('totalIssues').textContent=String(report.issues.length);
   $('sourceDigest').textContent='SHA-256 origen: '+report.source_sha256+' · SHA-256 del informe: '+(report.receipt_sha256||'pendiente');
   const rows=report.issues.map(i=>`<tr><td>${esc(i.severity)}</td><td>${esc(i.code)}</td><td>${esc(i.row||'—')}</td><td>${esc(i.detail)}</td></tr>`).join('');
   $('issueList').innerHTML=rows||'<tr><td colspan="4">Sin hallazgos dentro de las reglas activas.</td></tr>';
   $('result').classList.remove('hidden');$('result').scrollIntoView({behavior:'smooth',block:'start'});
 }
 async function reportDigest(report){
   const without={...report};delete without.receipt_sha256;
   return E.sha256(new TextEncoder().encode(JSON.stringify(without)));
 }
 $('analyze').onclick=async()=>{
  try{
   if(!$('confirmed').checked||!state.parsed||!state.sha)throw Error('CONFIRMACION_PENDIENTE');
   const required=['reference','quantity','unitPrice','lineTotal','currency'];
   for(const f of required)if(!Number.isInteger(state.map[f]))throw Error('COLUMNA_OBLIGATORIA_SIN_ASIGNAR: '+f);
   const report=E.audit(state.parsed,state.map,{
    sourceName:state.file.name,sourceSha:state.sha,expectedSha:$('expectedSha').value.trim(),
    contract:state.contract,contractSha:state.contractSha,mapping:{...state.map},
    taxMode:$('taxMode').value,reviewDate:$('reviewDate').value||''
   });
   report.receipt_sha256=await reportDigest(report);
   displayReport(report);
   registerHistory(report);
  }catch(e){setStatus('Análisis bloqueado: '+(e.code||e.message),true);}
 };
 const LEDGER='mb.quote.local.history.v1';
 function localLedger(){try{const rows=JSON.parse(localStorage.getItem(LEDGER)||'[]');return Array.isArray(rows)?rows.filter(x=>x&&typeof x.receipt_sha256==='string').slice(0,20):[];}catch{return [];}}
 function registerHistory(report){
   try{
     const rows=localLedger();
     if(!rows.some(x=>x.receipt_sha256===report.receipt_sha256)){
       rows.unshift({receipt_sha256:report.receipt_sha256,source_sha256:report.source_sha256,
         source_name:report.source_name,verdict:report.verdict,findings:report.issues.length,
         created_utc:new Date().toISOString()});
       localStorage.setItem(LEDGER,JSON.stringify(rows.slice(0,20)));
     }
     $('ledgerStatus').textContent='Huella registrada localmente. Registros disponibles: '+localLedger().length+'. No se guarda el presupuesto original.';
   }catch{ $('ledgerStatus').textContent='Este navegador no permite el historial local. Guarde el JSON de resultados para recuperación.'; }
 }
 function downloadText(text,filename,mime){const b=new Blob([text],{type:mime});const u=URL.createObjectURL(b);const a=document.createElement('a');a.href=u;a.download=filename;a.click();setTimeout(()=>URL.revokeObjectURL(u),4000);}
 function save(text,filename,mime){if(!state.report)return;downloadText(text,filename,mime);}
 $('saveLedger').onclick=()=>downloadText(JSON.stringify({schema:'mb.quote.history.v1',records:localLedger(),notice:'Solo metadatos; huellas no autentican al proveedor.'},null,2),
   'historial_huellas.json','application/json;charset=utf-8');
 $('saveHtml').onclick=()=>save(E.reportHTML(state.report),'informe_presupuesto.html','text/html;charset=utf-8');
 $('saveCsv').onclick=()=>save(E.toCSV(state.report),'hallazgos_presupuesto.csv','text/csv;charset=utf-8');
 $('saveJson').onclick=()=>save(JSON.stringify(state.report,null,2),'hallazgos_presupuesto.json','application/json;charset=utf-8');
 $('print').onclick=()=>{if(!state.report)return;const b=new Blob([E.reportHTML(state.report)],{type:'text/html;charset=utf-8'});const u=URL.createObjectURL(b);const tab=window.open(u,'_blank','noopener');if(!tab){alert('Permita abrir el informe en otra pestaña.')}setTimeout(()=>URL.revokeObjectURL(u),60000);};
 $('restore').onchange=async()=>{
   const file=$('restore').files[0];if(!file)return;
   try{
    const bytes=await readFile(file),text=E.decodeUTF8(bytes);
    const data=E.strictJSONContract(text);
    if(data.schema!=='mb.quote.audit.v1'||!Array.isArray(data.issues)||data.issues.length>5001||
       typeof data.source_sha256!=='string'||!/^[0-9a-f]{64}$/i.test(data.source_sha256)||
       typeof data.receipt_sha256!=='string'||!/^[0-9a-f]{64}$/i.test(data.receipt_sha256)||
       !['DISCREPANCIAS','REVISIÓN HUMANA','CÁLCULOS CORRECTOS'].includes(data.verdict)||
       !['DISCREPANCIAS','NO_VERIFICABLE','CÁLCULOS CORRECTOS'].includes(data.financial_status)||
       data.supplier_authenticity!=='NO_VERIFICADA'||
       data.issues.some(i=>!i||typeof i.code!=='string'||typeof i.detail!=='string'||i.detail.length>2500||
         !['BLOQUEANTE','REVISAR'].includes(i.severity)))throw Error('INFORME_RECHAZADO');
    const digest=await reportDigest(data);
    if(digest!==data.receipt_sha256)throw Error('HASH_INFORME_NO_COINCIDE');
    displayReport(data);$('restoreStatus').textContent='Informe recuperado y hash interno comprobado: '+digest;
   }catch(e){$('restoreStatus').textContent='Informe rechazado: '+(e.code||e.message||'ERROR');}
 };
})();
