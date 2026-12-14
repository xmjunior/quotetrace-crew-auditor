'use strict';
const assert=require('node:assert/strict');
const {test}=require('node:test');
const fs=require('node:fs');
const crypto=require('node:crypto');
const path=require('node:path');
const E=require('../src/engine.js');
const sample=(name)=>fs.readFileSync(path.join(__dirname,'..','ejemplos',name),'utf8');
function run(name,opts={}){
 const text=sample(name),p=name.endsWith('.json')?E.strictJSON(text):E.parseCSV(text);
 const map=E.proposeMapping(p.headers);
 const report=E.audit(p,map,{sourceName:name,sourceSha:crypto.createHash('sha256').update(text).digest('hex'),taxMode:'percent',reviewDate:'2026-12-14',...opts});
 return report;
}
const has=(r,c)=>r.issues.some(i=>i.code===c);

test('CSV ES válido: solo revisión de procedencia, matemáticas correctas',()=>{
 const r=run('01_presupuesto_correcto_ES.csv');assert.equal(r.financial_status,'CÁLCULOS CORRECTOS');
 assert.equal(r.verdict,'REVISIÓN HUMANA');assert.equal(r.metrics.computedSubtotal,'9050.00');assert.equal(r.issues.length,1);
});
test('CSV Brasil válido con millares y coma decimal',()=>{
 const r=run('05_correcto_BR.csv');assert.equal(r.financial_status,'CÁLCULOS CORRECTOS');assert.equal(r.metrics.computedSubtotal,'4938.00');
});
test('Incoherencia de total línea bloquea',()=>{
 const r=run('02_total_incorrecto_ES.csv');assert.equal(r.financial_status,'DISCREPANCIAS');assert.ok(has(r,'TOTAL_LINEA_INCORRECTO'));
});
test('Referencia duplicada y dos monedas incompatibles bloquean',()=>{
 const r=run('03_duplicado_moneda_ES.csv');assert.equal(r.financial_status,'DISCREPANCIAS');assert.ok(has(r,'REFERENCIA_DUPLICADA'));assert.ok(has(r,'MONEDAS_INCOMPATIBLES'));
});
test('No adivina la cantidad ambigua 1.234',()=>{
 const r=run('04_ambiguo_BR.csv');assert.ok(has(r,'NUMERO_AMBIGUO'));assert.equal(r.verdict,'DISCREPANCIAS');
});
test('Cantidad cero bloquea',()=>{assert.ok(has(run('07_cantidad_cero.csv'),'CANTIDAD_INVALIDA'));});
test('Incompleto no da falso resultado positivo',()=>{
 const r=run('06_faltante.csv');assert.ok(has(r,'NUMERO_VACIO'));assert.equal(r.verdict,'DISCREPANCIAS');
});
test('CSV malformado se rechaza',()=>assert.throws(()=>E.parseCSV(sample('08_malformado.csv')),/CSV_COMILLAS_SIN_CIERRE/));
test('CSV de cabeceras repetidas se bloquea',()=>assert.throws(()=>E.parseCSV('ref;ref\na;b'),/CABECERAS_DUPLICADAS|CSV_SIN_FILAS/));
test('CSV número inválido y exactitud BigInt, no floats',()=>{
 assert.throws(()=>E.parseNumber('1.234','n'),/NUMERO_AMBIGUO/);
 assert.throws(()=>E.parseNumber('1,234','n'),/NUMERO_AMBIGUO/);
 assert.throws(()=>E.parseNumber('Infinity','n'),/NUMERO_INVALIDO/);
 assert.throws(()=>E.parseNumber('1000000000000000000000','n'),/NUMERO_EXCESIVO/);
 assert.equal(E.parseNumber('1.234,56','p',{money:true}),1234560000n);
});
test('Un SHA esperado diferente bloquea, no autentica vendedor',()=>{
 const r=run('01_presupuesto_correcto_ES.csv',{expectedSha:'0'.repeat(64)});
 assert.ok(has(r,'ARCHIVO_MODIFICADO'));assert.equal(r.supplier_authenticity,'NO_VERIFICADA');
});
test('JSON compatible con QuoteTrace Crew válido aritméticamente',()=>{
 const p=E.strictJSON(sample('09_presupuesto_crew.json'));let r=E.audit(p,E.proposeMapping(p.headers),{reviewDate:'2026-12-14'});
 assert.equal(r.metrics.computedSubtotal,'9050.00');assert.equal(r.financial_status,'NO_VERIFICABLE');
 assert.ok(has(r,'CONTRATO_NO_APORTADO'));
});
test('Contrato JSON permite comprobaciones de precio y tax rate',()=>{
 const p=E.strictJSON(sample('09_presupuesto_crew.json'));
 const contract=E.strictJSONContract(sample('10_contrato_sintetico.json'));
 const r=E.audit(p,E.proposeMapping(p.headers),{contract,reviewDate:'2026-12-14'});
 assert.equal(r.financial_status,'CÁLCULOS CORRECTOS');assert.equal(r.supplier_authenticity,'NO_VERIFICADA');
});
test('JSON rechazado si claves duplicadas en profundidad',()=>{
 assert.throws(()=>E.strictJSON('{"line_items":[{"sku":"A","sku":"B"}]}'),/JSON_CLAVE_DUPLICADA/);
 assert.throws(()=>E.strictJSONContract('{"currency":"EUR","currency":"USD"}'),/JSON_CLAVE_DUPLICADA/);
});
test('Contrato adverso detecta precio sobre límite',()=>{
 const p=E.strictJSON(sample('09_presupuesto_crew.json'));
 const c=E.strictJSONContract(sample('10_contrato_sintetico.json'));
 c.approved_catalog['MAT-100'].max_unit_price='2000.00';
 const r=E.audit(p,E.proposeMapping(p.headers),{contract:c,reviewDate:'2026-12-14'});
 assert.ok(has(r,'PRECIO_SUPERA_CONTRATO'));assert.equal(r.verdict,'DISCREPANCIAS');
});
test('Repetición determinista sin mutar archivo',()=>{
 const p=E.parseCSV(sample('01_presupuesto_correcto_ES.csv'));const map=E.proposeMapping(p.headers);
 const a=E.audit(p,map,{sourceName:'A.csv',taxMode:'percent'}),b=E.audit(p,map,{sourceName:'A.csv',taxMode:'percent'});
 assert.deepEqual(a,b);assert.equal(sample('01_presupuesto_correcto_ES.csv').length>0,true);
});
test('El CSV exportado neutraliza fórmulas sin eliminar datos',()=>{
 const fake={issues:[{severity:'BLOQUEANTE',code:'TEST',row:2,field:'ref',detail:'=HYPERLINK("evil")'}]};
 const out=E.toCSV(fake);assert.ok(out.includes("'=HYPERLINK"));
});
test('Informe escapa HTML y es imprimible',()=>{
 const fake={issues:[{severity:'REVISAR',code:'TEST',row:2,detail:'<script>alert(1)</script>'}],verdict:'REVISIÓN HUMANA',financial_status:'NO_VERIFICABLE',source_name:'<img onerror=evil>',source_sha256:'abc',metrics:{}};
 const out=E.reportHTML(fake);assert.ok(out.includes('&lt;script&gt;'));assert.ok(!out.includes('<script>alert'));
});
test('No opera en rutas: sólo bytes; no puede abrir archivos por nombre',()=>{
 const js=fs.readFileSync(path.join(__dirname,'..','src','engine.js'),'utf8');
 assert.ok(!/(?:readFileSync|\bfetch\(|XMLHttpRequest|\beval\(|\bnew\s+Function\()/i.test(js));
 assert.throws(()=>E.parseCSV(''),/SEPARADOR_NO_DETECTADO/);
});

test('IVA incorrecto se rechaza frente a cálculo exacto',()=>{
 const csv=sample('01_presupuesto_correcto_ES.csv').replaceAll('1.900,50','1.800,50');
 const p=E.parseCSV(csv);const r=E.audit(p,E.proposeMapping(p.headers),{taxMode:'percent'});
 assert.ok(has(r,'IMPUESTO_INCORRECTO'));assert.equal(r.verdict,'DISCREPANCIAS');
});
test('Tasa de impuesto CSV sin elección explícita se bloquea',()=>{
 const p=E.parseCSV(sample('01_presupuesto_correcto_ES.csv'));
 const r=E.audit(p,E.proposeMapping(p.headers));
 assert.ok(has(r,'TIPO_TASA_NO_CONFIRMADO'));assert.notEqual(r.financial_status,'CÁLCULOS CORRECTOS');
});
test('Subtotal falso con líneas correctas se bloquea',()=>{
 const p=E.parseCSV(sample('01_presupuesto_correcto_ES.csv').replaceAll('9.050,00','9.500,00'));
 const r=E.audit(p,E.proposeMapping(p.headers),{taxMode:'percent'});
 assert.ok(has(r,'SUBTOTAL_INCORRECTO'));
});
test('Presupuesto JSON con line_id duplicado se bloquea aunque SKU distinto',()=>{
 const obj=E.strictJSON(sample('09_presupuesto_crew.json'));
 obj.metadata.line_items[1].line_id=obj.metadata.line_items[0].line_id;
 const r=E.audit(obj,E.proposeMapping(obj.headers),{reviewDate:'2026-12-14'});
 assert.ok(has(r,'LINE_ID_DUPLICADO'));assert.equal(r.verdict,'DISCREPANCIAS');
});
test('Contrato precio y cantidad permitida, más plazo no autorizado',()=>{
 const obj=E.strictJSON(sample('09_presupuesto_crew.json'));
 const c=E.strictJSONContract(sample('10_contrato_sintetico.json'));
 c.approved_catalog['INS-200'].max_qty=2;c.allowed_payment_terms=['PREPAID'];
 const r=E.audit(obj,E.proposeMapping(obj.headers),{contract:c,reviewDate:'2026-12-14'});
 assert.ok(has(r,'CANTIDAD_SUPERIOR_CONTRATO'));assert.ok(has(r,'PLAZO_PAGO_NO_ADMITIDO'));
});
test('Contrato pendiente de aprobación bloquea',()=>{
 const obj=E.strictJSON(sample('09_presupuesto_crew.json'));
 const c=E.strictJSONContract(sample('10_contrato_sintetico.json'));
 c.mandatory_approval_threshold='5000.00';c.mandatory_approval_roles=['FINANCE_DIRECTOR'];
 const r=E.audit(obj,E.proposeMapping(obj.headers),{contract:c,reviewDate:'2026-12-14'});
 assert.ok(has(r,'APROBACION_OBLIGATORIA_FALTANTE'));
});
test('Contrato con vigencia caducada y presupuesto vencido bloquea',()=>{
 const obj=E.strictJSON(sample('09_presupuesto_crew.json'));
 const c=E.strictJSONContract(sample('10_contrato_sintetico.json'));
 c.effective_to='2026-11-30';obj.metadata.valid_until='2026-11-30';
 const r=E.audit(obj,E.proposeMapping(obj.headers),{contract:c,reviewDate:'2026-12-14'});
 assert.ok(has(r,'CONTRATO_FUERA_DE_VIGENCIA'));assert.ok(has(r,'PRESUPUESTO_CADUCADO'));
});
test('Contrato distinto al presupuesto bloquea',()=>{
 const obj=E.strictJSON(sample('09_presupuesto_crew.json'));
 const c=E.strictJSONContract(sample('10_contrato_sintetico.json'));
 c.contract_id='OTRO';
 const r=E.audit(obj,E.proposeMapping(obj.headers),{contract:c,reviewDate:'2026-12-14'});
 assert.ok(has(r,'ID_CONTRATO_INCOMPATIBLE'));
});
test('CSV comilla escapada y salto de línea en descripción no rompe totales',()=>{
 const csv='referencia;descripcion;cantidad;precio_unitario;total_linea;moneda\nL1;"Acero ""inox""\ncalidad";2;100,00;200,00;EUR\n';
 const p=E.parseCSV(csv);assert.equal(p.rows.length,1);assert.ok(p.rows[0][1].includes('"inox"'));
});
test('CSV filas con diferente número de columnas se rechazan',()=>{
 assert.throws(()=>E.parseCSV('referencia;cantidad\nX;2;3'),/COLUMNAS_INCOMPLETAS_O_SOBRANTES/);
});
test('Ruta traversal en nombre nunca se abre desde el motor',()=>{
 const evil='..\\..\\secrets.txt';const p=E.parseCSV('referencia;cantidad;precio_unitario;total_linea;moneda\n'+evil+';1;2,00;2,00;EUR');
 const r=E.audit(p,E.proposeMapping(p.headers));
 assert.ok(!r.issues.some(x=>x.code==='PROCEDENCIA_VERIFICADA'));
 // User-provided file names are values, not filesystem paths; engine has no File IO.
});
test('Prueba SHA-256 sin SubtleCrypto contra OpenSSL y bordes de bloque',()=>{
 for(const size of [0,1,3,55,56,63,64,65,129,8000]){
  const bytes=Buffer.alloc(size);for(let i=0;i<size;i++)bytes[i]=i%251;
  assert.equal(E.sha256Fallback(bytes),crypto.createHash('sha256').update(bytes).digest('hex'));
 }
});
