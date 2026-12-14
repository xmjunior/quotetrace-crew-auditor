/*
 * Mario Belmonte Consulting Group — verificador independiente de presupuestos.
 * Business rules: deterministic, strictly read-only. No data sent to servers.
 * Financial rule design informed by QuoteTrace Crew Auditor v1.0.2 (MIT).
 * This implementation is a separate CSV/browser adapter, NOT the Crew engine.
 */
(function(root, factory){
  const api=factory();
  if(typeof module==='object'&&module.exports)module.exports=api;
  root.MBQuoteEngine=api;
})(typeof globalThis!=='undefined'?globalThis:this, function(){
  'use strict';
  const LIMIT_BYTES=2_000_000, LIMIT_ROWS=5000, MAX_DIGITS=20, SCALE=1000000n;
  const ISO_CURRENCIES=new Set(['EUR','BRL','USD','GBP','CHF','CAD','AUD','MXN','JPY','SEK','NOK','DKK','SGD']);
  const aliases={
    reference:['referencia','ref','codigo','código','sku','item','item_id','line_id','referência','produto','producto'],
    description:['descripcion','descripción','descricao','descrição','detalle','item_desc','description','produto_desc'],
    quantity:['cantidad','quantidade','qty','quantity','qtd','qtde','unidades'],
    unitPrice:['precio_unitario','preco_unitario','preço_unitário','valor_unitario','unit_price','p_unitario','precio ud','preco un'],
    lineTotal:['total_linea','total_linha','importe','valor_total_item','line_total','importe_linea','total item'],
    discount:['descuento','desconto','discount','descuento_linea','discount_amount'],
    currency:['moneda','moeda','currency','divisa'],
    taxRate:['iva','iva_pct','aliquota','alíquota','tax_rate','tax_pct','impuesto_porcentaje','taxa_imposto'],
    taxAmount:['iva_importe','impuesto','valor_imposto','tax_amount','importe_iva'],
    subtotal:['subtotal','base_imponible','valor_sem_iva'],
    grandTotal:['total_presupuesto','total_geral','grand_total','total_com_iva','importe_total_presupuesto'],
    quoteId:['id_presupuesto','presupuesto','numero_orcamento','número_orçamento','quote_id','orcamento_id'],
  };
  const cleanName=s=>String(s||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/\s+/g,'_').trim();
  function fail(code,detail){const e=new Error(code);e.code=code;e.detail=detail||'';throw e;}
  function decodeUTF8(bytes){
    if(!(bytes instanceof Uint8Array))fail('BYTES_INVALIDOS');
    if(bytes.length<1||bytes.length>LIMIT_BYTES)fail('TAMANO_INVALIDO');
    let s;try{s=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{fail('UTF8_INVALIDO');}
    if(s.charCodeAt(0)===0xfeff)s=s.slice(1);
    if(s.includes('\u0000'))fail('NUL_NO_PERMITIDO');
    return s;
  }
  function detectDelimiter(text){
    // Count commas/semicolons/tabs outside quoted fields in first physical line.
    const scores={',':0,';':0,'\t':0};let q=false;
    for(let i=0;i<Math.min(text.length,16000);i++){
      let c=text[i];if(c==='"'){
        if(q&&text[i+1]==='"'){i++;continue;}q=!q;continue;
      }
      if(!q&&(c==='\r'||c==='\n'))break;
      if(!q&&Object.prototype.hasOwnProperty.call(scores,c))scores[c]++;
    }
    const best=Object.entries(scores).sort((a,b)=>b[1]-a[1])[0];
    if(best[1]===0)fail('SEPARADOR_NO_DETECTADO');
    return best[0];
  }
  function parseCSV(text, delimiter){
    delimiter=delimiter||detectDelimiter(text);
    if(![',',';','\t'].includes(delimiter))fail('SEPARADOR_INVALIDO');
    const rows=[];let cells=[],cur='',quoted=false,afterQuote=false,atStart=true;
    const pushCell=()=>{cells.push(cur);cur='';afterQuote=false;atStart=true;};
    const pushRow=()=>{pushCell();if(cells.some(x=>x.trim()!==''))rows.push(cells);cells=[];if(rows.length>LIMIT_ROWS+1)fail('DEMASIADAS_FILAS');};
    for(let i=0;i<text.length;i++){
      const c=text[i];
      if(quoted){
        if(c==='"') {if(text[i+1]==='"'){cur+='"';i++;}else{quoted=false;afterQuote=true;}}
        else cur+=c;
      }else if(afterQuote){
        if(c===delimiter){pushCell();}
        else if(c==='\n'||c==='\r'){if(c==='\r'&&text[i+1]==='\n')i++;pushRow();}
        else if(c===' '||c==='\t'){/* whitespace after quote tolerated */}
        else fail('CSV_COMILLAS_INVALIDAS');
      }else if(c===delimiter){pushCell();}
      else if(c==='\n'||c==='\r'){if(c==='\r'&&text[i+1]==='\n')i++;pushRow();}
      else if(c==='"'){if(!atStart)fail('CSV_COMILLAS_INVALIDAS');quoted=true;atStart=false;}
      else{cur+=c;atStart=false;}
    }
    if(quoted)fail('CSV_COMILLAS_SIN_CIERRE');
    if(cells.length||cur||afterQuote)pushRow();
    if(rows.length<2)fail('CSV_SIN_FILAS');
    const header=rows.shift().map(x=>x.trim());
    if(header.some(x=>!x||x.length>120))fail('CABECERA_INVALIDA');
    const names=header.map(cleanName);if(new Set(names).size!==names.length)fail('CABECERAS_DUPLICADAS');
    for(const row of rows)if(row.length!==header.length)fail('COLUMNAS_INCOMPLETAS_O_SOBRANTES');
    return {format:'CSV',delimiter,headers:header,rows};
  }
  function strictJSON(text,asContract=false){
    // Lightweight syntax traversal to detect repeated keys at any level.
    // Native JSON.parse alone silently keeps the last duplicate key.
    let i=0;const skip=()=>{while(/[\s]/.test(text[i]||'')&&i<text.length)i++;};
    function str(){const start=i;if(text[i++]!=='"')fail('JSON_TEXTO_INVALIDO');
      while(i<text.length){const c=text[i++];if(c==='\\'){if(i>=text.length)fail('JSON_ESCAPE_INVALIDO');i++;}
        else if(c==='"'){try{return JSON.parse(text.slice(start,i));}catch{fail('JSON_TEXTO_INVALIDO');}}
        else if(c.charCodeAt(0)<32)fail('JSON_CONTROL_INVALIDO');}
      fail('JSON_TEXTO_SIN_CIERRE');}
    function value(depth){if(depth>35)fail('JSON_PROFUNDIDAD');skip();let c=text[i];
      if(c==='{'){i++;const keys=new Set();skip();if(text[i]==='}'){i++;return;}
        while(true){skip();const k=str();if(keys.has(k))fail('JSON_CLAVE_DUPLICADA',k);keys.add(k);skip();if(text[i++]!==':')fail('JSON_SINTAXIS');value(depth+1);skip();const ch=text[i++];if(ch==='}')break;if(ch!==',')fail('JSON_SINTAXIS');}
      }else if(c==='['){i++;skip();if(text[i]===']'){i++;return;}
        while(true){value(depth+1);skip();const ch=text[i++];if(ch===']')break;if(ch!==',')fail('JSON_SINTAXIS');}
      }else if(c==='"'){str();}
      else{const m=text.slice(i).match(/^(true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/);
        if(!m)fail('JSON_SINTAXIS');i+=m[0].length;}
    }
    value(0);skip();if(i!==text.length)fail('JSON_SINTAXIS');
    let data;try{data=JSON.parse(text);}catch{fail('JSON_SINTAXIS');}
    if(!data||typeof data!=='object'||Array.isArray(data))fail('JSON_RAIZ_INVALIDA');
    if(asContract)return data;
    if(!Array.isArray(data.line_items)||data.line_items.length<1||data.line_items.length>LIMIT_ROWS)fail('JSON_ITEMS_INVALIDOS');
    return {format:'CREW_JSON',headers:['sku','description','quantity','unit_price','discount','line_total','currency'],rows:data.line_items.map(x=>{
      if(!x||typeof x!=='object'||Array.isArray(x))fail('JSON_ITEM_INVALIDO');
      return [x.sku??x.line_id??'',x.description??'',x.quantity??'',x.unit_price??'',x.discount??'0',x.line_total??'',x.currency??data.currency??''];
    }),metadata:data};
  }
  function proposeMapping(headers){
    const normalized=headers.map(cleanName);const mapped={};
    for(const [field,names] of Object.entries(aliases)){
      const idx=normalized.findIndex(name=>names.map(cleanName).includes(name));
      mapped[field]=idx>=0?idx:null;
    }
    return mapped;
  }
  function parseNumber(input,field,{money=false,rate=false,positive=false,allowZero=true}={}){
    if(typeof input==='number'){if(!Number.isSafeInteger(input))fail('NUMERO_JSON_NO_EXACTO',field);input=String(input);}
    if(typeof input!=='string'||input.length>64)fail('NUMERO_NO_DEFINIDO',field);
    let t=input.trim().replace(/\u00a0/g,' ');if(!t)fail('NUMERO_VACIO',field);
    if(/[€$R]|\b(?:EUR|BRL|USD|NaN|Inf)\b/i.test(t))fail('NUMERO_CON_UNIDAD',field);
    if(/^[+-]/.test(t)){if(t[0]==='+')fail('NUMERO_CON_SIGNO',field);fail('NUMERO_NEGATIVO',field);}
    if(/[^0-9., ]/.test(t))fail('NUMERO_INVALIDO',field);
    let normal;
    if(/^\d{1,3}(?:[ .]\d{3})+[,]\d{1,6}$/.test(t))normal=t.replace(/[ .]/g,'').replace(',','.');
    else if(/^\d{1,3}(?:[ .]\d{3})+\,\d{1,6}$/.test(t))normal=t.replace(/[ .]/g,'').replace(',','.');
    else if(/^\d{1,3}(?:[ .]\d{3}){2,}$/.test(t))normal=t.replace(/[ .]/g,'');
    else if(/^\d+(?:[.,]\d+)?$/.test(t)){
      if(/^\d{1,3}[.,]\d{3}$/.test(t))fail('NUMERO_AMBIGUO',field);
      normal=t.replace(',','.');
    }else fail('NUMERO_FORMATO_NO_ADMITIDO',field);
    const bits=normal.split('.');const decimals=bits[1]||'';
    const maxDecimal=money?2:(rate?4:6);
    if(decimals.length>maxDecimal)fail('PRECISION_EXCESIVA',field);
    if(bits[0].length>MAX_DIGITS)fail('NUMERO_EXCESIVO',field);
    const units=BigInt(bits[0])*SCALE + BigInt(decimals.padEnd(6,'0')||'0');
    if(positive&&units===0n)fail('CANTIDAD_INVALIDA',field);
    if(!allowZero&&units===0n)fail('CERO_INVALIDO',field);
    return units;
  }
  const roundDiv=(a,b)=>{if(b<=0n)fail('DIVISOR_INVALIDO');return (a+b/2n)/b;};
  const moneyFromScaled=(u)=>roundDiv(u,10000n); // micro -> cents
  const multiplyToCents=(qty,price)=>roundDiv(qty*price,10n**10n);
  const fmtMoney=(cents)=>{const sign=cents<0n?'-':'';let v=cents<0n?-cents:cents;return sign+(v/100n)+'.'+String(v%100n).padStart(2,'0');};
  function audit(input, mapping, context={}){
    const issues=[];const add=(code,severity,detail,row=0,field='')=>issues.push({code,severity,detail:String(detail),row,field});
    if(context.expectedSha){
      if(!/^[0-9a-f]{64}$/i.test(context.expectedSha)) add('HASH_ESPERADO_INVALIDO','BLOQUEANTE','La referencia SHA-256 proporcionada no es válida');
      else if(!context.sourceSha||context.expectedSha.toLowerCase()!==context.sourceSha.toLowerCase()) add('ARCHIVO_MODIFICADO','BLOQUEANTE','SHA-256 distinto de la referencia esperada');
    }
    const validIndex=i=>Number.isInteger(i)&&i>=0&&i<input.headers.length;
    const map=Object.assign({},mapping);
    for(const f of ['reference','quantity','unitPrice','lineTotal','currency'])if(!validIndex(map[f]))add('COLUMNA_OBLIGATORIA','BLOQUEANTE','Falta asignar '+f,0,f);
    const used=Object.values(map).filter(validIndex);if(new Set(used).size!==used.length)add('COLUMNA_REPETIDA','BLOQUEANTE','Una columna se asignó a varios campos');
    if(issues.length)return outcome(input,issues,[],null,{...context,missing:true});
    const val=(row,name)=>validIndex(map[name])?String(row[map[name]]??'').trim():'';
    let computed=0n;let observed=0n;let rows=[],currencies=new Set(),refs=new Set();
    const metadata=input.metadata||{}, quoteCurrency=String(metadata.currency||'').trim().toUpperCase();
    const lineIds=new Set();
    if(input.format==='CREW_JSON')for(const [i,item] of metadata.line_items.entries()){
      const id=item.line_id;
      if(!id||typeof id!=='string')add('LINE_ID_NO_VERIFICADO','BLOQUEANTE','Falta identificador de línea',i+2,'line_id');
      else if(lineIds.has(id))add('LINE_ID_DUPLICADO','BLOQUEANTE',id,i+2,'line_id');
      else lineIds.add(id);
    }
    for(let i=0;i<input.rows.length;i++){
      const raw=input.rows[i],idx=i+2,reference=val(raw,'reference'),currency=val(raw,'currency').toUpperCase();
      if(!reference||reference.length>160)add('REFERENCIA_FALTANTE','BLOQUEANTE','Referencia ausente o demasiado larga',idx,'reference');
      if(reference&&refs.has(reference.toUpperCase()))add('REFERENCIA_DUPLICADA','BLOQUEANTE',reference,idx,'reference');
      if(reference)refs.add(reference.toUpperCase());
      if(!ISO_CURRENCIES.has(currency))add('MONEDA_INVALIDA','BLOQUEANTE',currency||'Moneda ausente',idx,'currency');
      else currencies.add(currency);
      if(quoteCurrency&&currency!==quoteCurrency)add('MONEDA_DISTINTA_CABECERA','BLOQUEANTE',`${currency} frente a ${quoteCurrency}`,idx,'currency');
      const n={};let canCalculate=true;
      for(const [key,opts] of Object.entries({quantity:{positive:true},unitPrice:{},lineTotal:{money:true}})){
        try{n[key]=parseNumber(val(raw,key),key,opts);}catch(e){add(e.code||'NUMERO_INVALIDO','BLOQUEANTE',`${key}: ${e.code}`,idx,key);canCalculate=false;}
      }
      try{n.discount=validIndex(map.discount)&&val(raw,'discount')?parseNumber(val(raw,'discount'),'discount',{money:true}):0n;}catch(e){add(e.code||'NUMERO_INVALIDO','BLOQUEANTE','discount: '+e.code,idx,'discount');canCalculate=false;}
      if(canCalculate){
        const expected=multiplyToCents(n.quantity,n.unitPrice)-moneyFromScaled(n.discount),got=moneyFromScaled(n.lineTotal);
        if(expected<0n)add('DESCUENTO_SUPERIOR_A_IMPORTE','BLOQUEANTE','El descuento supera el importe calculado',idx,'discount');
        if(expected!==got)add('TOTAL_LINEA_INCORRECTO','BLOQUEANTE',`Esperado ${fmtMoney(expected)}, declarado ${fmtMoney(got)}`,idx,'lineTotal');
        computed+=expected;observed+=got;
        rows.push({row:idx,reference,currency,expected:fmtMoney(expected),declared:fmtMoney(got)});
      }
    }
    if(currencies.size>1)add('MONEDAS_INCOMPATIBLES','BLOQUEANTE','Varias monedas: '+Array.from(currencies).join(', '));
    // JSON canonical quote metadata takes precedence; CSV global totals use a mapped
    // first-row value and MUST be repeated identically across every row.
    const globalField=(field,prop)=>{
      const value=input.format==='CREW_JSON'?metadata[prop]:validIndex(map[field])?val(input.rows[0],field):undefined;
      if(input.format==='CSV'&&validIndex(map[field]))for(const row of input.rows.slice(1))if(val(row,field)!==value)add('TOTAL_GLOBAL_INCONSISTENTE','BLOQUEANTE',field+' cambia entre filas',0,field);
      return value;
    };
    const subtotal=globalField('subtotal','subtotal');
    if(subtotal!==undefined&&String(subtotal)!=='')try{
      const declared=moneyFromScaled(parseNumber(subtotal,'subtotal',{money:true}));
      if(declared!==observed)add('SUBTOTAL_INCORRECTO','BLOQUEANTE',`Esperado ${fmtMoney(observed)}, declarado ${fmtMoney(declared)}`);
    }catch(e){add(e.code,'BLOQUEANTE','subtotal: '+e.code);}
    else add('SUBTOTAL_NO_DECLARADO','REVISAR','No se ha aportado subtotal para comparar');
    const taxRate=globalField('taxRate','tax_rate');const taxAmount=globalField('taxAmount','tax_amount');
    let expectedTax=null,declaredTax=null;
    if(taxRate===undefined||String(taxRate).trim()===''||taxAmount===undefined||String(taxAmount).trim()===''){
      add('IMPUESTO_NO_VERIFICABLE','REVISAR','Se necesitan tasa y cuantía declarada para verificar impuestos');
    }else{
      try{
        const rate=parseNumber(taxRate,'taxRate',{rate:true});
        const ratio=input.format==='CREW_JSON'?rate:context.taxMode==='percent'?roundDiv(rate,100n):context.taxMode==='fraction'?rate:null;
        if(ratio===null)fail('TIPO_TASA_NO_CONFIRMADO');
        if(ratio>SCALE)fail('TASA_FUERA_DE_RANGO');
        expectedTax=roundDiv(computed*ratio,SCALE);
        declaredTax=moneyFromScaled(parseNumber(taxAmount,'taxAmount',{money:true}));
        if(expectedTax!==declaredTax)add('IMPUESTO_INCORRECTO','BLOQUEANTE',`Esperado ${fmtMoney(expectedTax)}, declarado ${fmtMoney(declaredTax)}`);
      }catch(e){add(e.code||'IMPUESTO_INVALIDO','BLOQUEANTE','Impuesto: '+(e.code||'valor inválido'));}
    }
    const grand=globalField('grandTotal','grand_total');
    if(grand===undefined||String(grand).trim()==='')add('TOTAL_GENERAL_NO_DECLARADO','REVISAR','Sin total general declarado');
    else if(expectedTax===null)add('TOTAL_GENERAL_NO_VERIFICABLE','REVISAR','No se puede calcular sin impuesto verificado');
    else try{
      const declared=moneyFromScaled(parseNumber(grand,'grandTotal',{money:true}));
      const expected=computed+expectedTax;
      if(expected!==declared)add('TOTAL_GENERAL_INCORRECTO','BLOQUEANTE',`Esperado ${fmtMoney(expected)}, declarado ${fmtMoney(declared)}`);
    }catch(e){add(e.code,'BLOQUEANTE','total general: '+e.code);}
    // Optional contract is independent only as a comparative second document,
    // NEVER an authenticated trust anchor for supplier provenance.
    const contract=context.contract;
    if(contract!==undefined&&contract!==null){
      if(!contract||typeof contract!=='object'||Array.isArray(contract))add('CONTRATO_INVALIDO','BLOQUEANTE','Archivo de contrato no válido');
      else{
        if(input.format==='CREW_JSON'){
          if(contract.contract_id&&metadata.contract_id!==contract.contract_id)add('ID_CONTRATO_INCOMPATIBLE','BLOQUEANTE','El contrato no corresponde al presupuesto');
          if(contract.vendor_id&&metadata.vendor_id!==contract.vendor_id)add('PROVEEDOR_INCOMPATIBLE','BLOQUEANTE','Identificador del proveedor distinto del contrato');
        }
        if(contract.status&&contract.status!=='ACTIVE')add('CONTRATO_NO_ACTIVO','BLOQUEANTE','El contrato no declara estado activo');
        if(contract.effective_from||contract.effective_to){
          if(!context.reviewDate)add('VIGENCIA_CONTRATO_NO_REVISADA','REVISAR','Debe indicar fecha de revisión contractual');
          else if((contract.effective_from&&context.reviewDate<contract.effective_from)||
                  (contract.effective_to&&context.reviewDate>contract.effective_to))
            add('CONTRATO_FUERA_DE_VIGENCIA','BLOQUEANTE','Fecha de revisión fuera del periodo contractual');
        }
        if(contract.currency&&currencies.size&&[...currencies].some(c=>c!==contract.currency))add('MONEDA_CONTRATO','BLOQUEANTE','Moneda distinta de la del contrato');
        if(contract.expected_tax_rate!==undefined&&taxRate!==undefined&&String(contract.expected_tax_rate)!==String(taxRate)){
          try{const cRate=parseNumber(contract.expected_tax_rate,'contract.tax',{rate:true}), qRate=parseNumber(taxRate,'quote.tax',{rate:true});
          if(cRate!==qRate)add('TASA_CONTRATO_INCOMPATIBLE','BLOQUEANTE','La tasa no coincide con la del contrato');
          }catch(e){add(e.code,'BLOQUEANTE','Tasa contractual inválida');}
        }
        if(contract.budget_ceiling!==undefined){try{const cap=moneyFromScaled(parseNumber(contract.budget_ceiling,'budget',{money:true}));if(computed+(expectedTax||0n)>cap)add('PRESUPUESTO_SUPERA_LIMITE','BLOQUEANTE','Supera el presupuesto del contrato');}catch(e){add(e.code,'BLOQUEANTE','Límite de contrato inválido');}}
        if(contract.approved_catalog&&typeof contract.approved_catalog==='object'&&!Array.isArray(contract.approved_catalog)){
          for(const item of rows){const raw=input.rows[item.row-2],sku=val(raw,'reference');const spec=contract.approved_catalog[sku];
            if(!spec){add('ITEM_FUERA_CATALOGO','REVISAR',sku,item.row);continue;}
            if(spec.max_unit_price!==undefined){try{const max=parseNumber(spec.max_unit_price,'max.price');const current=parseNumber(val(raw,'unitPrice'),'unitPrice');if(current>max)add('PRECIO_SUPERA_CONTRATO','BLOQUEANTE',sku,item.row);}catch(e){add(e.code,'BLOQUEANTE',sku,item.row);}}
            try{
              const q=parseNumber(val(raw,'quantity'),'quantity',{positive:true});
              if(spec.min_qty!==undefined&&q<parseNumber(spec.min_qty,'min.qty'))add('CANTIDAD_INFERIOR_CONTRATO','BLOQUEANTE',sku,item.row);
              if(spec.max_qty!==undefined&&q>parseNumber(spec.max_qty,'max.qty'))add('CANTIDAD_SUPERIOR_CONTRATO','BLOQUEANTE',sku,item.row);
              if(spec.integer_only===true&&q%SCALE!==0n)add('CANTIDAD_NO_ENTERA','BLOQUEANTE',sku,item.row);
            }catch(e){add(e.code||'CANTIDAD_CONTRATO_INVALIDA','BLOQUEANTE',sku,item.row);}
          }
        }
        if(contract.mandatory_approval_threshold!==undefined){
          try{
            const threshold=moneyFromScaled(parseNumber(contract.mandatory_approval_threshold,'approval.threshold',{money:true}));
            const roles=contract.mandatory_approval_roles;
            if((computed+(expectedTax||0n))>=threshold){
              if(!Array.isArray(roles)||!roles.length)add('REGLA_APROBACION_NO_DEFINIDA','REVISAR','El contrato no define los responsables');
              else for(const role of roles){
                if(!Array.isArray(metadata.approvals)||!metadata.approvals.some(x=>x&&x.role===role&&x.status==='APPROVED'))
                  add('APROBACION_OBLIGATORIA_FALTANTE','BLOQUEANTE',String(role));
              }
            }
          }catch(e){add(e.code||'UMBRAL_APROBACION_INVALIDO','BLOQUEANTE','Umbral de aprobación no válido');}
        }
        if(metadata.payment_terms&&Array.isArray(contract.allowed_payment_terms)&&!contract.allowed_payment_terms.includes(metadata.payment_terms))add('PLAZO_PAGO_NO_ADMITIDO','BLOQUEANTE',String(metadata.payment_terms));
        if(metadata.incoterms&&Array.isArray(contract.allowed_incoterms)&&!contract.allowed_incoterms.includes(metadata.incoterms))add('INCOTERM_NO_ADMITIDO','BLOQUEANTE',String(metadata.incoterms));
        if(metadata.valid_until&&typeof metadata.valid_until==='string'){
          if(!/^\d{4}-\d\d-\d\d$/.test(metadata.valid_until))add('FECHA_CADUCIDAD_INVALIDA','BLOQUEANTE','Fecha ISO inválida');
          else if(!context.reviewDate)add('FECHA_REVISION_NO_CONFIRMADA','REVISAR','Confirme la fecha de revisión para comprobar caducidad');
          else if(metadata.valid_until<context.reviewDate)add('PRESUPUESTO_CADUCADO','BLOQUEANTE','Vencimiento anterior a la fecha de revisión');
        }
      }
    }else if(input.format==='CREW_JSON')add('CONTRATO_NO_APORTADO','REVISAR','Sin archivo de contrato; no se han validado límites ni aprobaciones');
    // Never call supplier provenance verified from a local SHA or contract upload.
    add('PROCEDENCIA_NO_VERIFICADA','REVISAR','El SHA-256 identifica los bytes analizados, no autentica al proveedor');
    return outcome(input,issues,rows,{computedSubtotal:fmtMoney(computed),declaredLineSum:fmtMoney(observed),currency:currencies.size===1?[...currencies][0]:'NO_VERIFICADA'},context);
  }
  function outcome(input,issues,rows,metrics,context){
    const block=issues.some(x=>x.severity==='BLOQUEANTE');
    const review=issues.some(x=>x.severity==='REVISAR');
    return {schema:'mb.quote.audit.v1',source_format:input.format,source_name:context.sourceName||'archivo local',source_sha256:context.sourceSha||null,
      contract_sha256:context.contractSha||null,mapping:context.mapping||null,verdict:block?'DISCREPANCIAS':review?'REVISIÓN HUMANA':'CÁLCULOS CORRECTOS',
      financial_status:block?'DISCREPANCIAS':issues.some(x=>x.code!=='PROCEDENCIA_NO_VERIFICADA'&&x.severity==='REVISAR')?'NO_VERIFICABLE':'CÁLCULOS CORRECTOS',
      supplier_authenticity:'NO_VERIFICADA',issues,rows,metrics};
  }
  function sha256Fallback(input){
    // Standard FIPS 180-4 SHA-256, for file:// environments without SubtleCrypto.
    // Deterministic and cross-checked against Node/OpenSSL vectors in tests.
    const K=[
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    const H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const n=input.length;if(n>LIMIT_BYTES+300000)fail('HASH_TAMANO');
    const paddedLength=Math.ceil((n+9)/64)*64;
    const data=new Uint8Array(paddedLength);data.set(input);data[n]=128;
    const bits=BigInt(n)*8n;
    for(let i=0;i<8;i++)data[paddedLength-1-i]=Number((bits>>BigInt(i*8))&255n);
    const rotr=(x,v)=>(x>>>v)|(x<<(32-v));
    for(let off=0;off<paddedLength;off+=64){
      const w=new Uint32Array(64);
      for(let i=0;i<16;i++){let j=off+i*4;w[i]=((data[j]<<24)|(data[j+1]<<16)|(data[j+2]<<8)|data[j+3])>>>0;}
      for(let i=16;i<64;i++){
        const s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>>3);
        const s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>>10);
        w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;
      }
      let [a,b,c,d,e,f,g,h]=H;
      for(let i=0;i<64;i++){
        const s1=rotr(e,6)^rotr(e,11)^rotr(e,25),ch=(e&f)^(~e&g);
        const t1=(h+s1+ch+K[i]+w[i])>>>0;
        const s0=rotr(a,2)^rotr(a,13)^rotr(a,22),maj=(a&b)^(a&c)^(b&c);
        const t2=(s0+maj)>>>0;
        h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
      }
      for(const [i,value] of [a,b,c,d,e,f,g,h].entries())H[i]=(H[i]+value)>>>0;
    }
    return H.map(x=>x.toString(16).padStart(8,'0')).join('');
  }
  async function sha256(bytes){
    if(typeof crypto!=='undefined'&&crypto.subtle&&typeof crypto.subtle.digest==='function'){
      const digest=await crypto.subtle.digest('SHA-256',bytes);
      return Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('');
    }
    return sha256Fallback(new Uint8Array(bytes));
  }
  function safeCSVCell(x){let v=String(x??'');if(/^[\s\r\n]*[=+\-@]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"';}
  function toCSV(report){let rows=[['nivel','codigo','fila','campo','detalle'],...report.issues.map(i=>[i.severity,i.code,i.row,i.field,i.detail])];return '\uFEFF'+rows.map(r=>r.map(safeCSVCell).join(';')).join('\r\n')+'\r\n';}
  function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
  function reportHTML(report){
    const rows=report.issues.map(i=>`<tr><td>${esc(i.severity)}</td><td>${esc(i.code)}</td><td>${esc(i.row||'—')}</td><td>${esc(i.detail)}</td></tr>`).join('');
    return '<!doctype html><html lang="es"><meta charset="utf-8"><title>Informe · Mario Belmonte Consulting Group</title>'+
      '<style>@page{size:A4;margin:16mm}body{font:14px Arial,sans-serif;color:#24292f;max-width:1050px;margin:30px auto;padding:0 24px}h1{font:30px Georgia,serif}header{border-bottom:3px solid #a58b58;padding-bottom:18px}small{color:#646e77}h2{margin-top:30px}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:10px;border-bottom:1px solid #d5d7da;vertical-align:top;word-break:break-word}th{background:#f5f5f3}table{font-size:11px;table-layout:fixed}th,td{padding:8px;word-break:normal;overflow-wrap:anywhere}th:nth-child(1),td:nth-child(1){width:18%}th:nth-child(2),td:nth-child(2){width:28%}th:nth-child(3),td:nth-child(3){width:8%}th:nth-child(4),td:nth-child(4){width:46%}.highlight{font-size:18px;font-weight:bold}.warning{background:#fff9ea;padding:16px;border-left:4px solid #b89043;page-break-inside:avoid}footer{margin-top:40px;padding-top:15px;border-top:1px solid #bbb}@media print{body{margin:0;padding:0}tr{break-inside:avoid}}</style>'+
      '<header><h1>Mario Belmonte Consulting Group</h1><p>Informe independiente de comprobación de presupuestos estructurados</p></header>'+
      `<h2>Resultado: ${esc(report.verdict)}</h2><p class="highlight">Cálculos: ${esc(report.financial_status)}</p>`+
      `<p>Archivo: ${esc(report.source_name)}</p><p><small>SHA-256 origen: ${esc(report.source_sha256||'no calculado')}</small></p>`+
      `<p><small>SHA-256 contrato: ${esc(report.contract_sha256||'no aportado')}</small></p>`+
      `<p><small>SHA-256 del informe: ${esc(report.receipt_sha256||'no registrado')}</small></p>`+
      '<div class="warning"><strong>Procedencia no verificada.</strong> La huella SHA-256 prueba integridad de los bytes analizados, no la autenticidad del proveedor. El informe no aprueba ni modifica el presupuesto original; requiere revisión humana.</div>'+
      `<h2>Hallazgos (${report.issues.length})</h2><table><thead><tr><th>Gravedad</th><th>Código</th><th>Fila</th><th>Detalle</th></tr></thead><tbody>${rows||'<tr><td colspan="4">No se detectaron discrepancias dentro de las reglas implementadas.</td></tr>'}</tbody></table>`+
      `<h2>Resumen</h2><p>Subtotal calculado: ${esc(report.metrics?.computedSubtotal||'NO VERIFICADO')} · Moneda: ${esc(report.metrics?.currency||'NO VERIFICADA')}</p>`+
      '<footer><small>Informe determinista local · no certifica cumplimiento contractual integral, autenticidad, impuestos legales ni recepción del proveedor. No contiene validación externa.</small></footer></html>';
  }
  return {aliases,decodeUTF8,detectDelimiter,parseCSV,strictJSON,strictJSONContract:(text)=>strictJSON(text,true),proposeMapping,parseNumber,audit,sha256,sha256Fallback,toCSV,reportHTML,cleanName,fmtMoney};
});
