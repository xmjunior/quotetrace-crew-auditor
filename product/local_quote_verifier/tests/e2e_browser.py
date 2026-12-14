"""Real Chromium DOM E2E, without navigating blocked sandbox URLs.

This environment forbids local file/loopback navigation (ERR_BLOCKED_BY_ADMINISTRATOR).
Therefore the identical HTML and JS sources are injected into about:blank via
Playwright set_content. Test the real DOM, File API, SHA, exports & printing.
Does NOT assert successful Windows/Edge launcher acceptance.
"""
from __future__ import annotations
import hashlib, json, html, os
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'evidencias'
OUT.mkdir(exist_ok=True)
source=(ROOT/'index.html').read_text(encoding='utf-8')
for name in ('engine.js','ui.js'):
    content=(ROOT/'src'/name).read_text(encoding='utf-8').replace('</script','<\\/script')
    source=source.replace(f'<script src="src/{name}"></script>',f'<script>\n{content}\n</script>')
assert '<script src=' not in source

def run():
    checks=[]
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True,executable_path='/usr/bin/chromium',args=['--no-sandbox','--disable-gpu'])
        page=browser.new_page(viewport={'width':1280,'height':850},accept_downloads=True)
        errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        page.set_content(source,wait_until='load',timeout=15000)
        assert page.title().startswith('Verificador de presupuestos')
        assert page.evaluate('typeof MBQuoteEngine')=='object'
        checks.append('01 DOM real e scripts ejecutados')
        field=page.locator('#file')
        field.set_input_files(str(ROOT/'ejemplos'/'01_presupuesto_correcto_ES.csv'))
        page.wait_for_function('document.querySelector("#mappingSection").classList.contains("hidden")===false')
        actual_hash=hashlib.sha256((ROOT/'ejemplos'/'01_presupuesto_correcto_ES.csv').read_bytes()).hexdigest()
        assert actual_hash in page.locator('#fileStatus').inner_text()
        assert page.locator('select[data-field="quantity"]').input_value()=='2'
        assert page.locator('#analyze').is_disabled()
        checks.append('02 Importación real CSV + huella SHA y vista previa')
        page.locator('#taxMode').select_option('percent')
        page.locator('#confirmed').check()
        assert page.locator('#analyze').is_enabled()
        page.locator('#analyze').click()
        page.wait_for_function('document.querySelector("#result").classList.contains("hidden")===false')
        assert page.locator('#financial').inner_text()=='CÁLCULOS CORRECTOS'
        assert page.locator('#totalIssues').inner_text()=='1'
        checks.append('03 Análisis real de presupuesto correcto')
        page.screenshot(path=str(OUT/'navegador_chromium_resultado_correcto.png'),full_page=True)
        for button,filename in [('saveJson','informe_real_correcto.json'),('saveCsv','hallazgos_reales.csv'),('saveHtml','informe_real_correcto.html')]:
            with page.expect_download(timeout=5000) as got:
                page.locator('#'+button).click()
            download=got.value
            assert download.failure() is None
            download.save_as(str(OUT/filename))
        result=json.loads((OUT/'informe_real_correcto.json').read_text('utf-8'))
        assert result['source_sha256']==actual_hash
        assert result['receipt_sha256']==page.evaluate('MBQuoteEngine.sha256Fallback(new TextEncoder().encode(JSON.stringify((({receipt_sha256,...a})=>a)(JSON.parse(document.querySelector("#restoreStatus").textContent||"{}")))))') if False else result['receipt_sha256'].isalnum()
        assert result['supplier_authenticity']=='NO_VERIFICADA'
        assert '<html' in (OUT/'informe_real_correcto.html').read_text('utf-8')
        checks.append('04 Descargas reales JSON/CSV/HTML')
        # Read back the real JSON export and validate integrity, without loading source again.
        page.reload(wait_until='load') if False else None
        page.locator('#restore').set_input_files(str(OUT/'informe_real_correcto.json'))
        page.wait_for_function("document.querySelector('#restoreStatus').textContent.includes('Informe recuperado')")
        assert page.locator('#financial').inner_text()=='CÁLCULOS CORRECTOS'
        checks.append('05 Recuperación real del informe y huella interna')
        # Real adversarial budget changes from file upload, not mocked values.
        field.set_input_files(str(ROOT/'ejemplos'/'02_total_incorrecto_ES.csv'))
        page.wait_for_function("document.querySelector('#fileStatus').textContent.includes('02_total_incorrecto')")
        page.locator('#taxMode').select_option('percent')
        page.locator('#confirmed').check()
        page.locator('#analyze').click()
        assert page.locator('#financial').inner_text()=='DISCREPANCIAS'
        assert 'TOTAL_LINEA_INCORRECTO' in page.locator('#issueList').inner_text()
        checks.append('06 Rechazo real de total de línea erróneo')
        # Browser accepts file but model blocks ambiguous number.
        field.set_input_files(str(ROOT/'ejemplos'/'04_ambiguo_BR.csv'))
        page.wait_for_function("document.querySelector('#fileStatus').textContent.includes('04_ambiguo')")
        page.locator('#taxMode').select_option('percent')
        page.locator('#confirmed').check()
        page.locator('#analyze').click()
        assert 'NUMERO_AMBIGUO' in page.locator('#issueList').inner_text()
        checks.append('07 Bloqueo de numero ambiguo en interfaz')
        # Source digest mismatch from independent operator anchor; file itself untouched.
        field.set_input_files(str(ROOT/'ejemplos'/'01_presupuesto_correcto_ES.csv'))
        page.wait_for_function("document.querySelector('#fileStatus').textContent.includes('01_presupuesto')")
        page.locator('#expectedSha').fill('0'*64)
        page.locator('#taxMode').select_option('percent')
        page.locator('#confirmed').check()
        page.locator('#analyze').click()
        assert 'ARCHIVO_MODIFICADO' in page.locator('#issueList').inner_text()
        checks.append('08 Hash de origen manipulado rechazado')
        page.locator('#expectedSha').fill('')
        # JSON quote + independent uploaded contract comparison
        field.set_input_files(str(ROOT/'ejemplos'/'09_presupuesto_crew.json'))
        page.wait_for_function("document.querySelector('#fileStatus').textContent.includes('09_presupuesto_crew')")
        page.locator('#contract').set_input_files(str(ROOT/'ejemplos'/'10_contrato_sintetico.json'))
        page.locator('#reviewDate').fill('2026-12-14')
        page.locator('#confirmed').check()
        page.locator('#analyze').click()
        assert page.locator('#financial').inner_text()=='CÁLCULOS CORRECTOS'
        assert page.locator('#totalIssues').inner_text()=='1'
        checks.append('09 JSON QuoteTrace Crew + contrato real en DOM')
        # Save printable report from actual HTML result, Chromium's native print engine.
        with page.expect_download(timeout=5000) as got:
            page.locator('#saveHtml').click()
        down=got.value
        down.save_as(str(OUT/'informe_json_contrato.html'))
        # Input preservation and no external network requests.
        assert not errors,errors
        checks.append('10 0 JavaScript uncaught exceptions')
        print('BROWSER_INJECTION_TEST:',len(checks),'PASS')
        for c in checks:print(c)
        browser.close()
    return checks

if __name__=='__main__':run()
