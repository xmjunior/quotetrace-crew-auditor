# Informe técnico de ejecución y validación · 14/12/2026

**Producto:** Verificador local de presupuestos industriales de Mario Belmonte Consulting Group · candidata v1.0.

## Qué se ha ejecutado de verdad

1. **31/31 pruebas del motor PASS** con Node.js 22 sobre bytes de CSV/JSON sintéticos y adversarios. Archivo completo: `evidencias/pruebas_nucleo.log`. Casos: correcto ES/BR, total de línea erróneo, cantidad cero, duplicado, moneda distinta, impuesto/subtotal falsos, tasa no confirmada, entrada incompleta, número ambiguo, CSV malformado, JSON con clave duplicada, contrato equivocado, límites de precio/cantidad, aprobación ausente, vigencia, idempotencia, SHA externo distinto, escapes HTML/CSV y SHA-256 contra OpenSSL.
2. **10/10 controles de interfaz PASS en Chromium real (Linux)**: con Playwright se cargó la misma página HTML y los mismos scripts JavaScript mediante `page.set_content()` en `about:blank`, se seleccionaron archivos reales con la API de ficheros, se confirmó el mapeo, se analizaron CSV y JSON+contrato, se descargaron HTML/CSV/JSON reales y se recuperó un JSON validando su huella. Archivo: `evidencias/e2e_browser.log`; captura: `evidencias/navegador_chromium_resultado_correcto.png`.
3. **Informe HTML imprimible → PDF real**, generado con Chromium y renderizado a imagen: `evidencias/informe_demo_imprimible.pdf` (una página A4, revisada visualmente). La versión comercial no promete creación directa de PDF: el cliente puede abrir el HTML y pulsar Ctrl+P.
4. **Resultados reales conservados**: `evidencias/informe_real_correcto.json`, `hallazgos_reales.csv`, `informe_real_correcto.html`, `informe_json_contrato.html`.

## Qué NO se ha podido probar

- **Microsoft Edge/Windows nativo: PENDIENTE.** El entorno de prueba rechaza la navegación a `file://` y al servidor `127.0.0.1` con `ERR_BLOCKED_BY_ADMINISTRATOR`. No se desactivó esa política; se cambió al ensayo DOM inyectado. Esto comprueba el motor en Chromium, no el doble clic al BAT en Windows ni el comportamiento de descargas del navegador del titular.
- No hay clientes, presupuestos reales, revisión legal/tributaria independiente, licencias pagadas, facturación o ingresos demostrados.
- No se ha ejecutado el motor Python completo de QuoteTrace Crew Auditor en este entorno final; su base y contratos se examinaron vía GitHub y se reutiliza su esquema y reglas acotadas en un adaptador independiente. Para un dossier con prueba de origen externa, el equipo puede usar el CLI MIT original por separado, no confundir ambos resultados.

## Puerta Windows de aceptación (una sola sesión, sin gasto)

**Sin nuevos programas ni claves:** extraer ZIP completo, abrir `INICIAR_WINDOWS.bat`, cargar `ejemplos/01_presupuesto_correcto_ES.csv`, asignaciones preseleccionadas, elegir IVA `Porcentaje`, confirmar y ANALIZAR. Debe informar «CÁLCULOS CORRECTOS», una advertencia de procedencia. Exportar JSON/HTML, recargar el JSON y comprobar SHA; luego cargar `02_total_incorrecto_ES.csv` y ver `TOTAL_LINEA_INCORRECTO`. Por último abrir `09_presupuesto_crew.json` + `10_contrato_sintetico.json` con fecha 2026-12-14. **PASS Windows** solo si todas estas operaciones reales funcionan, el ZIP coincide con `SHA256SUMS.txt` y se conserva el original sin cambios. Si falla cualquiera, **NO vender licencia ni declarar Windows aceptado**.

**Invariantes:** CSV fuente de ejemplos no se altera; SHA original y resultado documentados. Repetir análisis de mismo contenido/mapeo produce JSON determinista y huella idéntica; el historial opcional no duplica la misma huella de informe. Informe sin validación de proveedor no puede presentar certificación de autenticidad.

**Coste adicional de modelos, APIs, infraestructura o CI:** 0 USD para esta implementación y ensayos locales. No hay pruebas de rendimiento con archivos reales mayores de 2 MB o 5.000 líneas.
