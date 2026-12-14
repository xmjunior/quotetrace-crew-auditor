# Mario Belmonte Consulting Group · Verificador local de presupuestos industriales (v1.0)

**Estado:** candidata funcional para demostración. **NO certificada todavía en Microsoft Edge/Windows del cliente.**

Una aplicación pequeña de doble clic, sin APIs, sin servidor y sin suscripción obligatoria. Comprueba coherencia aritmética de CSV exportados de Excel y `quote.json` en el formato documentado de QuoteTrace Crew. Permite comparar un `contract.json` opcional, indicar un SHA-256 recibido de fuente independiente y exportar informe HTML imprimible, CSV, JSON y registro de huellas. Nunca modifica el presupuesto original ni declara que el SHA autentique al proveedor.

## Acceso en Windows

1. Extraer **todo** el ZIP en una carpeta nueva. No abrir directamente dentro del ZIP.
2. Doble clic en `INICIAR_WINDOWS.bat` (o `index.html`, si Windows bloquea el BAT). Se abre el navegador predeterminado, preferentemente Edge.
3. Elegir un presupuesto en `ejemplos/` o un CSV real autorizado, revisar cada columna y el tipo de impuesto, marcar confirmación y pulsar **ANALIZAR PRESUPUESTO**.
4. Descargar HTML, CSV y JSON. Para PDF, abrir HTML o usar el botón de impresión y pulsar Ctrl+P → Guardar como PDF.
5. Para recuperar análisis completo, conservar el JSON exportado y cargarlo en «Recuperación de evidencias». Las últimas 20 huellas pueden permanecer en el navegador local (si permite almacenamiento); también se exporta un historial de solo metadatos.

**Excepción crítica:** números `1.234` o `1,234` se rechazan por ambiguos. Se admiten `1.234,56`, `1 234,56`, `1234,56` y `1234.56` con confirmación de columnas; las tasas CSV deben marcarse expresamente como porcentaje o fracción. Importes monetarios deben tener como máximo dos decimales, sin símbolos de moneda incorporados.

## Archivos

- `index.html`, `src/ui.js`, `src/engine.js`: UI, importación y motor decimal exacto mediante `BigInt`.
- `ejemplos/`: presupuestos sintéticos buenos, incorrectos, incompletos y adversos, más quote/contract JSON compatibles.
- `tests/core.test.cjs`: pruebas de cálculo, impuestos, moneda, duplicados, JSON estricto, seguridad y SHA (solo si se quiere repetir con Node existente; el usuario final NO lo necesita).
- `tests/e2e_browser.py`: test de interfaz Chromium real inyectando el HTML por `set_content`; la red y la navegación a `file://`/`localhost` están bloqueadas por la política del entorno de pruebas. No valida el BAT ni Edge de Windows.
- `evidencias/`: capturas, informe exportado realmente desde navegador, PDF generado por Chromium, comprobantes y hashes.
- `docs/MANUAL_1_PAGINA.md`, `docs/PRUEBAS_Y_VALIDACION.md`, `docs/LIMITACIONES_Y_LICENCIAS.md`, `docs/OFERTA_COMERCIAL.md`.

## Fuentes técnicas y separación de proyectos

- **QuoteTrace Crew Auditor 1.0.2**: [repositorio](https://github.com/xmjunior/quotetrace-crew-auditor), licencia MIT. Se inspeccionaron sus contratos de datos y reglas deterministas `quotetrace_auditor/rules.py`, `auditor.py`, `security.py` y `provenance.py`. Este producto **NO importa el motor Python original en su ejecución del navegador**; es un **adaptador independiente limitado y revalidado** para CSV y `quote.json`. El auditor Python sigue disponible por separado para expedientes completos con manifiesto y ancla de confianza.
- **MEGALAB OMEGA**: se revisaron SQLite/MissionStore, checkpoints, SHA-256 y mecanismos de recuperación. La edición de navegador reutiliza los principios comprobados, **sin copiar directamente código privativo de MEGALAB**, cuya licencia de distribución comercial no se pudo confirmar en el repositorio.
- **QuoteTrace Forge**: únicamente referencia técnica. No se ha alterado su código ni LAB 1.

**No afirmar** que el programa cubre auditoría contractual completa, autenticidad, validación tributaria profesional, OCR, PDFs o Excel XLSX sin conversión previa. En análisis sin ancla externa el resultado es siempre **REVISIÓN HUMANA**, aunque la aritmética sea correcta.

© 2026 Mario Belmonte Consulting Group. Material comercial sujeto a contrato, protección de datos y validación del usuario final.
