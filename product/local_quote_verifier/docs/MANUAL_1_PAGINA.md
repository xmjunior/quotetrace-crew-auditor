# MANUAL DE UNA PÁGINA · Verificador de presupuestos
**Mario Belmonte Consulting Group | Windows | versión 1.0**

**Antes de empezar:** utilice solo presupuestos cuya revisión esté autorizada. Esta herramienta no certifica al proveedor ni sustituye una aprobación.

1. **Abra:** descomprima todo el archivo ZIP y haga doble clic en `INICIAR_WINDOWS.bat`. Se abre una página local en el navegador; no necesita Internet, cuenta, API ni conocimientos de programación. Si el BAT está bloqueado, abra `index.html` directamente.
2. **Importe:** en «Archivo de presupuesto», elija un **CSV exportado desde Excel**. Como alternativa, elija `quote.json` con la estructura de QuoteTrace Crew. Puede añadir `contract.json` para comparar reglas contractuales soportadas. No carga PDFs/XLSX directamente.
3. **Confirme:** revise la vista previa y las asignaciones *Referencia, Cantidad, Precio unitario, Total línea, Moneda*; opcionales *Descuento, Subtotal, IVA, Impuesto, Total general*. Para CSV indique expresamente si la tasa está expresada como porcentaje (21) o fracción (0,21). Números como `1.234` se bloquean por ambiguos.
4. **Analice:** marque la casilla de confirmación y pulse **ANALIZAR PRESUPUESTO**. Verá discrepancias por fila, importes esperados/declarados, duplicados, moneda, impuestos y avisos de revisión humana. El archivo original permanece intacto.
5. **Entregue:** pulse **Guardar informe HTML**, **Exportar CSV** o **Exportar JSON**. Abra el HTML y pulse **Ctrl+P → Guardar como PDF**. Guarde el JSON: puede recargarlo después en «Recuperación de evidencias», comprobando su huella SHA-256 interna.

**Estado de resultado:** «CÁLCULOS CORRECTOS» indica solo coherencia de las operaciones verificadas. «DISCREPANCIAS» identifica errores; «NO VERIFICABLE» señala datos insuficientes. **Procedencia y autenticidad: NO VERIFICADAS** salvo comprobación externa independiente que esta versión no realiza.

**Privacidad:** todo ocurre en el navegador local. No envía archivos a servidores. Si el navegador no permite guardar un historial local, exporte los informes JSON.

**Ayuda ante fallo:** use los ejemplos `01_presupuesto_correcto_ES.csv`, `02_total_incorrecto_ES.csv` y `09_presupuesto_crew.json` + `10_contrato_sintetico.json`; compruebe que no falten archivos `src/`. No cambie el original ni fuerce un resultado bloqueado.
