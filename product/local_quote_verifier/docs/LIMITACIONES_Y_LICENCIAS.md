# Alcance, condiciones de licencia y riesgos comerciales

## Qué verifica esta versión

- CSV UTF-8 de coma, punto y coma y tabulador con asignación explícita de columnas y filas acotadas; JSON del tipo `quote.json` de QuoteTrace Crew, con `contract.json` opcional.
- Números exactos mediante enteros de seis decimales (`BigInt`), redondeo al céntimo HALF_UP, límites de precisión; importes de línea, subtotal, IVA y total con tasa explícita; monedas ISO sin conversiones; referencias duplicadas; cantidad >0; anomalías de encabezados, estructura y números ambiguos.
- Con `contract.json` se comparan ID de contrato/proveedor cuando están presentes, moneda, tipo de impuesto, tope de presupuesto, precios máximos, cantidades mínimas/máximas/enteros, forma de pago, Incoterm, algunos roles de aprobación y vigencia declarada.
- SHA-256 del archivo analizado, del contrato y del informe exportado. Un SHA esperado externo opcional permite detectar diferencias; sin ancla de confianza independiente no puede acreditar autenticidad.

## Qué NO verifica y no se puede anunciar

- Autenticidad de identidad del proveedor, firma digital, entrega real, titularidad del documento, veracidad de precios de catálogo o cantidades solicitadas, validez jurídica de cláusulas, conformidad fiscal, cálculo de múltiples jurisdicciones/retenciones, descuentos condicionados, IVA por línea o monedas convertidas.
- No detecta precios comercialmente excesivos sin fuentes independientes. `contract.json` aportado por el propio usuario es **dato no confiable**, nunca una ancla de integridad acreditada.
- No procesa PDF, imágenes, escaneos, OCR, XLSX arbitrarios, documentos Word, bases de datos remotas, cuentas de correo ni mensajes de LinkedIn.
- No automatiza aprobación, envío, corrección, ejecución de contratos ni pagos. No es un SaaS ni posee sistema de licencias/DRM o servidor.
- No soporta decimales monetarios con más de dos cifras, saldos negativos, notas de abono, tasas compuestas, deducciones múltiples, valoraciones de riesgo ni divisas ajenas al conjunto permitido.
- No compara históricos entre archivos salvo que el operador realice la revisión manual. Historial local opcional solo almacena metadatos y no sustituye el JSON de resultado.
- Windows/Edge del titular **todavía no probado** con esta versión. Se han ejecutado las pruebas del motor con Node en Linux y una interacción DOM real en Chromium mediante HTML inyectado, porque la política del sandbox bloquea navegación incluso local. No certificar Windows hasta una aceptación nativa.

## Licencia, titularidad y referencias

- **QuoteTrace Crew Auditor**: repositorio público MIT (licencia original copyright 2026 QuoteTrace Crew Auditor Contributors), motor y esquema consultados en HEAD main `749c094b13b93fb6454256eb9216950bf5f4f19d` al iniciar esta implementación. Sus reglas constituyen **referencia técnica**. El código del producto web es una implementación independiente validada, **no el núcleo Python completo**, ni sustituye su verificación de anclas externas.
- **QuoteTrace Forge**: licencia MIT, referencia técnica **sin modificación** a LAB 1. No se copian modelos o datos privados de Forge.
- **MEGALAB OMEGA**: repositorio privado, no se encontró `LICENSE` en la raíz de `main` examinada; por precaución **no se distribuye ni copia código privado** del proyecto. Se aprovechan patrones de seguimiento con SHA, bloqueo de error y recuperación mediante JSON.
- Archivos originales con licencia MIT deben mantener sus avisos si se redistribuyen, copian o combinan. La presencia de licencia MIT no demuestra por sí sola titularidad completa de todos los recursos terceros; confirmar derechos de la empresa antes de una licencia exclusiva.
- El código nuevo de esta edición se publica bajo MIT para permitir su venta en servicios o integración; **esto no confiere exclusividad comercial** del código, y el uso de marca Mario Belmonte Consulting Group depende de su titular.

**Ventas solo tras aceptación**: la licencia del paquete puede comercializarse por su instalación y soporte, y la consultoría puede vender revisiones asistidas. No prometer certificación, protección anticopia ni responsabilidad garantizada por las cifras.
