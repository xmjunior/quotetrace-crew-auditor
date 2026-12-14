# Servicios de auditoría asistida: reutilización real del motor QuoteTrace Crew Auditor

El **motor original** `quotetrace_auditor/` del repositorio público MIT incluye reglas deterministas más amplias sobre expedientes estructurados: cantidades, precios, contratos, roles de aprobación y procedencia mediante manifiesto + ancla **externa independiente**. El verificador web de este paquete es un adaptador separado, sencillo, sin Python, que no declara sustituir el motor original.

Para un **servicio asistido** de Mario Belmonte Consulting Group, el profesional puede utilizar directamente el motor original (sin exponer su servidor MCP a terceros):

1. Preparar un expediente JSON completo con `quote.json`, `contract.json` y `manifest.json`, además de adjuntos autorizados.
2. Obtener del cliente una **ancla de integridad de confianza independiente** fuera del expediente y, si se requiere cotejar duplicados históricos, un registro externo válido. Un hash calculado únicamente sobre archivos proporcionados por la misma fuente no acredita autenticidad.
3. Desde el repositorio `xmjunior/quotetrace-crew-auditor` con Python 3.11 ya instalado, el profesional puede ejecutar la CLI existente: `python -m quotetrace_auditor.cli ID-EXPEDIENTE --dossiers-root RUTA --trust-store RUTA_ANCLAS --prior-quotes RUTA_HISTORIAL`.
4. Revisar el informe y entregar únicamente conclusiones respaldadas por el expediente y sus fuentes. El motor no realiza envíos, pagos ni modificaciones de presupuestos.

**Este modo no forma parte del lanzador comercial de navegador** y requiere preparación técnica y comprobación de licencia/permiso de datos. La edición local que se distribuye a clientes solo verifica los formatos/controles documentados en `docs/LIMITACIONES_Y_LICENCIAS.md`. Sin fuente independiente no debe indicarse «proveedor auténtico» ni «aprobado».

Motor fuente exacto de referencia: [QuoteTrace Crew Auditor](https://github.com/xmjunior/quotetrace-crew-auditor), licencia MIT. Se mantiene intacto en `main`; nuevos archivos de producto viven únicamente bajo `product/local_quote_verifier/` en una rama aislada.
