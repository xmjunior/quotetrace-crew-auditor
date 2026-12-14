# Propuesta comercial orientativa · Mario Belmonte Consulting Group

**Producto:** verificador independiente de presupuestos industriales estructurados, local, sin API ni envío de datos a servicios externos. **Todavía candidata de validación Windows, no una venta confirmada.**

## Posibles compradores

1. Distribuidores industriales que preparan cotizaciones a partir de hojas de cálculo.
2. Compras de fabricantes/pymes que reciben presupuestos de varios proveedores.
3. Servicios de mantenimiento e ingeniería con tarifas/cantidades en CSV.
4. Consultores de compras que desean entregar un informe técnico con discrepancias identificadas.

**Problema vendible:** una sola cantidad, impuesto, referencia o total erróneo puede provocar una aprobación incorrecta o pérdida de tiempo. El producto detecta inconsistencias matemáticas y campos incompletos; no autentica el origen ni estima pérdidas económicas reales.

## Precios propuestos: hipótesis, no tarifas de mercado verificadas

- **Licencia de uso local asistida:** **490 €** de cobro único por equipo / entidad definida contractualmente, incluyendo instalación inicial y explicación. Antes de cobrarla debe pasar aceptación Windows. El código MIT no ofrece exclusividad ni anticopia; vender acompañamiento y configuración, no protección tecnológica inexistente.
- **Servicio de comprobación asistida:** **150 €** por un presupuesto estructurado dentro del alcance, con informe y revisión humana; paquete de 5 expedientes **600 €** cuando sean homogéneos.
- Prueba piloto inicial: un archivo autorizado del cliente y dos modificaciones adversas sintéticas. Cobrar solo con alcance acordado y presupuesto aceptado; no afirmar que existen compradores ni ingresos.

**Sin pasarela, suscripción, hosting ni DRM**. Coste operacional externo nuevo del software: cero en la versión de navegador; horas humanas y soporte sí tienen coste, pendiente de medir.

## Guion de demostración reproducible

1. Abrir `INICIAR_WINDOWS.bat`, cargar `ejemplos/01_presupuesto_correcto_ES.csv`. Confirmar columna/impuesto `porcentaje`; analizar: **aritmética correcta**, procedencia no verificada.
2. Cargar `02_total_incorrecto_ES.csv`: cambia solo el importe de una línea. Mostrar **TOTAL_LINEA_INCORRECTO** y el esperado vs declarado.
3. Cargar `03_duplicado_moneda_ES.csv`: mostrar duplicación de referencia y monedas mezcladas.
4. Cargar `04_ambiguo_BR.csv`: bloquear cantidad `1.234` ambigua; no asumir que son 1.234 unidades.
5. Cargar `09_presupuesto_crew.json` junto con `10_contrato_sintetico.json`, elegir fecha, analizar y demostrar el contraste del catálogo contractual.
6. Descargar informe HTML y JSON; abrir HTML e imprimir a PDF. Recuperar el JSON exportado, verificar la huella e identificar origen/resultado. **Todo con ejemplos sintéticos**.

**Indicadores de negocio:** nº de archivos revisados, discrepancias reales confirmadas por cliente, tiempo manual antes/después, propuestas comerciales, contratos firmados y cobros reales. No equiparar pruebas o mensajes comerciales a ventas.
