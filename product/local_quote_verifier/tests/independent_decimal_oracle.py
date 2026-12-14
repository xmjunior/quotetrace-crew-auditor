"""Independent Python Decimal audit of one browser-produced report.
Never imports or calls the JavaScript product's calculation logic.
"""
from pathlib import Path
from decimal import Decimal, ROUND_HALF_UP
from hashlib import sha256
import csv, json

ROOT=Path(__file__).resolve().parents[1]
src=ROOT/'ejemplos/01_presupuesto_correcto_ES.csv'
out=ROOT/'evidencias/informe_real_correcto.json'

def number(txt):
    return Decimal(txt.strip().replace('.','').replace(',','.'))

def money(v):
    return v.quantize(Decimal('0.01'),rounding=ROUND_HALF_UP)

with src.open(encoding='utf-8',newline='') as f:
    rows=list(csv.DictReader(f,delimiter=';'))
assert len(rows)==2
expected_lines=[]
for x in rows:
    amount=money(number(x['cantidad'])*number(x['precio_unitario'])-number(x['descuento']))
    declared=number(x['total_linea'])
    assert amount==declared
    expected_lines.append(amount)
subtotal=sum(expected_lines)
rate=number(rows[0]['iva'])/Decimal('100')
tax=money(subtotal*rate)
grand=subtotal+tax
report=json.loads(out.read_text(encoding='utf-8'))
assert str(subtotal)==report['metrics']['computedSubtotal']
assert report['metrics']['currency']=='EUR'
assert number(rows[0]['subtotal'])==subtotal
assert number(rows[0]['iva_importe'])==tax
assert number(rows[0]['total_presupuesto'])==grand
assert report['source_sha256']==sha256(src.read_bytes()).hexdigest()
assert report['supplier_authenticity']=='NO_VERIFICADA'
assert report['financial_status']=='CÁLCULOS CORRECTOS'
assert report['issues'][0]['code']=='PROCEDENCIA_NO_VERIFICADA'
print('INDEPENDENT_DECIMAL_ORACLE PASS')
print(f'lines={len(rows)} subtotal={subtotal} tax={tax} grand={grand} currency=EUR')
print(f'original_sha256={report["source_sha256"]}')
