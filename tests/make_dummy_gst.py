"""A dummy month (Oct 2026) with planted mistakes, then checks the tool against the known answers.
Usage, from the repo folder: python tests/make_dummy_gst.py OUTDIR"""
import io, json, random, sys
from datetime import date, timedelta
from pathlib import Path
sys.path.insert(0, '.')
from openpyxl import Workbook
from caoffice.plugins.gst import readers, recon, service

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
R = random.Random(7)
OWN = '27ZZZPD0000D1Z5'
NAMES = ['Dummy Steel', 'Dummy Papers', 'Dummy Electricals', 'Dummy Transport', 'Dummy Chemicals', 'Dummy Plastics',
         'Dummy Hardware', 'Dummy Packaging', 'Dummy Computers', 'Dummy Stationers', 'Dummy Textiles', 'Dummy Foods']
SUP = [(f"{'27' if i % 4 else '24'}ZZZP{chr(65 + i)}{1000 + i}{chr(65 + i)}1Z{i % 10}", n) for i, n in enumerate(NAMES)]
dmy = lambda d, s='-': d.strftime(f'%d{s}%m{s}%Y')

def bill(i, kind='INV'):
    g, n = SUP[i % len(SUP)]
    tx = round(R.uniform(800, 95000), 2); rate = R.choice([5, 18, 18, 18, 40])
    inter = g[:2] != '27'
    half = round(tx * rate / 200, 2)
    num = [f'INV/26-27/{i:04d}', f'GST-{i + 100}', f'{n[6:9].upper()}/{i:03d}'][i % 3] if kind == 'INV' else f'CN/{i:03d}'
    return dict(g=g, n=n, no=num, d=date(2026, 10, 1) + timedelta(days=R.randrange(31)), tx=tx, rate=rate, kind=kind,
                i=round(tx * rate / 100, 2) if inter else 0, c=0 if inter else half, s=0 if inter else half,
                rev='N', itc='Y', out=0)

base = [bill(i) for i in range(150)] + [bill(i, 'CN') for i in range(150, 156)]
portal, books = [dict(b) for b in base], [dict(b) for b in base]
P = {b['no']: b for b in portal}; B = {b['no']: b for b in books}
nos = [b['no'] for b in base]
plan = {}                                                  # portal/books number -> expected list
def expect(no, status): plan[no] = status
gone_b, gone_p = [], []
for k in range(0, 7):   gone_b.append(nos[k]); expect(nos[k], 'only_portal')          # not booked
for k in range(7, 12):  gone_p.append(nos[k]); expect(nos[k], 'only_books')           # supplier has not filed
for k in range(12, 16):                                                              # tax typed wrongly
    b = B[nos[k]]; b['i' if b['i'] else 'c'] += 100; expect(nos[k], 'differs')
for k in (17, 18):                                                                   # IGST booked as CGST+SGST
    b = B[nos[k]]; assert not b['i']; b['i'], b['c'], b['s'] = b['c'] + b['s'], 0, 0; expect(nos[k], 'differs')
for k in (19, 21, 22): B[nos[k]]['no'] = f'typo-{k}'; expect(nos[k], 'probable')       # number typed wrongly
for k in (23, 25): B[nos[k]]['g'] = ''; expect(nos[k], 'probable')                   # GSTIN left blank
for k in (26, 27): B[nos[k]]['no'] = B[nos[k]]['no'].lower().replace('/', '-')       # only written differently: matches
for k in (28, 29): P[nos[k]]['itc'] = 'N'                                            # ITC not available
for k in (30, 31): P[nos[k]]['rev'] = 'Y'                                            # reverse charge
dup = dict(B[nos[32]]); expect(nos[32], 'differs')                                   # booked twice
portal = [b for b in portal if b['no'] not in gone_p]
books = [b for b in books if b['no'] not in gone_b] + [dup]
old = dict(bill(3), no='OLD/77', d=date(2026, 2, 10), out='half'); books.append(old); expect('OLD/77', 'only_books')
for b in base:
    if b['no'] not in plan: expect(b['no'], 'matched')

# ---- GSTR-2B: JSON and the portal-style Excel
def group(kind):
    g = {}
    for b in portal:
        if (b['kind'] == 'CN') == (kind == 'CN'): g.setdefault((b['g'], b['n']), []).append(b)
    res = []
    for (gst, name), rows in g.items():
        docs = [{('ntnum' if kind == 'CN' else 'inum'): b['no'], 'dt': dmy(b['d']), 'typ': 'C' if kind == 'CN' else 'R',
                 'val': round(b['tx'] + b['i'] + b['c'] + b['s'], 2), 'pos': '27', 'rev': b['rev'], 'itcavl': b['itc'],
                 'rsn': 'POS' if b['itc'] == 'N' else '', 'txval': b['tx'], 'igst': b['i'], 'cgst': b['c'],
                 'sgst': b['s'], 'cess': 0} for b in rows]
        res.append({'ctin': gst, 'trdnm': name, 'supfildt': '11-11-2026', 'supprd': '102026', ('nt' if kind == 'CN' else 'inv'): docs})
    return res
raw_json = json.dumps({'chksum': 'DUMMY', 'data': {'gstin': OWN, 'rtnprd': '102026', 'version': '1.0', 'gendt': '14-11-2026',
           'docdata': {'b2b': group('INV'), 'cdnr': group('CN')}}}, indent=1).encode()
(out / 'DUMMY GSTR-2B Oct-2026.json').write_bytes(raw_json)

wb = Workbook(); wb.active.title = 'Read me'; wb.active.append(['DUMMY DATA. Not a real return.'])
T = ['Taxable Value (₹)', 'Tax Amount', None, None, None, 'GSTR-1/IFF/GSTR-5 Period', 'GSTR-1/IFF/GSTR-5 Filing Date', 'ITC Availability', 'Reason']
S = ['Integrated Tax(₹)', 'Central Tax(₹)', 'State/UT Tax(₹)', 'Cess(₹)']
for name, kind in (('B2B', 'INV'), ('B2B-CDNR', 'CN')):
    ws = wb.create_sheet(name)
    for r in (['Goods and Services Tax - GSTR-2B (DUMMY)'], [], ['Taxable inward supplies received from registered persons'], []): ws.append(r)
    head = 'Invoice' if kind == 'INV' else 'Note'
    extra = [None] if kind == 'CN' else []
    ws.append(['GSTIN of supplier', 'Trade/Legal name', head + (' Details' if kind == 'INV' else ' details'), None, None, None] + extra + ['Place of supply', 'Supply Attract Reverse Charge'] + T)
    ws.append([None, None, head + ' number', head + ' type'] + (['Note Supply type'] if kind == 'CN' else []) + [head + ' Date', head + ' Value (₹)', None, None, None] + S)
    for b in portal:
        if (b['kind'] == 'CN') == (kind == 'CN'):
            ws.append([b['g'], b['n'], b['no'], 'Credit Note' if kind == 'CN' else 'Regular'] + (['Regular'] if kind == 'CN' else [])
                      + [dmy(b['d'], '/'), round(b['tx'] + b['i'] + b['c'] + b['s'], 2), 'Maharashtra', 'Yes' if b['rev'] == 'Y' else 'No',
                         b['tx'], b['i'], b['c'], b['s'], 0, "Oct'26", '11/11/2026', 'No' if b['itc'] == 'N' else 'Yes', 'POS' if b['itc'] == 'N' else None])
buf = io.BytesIO(); wb.save(buf); raw_xlsx = buf.getvalue()
(out / 'DUMMY GSTR-2B Oct-2026.xlsx').write_bytes(raw_xlsx)

# ---- purchase register, Tally style: one tax column per rate, some bills split over two rows
wb = Workbook(); ws = wb.active; ws.title = 'Purchase Register'
for r in (['Dummy Traders (DUMMY DATA)'], ['Purchase Register'], ['1-Oct-2026 to 31-Oct-2026'], []): ws.append(r)
rates = [5, 18, 40]
H = ['Date', 'Particulars', 'Voucher Type', 'Voucher No.', 'Supplier Invoice No.', 'Supplier Invoice Date', 'GSTIN/UIN', 'Gross Total', 'Taxable Value'] \
    + [f'Input IGST {r}%' for r in rates] + [f'Input CGST {r / 2:g}%' for r in rates] + [f'Input SGST {r / 2:g}%' for r in rates] + ['Round Off', 'Outstanding']
ws.append(H)
tot = 0
for v, b in enumerate(sorted(books, key=lambda x: x['d']), 1):
    parts = [b]
    if v % 25 == 0 and b['kind'] == 'INV':                 # two-row bill
        a = {k: round(b[k] * .4, 2) for k in 'i c s tx'.split()}
        parts = [{**b, **a}, {**b, **{k: round(b[k] - a[k], 2) for k in a}}]
    for p in parts:
        gross = round(p['tx'] + p['i'] + p['c'] + p['s'], 2); tot += gross
        row = [p['d'], p['n'], 'Debit Note' if p['kind'] == 'CN' else 'Purchase', v, p['no'], p['d'], p['g'], gross, p['tx']]
        for h in 'ics': row += [p[h] if p['rate'] == r and p[h] else None for r in rates]
        ws.append(row + [None, round(gross / 2, 2) if p['out'] == 'half' else 0])
ws.append([None, 'Grand Total'] + [None] * 5 + [round(tot, 2)])
for r in ws.iter_rows(min_row=6):
    for c in (r[0], r[5]): c.number_format = 'DD-MM-YYYY'
buf = io.BytesIO(); wb.save(buf); raw_books = buf.getvalue()
(out / 'DUMMY Purchase Register Oct-2026.xlsx').write_bytes(raw_books)

# ---- check
bk = readers.read_books(raw_books, 'b.xlsx', 'purchase')
print('book warnings:', bk.warnings)
results = []
for name, raw in (('json', raw_json), ('xlsx', raw_xlsx)):
    res = recon.reconcile_2b(readers.read_2b(raw, name), bk, date(2026, 12, 16))
    got = {(r['portal'] or r['books'])['number']: r['status'] for r in res['rows']}
    wrong = {k: (v, got.get(k)) for k, v in plan.items() if got.get(k) != v}
    extra = set(got) - set(plan)
    c = res['compliance']
    print(name, {s: res['summary'][s]['count'] for s in recon.STATUSES}, 'expected', {s: list(plan.values()).count(s) for s in recon.STATUSES})
    print('  wrong:', wrong, 'unexpected:', extra, 'rcm', [x['number'] for x in c['rcm']] == [nos[30], nos[31]] or [x['number'] for x in c['rcm']],
          'itcN', res['itc_not_available'] == sum(readers.paise(P[nos[k]][h]) for k in (28, 29) for h in 'ics'),
          'r37', [(x['number'], x['reverse'], x['tax']) for x in c['rule37']], '16(4)', len(c['deadline']), [x['number'] for x in c['deadline'] if x['state'] == 'expired'])
    results.append(sorted((k, v) for k, v in got.items()))
print('json and excel give the same answer:', results[0] == results[1])
rec = {'kind': '2b', 'period': '2026-10', 'created_by': 'dummy test', 'created_at': '2026-12-16T21:00:00', 'result': res}
(out / 'DUMMY Result.xlsx').write_bytes(service.excel(rec, 'Dummy Traders'))
