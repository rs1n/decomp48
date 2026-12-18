"""saturn.py - Saturn CPU instruction decoder (opcode map per SASM.DOC)."""

FIELDS = ['P', 'WP', 'XS', 'X', 'S', 'M', 'B', 'W']

ARITH1 = ['A=A+B', 'B=B+C', 'C=C+A', 'D=D+C', 'A=A+A', 'B=B+B', 'C=C+C', 'D=D+D',
          'B=B+A', 'C=C+B', 'A=A+C', 'C=C+D', 'A=A-1', 'B=B-1', 'C=C-1', 'D=D-1']
ARITH2 = ['A=0', 'B=0', 'C=0', 'D=0', 'A=B', 'B=C', 'C=A', 'D=C',
          'B=A', 'C=B', 'A=C', 'C=D', 'ABEX', 'BCEX', 'ACEX', 'CDEX']
ARITH3 = ['A=A-B', 'B=B-C', 'C=C-A', 'D=D-C', 'A=A+1', 'B=B+1', 'C=C+1', 'D=D+1',
          'B=B-A', 'C=C-B', 'A=A-C', 'C=C-D', 'A=B-A', 'B=C-B', 'C=A-C', 'D=C-D']
ARITH4 = ['ASL', 'BSL', 'CSL', 'DSL', 'ASR', 'BSR', 'CSR', 'DSR',
          'A=-A', 'B=-B', 'C=-C', 'D=-D', 'A=-A-1', 'B=-B-1', 'C=-C-1', 'D=-D-1']
LOGIC = ['A=A&B', 'B=B&C', 'C=C&A', 'D=D&C', 'B=B&A', 'C=C&B', 'A=A&C', 'C=C&D',
         'A=A!B', 'B=B!C', 'C=C!A', 'D=D!C', 'B=B!A', 'C=C!B', 'A=A!C', 'C=C!D']
TEST_EQ = ['?A=B', '?B=C', '?A=C', '?C=D', '?A#B', '?B#C', '?A#C', '?C#D',
           '?A=0', '?B=0', '?C=0', '?D=0', '?A#0', '?B#0', '?C#0', '?D#0']
TEST_GT = ['?A>B', '?B>C', '?C>A', '?D>C', '?A<B', '?B<C', '?C<A', '?D<C',
           '?A>=B', '?B>=C', '?C>=A', '?D>=C', '?A<=B', '?B<=C', '?C<=A', '?D<=C']
DAT_OPS = ['DAT0=A', 'DAT1=A', 'A=DAT0', 'A=DAT1', 'DAT0=C', 'DAT1=C', 'C=DAT0', 'C=DAT1']
OPS13 = ['D0=A', 'D1=A', 'AD0EX', 'AD1EX', 'D0=C', 'D1=C', 'CD0EX', 'CD1EX',
         'D0=AS', 'D1=AS', 'AD0XS', 'AD1XS', 'D0=CS', 'D1=CS', 'CD0XS', 'CD1XS']
OPS80 = {0: 'OUT=CS', 1: 'OUT=C', 2: 'A=IN', 3: 'C=IN', 4: 'UNCNFG', 5: 'CONFIG', 6: 'C=ID',
         7: 'SHUTDN', 9: 'C+P+1', 10: 'RESET', 11: 'BUSCC', 14: 'SREQ?'}
HST = {1: 'XM', 2: 'SB', 4: 'SR', 8: 'MP'}


class Ins:
    __slots__ = ('addr', 'n', 'text', 'kind', 'target', 'yes')

    def __init__(self, addr, n, text, kind='seq', target=None, yes=False):
        self.addr, self.n, self.text, self.kind, self.target, self.yes = addr, n, text, kind, target, yes

    # kind: seq | end (no fall-through) | cond | call | bad
    # text may contain {T}, replaced by the caller with the target's symbolic form (see ins_text in engine.py)


def _op(m, f=''):
    return '%-8s%s' % (m, f) if f else m


def decode_goyes(rom, a):
    off = rom.sval(a, 2)
    if off == 0:
        return Ins(a, 2, 'RTNYES', 'cond')
    return Ins(a, 2, 'GOYES   {T}', 'cond', target=a + off)


def decode(rom, a):
    """Decode one instruction at a.  Returns Ins (kind 'bad' if not a valid opcode)."""
    if not rom.ok(a, 3):
        return Ins(a, 1, 'CON(1)  %X' % rom.nib(a), 'bad')
    n0 = rom.nib(a)
    n1 = rom.nib(a + 1) if rom.ok(a, 2) else 0

    def bad():
        return Ins(a, 1, 'CON(1)  %X' % n0, 'bad')

    def test(n, text):
        return Ins(a, n, text, 'seq', yes=True)

    if n0 == 0:
        if n1 <= 0xB:
            names = ['RTNSXM', 'RTN', 'RTNSC', 'RTNCC', 'SETHEX', 'SETDEC', 'RSTK=C', 'C=RSTK',
                     'CLRST', 'C=ST', 'ST=C', 'CSTEX']
            k = 'end' if n1 <= 3 else 'seq'
            return Ins(a, 2, names[n1], k)
        if n1 == 0xC:
            return Ins(a, 2, 'P=P+1')
        if n1 == 0xD:
            return Ins(a, 2, 'P=P-1')
        if n1 == 0xE:
            f = rom.nib(a + 2)
            op = rom.nib(a + 3)
            fs = 'A' if f == 15 else (FIELDS[f] if f < 8 else None)
            if fs is None:
                return bad()
            return Ins(a, 4, _op(LOGIC[op], fs))
        return Ins(a, 2, 'RTI', 'end')
    if n0 == 1:
        x = rom.nib(a + 2)
        if n1 <= 2:
            kinds = ['', 'R', 'AR']
            if x <= 4:
                r = x
                return Ins(a, 3, ['R%d=A' % r, 'A=R%d' % r, 'AR%dEX' % r][n1])
            if 8 <= x <= 12:
                r = x - 8
                return Ins(a, 3, ['R%d=C' % r, 'C=R%d' % r, 'CR%dEX' % r][n1])
            return bad()
        if n1 == 3:
            return Ins(a, 3, OPS13[x])
        if n1 == 4:
            op = DAT_OPS[x & 7]
            return Ins(a, 3, _op(op, 'B' if x >= 8 else 'A'))
        if n1 == 5:
            f = rom.nib(a + 3) if rom.ok(a, 4) else 0
            if x < 8:
                if f > 7:
                    return bad()
                return Ins(a, 4, _op(DAT_OPS[x], FIELDS[f]))
            return Ins(a, 4, _op(DAT_OPS[x - 8], '%d' % (f + 1)))
        if n1 in (6, 7, 8, 0xC):
            r = 'D0' if n1 in (6, 8) else 'D1'
            cnt = x + 1
            op = '+' if n1 in (6, 7) else '-'
            return Ins(a, 3, _op('%s=%s%s' % (r, r, op), '%d' % cnt))
        if n1 in (9, 0xA, 0xB):
            k = {9: 2, 0xA: 4, 0xB: 5}[n1]
            return Ins(a, 2 + k, _op('D0=(%d)' % k, '{T}'), 'seq', target=rom.val(a + 2, k))
#            if k == 5:
#                return Ins(a, 2 + k, _op('D0=(%d)' % k, '{T}'), 'seq', target=rom.val(a + 2, k))
#            else:
#                return Ins(a, 2 + k, _op('D0=(%d)' % k, '#%s' % rom.vhex(a + 2, k)))
        k = {0xD: 2, 0xE: 4, 0xF: 5}[n1]
        return Ins(a, 2 + k, _op('D1=(%d)' % k, '{T}'), 'seq', target=rom.val(a + 2, k))
#        if k == 5:
#            return Ins(a, 2 + k, _op('D1=(%d)' % k, '{T}'), 'seq', target=rom.val(a + 2, k))
#        else:
#            return Ins(a, 2 + k, _op('D1=(%d)' % k, '#%s' % rom.vhex(a + 2, k)))
    if n0 == 2:
        return Ins(a, 2, _op('P=', '%d' % n1))
    if n0 == 3:
        k = n1 + 1
        if not rom.ok(a, 2 + k):
            return bad()
        if k == 4 or k == 5:
            return Ins(a, 2 + k, _op('LC(%d)' % k, '{T}'), 'seq', target=rom.val(a + 2, k))
        else:
            return Ins(a, 2 + k, _op('LC(%d)' % k if k < 9 else 'LCHEX', ('#' if k < 9 else '') + '%s' % rom.vhex(a + 2, k)))
    if n0 in (4, 5):
        off = rom.sval(a + 1, 2)
        if off == 0:
            return Ins(a, 3, 'RTNC' if n0 == 4 else 'RTNNC', 'cond')
        return Ins(a, 3, _op('GOC' if n0 == 4 else 'GONC', '{T}'), 'cond', target=a + 1 + off)
    if n0 == 6:
        off = rom.sval(a + 1, 3)
        return Ins(a, 4, _op('GOTO', '{T}'), 'end', target=a + 1 + off)
    if n0 == 7:
        off = rom.sval(a + 1, 3)
        return Ins(a, 4, _op('GOSUB', '{T}'), 'call', target=a + 4 + off)
    if n0 == 8:
        if n1 == 0:
            x = rom.nib(a + 2)
            if x in OPS80:
                return Ins(a, 3, OPS80[x])
            if x == 8:
                y = rom.nib(a + 3)
                if y == 0:
                    return Ins(a, 4, 'INTON')
                if y == 1:
                    return Ins(a, 5, 'RSI') if rom.nib(a + 4) == 0 else bad()
                if y == 2:
                    k = rom.nib(a + 4) + 1
                    if k == 4 or k == 5:
                         return Ins(a, 5 + k, _op('LA(%d)' % k, '{T}'), 'seq', target=rom.val(a + 5,k))
                    else:
                         return Ins(a, 5 + k, _op('LA(%d)' % k if k < 9 else 'LAHEX', ('#' if k < 9 else '') + '%s' % rom.vhex(a + 5, k)))
                if y == 3:
                    return Ins(a, 4, 'BUSCB')
                if y in (4, 5, 8, 9):
                    nm = {4: 'ABIT=0', 5: 'ABIT=1', 8: 'CBIT=0', 9: 'CBIT=1'}[y]
                    return Ins(a, 5, _op(nm, '%d' % rom.nib(a + 4)))
                if y in (6, 7, 0xA, 0xB):
                    nm = {6: '?ABIT=0', 7: '?ABIT=1', 0xA: '?CBIT=0', 0xB: '?CBIT=1'}[y]
                    return test(5, _op(nm, '%d' % rom.nib(a + 4)))
                if y == 0xC:
                    return Ins(a, 4, 'PC=(A)', 'end')
                if y == 0xD:
                    return Ins(a, 4, 'BUSCD')
                if y == 0xE:
                    return Ins(a, 4, 'PC=(C)', 'end')
                return Ins(a, 4, 'INTOFF')
            if x == 0xC:
                return Ins(a, 4, _op('C=P', '%d' % rom.nib(a + 3)))
            if x == 0xD:
                return Ins(a, 4, _op('P=C', '%d' % rom.nib(a + 3)))
            if x == 0xF:
                return Ins(a, 4, _op('CPEX', '%d' % rom.nib(a + 3)))
            return bad()
        if n1 == 1:
            x = rom.nib(a + 2)
            if x <= 3:
                return Ins(a, 3, 'ABCD'[x] + 'SLC')
            if x <= 7:
                return Ins(a, 3, 'ABCD'[x - 4] + 'SRC')
            if x == 8:
                f = rom.nib(a + 3)
                op = rom.nib(a + 4)
                cnt = rom.nib(a + 5) + 1
                if 8 <= f < 15 or not (op <= 3 or 8 <= op <= 11):
                    return bad()
                reg = 'ABCD'[op & 3]
                return Ins(a, 6, _op('%s=%s%sCON' % (reg, reg, '+' if op < 8 else '-'),
                                     '%s,%d' % ('A' if f == 0xF else FIELDS[f], cnt)))
            if x == 9:
                f = rom.nib(a + 3)
                g = rom.nib(a + 4)
                if 8 <= f < 15 or g > 3:
                    return bad()
                reg = 'ABCD'[g]
                return Ins(a, 5, _op('%sSRB.F' % reg, 'A' if f == 0xF else FIELDS[f]))
            if x == 0xA:
                f = rom.nib(a + 3)
                g = rom.nib(a + 4)
                r = rom.nib(a + 5)
                if 8 <= f < 15 or g > 2:
                    return bad()
                if r <= 4:
                    reg, rn = 'A', r
                elif 8 <= r <= 12:
                    reg, rn = 'C', r - 8
                else:
                    return bad()
                nm = ['R%d=%s.F' % (rn, reg), '%s=R%d.F' % (reg, rn), '%sR%dEX.F' % (reg, rn)][g]
                return Ins(a, 6, _op(nm, 'A' if f == 0xF else FIELDS[f]))
            if x == 0xB:
                y = rom.nib(a + 3)
                names = {2: 'PC=A', 3: 'PC=C', 4: 'A=PC', 5: 'C=PC', 6: 'APCEX', 7: 'CPCEX'}
                if y in names:
                    return Ins(a, 4, names[y], 'end' if y in (2, 3) else 'seq')
                return bad()
            if x >= 0xC:
                return Ins(a, 3, 'ABCD'[x - 0xC] + 'SRB')
            return bad()
        if n1 == 2:
            x = rom.nib(a + 2)
            if x == 0xF:
                return Ins(a, 3, 'CLRHST')
            return Ins(a, 3, _op('HST=0', '%d' % x) if x not in HST else HST_NAME0(x))
        if n1 == 3:
            x = rom.nib(a + 2)
            return test(3, '?%s=0' % HST[x] if x in HST else _op('?HST=0', '%d' % x))
        if n1 == 4:
            return Ins(a, 3, _op('ST=0', '%d' % rom.nib(a + 2)))
        if n1 == 5:
            return Ins(a, 3, _op('ST=1', '%d' % rom.nib(a + 2)))
        if n1 in (6, 7, 8, 9):
            nm = {6: '?ST=0', 7: '?ST=1', 8: '?P#', 9: '?P='}[n1]
            return test(3, _op(nm, '%d' % rom.nib(a + 2)))
        if n1 in (0xA, 0xB):
            t = rom.nib(a + 2)
            return test(3, _op((TEST_EQ if n1 == 0xA else TEST_GT)[t], 'A'))
        if n1 == 0xC:
            return Ins(a, 6, _op('GOLONG', '{T}'), 'end', target=a + 2 + rom.sval(a + 2, 4))
        if n1 == 0xD:
            return Ins(a, 7, _op('GOVLNG', '{T}'), 'end', target=rom.val(a + 2, 5))
        if n1 == 0xE:
            return Ins(a, 6, _op('GOSUBL', '{T}'), 'call', target=a + 6 + rom.sval(a + 2, 4))
        return Ins(a, 7, _op('GOSBVL', '{T}'), 'call', target=rom.val(a + 2, 5))
    if n0 == 9:
        t = rom.nib(a + 2)
        if n1 < 8:
            return test(3, _op(TEST_EQ[t], FIELDS[n1]))
        return test(3, _op(TEST_GT[t], FIELDS[n1 - 8]))
    if n0 in (0xA, 0xB):
        x = rom.nib(a + 2)
        tab = (ARITH1, ARITH2) if n0 == 0xA else (ARITH3, ARITH4)
        if n1 < 8:
            return Ins(a, 3, _op(tab[0][x], FIELDS[n1]))
        return Ins(a, 3, _op(tab[1][x], FIELDS[n1 - 8]))
    tab = {0xC: ARITH1, 0xD: ARITH2, 0xE: ARITH3, 0xF: ARITH4}[n0]
    return Ins(a, 2, _op(tab[n1], 'A'))


def HST_NAME0(x):
    return '%s=0' % HST[x]

def alt_is_c_rstk(rom, a):
    """Checks if GOSUB targets eventually use C=RSTK to embed objects, data, tables, etc.
    in between. Downside: engine uses heuristics to guess what is being embedded and too
    often treats many calls as attempts to embed, which may not be the case."""
    for _ in range(6):
        ins = decode(rom, a)
        if ins.kind == 'bad':
            return False
        elif ins.text == 'C=RSTK':
            return True
        a += ins.n
        if ins.yes:
            a += 2
    return False

def is_c_rstk(rom, a):
    return rom.ok(a, 2) and rom.nib(a) == 0 and rom.nib(a + 1) == 7
