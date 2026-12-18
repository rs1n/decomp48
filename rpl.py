"""rpl.py - RPL object prologues and body decoders (structures per jdsysasm.pdf appendix D)."""

PRO = {
    0x02911: 'DOBINT', 0x02933: 'DOREAL', 0x02955: 'DOEREL', 0x02977: 'DOCMP', 0x0299D: 'DOECMP',
    0x029BF: 'DOCHAR', 0x029E8: 'DOARRY', 0x02A0A: 'DOLNKARRY', 0x02A2C: 'DOCSTR', 0x02A4E: 'DOHSTR',
    0x02A74: 'DOLIST', 0x02A96: 'DORRP', 0x02AB8: 'DOSYMB', 0x02ADA: 'DOEXT', 0x02AFC: 'DOTAG',
    0x02B1E: 'DOGROB', 0x02B40: 'DOLIB', 0x02B62: 'DOBAK', 0x02B88: 'DOEXT0', 0x02BAA: 'DOACPTR',
    0x02BCC: 'DOEXT2', 0x02BEE: 'DOEXT3', 0x02C10: 'DOEXT4', 0x02D9D: 'DOCOL', 0x02DCC: 'DOCODE',
    0x02E48: 'DOIDNT', 0x02E6D: 'DOLAM', 0x02E92: 'DOROMP', 0x0312B: 'SEMI',
    0x619F3: 'NOT?GOTO', 0x619E0: '?GOTO', 0x619CB: 'GOTO'
}

SEMI = 0x0312B
UMEND = 0x10B86
CTRLWORDS = { 'DO', 'LOOP', '+LOOP', 'BEGIN', 'WHILE', 'AGAIN', 'REPEAT', 'UNTIL' }

# goto addresses in Meta Kernel needing fake SEMI
MK_GOTO = { 0xDA2DE, 0xDA44E, 0xDA4D7 }


# composite starters -> (opening text, closing text, closing words that terminate it)
COMPOSITE = {
    'DOCOL': ('::', ';'), 'DOLIST': ('{', '}'), 'DOSYMB': ('SYMBOL', ';'),
    'DOTAG': ('TAG', ';'), 'DOEXT': ('UNIT', 'umEND')
}

# objects whose length field (counting itself) follows the prologue: total = 5 + length
SIZED = {'DOARRY', 'DOLNKARRY', 'DOCSTR', 'DOHSTR', 'DOGROB', 'DOLIB', 'DOBAK', 'DOEXT0', 'DOEXT2',
         'DOEXT3', 'DOEXT4', 'DOCODE'}
FIXED = {'DOBINT': 10, 'DOREAL': 21, 'DOEREL': 26, 'DOCMP': 37, 'DOECMP': 47, 'DOCHAR': 7, 
         'DOACPTR': 15, 'DOROMP': 11, 'GOTO': 10, '?GOTO': 10, 'NOT?GOTO': 10}

def fmt_real(rom, a, ext=False, rpl=True):
    """Decode a real body at a (12 digit mantissa / 3 digit exponent, or extended 15/5)."""
    ed, md = (5, 15) if ext else (3, 12)
    es = '-' if rom.nib(a + ed - 1) >= 5 else ''
    en = rom.vhex(a, ed)
    if int(en, 16) > (0x99999 if ext else 0x999):
        return None
    e = '%d' % ((100000 if ext else 1000) - int(en)) if es != '' else en
    digs = ''.join('%X' % rom.nib(a + ed + i) for i in range(md - 1, -1, -1))
    sign = rom.nib(a + ed + md)
    if any(c not in '0123456789' for c in digs) or sign not in (0, 9):
        return None
    neg = '-' if sign == 9 else ''
    if digs.strip('0') == '':
        return '0'
    frac = digs[1:].rstrip('0')
    s = digs[0] + ('.' + frac if frac else '')
    if e.strip('0') != '':
        s += 'E' + es + e.lstrip('0')
    return neg + s


def fmt_string(chars, quoted=True):
    out = []
    for c in chars:
        o = ord(c)
        if c == '"':
            out.append('\\%02X' % o)
        elif c == '\\':
            out.append('\\%02X' % o)
#        elif c == '\\':
#            out.append('\\\\')
#        elif c == '\n':
#            out.append('\\n')
#        elif c == '\t':
#            out.append('\\t')
#        elif c == '\f':
#            out.append('\\t')
#        elif c == '\r':
#            out.append('\\r')
        elif 32 <= o < 127:
            out.append(c)
        else:
            out.append('\\%02X' % o)
    if quoted:
        return '"' + ''.join(out) + '"'
    else:
        return ''.join(out)


def grob_rows(rom, a, h, w):
    """Return list of pixel strings for a grob body starting at a (row padded to whole bytes)."""
    rown = ((w + 7) // 8) * 2
    rows = []
    for r in range(h):
        px = []
        for i in range(rown):
            v = rom.nib(a + r * rown + i)
            for b in range(4):
                px.append('#' if v >> b & 1 else '.')
        rows.append(''.join(px)[:w])
    return rows


def object_size(rom, a, pname):
    """Total nibble size of an atomic (non-composite) object, or None when unknown."""
    if pname in FIXED:
        return FIXED[pname]
    if pname in SIZED:
        if not rom.ok(a, 10):
            return None
        ln = rom.val(a + 5, 5)
        if ln < 5:
            return None
        return 5 + ln
    if pname in ('DOIDNT', 'DOLAM'):
        return 5 + 2 + 2 * rom.val(a + 5, 2)
    return None
