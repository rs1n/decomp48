"""engine.py - RPL / Saturn-assembly / data walker.

The engine walks the ROM following the format database (SADHP syntax).  Where no format applies it
infers one when the evidence is unambiguous (and records it), otherwise it asks the UI.  Every
decision is recorded in db.formats, so a later non-interactive run reproduces the same listing."""
import bisect
from hpcore import UNITTAB, romptr_key, parse_data_format, FormatError
from saturn import decode, decode_goyes, is_c_rstk
from rpl import (PRO, SEMI, UMEND, COMPOSITE, SIZED, FIXED, CTRLWORDS, MK_GOTO, fmt_real,
                 fmt_string, grob_rows, object_size)

END = 0x100000

class Quit(Exception):
    pass


class Goto(Exception):
    def __init__(self, addr):
        self.addr = addr


class Item:
    __slots__ = ('addr', 'n', 'text', 'indent', 'kind')

    def __init__(self, addr, n, text, indent, kind):
        self.addr, self.n, self.text, self.indent, self.kind = addr, n, text, indent, kind


class Engine:
    def __init__(self, rom, db, ui=None, echo=None):
        self.rom, self.db, self.ui, self.echo = rom, db, ui, echo
        self.items = {}
        self.pre = {}
        self.xrefs = set()
        self.stack = []        # open composites: (kind, start)
        self.bounds = []       # sized objects being walked: (end, stack depth)
        self.hard = None       # explicit end of a user-typed region (FMT @END)
        self.answered = set()
        self.trace = []
        self.pc = 0
        self.fmt_cache = {}
        self.last_set = []     # undo list of (addr, previous format, previous format was a saved one)
        self.libs = []
        self.link = {}         # link table addr to libid: {link_addr: libid}
        self.linksdone = []
        self.libnames = []     # names from entries file: (romptr, 'name')
        self.xlibs = {}        # xlib cmds to addr: {lib: [cmdaddr0 .. cmdaddrn]}
        self.hash = {}         # hash table addr to libid: {hash_addr: libid}
        self.hashesdone = []
        self.ptrs = set()      # ptrs found without names
        self.targets = set()   # addr was a call/jump/branch target

    # ------------------------------------------------------------------ helpers
    def sym(self, a):
        return self.db.symbols.name(a)

    def emit(self, addr, n, text, indent=0, kind='r'):
        it = Item(addr, n, text, indent, kind)
        self.items[addr] = it
        self.trace.append(it)
        if len(self.trace) > 64:
            del self.trace[:32]
        if self.echo:
            self.echo(self.line(it))
        return it

    def line(self, it, asm=False):
        hx = self.rom.hex(it.addr, min(it.n, 14)) + ('..' if it.n > 14 else '') if it.n else ''
        txt = ' ' * (16 if asm and it.kind != 'r' else it.indent) + it.text
        if asm:
            return '%-42s' % txt
        return '%05X  %-16s %-32s' % (it.addr, hx, txt)

    def setfmt(self, addr, fmt, force=False):
        """force=True is a decision of the user (prompted format): it replaces any format and is saved.
        Otherwise it is an engine guess: only used when nothing is known at addr, and never saved."""
        cur = self.db.formats.get(addr)
        if cur is None or force:
            self.last_set.append((addr, cur, addr in self.db.formats.saved))
            self.db.formats.set(addr, fmt, force)

    def ptr_text(self, w):
        nm = self.sym(w)
        if nm:
            return nm
        self.xrefs.add(w)
        self.ptrs.add(w)
        return 'PTR L_%05X' % w

    def ptr_nm(self, nm='DupAndThen'):
        return self.db.symbols.by_name.get(nm)

    def ptr_ok(self, w, pc):
        if w in PRO or w == pc + 5 or self.sym(w):
            return True
        if w + 5 <= END and self.rom.ok(w, 5):
            t = self.rom.val(w, 5)
            return t in PRO or t == self.ptr_nm() or t == w + 5
        return False

    def limit(self, pc, end):
        L = end
        nf = self.db.formats.next_after(pc)
        if nf is not None and nf < L:
            L = nf
        if self.bounds and self.bounds[-1][0] < L:
            L = self.bounds[-1][0]
        if self.hard is not None and pc < self.hard < L:
            L = self.hard
        return L

    def tail(self, pc, limit, ind=0, kind='d'):
        """Emit nibbles pc..limit as NIBHEX (used when an item would cross a format boundary)."""
        while pc < limit:
            k = min(16, limit - pc)
            self.emit(pc, k, 'NIBHEX  ' + self.rom.hex(pc, k), ind, kind)
            pc += k
        return pc

    # ------------------------------------------------------------------ main loop
    def walk(self, start, end=END, reset=True):
        pc, mode = start, None
        if reset:
            self.stack, self.bounds, self.hard = [], [], None
        tick = -1
        while pc < end:
            self.pc = pc
            if self.ui is not None and (pc >> 12) != tick:
                tick = pc >> 12
                self.ui.tick(self, pc)
            while self.bounds and pc >= self.bounds[-1][0]:
                e, depth = self.bounds.pop()
                if len(self.stack) > depth:
                    self.emit(pc, 0, '* unterminated composite(s) inside sized object', 0, 'w')
                    del self.stack[depth:]
                mode = None
            if self.hard is not None and pc >= self.hard:
                if self.ui is not None:
                    f, self.hard = self.ask(pc, self.limit(pc, end), 'completed user-specified format')
                    self.setfmt(pc, f, force=True)
                else:
                    self.hard = None
                    mode = None
            f = self.db.formats.get(pc)
            if f is not None:
                mode = f
            if mode is None:
                mode = self.decide(pc, self.limit(pc, end))
            L = self.limit(pc, end)
            if mode in 'rLhl':
                if mode == 'L':
                    ind = len(self.stack) * 2
                    pc = self.lib(pc, ind, hdr=False)
                    mode = 'r'
                else:
                    pc = self.rpl_step(pc, L)
                    if pc < 0:      # rpl ended and pc is target of prior asm jump/call
                        pc = -pc
                        mode = 'c'
            elif mode == 'c':
                ind = len(self.stack) * 2
                pc, mode = self.asm_run(pc, L, ind)
            else:
                ind = len(self.stack) * 2
                pc = self.data_run(pc, mode, L, ind)
                mode = None
        self.pc = pc
        return pc

    def next_symbol(self, pc):
        if not hasattr(self, '_symaddrs'):
            self._symaddrs = sorted(a for a in self.db.symbols.by_addr
                                    if 0x1000 <= a < END and self.db.symbols.name(a))
        i = bisect.bisect_right(self._symaddrs, pc)
        return self._symaddrs[i] if i < len(self._symaddrs) else None

    def infer_code_tail(self, pc, limit):
        """Strong evidence of machine code: it decodes cleanly, ends in a terminator and lands exactly
        on the next known entry, while the same nibbles are not a plausible run of RPL words. When no
        (close) next entry exists, it must cleanly decode 8 consecutive opcodes while ensuring the
        opcodes themselves are not comprised of mostly superfluous returns."""
        S = self.next_symbol(pc)
#        if S is None or S - pc > 0x60 or S > limit:
        if S is None or S > limit:
            good, p, ends = 0, pc, 0
            for i in range(8):
                if p > limit:
                    break
                ins = decode(self.rom, p)
                if ins.kind == 'bad':
                    return False
                if ins.kind == 'end':
                    ends += 1
                if ins.text == 'RTNSXM':      # opcode of RTNSXM is '00'; avoid 0's used
                    p += ins.n                # as padding being mistaken as valid asm
                    continue
                good += 1
                p += ins.n
                if ins.yes:
                    if not self.rom.ok(p, 2):
                        break
                    g = decode_goyes(self.rom, p)
                    p += 2
            if good - ends > 2:
                return True
            else:
                return False
        p, last, n = pc, None, 0
        while p < S:
            ins = decode(self.rom, p)
            if ins.kind == 'bad':
                return False
            p += ins.n
            if ins.yes:
                p += 2
                ins = decode_goyes(self.rom, p - 2)
            last, n = ins, n + 1
        if p != S or last is None or last.kind != 'end':
            return False
        if (S - pc) % 5 == 0 and self.preview_rpl(pc, (S - pc) // 5)[1] == (S - pc) // 5:
            return False
        return True

    def decide(self, pc, limit, ctx='unknown', hint=None, force=False, noask=False):
        w = self.rom.val(pc, 5) if self.rom.ok(pc, 5) else None
        if w is not None:
            if w == self.ptr_nm():
                self.setfmt(pc, 'r', force)
                self.setfmt(pc + 5, 'r', force)
                return 'r'
            elif w == pc + 5 or w in PRO:
                self.setfmt(pc, 'r', force)
                return 'r'
        if pc in self.targets:
            return 'c'
        if self.infer_code_tail(pc, limit):
            self.setfmt(pc, 'c', force)
            return 'c'
        if noask:
            return None
        fmt, until = self.ask(pc, limit, ctx)
        self.setfmt(pc, fmt, force=True)
        if until is not None:
            self.hard = until
        return fmt

    def ask(self, pc, limit, ctx, hint=None):
        """Ask the UI (or fall back to hex data when running non-interactively)."""
        if self.ui is None or pc in self.answered:
            return 'x5', None
        self.answered.add(pc)
        return self.ui.ask(self, pc, limit, ctx, hint)

    # ------------------------------------------------------------------ RPL
    def rpl_step(self, pc, limit):
        rom = self.rom
        ind = len(self.stack) * 2
        if pc + 5 > limit or not rom.ok(pc, 5):
            return self.tail(pc, min(limit, END), ind, 'd') if pc < limit else pc
        w = rom.val(pc, 5)
        if w == pc + 5:
            self.emit(pc, 5, 'CON(5)  (*)+5', ind, 'c')
            self.setfmt(pc, 'r')
            self.setfmt(pc + 5, 'c')
            return pc + 5
        if w == self.ptr_nm():
            self.emit(pc, 5, 'CON(5) =DupAndThen', ind, 'c')
            self.setfmt(pc, 'r')
            self.setfmt(pc + 5, 'r')
            return pc + 5
#         # units actually end with both umEND as well as SEMI so handle via SEMI
#         if w == UMEND and self.stack and self.stack[-1][0] == 'DOEXT':
#             self.stack.pop()
#             self.emit(pc, 5, self.sym(w) or 'umEND', len(self.stack) * 2)
#             return pc + 5
        pname = PRO.get(w)
        if pname:
            return self.rpl_object(pc, pname, limit, ind)
        if self.ptr_ok(w, pc) or pc in self.answered:
            n = self.sym(w)
            if n in CTRLWORDS:
                self.emit(pc, 5, '[' + n + ']', ind)
            else:
                self.emit(pc, 5, self.ptr_text(w), ind)
            return pc + 5
        return self.unknown_rpl(pc, limit)

    def unknown_rpl(self, pc, limit, why='word is not an object prologue or a recognisable pointer'):
        if pc in self.targets:      # pc was a jump/call target so use -pc to notify main loop
            return -pc
        fmt, until = self.ask(pc, limit, why)
        self.setfmt(pc, fmt, force=True)
        if until is not None:
            self.hard = until
        if fmt == 'r':      # user forces RPL: take the word as a bare pointer
            self.emit(pc, 5, self.ptr_text(self.rom.val(pc, 5)), len(self.stack) * 2)
            return pc + 5
        return pc

    def rpl_object(self, pc, pname, limit, ind):
        rom = self.rom
        if pname == 'SEMI':
            if self.stack:
                kind, start = self.stack.pop()
                close = COMPOSITE[kind][1]
                note = '' if kind in ('DOCOL', 'DOLIST') else '   ( end of %s)' % kind[2:]
                if close == 'umEND':
                    close, note = ';', '   ( end of UNIT )'
                self.emit(pc, 5, close + note, len(self.stack) * 2)
            else:
#                self.emit(pc, 5, '(;)   ( unmatched SEMI )', 0, 'w')
                 self.emit(pc, 5, '%-32s' % 'CON(5)  =SEMI' + ' * unmatched SEMI', 0, 'w')
            return pc + 5
        if pname in COMPOSITE:
            hdr, text = 5, COMPOSITE[pname][0]
            if pname == 'DOTAG':
                if not rom.ok(pc, 7):
                    return self.tail(pc, limit, ind)
                hdr = 7 + 2 * rom.val(pc + 5, 2)
                text = 'TAG ' + self.name_text(pc + 7, rom.val(pc + 5, 2))
            elif pname == 'DOEXT':
                t = rom.val(pc + 5, 5)
                if t == 0x02933:
                    hdr = 21
                    r = fmt_real(rom, pc + 10, False) if rom.ok(pc, hdr) else None
                    text = 'UNIT %% %s' % (r if r is not None else '?')
                    hdr += 5
                elif t == 0x02955:
                    hdr = 26
                    r = fmt_real(rom, pc + 10, True) if rom.ok(pc, hdr) else None
                    text = 'UNIT %%%% %s' % (r if r is not None else '?')
                    hdr += 5
                else:
                    hdr = 10
                    s = self.sym(t)
                    text = 'UNIT %s' % (s if s else '?')
            if pc + hdr > limit:
                return self.tail(pc, limit, ind)
            self.stack.append((pname, pc))
            self.emit(pc, hdr, text, ind)
            return pc + hdr
        size = object_size(rom, pc, pname)
        if size is None or pc + size > END:
            return self.unknown_rpl(pc, limit, 'cannot size %s' % pname)
        # ideally the check below would be unnecessary for a complete disassembler
        if (pc + size > limit) and pname not in ('DOLIB', 'DOCODE'):
            return self.tail(pc, limit, ind)
        e = pc + size
        if pname in ('GOTO', '?GOTO', 'NOT?GOTO'):
            w = rom.val(pc + 5, 5)
            self.xrefs.add(w)
            nm = self.sym(w)
            if nm:
                self.emit(pc, size, pname + ' ' + nm + ' ( GOTO )', ind)
            else:
                self.emit(pc, size, pname + ' L_' + rom.vhex(pc + 5, 5) + ' ( GOTO )', ind)
            if 0x50B in self.libs and self.stack and w in MK_GOTO and pc != 0xDA4B9:
                self.stack.pop()
                self.pre.setdefault(e, [])
                if '(;)' not in self.pre[e]:
                    self.pre[e].append('(;)')
        elif pname == 'DOBINT':
            self.emit(pc, size, '# ' + rom.vhex(pc + 5, 5), ind)
        elif pname in ('DOREAL', 'DOEREL'):
            r = fmt_real(rom, pc + 5, pname == 'DOEREL')
            if r is None:
                lim = 16 if pname == 'DOREAL' else 21
                self.emit(pc, 5, 'CON(5)  =%s    * invalid body' % pname, ind, 'c')
                self.emit(pc + 5, lim, 'NIBHEX %s' % rom.hex(pc + 5, lim), ind, 'c')
                return e
            self.emit(pc, size, ('% ' if pname == 'DOREAL' else '%% ') + r, ind)
        elif pname in ('DOCMP', 'DOECMP'):
            ext = pname == 'DOECMP'
            k = 21 if ext else 16
            a, b = fmt_real(rom, pc + 5, ext), fmt_real(rom, pc + 5 + k, ext)
            if a is None or b is None:
                self.emit(pc, 5, '%-32s' % ('CON(5)  =%s' % pname) + ' * invalid body', ind, 'c')
                self.emit(pc + 5, k, 'NIBHEX %s' % rom.hex(pc + 5, k), ind, 'c')
                self.emit(pc + 5 + k, k, 'NIBHEX %s' % rom.hex(pc + 5 + k, k), ind, 'c')
                return e
            self.emit(pc, size, '%s %s %s' % ('C%% ' if ext else 'C% ', a, b), ind)
        elif pname == 'DOCHAR':
            c = rom.val(pc + 5, 2)
            self.emit(pc, size, 'CHR ' + (chr(c) if 32 < c < 127 else '\\%02X' % c), ind)
        elif pname == 'DOCSTR':
            ln = rom.val(pc + 5, 5)
            if ln < 5 or (ln - 5) % 2:
                self.emit(pc, 5, '%-32s' % ('CON(5)  =DOCSTR') + ' * odd str len', ind, 'c')
                self.emit(pc + 5, 5, 'CON(5)  #%05X' % rom.val(pc + 5, 5), ind, 'c')
                self.emit_nibhex(pc + 10, ln - 5, ind)
                return e
            tt = fmt_string(rom.ascii(pc + 10, (ln - 5) // 2, ord=True))
            self.emit(pc, size, '$ ' + fmt_string(rom.ascii(pc + 10, (ln - 5) // 2, ord=True)), ind)
        elif pname == 'DOHSTR':
            if pc == UNITTAB:
                self.unittab(pc, ind)
                return e
            cnt = rom.val(pc + 5, 5) - 5
            fmt = self.db.formats.get(pc)
            if fmt == 'l':
                if pc in self.linksdone:
                    return e
                self.emit(pc, 5, '%-32s' % 'CON(5)  =DOHSTR' + ' * %d' % (cnt // 5), ind, 'c')
                a = pc
                lib = self.link.get(a, None)
                xl = []
                for i in range((cnt // 5) + 1):
                    a += 5
                    if i > 0:
                        self.emit_rel(a, ind, True, i - 1, lib)
                        xl.append(a + rom.sval(a, 5))
                        self.setfmt(a + rom.sval(a, 5), 'r', force=(self.ui is not None))
                    else:
                        self.emit_rel(a, ind)
                if lib is not None:
                    self.xlibs[lib] = xl
                self.linksdone.append(pc)
            elif fmt == 'h':
                if pc in self.hashesdone:
                    return e
                self.hashtable(pc, e, ind)
            else:
                if cnt == 0:
                    self.emit(pc, 5, 'CON(5)  =DOHSTR', ind, 'c')
                    self.emit_rel(pc + 5, ind)
                else:
                    self.emit(pc, size, 'HXS %X %s' % (cnt, rom.hex(pc + 10, cnt) if cnt else ''), ind)
        elif pname in ('DOIDNT', 'DOLAM'):
            n = rom.val(pc + 5, 2)
            if n == 0:
                self.emit(pc, 5, 'CON(5)  =%s' % pname, ind, 'c')
                self.emit(pc + 5, 2, 'CON(2)  #%02X' % n, ind, 'c')
            else:
                nm = self.name_text(pc + 7, n)
                self.emit(pc, size, ('ID ' if pname == 'DOIDNT' else 'LAM ') + nm, ind)
        elif pname == 'DOROMP':
            rid, cmd = rom.val(pc + 5, 3), rom.val(pc + 8, 3)
            nm = self.sym(romptr_key(rid, cmd))
            self.emit(pc, size, 'ROMPTR %03X %03X' % (rid, cmd) + (' ( ' + nm + ' )' if nm else ''), ind)
        elif pname == 'DOGROB':
            self.grob(pc, size, ind)
        elif pname == 'DOCODE':
            if pc + size > limit:
                self.emit(pc, 5, 'CON(5)  =DOCODE', ind, 'c')
                self.emit_rel(pc + 5, ind)
            else:
                self.emit(pc, 10, 'CODE', ind)
                self.pre.setdefault(e, [])
                if 'ENDCODE' not in self.pre[e]:
                    self.pre[e].append('ENDCODE')
            self.bounds.append((e, len(self.stack)))
            self.setfmt(e, 'r')
            self.setfmt(pc + 10, 'c')
            return pc + 10
        elif pname == 'DOARRY':
            self.array(pc, size, ind)
        elif pname == 'DOLIB':
            return self.lib(pc, ind)
        elif pname == 'DOLNKARRY':
            self.lnkarray(pc, size, ind)
        elif pname == 'DOACPTR':
            self.emit(pc, 5, 'CON(5)  =DOACPTR', ind, 'c')
            self.emit(pc + 5, 5, 'CON(5)  ' + self.name_hex(rom.val(pc + 5, 5)), ind, 'c')
            self.emit(pc + 10, 5, 'CON(5)  ' + self.name_hex(rom.val(pc + 10, 5)), ind, 'c')
        else:      # DOBAK, DOEXT0..4 : header then free-form body (user formats it)
            self.emit(pc, 10, '%-8s * length field %05X, body formats are user defined' % (pname[2:], rom.val(pc + 5, 5)), ind)
            self.bounds.append((e, len(self.stack)))
            return pc + 10
        return e

    def name_hex(self, a, pre='='):
        nm = self.sym(a)
        return pre + nm if nm else '#%05X' % a

    def name_lbl(self, a, pre='='):
        nm = self.sym(a)
        return pre + nm if nm else 'L_%05X' % a

    def emit_nibhex(self, pc, n, ind, txt=None):
        rom = self.rom
        E = lambda a, l, tt : self.emit(a, l, tt, ind, 'c')
        t = min(n, 16)
        E(pc, t, '%-32s' % ('NIBHEX  ' + rom.hex(pc, t)) + ('' if txt == None else ' * %s' % txt ))
        if n <= 16:
            return
        while n > 16:
            pc += t
            n -= 16
            t = min(n, 16)
            E(pc, t, 'NIBHEX  ' + self.rom.hex(pc, t))

    def emit_rel(self, a, ind, signed=True, libnum=None, lib=None):
        rom = self.rom
        if signed:
            n = rom.sval(a, 5)
            r = a + n
        else:
            n = rom.val(a, 5)
            r = a - n
        self.xrefs.add(r)
        if signed:
            tt = 'REL(5)  ' + self.name_lbl(r)
            tt = '%-32s' % tt + ' * %05X' % n
            if libnum is not None:
                tt += ' (#%03X)' % libnum
                if lib is not None:
                    self.libnames.append(( romptr_key(lib, libnum), self.name_lbl(r) ))
        else:
            tt = 'CON(5)  (*)-(%s)' % self.name_lbl(r)
            tt = '%-32s' % tt + ' * %05X' % n
        self.emit(a, 5, tt, ind, 'c')

    def name_text(self, a, n):    # essentially the same as fmt_string(); merge later? 
        chars = []
        for i in range(n):
            c = self.rom.val(a + 2 * i, 2)
            chars.append(chr(c) if (32 <= c < 127 and c not in (34, 92)) else '\\%02X' % c)
        return ''.join(chars)

    def grob(self, pc, size, ind):
        E = lambda a, n, txt: self.emit(a, n, txt, ind, 'c')
        rom = self.rom
        h, w = rom.val(pc + 10, 5), rom.val(pc + 15, 5)
        rown = ((w + 7) // 8) * 2
        if h * rown != size - 20 or h > 4096:
            E(pc, 20, 'GROB    %X %X   * %d rows x %d pixels' % (h, w, h, w))
            self.tail(pc + 20, pc + size, ind)
            return
        t = pc + 5 + rom.val(pc + 5, 5)
        nm = self.sym(t)
        if not nm:
            self.xrefs.add(t)
        E(pc, 5, 'CON(5)  =DOGROB')
        self.emit_rel(pc + 5, ind)
        E(pc + 10, 5, 'CON(5)  %d' % h)
        E(pc + 15, 5, 'CON(5)  %d' % w)
        a = pc + 20
        rows = grob_rows(rom, a, h, w)
        for r in range(h):
            E(a + r * rown, rown, '%-32s' % ('NIBHEX  %s' % rom.hex(a + r * rown, rown)) + ' * ' + rows[r])

    def hashtable(self, pc, e, ind):
        E = lambda a, n, txt: self.emit(a, n, txt, ind, 'c')
        rom = self.rom
        lib = self.hash.get(pc, None)
        E(pc, 5, 'CON(5)  =DOHSTR')
        a = pc + 5
        self.emit_rel(a, ind)
        a += 5
        for i in range(16):
            r = rom.val(a, 5)
            if r == 0:
                E(a, 5, 'CON(5)  #00000')
            else:
                self.emit_rel(a, ind)
            a += 5
        self.emit_rel(a, ind)
        eon = a + rom.val(a, 5)
        a += 5
        while a < eon:
            t = rom.val(a, 2)
            E(a, 2, 'CON(2)  #%02X' % t)
            tt = rom.ascii(a + 2, t)
            tt2 = fmt_string(rom.ascii(a + 2, t, ord=True), quoted=False)
            if all(32 <= ord(c) < 127 and c != '\\' for c in tt):
                E(a + 2, 2 * t, 'NIBASC  \\%s\\' % tt)
            else:
                E(a + 2, 2 * t, '%-32s' % ('NIBHEX  ' + rom.hex(a + 2, 2 * t)) + ' * "%s"' % tt)
            a += 2 + 2 * t
            t = rom.val(a, 3)
            E(a, 3, '%-32s' % ('CON(3)  #%03X' % t) + ' * %d' % t)
            if lib is not None:
                xl = self.xlibs.get(lib, [])
                if self.db.symbols.by_addr.get(romptr_key(lib, t), None) == None:
                    self.db.symbols.add(romptr_key(lib, t), '~x' + tt2, ',', mark=True)
                if self.db.symbols.by_addr.get(xl[t], None) == None:
                    self.db.symbols.add(xl[t], 'x' + tt2, ',', mark=True)
#                self.setfmt(xl[t] - 6, '2x3')
            a += 3
        while a < e:
            r = rom.val(a, 5)
            if r != 0:
                self.xrefs.add(a - r)
                self.emit_rel(a, ind, signed=False)
            else:
                E(a, 5, 'CON(5)  #00000')
            a += 5
        self.hashesdone.append(pc)

    def lib(self, pc, ind, hdr=True):
        E = lambda a, n, txt: self.emit(a, n, txt, ind, 'c')
        a, rom, hsh, lnk, k = pc, self.rom, 0, 0, ['hash', 'msg', 'link', 'cfg']
        if hdr:
            E(a, 5, 'CON(5)  =DOLIB')
            a += 5
        el = a + rom.val(a, 5)
        self.emit_rel(a, ind)
        a += 5
        n = rom.val(a, 2)
        E(a, 2, '%-32s' % ('CON(2)  #%02X' % n) + ' * title length: %d' % n)
        a += 2
        if n > 0:
            nm = rom.ascii(a, n)
            if nm:
                if all(32 <= ord(c) < 127 and c != '\\' for c in nm):
                    E(a, 2 * n, 'NIBASC  \\%s\\' % nm)
                else:
                    E(a, 2 * n, 'NIBHEX  ' + rom.hex(a, 2 * n) + (' * "%s"' % nm))
            a += 2 * n
            E(a, 2, '%-32s' % ('CON(2)  #%02X' % rom.val(a, 2)))
            a += 2
        libid = rom.val(a, 3)
        self.libs.append(libid)
        E(a, 3, '%-32s' % ('CON(3)  #%03X' % libid))
        a += 3
        for i in range(4):
            t = rom.sval(a + 5 * i, 5)
            if t == 0:
                E(a + 5 * i, 5, '%-32s' % 'CON(5)  #00000'  + ' * no %s' % k[i])
            else:
                n = a + t + 5 * i
                E(a + 5 * i, 5, '%-32s' % ('REL(5)  %s' % self.name_lbl(n)) + ' * ' + k[i])
                self.xrefs.add(n)
                self.setfmt(n, 'hrlr'[i])
                if i == 0:
                    hsh = n
                    self.hash[n] = libid
                if i == 2:
                    lnk = n
                    self.link[n] = libid
        a += 20
        if hdr:
            self.setfmt(el - 4, 'x4')
        if a not in self.db.formats.keys:
            self.setfmt(a, 'r')
        if el not in self.db.formats.keys:
            self.setfmt(el, 'r')
        if lnk != 0 and self.sym(rom.val(lnk, 5)) == 'DOHSTR':
            n = self.rpl_object(lnk, 'DOHSTR', lnk + 5 + rom.val(lnk, 5), ind)
        if hsh != 0 and self.sym(rom.val(hsh, 5)) == 'DOHSTR':
            n = self.rpl_object(hsh, 'DOHSTR', hsh + 5 + rom.val(hsh, 5), ind)
        return a

    def lnkarray(self, pc, size, ind):
        E = lambda a, n, txt: self.emit(a, n, txt, ind, 'c')
        a, end, rom = pc + 5, pc + size, self.rom
        E(pc, 5, 'CON(5)  =DOLNKARRY')
        self.emit_rel(a, ind)
        a += 5
        if end - a < 10:
            self.tail(a, end, ind)
            return
        tp = rom.val(a, 5)
        nd = rom.val(a + 5, 5)
        nm = self.sym(tp)
        if nm:
            E(a, 5, '%-32s' % ('CON(5)  =' + nm) + ' * element type')
        else:
            E(a, 5, '%-32s' % ('CON(5)  #%05X' % tp) + ' * element type')
        E(a + 5, 5, '%-32s' % ('CON(5)  %d' % nd) + ' * dimensions')
        a += 10
        if nd not in (1, 2) or a + 5 * nd > end:
            self.tail(a, end, ind)
            return
        dims = []
        for i in range(nd):
            dims.append(rom.val(a, 5))
            E(a, 5, '%-32s' % ('CON(5)  %d' % dims[-1]) + ' * dimension %d' % (i + 1))
            a += 5
        prlg = PRO.get(tp)
        if not prlg:
            self.tail(a, end, ind)
            return
        elif prlg == 'DOCSTR':
            k = dims[-1]  # assume only 1 dimensional
            s = a
            for i in range(k):
                self.emit_rel(a, ind)
                a += 5
            for i in range(k):
                n = rom.val(a, 5)
                if (n - 5) % 2 == 1:
                    self.tail(a, end, ind)
                    return
                E(a, 5, '%-32s' % ('CON(5)  %d' % n) + ' * len = %d' % ((n - 5) // 2))
                txt = rom.ascii(a + 5, (n - 5) // 2)
                if all(32 <= ord(c) < 127 and c != '\\' for c in txt):
                    E(a + 5, n - 5, '%-32s' % ('NIBASC  \\%s\\' % txt))
                else:
                    E(a + 5, n - 5, '%-32s' % ('NIBHEX  ' + rom.hex(a + 5, n - 5)) + ' * "%s"' % txt)
                a += n
        self.tail(a, end, ind)

    def array(self, pc, size, ind):
        E = lambda a, n, txt: self.emit(a, n, txt, ind, 'c')
        a, end, rom = pc + 5, pc + size, self.rom
        E(pc, 5, 'CON(5)  =DOARRY')
        self.emit_rel(a, ind)
        a += 5
        if end - a < 10:
            self.tail(a, end, ind)
            return
        tp = rom.val(a, 5)
        nd = rom.val(a + 5, 5)
        prlg = PRO.get(tp)
        if prlg:
            E(a, 5, '%-32s' % ('CON(5)  =' + prlg) + ' * element type')
        else:
            E(a, 5, '%-32s' % ('CON(5)  #%05X)' % tp) + ' * element type')
        E(a + 5, 5, '%-32s' % ('CON(5)  %d' % nd) + ' * dimensions')
        a += 10
        if nd not in (1, 2) or a + 5 * nd > end:
            self.tail(a, end, ind)
            return
        dims = []
        for i in range(nd):
            dims.append(rom.val(a, 5))
            E(a, 5, '%-32s' % ('CON(5)  %d' % dims[-1])  + ' * dimension %d' % (i + 1))
            a += 5
        if not prlg:
            self.tail(a, end, ind)
            return
        elif prlg == 'DOBINT':
            while a < end:
                E(a, 5, '%-32s' % ('CON(5)  #%05X' % rom.val(a, 5)) + ' * %d' % rom.val(a, 5))
                a += 5
        elif prlg == 'DOIDNT':
            while a < end:
                n = rom.val(a, 2)
                E(a, 2, 'CON(2)  %d' % n)
                a += 2
                nm = rom.ascii(a , n)
                if all(32 <= ord(c) < 127 and c != '\\' for c in nm):
                    E(a, 2 * n, '%-32s' % ('NIBASC  \\%s\\' % nm))
                else:
                    E(a, 2 * n, '%-32s' % ('NIBHEX  ' + rom.hex(a, 2 * n)) + ' * "%s"' % nm)
                a += 2 * n
        elif prlg == 'DOCSTR':
            while a < end:
                n = rom.val(a, 5)
                if (n - 5) % 2 == 1:
                    self.tail(a, end, ind)
                    return
                E(a, 5, '%-32s' % ('CON(5)  %d' % n) + ' * len = %d' % ((n - 5) // 2))
                txt = rom.ascii(a + 5, (n - 5) // 2)
                t = min(n - 5, 16)
                E(a + 5, t, '%-32s' % ('NIBHEX  ' + rom.hex(a + 5, t)) + ' * ' + txt)
                if n > 21:
                    t = (n - 5) // 16
                    for i in range(1, t):
                        E(a + 5 + 16 * i, 16, 'NIBHEX  ' + rom.hex(a + 5 + 16 * i, 16))
                    i = 16 * t
                    E(a + 5 + i, n - 5 - i, 'NIBHEX  ' + rom.hex(a + 5 + i, n - 5 - i))
                a += n
        elif prlg == 'DOROMP':
            while a < end:
                id = rom.val(a, 3)
                ln = rom.val(a + 3, 3)
                nm = self.sym(romptr_key(id, ln))
                tt = '%-32s' % ('NIBHEX  ' + rom.hex(a, 6))
                E(a, 6, tt + ' * %03X %03X / %03d %s' % (id, ln, ln, nm if nm else ''))
#                E(a, 3, 'CON(3)  #%03X    * %d' % (rom.val(a, 3), rom.val(a, 3)))
#                E(a + 3, 3, 'CON(3)  #%03X    * %d' % (rom.val(a + 3, 3), rom.val(a + 3, 3)))
                a += 6
        elif prlg in ('DOREAL', 'DOEREL', 'DOCMP', 'DOECMP'):
            esz = {'DOREAL': 16, 'DOCMP': 32, 'DOEREL': 21, 'DOECMP': 42}.get(prlg)
            while a + esz <= end:
                isext = prlg in ('DOEREL', 'DOECMP')
                if prlg in ('DOREAL', 'DOCMP'):
                    r = fmt_real(rom, a, isext)
                    txt = ('% ' if not isext else '%% ') + (r or '?')
                else:
                    k = esz // 2
                    txt = '%s %s %s' % ('C%%' if isext else 'C%', fmt_real(rom, a, isext), fmt_real(rom, a + k, isext))
                E(a, esz, '%-32s' % ('NIBHEX  ' + rom.hex(a, esz)) + ' * ' + txt)
                a += esz
        self.tail(a, end, ind)

    def RRP(self, pc, ind):
        return None

    def unittab(self, pc, ind):
        """Disassembly of entry =unittab, which is a table of hashes and scalars for units."""
        rom = self.rom
        E = lambda a, n, txt: self.emit(a, n, txt, ind, 'c')
        end = pc + 5 + rom.val(pc + 5, 5)
        E(pc, 5, 'CON(5)  =DOHSTR')
        self.emit_rel(pc + 5, ind)
        pc += 10
        offsets = []
        for i in range(8):
            a = pc + 4 * i
            offsets.append(rom.val(a, 4))
            if offsets[-1] == 0:
                E(a, 4, 'CON(4)  #0000')
            else:
                self.xrefs.add(a + offsets[-1])
                E(a, 4, 'REL(4)  L_%04X' % (a + offsets[-1]))
        for i in range(len(offsets)):
            if offsets[i] == 0:
                continue
            a = pc + 4 * i + offsets[i] - 2
            while a < end:
                n = rom.val(a, 2)
                E(a, 2, 'CON(2)  #%02X' % n)
                a += 2
                nm = rom.ascii(a, i + 1)
                if all(32 <= ord(c) < 127 and c != '\\' for c in nm):
                    E(a, 2 * (i + 1), 'NIBASC  \\%s\\' % nm)
                else:
                    E(a, 2 * (i + 1), 'NIBHEX  ' + rom.hex(a, 2 * (i + 1)))
                a += 2 * (i + 1)
                vn = rom.val(a, 1)
                E(a, 1, 'CON(1)  %d' % vn)
                a += 1
                if vn == 0:
                    E(a, 5, 'CON(5)  ' + self.name_lbl(rom.val(a, 5)))
                    a += 5
                else:
#                    E(a, vn, 'CON(%d)  ' % vn + '#%X' % rom.val(a, vn))
                    tt = '[ '
                    for j in range(vn):
                        nib = rom.val(a + j, 1)
                        tt += str(nib) if nib < 8 else ("-" + str(0x10 - nib))
                        tt += ' '
                    for _ in range(10 - vn):
                        tt += '0 '
                    tt += ' ]'
                    E(a, vn, '%-32s' % ('NIBHEX  ' + rom.hex(a, vn)) + ' * ' + tt)
                    a += vn
                en = rom.val(a, 1)
                E(a, 1, 'CON(1)  %d' % en)
                a += 1
                if en == 0:
                    E(a, 5, 'CON(5)  ' + self.name_lbl(rom.val(a, 5)))
                    a += 5
                else:
                    E(a, 2, 'CON(2)  #%02X' % rom.val(a, 2))
                    E(a + 2, en, 'NIBHEX  ' + rom.hex(a + 2, en))
                    a += en + 2
                if n == 0:
                    break
               

    # ------------------------------------------------------------------ assembly
    def ins_text(self, ins):
        if ins.target is None:
            return ins.text
        t = ins.target
        nm = self.sym(t)
        if ins.text.startswith(('LA(5)', 'LC(5)', 'D0=(5)', 'D1=(5)')):
            if nm and t !=0:
                tt = '=' + nm
            else:
                tt = '#%05X' % t
        elif ins.text.startswith(('LA(4)', 'LC(4)', 'D0=(4)', 'D1=(4)')):
            nm = self.sym(t + 0x80000)
            if nm and t < 0x10000:
                tt = '=' + nm
            else:
                tt = '#%04X' % t
        elif ins.text.startswith(('D0=(2)', 'D1=(2)')):
# commment/uncomment for Willy disassembly
#        elif ins.text.startswith('D1=(2)'):
            tt = '#%02X' % t
            if 0x00 <= t < 0x40:
                nm = self.sym(t + 0x100)
                if nm:
                    tt = '=' + nm
#        elif ins.text.startswith('D0=(2)'):
#            tt = '#%02X' % t
        elif nm:
            if self.db.symbols.kind[(t,nm)] == '@':
                self.xrefs.add(t)
                tt = 'L_%05X' % t
            else:
                tt = '=' + nm
        else:
            self.xrefs.add(t)
            tt = 'L_%05X' % t
        return ins.text.replace('{T}', tt)

    def asm_run(self, pc, limit, ind=4):
        rom = self.rom
        pending = pc
        first = True
        while pc < limit:
            if not first and self.db.formats.get(pc) is not None:
                return pc, 'c'
            first = False
            ins = decode(rom, pc)
            if ins.kind == 'bad':
                if self.ui is None or pc in self.answered:
                    self.emit(pc, 1, 'CON(1)  %X   * invalid opcode' % rom.nib(pc), ind, 'w')
                    pc += 1
                    continue
                fmt, until = self.ask(pc, limit, 'invalid Saturn opcode')
                self.setfmt(pc, fmt, force=True)
                if until is not None:
                    self.hard = until
                return pc, None
            if pc + ins.n > limit:
                return self.tail(pc, limit, ind, 'd'), 'c'
#            # can be helpful to track down embedded data when viewing disassembled code
#            if ins.kind == 'call' and ins.target is not None and is_c_rstk(rom, ins.target):
#                ins.text += '    * resumes with C=RSTK'
            self.emit(pc, ins.n, self.ins_text(ins), ind, 'c')
            if ins.target is not None and ins.target > pc:
                self.targets.add(ins.target)
            start_pc = pc
            pc += ins.n
            if ins.yes:
                if pc + 2 > limit:
                    return self.tail(pc, limit, ind, 'd'), 'c'
                g = decode_goyes(rom, pc)
                self.emit(pc, 2, self.ins_text(g), ind, 'c')
                if g.target is not None and pc < g.target < limit and g.target - pc < 0x8000:
                    pending = max(pending, g.target)
                if g.target is not None:
                    self.targets.add(g.target)
                pc += 2
                continue
            rel = ins.target is not None and not ins.text.startswith(('GOVLNG', 'GOSBVL'))
            if rel and ins.target >= pc and ins.target < limit and ins.target - pc < 0x8000:
                pending = max(pending, ins.target)
            if ins.kind == 'call' and rel and ins.target > pc and is_c_rstk(rom, ins.target):
                # GOSUB over inline data: [pc, target) is data, and code resumes at target
#                if self.db.formats.get(pc) is None:
#                    fmt, until = self.ask(pc, limit, 'GOSUB at %05X jumps over %d nibbles of inline data'
#                                          % (start_pc, ins.target - pc), hint=('data', ins.target))
#                    self.setfmt(pc, fmt, force=True)
#                    if until is not None:
#                        self.hard = until
                self.setfmt(ins.target, 'c')
                if self.db.formats.get(pc) is None:
                    fmt = self.decide(pc, limit, 'GOSUB at %05X jumps over %d nibbles of inline data'
                                          % (start_pc, ins.target - pc), hint=('data', ins.target))
                    if fmt == 'r':
                        return pc, 'r'
                return pc, 'c'
            if ins.kind == 'end':
                w = self.rom.val(pc, 5) if self.rom.ok(pc, 5) else None
                if w is not None and (w == pc + 5 or w in PRO):
                    self.setfmt(pc, 'r')
                    return pc, 'r'
                elif w is not None and w == self.ptr_nm():
                    self.setfmt(pc, 'r')
                    self.setfmt(pc + 5, 'r')
                    return pc, 'r'
                elif pc > pending:
                    return pc, None
        return pc, 'c'

    # ------------------------------------------------------------------ data formats
    def parse(self, fmt):
        n = self.fmt_cache.get(fmt)
        if n is None:
            n = parse_data_format(fmt)          # FormatError propagates: formats are validated when loaded
#            try:
#                n = parse_data_format(fmt)
#            except FormatError:
#                n = parse_data_format('x5')
            self.fmt_cache[fmt] = n
        return n

    def data_run(self, pc, fmt, limit, ind=0):
        nodes = self.parse(fmt)
        cycle = (self.db.formats.next_after(pc) is not None and limit == self.db.formats.next_after(pc)) \
            or (self.hard is not None and limit == self.hard)
        while True:
            start = pc
            pc = self.run_nodes(nodes, pc, limit, ind)
            if not cycle or pc >= limit or pc == start:
                break
        return pc

    def run_nodes(self, nodes, pc, limit, ind=0):
        for node in nodes:
            rep = node[0]
            for _ in range(rep):
                if pc >= limit:
                    return pc
                if node[1] == 'group':
                    pc = self.run_nodes(node[2], pc, limit)
                else:
                    pc = self.data_item(node[1], node[2], pc, limit, node[0], ind)
        return pc

    def data_item(self, ch, w, pc, limit, rep, ind=0):
        rom = self.rom
        E = lambda n, txt: self.emit(pc, n, txt, ind, 'c')

        def need(n):
            return pc + n <= limit and rom.ok(pc, n)

        if ch == 'p':
            if not need(11):
                return self.tail(pc, limit, ind)
            pro = rom.val(pc, 5)
            rid, cmd = rom.val(pc + 5, 3), rom.val(pc + 8, 3)
            nm = self.sym(romptr_key(rid, cmd))
            E(5, 'CON(5)  ' + '=DOROMP' if pro == 0x02E92 else '#%05X' % pro)
            self.emit(pc + 5, 3, 'CON(3)  #%s' % rom.vhex(pc + 5, 3), ind, 'c')
            self.emit(pc + 8, 3, '%-32s' % ('CON(3)  #%s' % rom.vhex(pc + 8, 3)) + (' * ' + nm if nm else ''), ind, 'c')
            return pc + 11
        if ch == 'x':
            w = w or 5
            if not need(w):
                return self.tail(pc, limit, ind)
            if w < 9:
                v = rom.val(pc, w)
                nm = self.sym(v) if w == 5 else None
                E(w, '%-32s' % ('CON(%d)  %s' % (w, '=' + nm if (nm and v !=0) else '#' + rom.vhex(pc, w))))
            else:
                a = pc
                v = w
                while v > 0:
                    n = min(v, 16)
                    self.emit(a, n, 'NIBHEX  ' + rom.hex(a, n), ind, 'c')
                    a += n
                    v -= n
            return pc + w
        if ch == 'y':
            w = w or 5
            if not need(w):
                return self.tail(pc, limit, ind)
            t = pc + rom.sval(pc, w)
            nm = self.sym(t)
            if not nm:
                self.xrefs.add(t)
            E(w, 'REL(%d)  %s' % (w, '=' + nm if nm else 'L_%05X' % t))
            return pc + w
        if ch in 'do':
            w = w or 5
            if not need(w):
                return self.tail(pc, limit, ind)
            v = rom.val(pc, w)
            tt = '%-32s' % (('CON(%d)  ' % w) + (str(v) if ch == 'd' else '%o' % v))
            tt += ' * octal' if ch == 'o' else ''
            E(w, tt)
            return pc + w
        if ch == 'a':
            w = w or 1
            if not need(2 * w):
                return self.tail(pc, limit, ind)
            txt = rom.ascii(pc, w)
            if all(32 <= ord(c) < 127 and c != '\\' for c in txt):
                E(2 * w, 'NIBASC  \\%s\\' % txt)
            else:
                self.emit_nibhex(pc, 2 * w, ind, self.name_text(pc, w))
#                E(2 * w, 'NIBHEX  ' + rom.hex(pc, 2 * w) + ' * ' + self.name_text(pc, w))
            return pc + 2 * w
        if ch in 'sSvV':
            w = w or 5
            if not need(w):
                return self.tail(pc, limit, ind)
            L = rom.val(pc, w)
            if ch == 's':
                nibs = L - w
            elif ch == 'S':
                nibs = 2 * L
            elif ch == 'v':
                nibs = L - w
            else:
                nibs = L
            if nibs < 0 or not need(w + nibs):
                return self.tail(pc, limit, ind)
            E(w, 'CON(%d)  #%s' % (w, rom.vhex(pc, w)))
            if nibs:
                if ch in 'sS' and nibs % 2 == 0:
                    txt = rom.ascii(pc + w, nibs // 2)
                    if all(32 <= ord(c) < 127 and c != '\\' for c in txt):
                        self.emit(pc + w, nibs, 'NIBASC  \\%s\\' % txt, ind, 'd')
                    else:
                        self.emit(pc + w, nibs, 'NIBHEX  ' + rom.hex(pc + w, nibs), ind, 'd')
                else:
                    self.emit(pc + w, nibs, 'NIBHEX  ' + rom.hex(pc + w, nibs), ind, 'd')
            return pc + w + nibs
        if ch == 'w':
            if not need(16):
                return self.tail(pc, limit, ind)
            r = fmt_real(rom, pc, False)
            tt = ('% ' + r) if r is not None else ('NIBHEX  ' + rom.hex(pc, 16))
            self.emit(pc, 16, tt, ind, 'r' if r is not None else 'c')
            return pc + 16
        if ch == 'i':
            ins = decode(rom, pc)
            if pc + ins.n > limit:
                return self.tail(pc, limit, ind)
            self.emit(pc, ins.n, self.ins_text(ins), ind, 'c')
            pc += ins.n
            if ins.yes and pc + 2 <= limit:
                g = decode_goyes(rom, pc)
                self.emit(pc, 2, self.ins_text(g), ind, 'c')
                pc += 2
            return pc
        if ch == 'g':
            w = w or 2
            if not need(w):
                return self.tail(pc, limit, ind)
            px = ''.join('#' if rom.nib(pc + i) >> b & 1 else '.' for i in range(w) for b in range(4))
            E(w, '%-32s' % ('NIBHEX  %s' % rom.hex(pc, w)) + ' * %s' % px)
            if rep != 1:
                pass
            return pc + w
        return self.tail(pc, limit, ind)

    # ------------------------------------------------------------------ suggestions for the UI
    def preview_rpl(self, pc, count=8):
        out, comp, good, p = [], 0, 0, pc
        for _ in range(count):
            skip = 5
            if not self.rom.ok(p, 5):
                break
            w = self.rom.val(p, 5)
            pn = PRO.get(w)
            if w == p + 5:
                out.append('%05X  primitive code (*)+5' % p)
                good += 1
            elif pn:
                out.append('%05X  %s%s' % (p, pn, '...' if (pn in FIXED or pn in SIZED) else ''))
                if pn in FIXED:
                    skip = FIXED.get(pn)
                elif pn in SIZED:
                    skip += self.rom.val(p + 5, 5)
                elif pn in COMPOSITE:
                    comp += 1
                elif pn == 'SEMI':
                    if comp > 0:
                        comp -= 1
                        good += 1
                good += 1
            elif self.ptr_ok(w, p):
                out.append('%05X  %s' % (p, self.sym(w) or 'PTR %05X' % w))
                good += 1
            else:
                out.append('%05X  ??? %05X' % (p, w))
                break
            p += skip
        return out, good

    def preview_asm(self, pc, count=8):
        out, good, p = [], 0, pc
        for _ in range(count):
            ins = decode(self.rom, p)
            if ins.kind == 'bad':
                out.append('%05X  ??? bad opcode' % p)
                break
            hx = self.rom.hex(p, min(ins.n, 14)) + ('..' if ins.n > 14 else '') if ins.n else ''
            out.append('%05X  %-16s %-32s' % (p, hx, self.ins_text(ins)))
            good += 1
            p += ins.n
            if ins.yes:
                g = decode_goyes(self.rom, p)
                out.append('%05X  %-14s %s' % (p, self.rom.hex(p, 2), self.ins_text(g)))
                p += 2
            if ins.kind == 'end':
                break
        return out, good

    # ------------------------------------------------------------------ listing
    def render(self, start=0, end=END, asm=False, nocomments=False):
        db = self.db
        lines = []
        cur_end = -1
        m_cmts = []
        rpl_mode = 0
        prev_indent = 0
        prev_txt = ''
        addrs = sorted(a for a in set(self.items) | set(self.pre) if start <= a < end)
        labels_done = set()
        lines.append('ASSEMBLE')
        for a in addrs:
            it = self.items.get(a)
            p = self.pre.get(a, [])
            for t in p:
                ind = it.indent if t == '(;)' else prev_indent
                lines.append((' ' * ind if asm else ' ' * (24 + ind)) + t)
#                lines.append((' ' * prev_indent if asm else ' ' * (24 + prev_indent)) + t)
            if not rpl_mode and p and 'ENDCODE' in p:
                rpl_mode = 1
            if not rpl_mode and it.kind == 'r':
                if not p:
                   lines.append('RPL')
                rpl_mode = 1
            elif rpl_mode and it.kind != 'r':
                if prev_txt != 'CODE':
                    lines.append('ASSEMBLE')
                rpl_mode = 0                
            if it is None or a < cur_end:
                continue
            nms = db.symbols.names(a)
            if not nocomments:
                m_cmts = db.comments.major.get(a, [])
                if m_cmts:
                    lines.append('*' * 72)
                    for c in m_cmts:
                        lines.append('* ' + c)
                    if not nms:
                        lines.append('*' * 72)
            if nms:
                na = 0
                for nm in nms:
                    if db.symbols.kind[(a,nm)] == '@':
                        na = 1
                        break
                if na == 0:
                    lines.append('*' * 72)
                if it.kind == 'r':
                    lines.append('ASSEMBLE')
                for nm in nms:
                    if db.symbols.kind[(a, nm)] != '@':
                        lines.append('=' + nm)
                        labels_done.add(a)
                if it.kind == 'r':
                    lines.append('RPL')
            if a in self.xrefs and a not in labels_done:
                if it.kind == 'r':
                    lines.append('ASSEMBLE')
                lines.append('L_%05X' % a)
                if it.kind == 'r':
                    lines.append('RPL')
                labels_done.add(a)
            if it.kind != 'r':
                it.text = '  ' + it.text
            ln = self.line(it, asm)
            if not nocomments and a in db.comments.minor:
                if it.kind == 'r':
                    ln += ' '.join(db.comments.minor[a])
                else:
                    ln += ' * ' + ' / '.join(db.comments.minor[a])
            lines.append(ln)
            cur_end = a + max(it.n, 1)
            if it.text == 'CODE':
                prev_indent = it.indent
            prev_txt = it.text

#        unused = sorted(x for x in db.symbols.by_addr if start <= x < 0x80000 and x not in labels_done)
#        if unused:
#            lines.append('* entries in symbols file but not used')
#            for x in unused:
#                lines.append('=%-16s EQU     #%05X' % (self.sym(x), x))
#        unused = sorted(x for x in db.comments.major if start <= x < end and x not in addrs)
#        if unused:
#            lines.append('* major comments that do not seem to apply')
#            for x in unused:
#                lines.append('%05X %s' % (x, db.comments.major.get(x)))
#        unused = sorted(x for x in db.comments.minor if start <= x < end and x not in addrs)
#        if unused:
#            lines.append('* minor comments that do not seem to apply')
#            for x in unused:
#                lines.append('%05X %s' % (x, db.comments.minor.get(x)))
#        unused = sorted(x for x in self.ptrs if start <= x < end)
#        if unused:
#            lines.append('* %d unnamed entries' % len(unused))
#            for x in unused:
#                lines.append('%05X' % x)

        loose = sorted(x for x in self.xrefs if start <= x < end and x not in labels_done and not self.sym(x))
        if loose:
            lines.append('* labels that fall inside another item or outside the listed range')
            for x in loose:
                lines.append('L_%05X  EQU  #%05X' % (x, x))

#        # once rom is completely disassembled, create a list of XLIB names to add to symbols.gx
#        lines.append('* library names found:')
#        for x in range(len(self.libnames)):
#            lines.append('%X=~%s' % (self.libnames[x][0], self.libnames[x][1]))

        return lines
