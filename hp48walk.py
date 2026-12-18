#!/usr/bin/env python3
"""hp48walk - interactive RPL / Saturn assembly "walker" for the HP48G/GX ROM (revision R).

  python hp48walk.py walk  [--rom gxrom-r | --port[=N] [--file FILE [--raw] [--force]]] [--db data]
                           [--start ADDR] [--end ADDR] [--auto] [-v] [-o listing.src]
  python hp48walk.py dis   START END      [-a] [-c] [-o FILE]       (non-interactive, uses formats.gx)
  python hp48walk.py dis   -e NAME [LEN]  [-a] [-c] [-o FILE]       (any dis form also takes --port=N)
  python hp48walk.py entries hpentr.a ramentgx.a ramentgxsrt.a        (build consolidated entries/symbols)

The walker follows RPL and machine code through the ROM, recording every decision as a SADHP-syntax
line in formats.gx.  When it meets something it cannot classify it stops and asks you for a format.

Port objects:  --port[=N] (N = 2..31, default 2) walks a calculator object instead of the ROM.
  --file OBJ.hp installs the object (8-byte header HPHP48-X, nibble-swapped body) as data/portN/object.hp;
  --file IMAGE --raw installs a raw 128 KiB port image (no header, nibble-swapped, fills C0000-FFFFF) as
  data/portN/object.raw; later runs need only --port=N.  The object is mapped at C0000 and listed at its real addresses
  (C0000 and up); symbols from data/symbols.gx still resolve ROM entries.  Everything you record goes to
  data/portN/{symbols,formats,comments}_pN.gx (absolute addresses); the ROM databases are never written.
  Write --port=N when it is followed by positional addresses (dis START END)."""
import argparse, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from hpcore import (Rom, Database, validate_format, FormatError, DatabaseError, PortError, check_object_header,
                    check_raw_image, PORT_SIZE, RAW_BYTES)
from engine import Engine, Quit, Goto, END
from rpl import PRO

HELP = """
Answer a pause with a SADHP format (applied at the paused address and recorded in formats.gx):
  r                  RPL objects / pointers from here on
  c                  Saturn machine code from here on
  [R]<char>[W]       data: x hex  y REL(W)  d dec  o oct  a ascii  s/S string  v/V vector  w real
                           i one instruction  g grob lines     R = repeat count, W = width in nibbles
                           p[N] ROMPTR (11 nibbles: DOROMP, library, command); N = number of repeats
  L h l              non-prologued LIB / LIB hash table / LIB link table
  fmt,fmt            sequence, e.g.  x5,w     (7A2B3:10g2 for 10 rows of 2 nibbles of pixels)
  [R](fmt)           repeated group, e.g.  4(x2,d3)
  FMT @ADDR          run FMT (cycling) until ADDR, then walk resumes there (you will be asked again)
  <Enter>            accept the suggested default (when one is shown)

Commands (start with a colon):
  :goto ADDR         continue walking at ADDR (clears the open-composite stack)
  :sym NAME [ADDR]   define symbol NAME at ADDR (default: paused address)    -> symbols.gx
  :cmt TEXT          add a major (own-line) comment;  :cmt: TEXT = minor (end-of-line) comment
  :dump [N]  :dis [N]  :rpl [N]    show N nibbles / instructions / words at the paused address
  :ctx               show the last listing lines   :stack  open composites   :reset  clear them
  :skip N            record N hex nibbles as data and move on      :undo  remove the last recorded format
  :fmt [ADDR]        show formats near ADDR        :window VSTART LEN FILEOFF  declare a bank window
  :auto on|off       accept suggested defaults automatically (review the listing afterwards!)
  :save   :quit      write the databases (quit also saves)        :help
"""


class UI:
    def __init__(self, db, rom, auto=False, verbose=False, posfile=None):
        self.db, self.rom, self.auto, self.verbose, self.posfile = db, rom, auto, verbose, posfile
        self.asked = 0
        self.last_save_tick = 0

    def chk(self, a):
        """in port mode user addresses must lie inside the object"""
        r = self.rom
        if r.obj_base is not None and not (r.obj_base <= a <= r.obj_end):
            raise ValueError('address %05X is outside the port object (%05X-%05X)' % (a, r.obj_base, r.obj_end))
        return a

    # --- progress / autosave
    def tick(self, eng, pc):
        if (pc >> 12) % 16 == 0:
            if not self.verbose:
                sys.stderr.write('\r  walking %05X ... ' % pc)
                sys.stderr.flush()
            self.save(pc)

    def save(self, pc=None):
        self.db.save()
        if self.posfile and pc is not None:
            open(self.posfile, 'w').write('%05X\n' % pc)

    # --- the pause prompt
    def ask(self, eng, pc, limit, ctx, hint):
        rom = self.rom
        rl, rg = eng.preview_rpl(pc, 8)
        al, ag = eng.preview_asm(pc, 8)
        default = None
        if hint and hint[0] == 'data':
            span = hint[1] - pc
            if rg and rg * 5 >= min(span, 40) and rg >= 2:
                default = 'r'
        elif rg >= 8 or (rg >= 3 and rg > ag):
            default = 'r'
        elif ag >= 8 and rg < 2:
            default = 'c'
        if self.auto and default:
            sys.stderr.write('\n  [auto] %05X: %s -> %s\n' % (pc, ctx, default))
            return default, None
        self.show(eng, pc, ctx, rl, al, hint, default)
        while True:
            try:
                s = input('[%05X] %s> ' % (pc, ('default %s ' % default) if default else '')).strip()
            except EOFError:
                self.save(pc)
                raise Quit()
            if s == '':
                if default:
                    return default, (hint[1] if hint and hint[0] == 'data' else None)
                continue
            if s.startswith(':'):
                try:
                    c, f = self.command(eng, pc, s[1:].strip(), limit)
                    if c not in ('skip'):
                        continue
                    elif c == 'skip':
                        return f[0], f[1]
                except (Quit, Goto):
                    raise
                except Exception as ex:
                    print('  error: %s' % ex)
                continue
            until = None
            if '@' in s:
                s, _, u = s.partition('@')
                s = s.strip()
                try:
                    until = self.chk(int(u.strip().lstrip('#'), 16))
                except ValueError as ex:
                    print('  bad address after @' if 'outside' not in str(ex) else '  ' + str(ex))
                    continue
            try:
                validate_format(s)
            except FormatError as ex:
                print('  format error: %s   (type :help)' % ex)
                continue
            if until is None and hint and hint[0] == 'data' and s not in ('r', 'c'):
                until = hint[1]
            elif until is None and hint and hint[0] == 'data' and s == 'r':
                until = hint[1]
            self.asked += 1
            self.save(pc)
            return s, until

    def show(self, eng, pc, ctx, rl, al, hint, default):
        rom = self.rom
        print('\n' + '=' * 78)
        for it in eng.trace[-8:]:
            print('  ' + eng.line(it))
        print('-' * 78)
        print('PAUSED at %05X : %s' % (pc, ctx))
        if hint and hint[0] == 'data':
            print('  inline data region %05X..%05X (%d nibbles); machine code resumes at %05X'
                  % (pc, hint[1] - 1, hint[1] - pc, hint[1]))
        self.dump(pc, 40)
        print('  as RPL:')
        for l in rl[:6]:
            print('     ' + l)
        print('  as machine code:')
        for l in al[:6]:
            print('     ' + l)
        print('  (type a format such as r, c, x5, 3(x2)  -- :help for everything)')

    def dump(self, pc, n):
        rom = self.rom
        n = min(n, self.rom.top - pc)
        hx = rom.hex(pc, n)
        asc = ''
        for i in range(0, n - 1, 2):
            c = int(hx[i + 1] + hx[i], 16)
            asc += chr(c) if 32 <= c < 127 else '.'
        print('  nibbles: %s' % ' '.join(hx[i:i + 5] for i in range(0, len(hx), 5)))
        print('  ascii  : %s' % asc)

    def command(self, eng, pc, cmd, limit):
        parts = cmd.split(None, 1)
        c = parts[0].lower() if parts else ''
        arg = parts[1] if len(parts) > 1 else ''
        arg2 = parts[2] if len(parts) > 2 else ''
        db = self.db
        if c in ('help', 'h', '?'):
            print(HELP)
        elif c in ('q', 'quit', 'exit'):
            self.save(pc)
            raise Quit()
        elif c == 'save':
            db.save(force=True)
            print('  saved')
        elif c == 'goto':
            raise Goto(self.chk(int(arg.strip().lstrip('#'), 16)))
        elif c == 'sym':
            a = arg.split()
            addr = self.chk(int(a[1], 16)) if len(a) > 1 else pc
            db.symbols.add(addr, a[0], ',')
            print('  %05X = %s' % (addr, a[0]))
        elif c.startswith('cmt'):
            db.comments.add(pc, arg, major=not c.endswith(':'))
            print('  comment added')
        elif c == 'dump':
            self.dump(pc, int(arg) if arg else 80)
        elif c == 'dis':
            for l in eng.preview_asm(pc, int(arg) if arg else 16)[0]:
                print('  ' + l)
        elif c == 'rpl':
            for l in eng.preview_rpl(pc, int(arg) if arg else 16)[0]:
                print('  ' + l)
        elif c == 'ctx':
            for it in eng.trace[-20:]:
                print('  ' + eng.line(it))
        elif c == 'stack':
            print('  open composites:', [(k, '%05X' % s) for k, s in eng.stack] or 'none')
        elif c == 'reset':
            eng.stack[:] = []
            print('  composite stack cleared')
        elif c == 'skip':
            n = int(arg)
            fmt = 'x%d' % n
            eng.setfmt(pc, fmt, force=True)
            return c, [fmt, pc + n]
        elif c == 'undo':
            if eng.last_set:
                a, prev, was_saved = eng.last_set.pop()
                if prev is None:
                    db.formats.delete(a)
                else:
                    db.formats.restore(a, prev, was_saved)
                print('  undone format at %05X' % a)
        elif c == 'fmt':
            a = int(arg, 16) if arg else pc
            ks = db.formats.keys
            import bisect
            i = bisect.bisect_left(ks, a)
            for k in ks[max(0, i - 4):i + 5]:
                print('  %05X:%s' % (k, db.formats.d[k]))
        elif c == 'window':
            if self.rom.obj_base is not None:
                raise ValueError('bank windows cannot be declared in port mode')
            vs, ln, fo = [int(x, 16) for x in arg.split()]
            self.rom.add_window(vs, ln, fo)
            print('  window added')
        elif c == 'auto':
            self.auto = arg.strip().lower() in ('on', '1', 'yes')
            print('  auto %s' % ('on' if self.auto else 'off'))
        else:
            print('  unknown command; :help')
            return c, 'unknown'
        return c, None


def parse_addr(s):
    return int(s.lower().replace('0x', '').lstrip('#').rstrip('h'), 16)


def port_dir(a):
    return os.path.join(a.db, 'port%d' % a.port)


def install_object(a):
    """--port[=N] [--file FILE [--raw]]: make sure the port's object exists in data/portN/ and return
    (path, kind).  An HPHP48-X object file is kept as object.hp, a raw 128 KiB port image (--raw) as
    object.raw; a port holds only one of them.  Later runs find whichever exists."""
    d = port_dir(a)
    hp, rw = os.path.join(d, 'object.hp'), os.path.join(d, 'object.raw')
    existing = [p for p in (hp, rw) if os.path.exists(p)]
    if a.file:
        try:
            raw = open(a.file, 'rb').read()
        except OSError as ex:
            raise PortError('cannot read %s: %s' % (a.file, ex.strerror))
        if a.raw:
            check_raw_image(raw, a.file)
            dest, kind = rw, 'raw'
        else:
            try:
                check_object_header(raw)
            except PortError as ex:
                if len(raw) == RAW_BYTES:
                    raise PortError('%s; if %s is a raw 128 KiB port image, add --raw' % (ex, a.file))
                raise
            if 2 * (len(raw) - 8) > PORT_SIZE:
                raise PortError('%s is too large: %d nibbles (maximum %d, the 128 KiB block at C0000)'
                                % (a.file, 2 * (len(raw) - 8), PORT_SIZE))
            dest, kind = hp, 'object'
        if existing and not a.force:
            raise PortError('%s already exists.  Replacing it can invalidate the saved formats, symbols and '
                            'comments for port %d; use --force to overwrite it.' % (existing[0], a.port))
        os.makedirs(d, exist_ok=True)
        for p in existing:
            if p != dest:
                os.remove(p)             # a port holds either an object or a raw image, never both
        open(dest, 'wb').write(raw)
        sys.stderr.write('installed %s as %s (%d bytes)\n' % (a.file, dest, len(raw)))
        return dest, kind
    if not existing:
        raise PortError('no object found in %s.  Install one first:  --port=%d --file YOURFILE.hp  '
                        '(add --raw for a raw 128 KiB port image)' % (d, a.port))
    if len(existing) > 1:
        raise PortError('both %s and %s exist; remove the one you do not want, or reinstall with --force'
                        % (hp, rw))
    return existing[0], ('raw' if existing[0] == rw else 'object')


def open_all(a):
    rom = Rom(a.rom)
    if a.port is not None:
        path, kind = install_object(a)
        raw = open(path, 'rb').read()
        (rom.attach_raw if kind == 'raw' else rom.attach_object)(raw)
    db = Database(a.db, port=a.port)
    db.load()
    return rom, db


def check_span(rom, lo, hi, what='range'):
    """in port mode a user-supplied range must lie inside the object"""
    if rom.obj_base is not None and not (rom.obj_base <= lo and hi <= rom.obj_end):
        sys.exit('%s %05X-%05X is outside the port object (%05X-%05X)'
                 % (what, lo, hi, rom.obj_base, rom.obj_end))


def cmd_walk(a):
    rom, db = open_all(a)
    pos = os.path.join(port_dir(a), 'walkpos_p%d.gx' % a.port) if a.port is not None \
        else os.path.join(a.db, 'walkpos.gx')
    default = rom.obj_base if a.port is not None else 0
    start = parse_addr(a.start) if a.start else (int(open(pos).read().strip(), 16) if os.path.exists(pos) else default)
    end = parse_addr(a.end) if a.end else rom.top
    if a.port is not None:
        if not a.start and not (rom.obj_base <= start < rom.obj_end):
            start = rom.obj_base         # saved position does not belong to this object
        check_span(rom, start, end, 'walk')
    ui = UI(db, rom, auto=a.auto, verbose=a.verbose, posfile=pos)
    eng = Engine(rom, db, ui, echo=(lambda s: print(s)) if a.verbose else None)
    print('hp48walk: %d symbols, %d formats loaded; start %05X.  Type :help at any prompt.' %
          (sum(len(v) for v in db.symbols.by_addr.values()), len(db.formats.keys), start))
    if db.hidden:
        print('  (%d ROM symbols in C0000-FFFFF are hidden: the port object shadows that bank)' % db.hidden)
    first_start = start
    while True:
        try:
            last = eng.walk(start, end)
            print('\nreached %05X.' % last)
            break
        except Goto as g:
            start = g.addr
            print('  continuing at %05X' % start)
        except Quit:
            break
        except KeyboardInterrupt:
            print('\ninterrupted')
            break
    ui.save(eng.pc)
    db.save(force=True)
    if a.output:
        with open(a.output, 'w', newline='\n') as f:
            f.write('\n'.join(eng.render(first_start, max(eng.pc, first_start + 1), a.asm)) + '\n')
        print('listing written to %s' % a.output)
    print('databases saved in %s (stopped at %05X)' % (port_dir(a) if a.port is not None else a.db, eng.pc))


def cmd_dis(a):
    rom, db = open_all(a)
    if a.entry:
        nm = a.entry
        if a.port is not None:
            # port mode: the name must be a port symbol; a ROM symbol of the same name does not count
            mine = db.symbols.find_owned(nm, 'port')
            if not mine:
                if nm in db.symbols.by_name:
                    sys.exit('entry %s is a ROM symbol (%05X) and is not defined in the port %d symbols; '
                             'run without --port to disassemble ROM code' % (nm, db.symbols.by_name[nm], a.port))
                sys.exit('unknown entry %s' % nm)
            inside = [x for x in mine if rom.obj_base <= x < rom.obj_end]
            if not inside:
                sys.exit('port symbol %s (%05X) is not inside the port object (%05X-%05X)'
                         % (nm, mine[0], rom.obj_base, rom.obj_end))
            start = inside[0]
        elif nm not in db.symbols.by_name:
            sys.exit('unknown entry %s' % nm)
        else:
            start = db.symbols.by_name[nm]
        if a.args:
            end = start + int(a.args[0], 0)
            check_span(rom, start, end, 'dis')
        else:
            nxt = [x for x in db.symbols.by_addr if x > start and x < 0x100000 and db.symbols.name(x)]
            end = min(nxt) if nxt else start + 0x100
            if rom.obj_base is not None:
                end = min(end, rom.obj_end)
    else:
        if len(a.args) != 2:
            sys.exit('dis needs START END (hex) or -e NAME')
        start = parse_addr(a.args[0])
        if 'END' in a.args[1]:
            end = rom.top
        else:
            end = parse_addr(a.args[1]) + 1
        if end > rom.top:
            sys.exit('dis END value out of range')
        check_span(rom, start, end, 'dis')
    eng = Engine(rom, db, None)
    eng.walk(start, end)
    text = '\n'.join(eng.render(start, end, a.asm, a.nocomments)) + '\n'
    if a.output:
        open(a.output, 'w', newline='\n').write(text)
    else:
        sys.stdout.write(text)


def cmd_entries(a):
    import build_entries
    sys.argv = ['build_entries.py'] + a.files + ['--out', a.db]
    build_entries.main()


def port_n(s):
    try:
        n = int(s, 10)
    except ValueError:
        n = -1
    if not 2 <= n <= 31:
        raise argparse.ArgumentTypeError('%r is not a port number 2..31 (if it is an address, write --port=N '
                                         'explicitly or put --port after the addresses)' % s)
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)

    def common(p):
        g = p.add_mutually_exclusive_group()
        g.add_argument('--rom', default=None, help='nibble-packed ROM image (default ./gxrom-r)')
        g.add_argument('--port', nargs='?', const=2, default=None, type=port_n, metavar='N',
                       help='walk the object in data/portN (N = 2..31, default 2) mapped at C0000; '
                            'write --port=N when positional addresses follow')
        p.add_argument('--file', metavar='OBJ', help='with --port: install this HPHP48-X object file as '
                       'data/portN/object.hp')
        p.add_argument('--raw', action='store_true', help='with --port --file: FILE is a raw 128 KiB port image '
                       '(no HPHP48-X header, nibbles swapped) mapped over all of C0000-FFFFF; stored as object.raw')
        p.add_argument('--force', action='store_true', help='with --port --file: overwrite the port\'s existing object')
        p.add_argument('--db', default=os.path.join(HERE, 'data'), help='directory holding symbols.gx/formats.gx/comments.gx')
        p.add_argument('-a', dest='asm', action='store_true', help='assembler format (no PC/opcode columns)')

    w = sub.add_parser('walk', help='interactive walker')
    common(w)
    w.add_argument('--start')
    w.add_argument('--end')
    w.add_argument('--auto', action='store_true', help='accept suggested defaults without asking')
    w.add_argument('-v', '--verbose', action='store_true', help='echo every listing line')
    w.add_argument('-o', '--output', help='write the listing of the walked range here when finished')
    w.set_defaults(fn=cmd_walk)

    d = sub.add_parser('dis', help='non-interactive disassembly using the formats database')
    common(d)
    d.add_argument('args', nargs='*')
    d.add_argument('-e', dest='entry')
    d.add_argument('-c', dest='nocomments', action='store_true', help='suppress comments')
    d.add_argument('-o', '--output')
    d.set_defaults(fn=cmd_dis)

    e = sub.add_parser('entries', help='consolidate entry files')
    e.add_argument('files', nargs='+')
    e.add_argument('--db', default=os.path.join(HERE, 'data'))
    e.set_defaults(fn=cmd_entries)

    a = ap.parse_args()
    if a.cmd in ('walk', 'dis'):
        if a.port is None and (a.file or a.force or a.raw):
            ap.error('--file, --raw and --force require --port')
        if (a.force or a.raw) and not a.file:
            ap.error('--raw and --force only apply together with --file')
        if a.rom is None:
            a.rom = os.path.join(HERE, 'gxrom-r')
    try:
        a.fn(a)
    except (DatabaseError, FormatError) as ex:
        sys.exit('error: %s' % ex)


if __name__ == '__main__':
    main()
