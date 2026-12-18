"""hpcore.py - ROM image, symbol / comment / format databases (SADHP-compatible file syntax)."""
import bisect, os, re

ROM_NIBBLES = 0x100000
PORT_BASE = 0xC0000          # every port object is mapped here (128 KiB block)
PORT_SIZE = ROM_NIBBLES - PORT_BASE
RAW_BYTES = PORT_SIZE // 2   # a raw port image fills the whole 128 KiB block (nibble-packed, 2 per byte)
OBJ_MAGIC = b'HPHP48-'
UNITTAB = 0x75675            # ROM-R address of entry =unittab


class DatabaseError(Exception):
    """User-facing error about a database file (reported as 'error: ...', no traceback)."""


class PortError(DatabaseError):
    """User-facing error about a port object or its database files."""


def _has_object_header(raw):
    return len(raw) >= 8 and raw[:7] == OBJ_MAGIC and 0x41 <= raw[7] <= 0x5A


def check_raw_image(raw, name='file'):
    """Validate a raw port image: exactly 128 KiB, and not an HPHP48-X object file."""
    if len(raw) != RAW_BYTES:
        raise PortError('%s is %d bytes; a raw port image must be exactly %d bytes (128 KiB)'
                        % (name, len(raw), RAW_BYTES))
    if _has_object_header(raw):
        raise PortError('%s begins with an HPHP48-X header, so it looks like an object file rather than a raw '
                        'port image; try again without --raw' % name)


def check_object_header(raw):
    """Validate the 8-byte 'HPHP48-X' header (X = capital letter) of a calculator object file."""
    if not _has_object_header(raw):
        raise PortError('not an HP48 object file (expected an 8-byte header "HPHP48-X", X = A..Z)')
    if len(raw) == 8:
        raise PortError('object file contains a header but no object')

TRANSLATE = {
    0x09: r'\t', 0x0A: r'\n', 0x0C: r'\f', 0x0D: '\r', 0x80: r'\<)', 0x81: r'\x-', 0x82: r'\.V',
    0x83: r'\v/', 0x84: r'\.S', 0x85: r'\GS', 0x86: r'\|>', 0x87: r'\pi', 0x88: r'\.d', 0x89: r'\<=',
    0x8A: r'\>=', 0x8B: r'\=/', 0x8C: r'\Ga', 0x8D: r'\->', 0x8E: r'\<-', 0x8F: r'\|v', 0x90: r'\|^',
    0x91: r'\Gg', 0x92: r'\Gd', 0x93: r'\Ge', 0x94: r'\Gn', 0x95: r'\Gh', 0x96: r'\Gl', 0x97: r'\Gr',
    0x98: r'\Gs', 0x99: r'\Gt', 0x9A: r'\Gw', 0x9B: r'\GD', 0x9C: r'\PI', 0x9D: r'\GW', 0x9E: r'\[]',
    0x9F: r'\oo', 0xAB: r'\<<', 0xB0: r'\^o', 0xBB: r'\>>', 0xDF: r'\Gb', 0xF7: r'\:-'
}

class Rom:
    """HP48G/GX ROM image.  File is nibble-packed, low nibble first; 512 KiB = 1,048,576 nibbles.

    Addressing is flat by default (virtual address == nibble offset in the file).  Bank windows
    can be declared with add_window(vstart, length, fileoff) to model the G/GX bank switching."""

    def __init__(self, path):
        raw = open(path, 'rb').read()
        n = bytearray(len(raw) * 2)
        n[0::2] = bytes(b & 15 for b in raw)    # swap lower nibble ...
        n[1::2] = bytes(b >> 4 for b in raw)    # ... with higher nibble
        self.n = n
        self.size = len(n)
        self.windows = []
        self.obj_base = None     # set by attach_object()
        self.obj_end = None

    @property
    def top(self):
        """end of the walkable image: end of the port object, or of the ROM"""
        return self.obj_end if self.obj_end is not None else ROM_NIBBLES

    def attach_object(self, raw, base=PORT_BASE):
        """Map a calculator object file (8-byte header stripped, nibbles swapped) at `base`.
        The object is appended to the ROM nibbles and reached through a bank window; reads at or
        above `base` that fall outside the object fail (the ROM bank data there is shadowed)."""
        check_object_header(raw)
        self._attach(raw[8:], base, 'object')

    def attach_raw(self, raw, base=PORT_BASE):
        """Map a raw 128 KiB port image (no header, nibbles swapped like the ROM file) at `base`;
        it fills C0000-FFFFF completely."""
        check_raw_image(raw)
        self._attach(raw, base, 'port image')

    def _attach(self, body, base, what):
        nibs = bytearray(len(body) * 2)
        nibs[0::2] = bytes(b & 15 for b in body)      # swap lower nibble ...
        nibs[1::2] = bytes(b >> 4 for b in body)      # ... with higher nibble
        if len(nibs) > ROM_NIBBLES - base:
            raise PortError('%s is too large: %d nibbles (maximum %d, the 128 KiB block at %05X)'
                            % (what, len(nibs), ROM_NIBBLES - base, base))
        fileoff = len(self.n)
        self.n.extend(nibs)
        self.size = len(self.n)
        self.add_window(base, len(nibs), fileoff)
        self.obj_base, self.obj_end = base, base + len(nibs)

    def add_window(self, vstart, length, fileoff):
        self.windows.append((vstart, length, fileoff))

    def phys(self, a):
        for vs, ln, fo in self.windows:
            if vs <= a < vs + ln:
                return a - vs + fo
        return a

    def ok(self, a, k=1):
        if self.obj_base is not None and a + k > self.obj_base:
            return self.obj_base <= a and a + k <= self.obj_end
        return 0 <= a and self.phys(a) + k <= self.size and a + k <= ROM_NIBBLES

    def nib(self, a):
        return self.n[self.phys(a)]

    def val(self, a, k):
        p = self.phys(a)
        v = 0
        n = self.n
        for i in range(k - 1, -1, -1):
            v = (v << 4) | n[p + i]
        return v

    def sval(self, a, k):
        v = self.val(a, k)
        return v - (1 << (4 * k)) if v >> (4 * k - 1) else v

    def hex(self, a, k):
        """nibbles in memory order"""
        p = self.phys(a)
        return ''.join('%X' % x for x in self.n[p:p + k])

    def vhex(self, a, k):
        """hex digits of the value (most significant first)"""
        return self.hex(a, k)[::-1]

    def ascii(self, a, nchars, ord=False):
        out = []
        for i in range(nchars):
            c = self.val(a + 2 * i, 2)
            out.append(chr(c) if ord else TRANSLATE.get(c, chr(c)))
        return ''.join(out)


# --------------------------------------------------------------------------- symbols
SYM_RE = re.compile(r'^([0-9A-Fa-f]+)([=:,@])(.+?)\s*$')


class Symbols:
    """ADDR=NAME (supported), ADDR,NAME (unsupported/user), ADDR:NAME, ADDR@NAME (RAM)
    Addresses > FFFFF are ROMPTRs encoded as 1<romid:3><cmd:3>."""

    def __init__(self):
        self.by_addr = {}
        self.by_name = {}
        self.kind = {}
        self.src = {}            # (addr, name) -> 'rom' | 'port'  (who owns the entry)
        self.owner = 'rom'       # owner given to entries added from now on
        self.dirty = False

    def load(self, path, check=None, skip=None):
        """returns the number of entries skipped by the `skip(addr)` predicate"""
        hidden = 0
        if not os.path.exists(path):
            return hidden
        for ln, line in enumerate(open(path, encoding='latin-1'), 1):
            m = SYM_RE.match(line.rstrip('\n'))
            if m:
                addr, kind = int(m.group(1), 16), m.group(2)
                if skip and skip(addr):
                    hidden += 1
                    continue
                if check:
                    check(path, ln, addr, kind in '@:' or addr > 0xFFFFF)   # RAM, equates, ROMPTRs exempt
                self.add(addr, m.group(3), kind, mark=False)
        return hidden

    def add(self, addr, name, kind='=', mark=True):
        self.src[(addr, name)] = self.owner
        lst = self.by_addr.setdefault(addr, [])
        if name not in lst:
            lst.append(name)
        self.by_name.setdefault(name, addr)
        self.kind[(addr, name)] = kind
        if mark:
            self.dirty = True

    def find_owned(self, name, owner):
        """addresses of the entries called `name` that belong to `owner` ('rom' or 'port'), ascending"""
        return sorted(a for (a, n), o in self.src.items() if n == name and o == owner)

    def names(self, addr):
        """location names at addr (kind ':' marks an equate such as a mask, not a location, and '@' is in RAM)"""
        return [n for n in self.by_addr.get(addr, []) if self.kind.get((addr, n)) != ':']

    def name(self, addr):
        l = self.names(addr)
        return l[0] if l else None

    def save(self, path, only=None):
        """Write all entries sorted by address, or only those owned by `only` ('port').
        Names sharing an address keep their relative order: the first one takes precedence."""
        with open(path, 'w', encoding='latin-1', newline='\n') as f:
            for a in sorted(self.by_addr):
                for nm in self.by_addr[a]:
                    if only and self.src.get((a, nm), 'rom') != only:
                        continue
                    f.write('%05X%s%s\n' % (a, self.kind.get((a, nm), ','), nm))
        self.dirty = False


def romptr_key(romid, cmd):
    return (1 << 24) | (romid << 12) | cmd


# --------------------------------------------------------------------------- comments
class Comments:
    """ADDR=major comment   ADDR:minor comment"""

    def __init__(self):
        self.major = {}
        self.minor = {}
        self.dirty = False

    def load(self, path, check=None):
        if not os.path.exists(path):
            return
        for ln, line in enumerate(open(path, encoding='latin-1'), 1):
            m = re.match(r'^([0-9A-Fa-f]+)([=:])(.*?)\s*$', line)
            if m:
                if check:
                    check(path, ln, int(m.group(1), 16), False)
                self.add(int(m.group(1), 16), m.group(3), m.group(2) == '=', mark=False)

    def add(self, addr, text, major=True, mark=True):
        (self.major if major else self.minor).setdefault(addr, []).append(text)
        if mark:
            self.dirty = True

    def save(self, path):
        with open(path, 'w', encoding='latin-1', newline='\n') as f:
            for a in sorted(set(self.major) | set(self.minor)):
                for t in self.major.get(a, []):
                    f.write('%05X=%s\n' % (a, t))
                for t in self.minor.get(a, []):
                    f.write('%05X:%s\n' % (a, t))
        self.dirty = False


# --------------------------------------------------------------------------- formats
class FormatError(Exception):
    pass


NODE_RE = re.compile(r'^(\d*)([A-Za-z])(\d*)$')
GROUP_RE = re.compile(r'^(\d*)\((.*)\)(\d*)$', re.S)
DATA_CHARS = 'xydoasSvVwigp'


def _split_top(s):
    parts, depth, cur = [], 0, ''
    for ch in s:
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth < 0:
                raise FormatError('unbalanced )')
        if ch == ',' and depth == 0:
            parts.append(cur)
            cur = ''
        else:
            cur += ch
    if depth:
        raise FormatError('unbalanced (')
    parts.append(cur)
    return parts


def parse_data_format(s):
    """Return list of nodes: (rep, char, width|None) or (rep, 'group', [nodes], None)."""
    nodes = []
    for part in _split_top(s.strip()):
        part = part.strip()
        if not part:
            raise FormatError('empty format item')
        m = GROUP_RE.match(part)
        if m:
            rep = int(m.group(1)) if m.group(1) else 1
            nodes.append((rep, 'group', parse_data_format(m.group(2)), None))
            continue
        m = NODE_RE.match(part)
        if not m or m.group(2) not in DATA_CHARS:
            raise FormatError('bad format item %r (valid chars: %s)' % (part, DATA_CHARS))
        rep = int(m.group(1)) if m.group(1) else 1
        wid = int(m.group(3)) if m.group(3) else None
        if m.group(2) == 'p':           # ROMPTR: fixed 11 nibbles, so the number after p counts repeats
            rep *= wid if wid is not None else 1
            wid = None
        nodes.append((rep, m.group(2), wid))
    return nodes


def validate_format(s):
    s = s.strip()
    if s in ('r', 'c', 'L', 'h', 'l'):
        return
    parse_data_format(s)


#   Valid formats
#   r = RPL object (prologued, PCO, or DupAndThen)
#   c = Saturn assembly code
#   L = non-prologued LIB (prologued LIB handled as RPL)
#   h = LIB hash table
#   l = LIB link table
#   data formats: x y d o a s S v V w i g, and p = ROMPTR (DOROMP, library, command: 11 nibbles; the number
#   after p is a repeat count)
class Formats:
    """ADDR:FORMAT lines.  r = RPL, c = code, otherwise a data format."""

    def __init__(self):
        self.d = {}              # every known format, including the engine's guesses
        self.keys = []           # sorted addresses of self.d
        self.saved = set()       # addresses written by save(): loaded from the file or set by a UI prompt
        self.dirty = False       # the saved set (or one of its formats) changed since the last save

    def load(self, path, check=None):
        if not os.path.exists(path):
            return
        for ln, line in enumerate(open(path, encoding='latin-1'), 1):
            m = re.match(r'^([0-9A-Fa-f]+):(\S+)\s*$', line)
            if m:
                a = int(m.group(1), 16)
                if check:
                    check(path, ln, a, False)
                try:
                    validate_format(m.group(2))
                except FormatError as ex:
                    raise DatabaseError('%s, line %d: unknown format %r at %05X (%s)'
                                        % (path, ln, m.group(2), a, ex))
                self.set(a, m.group(2), mark=False)
                self.saved.add(a)          # whatever is in the file stays in the file

    def get(self, a):
        return self.d.get(a)

    def set(self, a, f, mark=True):
        """mark=True: a format the user chose (kept in the file).  mark=False: an engine guess, usable
        for the rest of the session but never saved (unless the address is already in the file)."""
        if a not in self.d:
            bisect.insort(self.keys, a)
        if mark:
            if a not in self.saved or self.d.get(a) != f:
                self.dirty = True
            self.saved.add(a)
        self.d[a] = f

    def restore(self, a, f, saved):
        """put back a previous state (undo): format f, which was / was not a saved one"""
        if saved or a in self.saved:
            self.dirty = True
        (self.saved.add if saved else self.saved.discard)(a)
        self.d[a] = f

    def delete(self, a):
        if a in self.d:
            if a in self.saved:
                self.dirty = True
                self.saved.discard(a)
            del self.d[a]
            self.keys.remove(a)

    def next_after(self, a):
        i = bisect.bisect_right(self.keys, a)
        return self.keys[i] if i < len(self.keys) else None

    def at_or_before(self, a):
        i = bisect.bisect_right(self.keys, a)
        return self.keys[i - 1] if i else None

    def save(self, path):
        with open(path, 'w', encoding='latin-1', newline='\n') as f:
            for a in self.keys:
                if a in self.saved:
                    f.write('%05X:%s\n' % (a, self.d[a]))
        self.dirty = False


class Database:
    """Bundle of the three user databases for one ROM, or for one port object.

    ROM mode  (port=None):  <base>/symbols.gx, comments.gx, formats.gx
    port mode (port=N):     <base>/symbols.gx is loaded read-only (ROM entry names); everything
                            the user adds is kept in <base>/portN/{symbols,comments,formats}_pN.gx
                            with absolute addresses (C0000 and up).  The ROM comments/formats files
                            are not loaded and nothing is ever written to the ROM files."""

    def __init__(self, base, port=None):
        self.base = base
        self.port = port
        self.symbols = Symbols()
        self.comments = Comments()
        self.formats = Formats()
        self.hidden = 0          # ROM symbols hidden because the port object shadows their addresses

    @property
    def portdir(self):
        return os.path.join(self.base, 'port%d' % self.port)

    def path(self, kind):
        if self.port is None:
            return os.path.join(self.base, kind + '.gx')
        return os.path.join(self.portdir, '%s_p%d.gx' % (kind, self.port))

    def _check(self, path, ln, a, exempt):
        """Port files hold absolute addresses; refuse anything that looks object-relative."""
        if exempt or PORT_BASE <= a < ROM_NIBBLES:
            return
        where = '%s, line %d' % (path, ln)
        if a < PORT_SIZE:
            raise PortError('%s: address %05X looks object-relative (below 40000).  Port databases must use '
                            'absolute addresses (%05X-%05X); relative addressing is not supported yet.'
                            % (where, a, PORT_BASE, ROM_NIBBLES - 1))
        raise PortError('%s: address %05X is outside the port range %05X-%05X'
                        % (where, a, PORT_BASE, ROM_NIBBLES - 1))

    def load(self):
        if self.port is None:
            self.symbols.load(self.path('symbols'))
            self.comments.load(self.path('comments'))
            self.formats.load(self.path('formats'))
            return
        # ROM entries, read-only.  Names in C0000-FFFFF belong to the ROM bank the object shadows: hide them.
        self.hidden = self.symbols.load(os.path.join(self.base, 'symbols.gx'),
                                        skip=lambda a: PORT_BASE <= a < ROM_NIBBLES)
        self.symbols.owner = 'port'
        self.symbols.load(self.path('symbols'), self._check)
        self.comments.load(self.path('comments'), self._check)
        self.formats.load(self.path('formats'), self._check)

    def save(self, force=False):
        os.makedirs(self.base if self.port is None else self.portdir, exist_ok=True)
        only = None if self.port is None else 'port'
        if force or self.symbols.dirty:
            self.symbols.save(self.path('symbols'), only)
        if force or self.comments.dirty:
            self.comments.save(self.path('comments'))
        if force or self.formats.dirty:
            self.formats.save(self.path('formats'))
