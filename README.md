# decomp48
HP48 Decompiler

There are three main operations when using hp48walk.py:

1) disassemble a ROM file using an interactive interface
2) manually disassembly of an address block
3) disassembling an HP48 object


INTERACTIVE WALK MODE
------------------------------------------------------------------------
python hp48walk.py walk [--rom gxrom-r]

In this mode, the script will walk through the ROM file and try to disassemble
Saturn assembly code or RPL code starting at address 0x00000. If a format is
specified in data/formats.gx for a given address/offset, it will use the
specified format. Otherwise, it will make a guess as to whether the code at
the current position is RPL or code. If it is unable to make a guess, it will
prompt the user for a format after displaying a few lines of attempts in either
mode. PC is saved if user quits and next session resumes at saved PC. This is
only really useful if you have no pre-existing formats.gx file or are trying
to decompile an HP48 object. 


MANUALLY DISASSEMBLING AN ADDRESS RANGE
------------------------------------------------------------------------
python hp48walk.py dis START END

START and END are addresses (e.g. python hp48walk.py dis 0 0xFFFFF will attempt
to disassemble the entire ROM address space using any formats in specified in
data/formats.gx). 


DISASSEMBLE AN HP48 OBJECT
------------------------------------------------------------------------
python hp48walk.py 0xC0000 END --port=N --file FILE [--raw]

This will disassemble an HP48 object while assuming that the object resides in
the card slot 2 (address 0xC0000 through 0xFFFFF). The END address can either
be an actual address or the token END itself. It will import the file FILE into
the directory data/portN/object.hp. If formats_pN.gx, symbols_pN.gx, and
comments_pN.gx are found, these will be used in the disassembly. Usually a
single line:

     0xC0000:r

inside the formats_pN.gx file is sufficient to get the disassembly process
started. The --raw option allows for the use of a raw port file (e.g. Meta
Kernel).


DISASSEMBLING A NAMED ENTRY
------------------------------------------------------------------------
python hp48walk.py -e NAME [LEN]

Disassemble the entry NAME found in data/symbols.gx.


FORMAT SPECIFICATIONS
------------------------------------------------------------------------

r - RPL word or RPL object

c - SATURN assembly code

L - Library (non-prologued)

h - Library hash table (usually not needed)

l - Library link table (usually not needed)

x - hexadecimal (x3 would generate CON(3) #hhh)

y - relative offset (y5 means 5 nibbles are an offset)

a - ASCII (a5 means 5 ASCII letters from the next 5*2=10 nibbles)

g - GROB (8g2 means every 2 nibbles represents a row of pixels, for 8 rows)

p - ROMPTR

These format specifiers are essentially the same as those used by SADHP. This
means that the formats, symbols, and comments files should be cross-compatible
with those from SADHP. Some examples:

     3D6AA:L

specifies that an un-prologued library starts at address/offset 0x3D6AA. And

     3F384:7x12

specifies that starting at 0x3F384, decompile the ROM as 7 groups of hexadecimal
values 12 nibbles wide (output: NIBHEX nnnnnnnnnnnn applied 7 times).

The existing formats.gx, symbols.gx, and comments.gx are ROM-specific. The ones
provided are for ROM revision R. By using:

     python hp48walk.py dis 0 0xFFFFF

one can produce a disassembly of the entire ROM (revision R) with comments. Some
of the comments were pulled from SADHP. If there is no "next" format specified,
the most recently used format will be repeated.
