## CREATING AN HP48 ROM FILE USING DEBUG4X

 1. Create a new project in DEBUG4X and name it `ROM48.HPP` (can use any
    name).

 2. In the `Project Data` tab, select `"The project is for HP48"` and make
    sure there are no other options selected.

 3. In the `Files` tab, add your source ROM source file. As an example,
    we will use the filename `ROM48.S`.

 4. In the `Compilation` tab, enter `-H` in the box under SASM parameters.
    This option tells the SASM compiler to create an object file while
    excluding the header and symbols.

 5. Also, in the `Compilation` tab, **uncheck** `Use Standard File` (we do not
    want to build the ROM using a pre-exising entries file).

 6. Save the project file.

 7. Back to the `Files` tab: double-click on the `ROM48.S` file to open
    the source file in the editor (or manually open the source file).
    Press `CTRL-F9` in the editor window (or select `Compilation` > `Build
    File`) to build the ROM. (Even though we created a project file, we
    are not actually building a project.) The the compilation is done,
    the ROM file will be in the file named `ROM48.O` (512Kb)


## TROUBLESHOOTING

 *  The only permissable error in the ROM48.L file is:

        "*** ERROR: PC wrapped around to 00000 ***"

    This is due to the fact that compiler expects any compiled object
    to fit within the address space (between 0x00000 and 0xFFFFF) and
    a full ROM file fills up the entire space exactly.

 *  Building a ROM file that uses reserved RAM entries will require a
    RAM entries file. Minimally, this would be a file containing the
    equates for entries whose address lie between `0x80000` and `0x90000`
    if building for the HP48G/GX, or between `0x70000` and `0x80000` for
    the HP48S/SX. The official `rammap.a` file is an example, although
    using a file with hard-coded equates suffices as well. (Or one
    could also explicitly list the equates in the ROM source file.)

 *  If your source code uses named constants (e.g. `=allkeys`) then you
    will have to use an equate for those constants (these equates can 
    be stored in a separate include file like any other entires file).

If you decompiled ROM-R and want to re-compile back into a ROM file,
you can use include the two `.a` files (`io_ram.a` and `constants.a`). Just use
the guide above and it the decompiled ROM source should re-compile to
a byte-equal ROM file.
