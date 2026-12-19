Decompile the WILLY file inside the zip archive from here: [hpcalc.org](https://www.hpcalc.org/details/613)

     python hp48walk.py dis 0xC0000 END --port=6 file=WILLY

You'll probably want to make a slight edit in engine.py -- search for 'Willy' and commment
or uncomment the relevant lines so that `D0=(2)` opcodes do not get their names resolved. The
reason is the variables in Willy are 2-nibble offsets (and #00-based). The decomiler will try
to resolve the offset value as a reference to hardware I/O address (which would be wrong in
the case of this game).
