none

The APTS-HO-010 stand-in now creates its export folder at the first export and removes it on `close()`, which can be called twice. A test of the violating stand-ins closed none of them and leaked a folder per run. Test support only, no change to a command or an output.
