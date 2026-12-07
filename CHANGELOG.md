# Change log

## v1.15.19 - 2026/12/07
- Fixing possible 32-bit overflows in ELF header parsing.
- Refactoring
- setting linux compile to standard c17
- bool include fix
- format string fixes

## v1.15.18 - 2026/12/07
- Fixing Issue #1: Integer overflow in checkFileSpace() lets out-of-file offsets/sizes pass the bounds check.
https://github.com/fkie-cad/headerParser/issues/1