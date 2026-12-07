# Change log

## v1.15.19 - 2026/12/07
- Fixing possible 32-bit overflows in ELF header parsing.
- Refactoring
- setting linux compile to standard c17
- bool include fix
- format string fixes
- Fixing issue #2: 112-byte DEX file makes headerParser allocate and zero 4 GiB  
  https://github.com/fkie-cad/headerParser/issues/2
- Fixing issue #3: export bitmap only partially zeroed, unnamed ordinals randomly skipped  
  https://github.com/fkie-cad/headerParser/issues/3
- Bounding the export function table against the file size before allocating the handled bitmap.
- rva2fo over/underflow fixes

## v1.15.18 - 2026/12/07
- Fixing Issue #1: Integer overflow in checkFileSpace() lets out-of-file offsets/sizes pass the bounds check.  
  https://github.com/fkie-cad/headerParser/issues/1
  