# Change log

## v1.17.1 - 2026/12/15
- winbuild.bat stops on invalid param, added basic param has value check
- `fseek` wrapping to `my_fseek` with 64-bit offsets
- `ftell` wrapping to `my_tell` with 64-bit offsets
- bug fixes

## v1.17.0 - 2026/12/11
- .ar parsing added.
- fixed `header_parser.py` wrong `CPU_arch` type (`c_uint8` => `c_uint16`)

## v1.16.1 - 2026/12/11
- ELF Parser bug fixes
  - printer bitness / ei_class messing.
  - accepting .o files and files with stripped section headers now.
  - continuing on empty section header string table

## v1.16.0 - 2026/12/09
- PE exception table parsing.
- PE exception table unwind info parsing (`-excx`).
- Fixing CodeView debug entries of type NB10 and MTOC being parsed with RSDS offsets, 
  printing a wrong guid and path.
- PE debug table: added missing msvc types:
  `VC_FEATURE`, `POGO`, `EX_DLLCHARACTERISTICS`, `REPRO`, `ILTCG`.
- PE debug table: added .Net types.
- Linux file path expanding for non existing files.
- Parsing CLR runtime header.
- Improved .Net check.
- Cleaned/improved `PE_calculateSectionSize()`: 
  VirtualSize may be zero padded, SizeOfRawData may be rounded up to FileAlignment,
  so the lesser one is taken, or SizeOfRawData if VirtualSize is 0.
- Cleaned/improved `PE_checkSectionHeader()`. 

## v1.15.20 - 2026/12/08
- Refactoring of PE resource directory parsing to iterative while loop.
  Previously, recursive calls were used.
- Fixing `PE_Rva2Foa()` returned `RVA_2_FOA_NOT_FOUND` to 32-bit casting issues, 
  leading to out-of-bounds offsets being used.
- Fixing doubled PE start offset in the PE thunk data file bounds check.
- Refactoring pe directory parsing header includes to be less order dependent. 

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
- `PE_Rva2Foa()` computes the section range in 64 bit. The old `uint32_t` sum could wrap
  and make a section near the 4 GiB boundary unmatchable, so valid RVAs resolved as
  "not found".
- New `PE_Rva2FoaA()`: 
  converts and applies `start_file_offset` while preserving the `RVA_2_FOA_NOT_FOUND` sentinel.
- New `PE_Va2FoaA()`: 
  converts a VA to a file offset, rejecting a VA below `ImageBase` (subtraction underflowed) and an RVA that does not fit in 32 bit (cast truncated silently).
- Export table: 
  the `AddressOfFunctions`/`AddressOfNames`/`AddressOfNameOrdinals` lookups are checked, 
  and name/function lookups compare against `RVA_2_FOA_NOT_FOUND` instead of `0`.
- Export table: 
  when the name arrays do not resolve, 
  all functions are listed by ordinal instead of the table being dropped.
- DEX and PE export: 
  a table that does not fit the file is skipped, 
  not treated as a fatal error, so the rest of the file is still parsed.
- `readFileA()` takes the file size and refuses an allocation larger than the file.
- Bounding the DEX string table: 
  the data offset of each string id item is checked against the file.
- Allocating and terminating DEX strings at the number of bytes actually read.

## v1.15.18 - 2026/12/07
- Fixing Issue #1: Integer overflow in checkFileSpace() lets out-of-file offsets/sizes pass the bounds check.  
  https://github.com/fkie-cad/headerParser/issues/1
