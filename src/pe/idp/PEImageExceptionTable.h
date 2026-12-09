#ifndef HEADER_PARSER_PE_IMAGE_EXCEPTION_TABLE_H
#define HEADER_PARSER_PE_IMAGE_EXCEPTION_TABLE_H

#include "../../Globals.h"
#include "../../utils/blockio.h"
#include "../PEImageDirectoryParserDecls.h"
#include "../PEHeader.h"
#include "../PEHeaderOffsets.h"
#include "../PEMachineTypes.h"


PE_EXCEPTION_TABLE_TYPE PE_getExceptionTableType(
    uint16_t machine,
    size_t* entry_size
);

int PE_parseImageExceptionTable(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    SVAS* svas,
    uint16_t machine,
    size_t start_file_offset,
    size_t* abs_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_l,
    uint8_t* block_s,
    int extended
);

int PE_fillExceptionTableEntry(
    PE_IMAGE_EXCEPTION_TABLE_ENTRY* entry,
    PE_EXCEPTION_TABLE_TYPE type,
    uint8_t* ptr
);

int PE_parseUnwindInfo(
    size_t unwind_fo,
    size_t start_file_offset,
    size_t file_size,
    SVAS* svas,
    uint16_t nr_of_sections,
    FILE* fp,
    uint8_t* block_s
);



PE_EXCEPTION_TABLE_TYPE PE_getExceptionTableType(
    uint16_t machine,
    size_t* entry_size
)
{
    switch ( machine )
    {
        case IMAGE_FILE_MACHINE_R3000:
        case IMAGE_FILE_MACHINE_R3000_BE:
        case IMAGE_FILE_MACHINE_R4000:
        case IMAGE_FILE_MACHINE_R10000:
        case IMAGE_FILE_MACHINE_WCEMIPSV2:
        case IMAGE_FILE_MACHINE_MIPS16:
        case IMAGE_FILE_MACHINE_MIPSFPU:
        case IMAGE_FILE_MACHINE_MIPSFPU16:
            *entry_size = PE_IMAGE_MIPS_EXCEPTION_TABLE_ENTRY_SIZE;
            return PE_EXCEPTION_TABLE_TYPE_MIPS32;

        case IMAGE_FILE_MACHINE_ARM:
        case IMAGE_FILE_MACHINE_THUMB:
        case IMAGE_FILE_MACHINE_POWERPC:
        case IMAGE_FILE_MACHINE_POWERPCFP:
        case IMAGE_FILE_MACHINE_SH3:
        case IMAGE_FILE_MACHINE_SH3DSP:
        case IMAGE_FILE_MACHINE_SH3E:
        case IMAGE_FILE_MACHINE_SH4:
        case IMAGE_FILE_MACHINE_SH5:
            *entry_size = PE_IMAGE_ARM_EXCEPTION_TABLE_ENTRY_SIZE;
            return PE_EXCEPTION_TABLE_TYPE_ARM_CE;

        case IMAGE_FILE_MACHINE_ARMNT:
        case IMAGE_FILE_MACHINE_ARM64:
            *entry_size = PE_IMAGE_ARM_EXCEPTION_TABLE_ENTRY_SIZE;
            return PE_EXCEPTION_TABLE_TYPE_ARM_NT;

        case IMAGE_FILE_MACHINE_AMD64:
        case IMAGE_FILE_MACHINE_IA64:
            *entry_size = PE_IMAGE_X64_EXCEPTION_TABLE_ENTRY_SIZE;
            return PE_EXCEPTION_TABLE_TYPE_X64;

        default:
            *entry_size = PE_IMAGE_X64_EXCEPTION_TABLE_ENTRY_SIZE;
            return PE_EXCEPTION_TABLE_TYPE_UNKNOWN;
    }
}

int PE_parseImageExceptionTable(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    SVAS* svas,
    uint16_t machine,
    size_t start_file_offset,
    size_t* abs_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_l,
    uint8_t* block_s,
    int extended
)
{
    size_t table_fo;
    size_t offset;
    size_t dte_offset;
    size_t size;
    size_t entry_size = 0;
    size_t begin_fo;
    size_t end_fo;
    size_t unwind_fo;
    uint8_t* ptr = NULL;
    uint32_t entry_id = 0;
    uint32_t nr_of_entries = 0;
    int s = 0;
    PE_IMAGE_EXCEPTION_TABLE_ENTRY entry;
    PE_EXCEPTION_TABLE_TYPE type;

    if ( oh->NumberOfRvaAndSizes <= IMG_DIR_ENTRY_EXCEPTION )
    {
        header_error("ERROR: Data Directory too small for EXCEPTION entry!\n");
        return -1;
    }

    PEDataDirectory* dte = &oh->DataDirectory[IMG_DIR_ENTRY_EXCEPTION];

    type = PE_getExceptionTableType(machine, &entry_size);
    if ( type == PE_EXCEPTION_TABLE_TYPE_UNKNOWN )
        header_info("INFO: Unknown exception table format for machine 0x%x, assuming x64 layout.\n", machine);

    table_fo = PE_getDataDirectoryEntryFileOffset(oh->DataDirectory, IMG_DIR_ENTRY_EXCEPTION, nr_of_sections, "Exception", svas);
    if ( table_fo == RVA_2_FOA_NOT_FOUND )
        return -3;

    offset = table_fo;

    // read new block to ease up offsetting
    if ( !checkFileSpace(offset, start_file_offset, entry_size, file_size) )
        return -1;

    *abs_file_offset = offset + start_file_offset;
    size = readFile(fp, *abs_file_offset, BLOCKSIZE_LARGE, block_l);
    if ( size == 0 )
        return -2;
    offset = 0;
    dte_offset = 0;
    nr_of_entries = (uint32_t)(dte->Size / entry_size);

    debug_info("abs_file_offset: 0x%zx\n", *abs_file_offset);
    debug_info("dte->Size: 0x%x\n", dte->Size);
    debug_info("entry_size: 0x%zx\n", entry_size);
    debug_info("nr_of_entries: 0x%x\n", nr_of_entries);

    if ( dte->Size % entry_size != 0 )
        header_info("INFO: Exception table size (0x%x) is not a multiple of the entry size (0x%zx)!\n", dte->Size, entry_size);

    PE_printExceptionTableHeader(nr_of_entries);

    while ( dte_offset + entry_size <= dte->Size )
    {
        if ( !checkFileSpace(offset, *abs_file_offset, entry_size, file_size) )
            return -1;
        if ( !checkLargeBlockSpace(&offset, abs_file_offset, entry_size, block_l, fp) )
            return -2;
        ptr = &block_l[offset];

        s = PE_fillExceptionTableEntry(&entry, type, ptr);
        if ( s != 0 )
            break;

        begin_fo = PE_Rva2FoaA(entry.BeginAddress, start_file_offset, svas, nr_of_sections);
        end_fo = PE_Rva2FoaA(entry.EndAddress, start_file_offset, svas, nr_of_sections);
        unwind_fo = PE_Rva2FoaA(entry.UnwindInformation, start_file_offset, svas, nr_of_sections);

        PE_printExceptionTableEntry(&entry, type, entry_id + 1, nr_of_entries,
                                    (*abs_file_offset) + offset,
                                    begin_fo, end_fo, unwind_fo);

        if ( extended
          && machine == IMAGE_FILE_MACHINE_AMD64
          && entry.UnwindInformation != 0
          && unwind_fo != RVA_2_FOA_NOT_FOUND )
        {
            PE_parseUnwindInfo(unwind_fo, start_file_offset, file_size, svas, nr_of_sections, fp, block_s);
        }

        dte_offset += entry_size;
        offset += entry_size;
        entry_id++;
    }
    printf("\n");

    return 0;
}

int PE_fillExceptionTableEntry(
    PE_IMAGE_EXCEPTION_TABLE_ENTRY* entry,
    PE_EXCEPTION_TABLE_TYPE type,
    uint8_t* ptr
)
{
    struct _PE_IMAGE_EXCEPTION_TABLE_ENTRY_OFFSETS offsets = PeImageExceptionTableEntryOffsets;

    memset(entry, 0, sizeof(*entry));

    entry->BeginAddress = GetIntXValueAtOffset(uint32_t, ptr, offsets.BeginAddress);

    switch ( type )
    {
        case PE_EXCEPTION_TABLE_TYPE_MIPS32:
            entry->EndAddress = GetIntXValueAtOffset(uint32_t, ptr, offsets.EndAddress);
            entry->ExceptionHandler = GetIntXValueAtOffset(uint32_t, ptr, offsets.ExceptionHandler);
            entry->HandlerData = GetIntXValueAtOffset(uint32_t, ptr, offsets.HandlerData);
            entry->PrologEndAddress = GetIntXValueAtOffset(uint32_t, ptr, offsets.PrologEndAddress);
            break;

        case PE_EXCEPTION_TABLE_TYPE_ARM_CE:
        case PE_EXCEPTION_TABLE_TYPE_ARM_NT:
            entry->Flags = GetIntXValueAtOffset(uint32_t, ptr, offsets.Flags);
            break;

        default:
            entry->EndAddress = GetIntXValueAtOffset(uint32_t, ptr, offsets.EndAddress);
            entry->UnwindInformation = GetIntXValueAtOffset(uint32_t, ptr, offsets.UnwindInformation);
            break;
    }

    return 0;
}

static uint8_t PE_getUnwindCodeSlots(PE_UNWIND_CODE* uc)
{
    switch ( uc->UnwindOp )
    {
        case UWOP_ALLOC_LARGE: return ( uc->OpInfo == 0 ) ? 2 : 3;
        case UWOP_SAVE_NONVOL: return 2;
        case UWOP_SAVE_NONVOL_FAR: return 3;
        case UWOP_EPILOG: return 2;
        case UWOP_SPARE_CODE: return 3;
        case UWOP_SAVE_XMM128: return 2;
        case UWOP_SAVE_XMM128_FAR: return 3;
        default: return 1;
    }
}

int PE_parseUnwindInfo(
    size_t unwind_fo,
    size_t start_file_offset,
    size_t file_size,
    SVAS* svas,
    uint16_t nr_of_sections,
    FILE* fp,
    uint8_t* block_s
)
{
    struct _PE_UNWIND_INFO_OFFSETS offsets = PeUnwindInfoOffsets;
    PE_UNWIND_INFO ui;
    PE_UNWIND_CODE uc;
    PE_UNWIND_CODE slot;
    PE_IMAGE_EXCEPTION_TABLE_ENTRY chain;
    size_t abs_offset;
    size_t offset;
    size_t tail_fo;
    size_t size;
    size_t handler_fo;
    size_t chain_fo;
    uint8_t* ptr = NULL;
    uint8_t vf;
    uint8_t fr;
    uint8_t tmp;
    uint8_t slots;
    uint8_t code_id;
    uint8_t i;
    uint16_t consumed;
    uint32_t value;
    uint32_t depth;

    for ( depth = 0; depth < PE_UNWIND_INFO_MAX_CHAIN_DEPTH; depth++ )
    {
        if ( !checkFileSpace(0, unwind_fo, PE_UNWIND_INFO_HEADER_SIZE, file_size) )
            return -1;

        abs_offset = unwind_fo;
        size = readFile(fp, abs_offset, BLOCKSIZE_SMALL, block_s);
        if ( size == 0 )
            return -2;
        offset = 0;
        ptr = &block_s[offset];
        memset(&ui, 0, sizeof(ui));

        vf = GetIntXValueAtOffset(uint8_t, ptr, offsets.VersionFlags);
        fr = GetIntXValueAtOffset(uint8_t, ptr, offsets.FrameRegisterOffset);
        ui.Version = vf & 0x7;
        ui.Flags = (vf >> 3) & 0x1F;
        ui.SizeOfProlog = GetIntXValueAtOffset(uint8_t, ptr, offsets.SizeOfProlog);
        ui.CountOfCodes = GetIntXValueAtOffset(uint8_t, ptr, offsets.CountOfCodes);
        ui.FrameRegister = fr & 0xF;
        ui.FrameOffset = (fr >> 4) & 0xF;

        PE_printUnwindInfo(&ui, depth, abs_offset);

        if ( ui.Version != 1 && ui.Version != 2 )
        {
            header_info("INFO: Unsupported unwind info version %u!\n", ui.Version);
            return -4;
        }

        offset = offsets.UnwindCode;
        consumed = 0;
        code_id = 0;
        while ( consumed < ui.CountOfCodes )
        {
            if ( !checkFileSpace(offset, abs_offset, PE_UNWIND_CODE_SIZE, file_size) )
                return -1;
            if ( !checkStandardBlockSpace(&offset, &abs_offset, PE_UNWIND_CODE_SIZE, block_s, fp) )
                return -2;
            ptr = &block_s[offset];

            memset(&uc, 0, sizeof(uc));
            tmp = GetIntXValueAtOffset(uint8_t, ptr, 1);
            uc.CodeOffset = GetIntXValueAtOffset(uint8_t, ptr, 0);
            uc.UnwindOp = tmp & 0xF;
            uc.OpInfo = (tmp >> 4) & 0xF;

            slots = PE_getUnwindCodeSlots(&uc);
            if ( consumed + slots > ui.CountOfCodes )
            {
                header_info("INFO: Unwind code 0x%x exceeds the code array!\n", uc.UnwindOp);
                break;
            }

            offset += PE_UNWIND_CODE_SIZE;
            value = 0;
            // the remaining slots of a code are plain operand words
            for ( i = 1; i < slots; i++ )
            {
                if ( !checkFileSpace(offset, abs_offset, PE_UNWIND_CODE_SIZE, file_size) )
                    return -1;
                if ( !checkStandardBlockSpace(&offset, &abs_offset, PE_UNWIND_CODE_SIZE, block_s, fp) )
                    return -2;
                slot.FrameOffset = GetIntXValueAtOffset(uint16_t, &block_s[offset], 0);
                value |= ((uint32_t)slot.FrameOffset) << (16 * (i - 1));
                offset += PE_UNWIND_CODE_SIZE;
            }

            // scale the operands that are stored as a unit count
            if ( uc.UnwindOp == UWOP_ALLOC_SMALL )
                value = ((uint32_t)uc.OpInfo * 8) + 8;
            else if ( uc.UnwindOp == UWOP_ALLOC_LARGE && uc.OpInfo == 0 )
                value *= 8;
            else if ( uc.UnwindOp == UWOP_SAVE_NONVOL )
                value *= 8;
            else if ( uc.UnwindOp == UWOP_SAVE_XMM128 )
                value *= 16;
            
            code_id++;
            PE_printUnwindCode(
                code_id, 
                (uint8_t)(consumed + 1), 
                slots, 
                ui.CountOfCodes, 
                &uc, 
                value, 
                &ui
            );

            consumed = (uint16_t)(consumed + slots);
        }

        // the code array is padded to an even number of slots
        tail_fo = unwind_fo + PE_UNWIND_INFO_HEADER_SIZE
                + (size_t)((ui.CountOfCodes + 1) & ~1) * PE_UNWIND_CODE_SIZE;

        if ( ui.Flags & UNW_FLAG_CHAININFO )
        {
            // the chained info is a full exception table entry
            if ( !checkFileSpace(0, tail_fo, PE_IMAGE_X64_EXCEPTION_TABLE_ENTRY_SIZE, file_size) )
                return -1;
            size = readFile(fp, tail_fo, BLOCKSIZE_SMALL, block_s);
            if ( size == 0 )
                return -2;

            PE_fillExceptionTableEntry(&chain, PE_EXCEPTION_TABLE_TYPE_X64, block_s);

            if ( chain.UnwindInformation == 0 )
            {
                PE_printUnwindChain(&chain, RVA_2_FOA_NOT_FOUND);
                return 0;
            }

            chain_fo = PE_Rva2FoaA(chain.UnwindInformation, start_file_offset, svas, nr_of_sections);
            PE_printUnwindChain(&chain, chain_fo);
            if ( chain_fo == RVA_2_FOA_NOT_FOUND )
                return -3;

            unwind_fo = chain_fo;
            continue;
        }

        if ( ui.Flags & (UNW_FLAG_EHANDLER|UNW_FLAG_UHANDLER) )
        {
            if ( !checkFileSpace(0, tail_fo, sizeof(uint32_t), file_size) )
                return -1;
            size = readFile(fp, tail_fo, BLOCKSIZE_SMALL, block_s);
            if ( size == 0 )
                return -2;

            ui.ExceptionHandler = GetIntXValueAtOffset(uint32_t, block_s, 0);
            // the handler specific data directly follows the handler rva,
            // but is not guaranteed to be present
            if ( size >= 2*sizeof(uint32_t)
              && checkFileSpace(0, tail_fo, 2*sizeof(uint32_t), file_size) )
                ui.ExceptionData = GetIntXValueAtOffset(uint32_t, block_s, sizeof(uint32_t));

            handler_fo = PE_Rva2FoaA(ui.ExceptionHandler, start_file_offset, svas, nr_of_sections);
            PE_printUnwindHandler(&ui, handler_fo);
        }

        return 0;
    }

    header_info("INFO: Unwind info chain too deep!\n");
    return -5;
}

#endif
