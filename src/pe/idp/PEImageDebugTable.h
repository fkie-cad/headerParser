#ifndef HEADER_PARSER_PE_IMAGE_DEBUG_TABLE_H
#define HEADER_PARSER_PE_IMAGE_DEBUG_TABLE_H

#include "../PEImageDirectoryParserDecls.h"


int PE_fillDebugTableEntry(
    PE_DEBUG_TABLE_ENTRY* entry,
    size_t offset,
    uint8_t* ptr
);

int PE_parseCodeViewDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    size_t* abs_file_offset,
    FILE* fp,
    uint8_t* block_s
);

int PE_parseVcFeatureDbgH(PE_DEBUG_TABLE_ENTRY* dte, size_t file_size, size_t start_file_offset, FILE* fp, uint8_t* block_s);
int PE_parsePogoDbgH(PE_DEBUG_TABLE_ENTRY* dte, size_t file_size, size_t start_file_offset, FILE* fp, uint8_t* block_s);
int PE_parseExDllCharacteristicsDbgH(PE_DEBUG_TABLE_ENTRY* dte, size_t file_size, size_t start_file_offset, FILE* fp, uint8_t* block_s);

int PE_parseEmbededPdbDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
);

int PE_parsePdbCheckSumDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
);

int PE_parseR2rPerfMapDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
);

int PE_parseImageDebugTable(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    SVAS* svas,
    uint8_t bitness,
    size_t start_file_offset,
    size_t* abs_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_l,
    uint8_t* block_s,
    int extended
);



int PE_parseImageDebugTable(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    SVAS* svas,
    uint8_t bitness,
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
    uint8_t* ptr = NULL;
    uint32_t entry_id = 0;
    int s = 0;
    
    if ( oh->NumberOfRvaAndSizes <= IMG_DIR_ENTRY_DEBUG )
    {
        header_error("ERROR: Data Directory too small for DEBUG entry!\n");
        return -5;
    }

    PEDataDirectory* dte = &oh->DataDirectory[IMG_DIR_ENTRY_DEBUG];

    PE_DEBUG_TABLE_ENTRY entry;
    size_t entry_size = PE_DEBUG_TABLE_ENTRY_SIZE;
    uint32_t nr_of_entries;

    table_fo = PE_getDataDirectoryEntryFileOffset(oh->DataDirectory, IMG_DIR_ENTRY_DEBUG, nr_of_sections, "Debug", svas);
    if ( table_fo == RVA_2_FOA_NOT_FOUND )
        return -3;

    offset = table_fo;

    // read new  block to ease up offsetting
    if ( !checkFileSpace(offset, start_file_offset, dte->Size, file_size) )
        return -1;

    *abs_file_offset = offset + start_file_offset;
    size = readFile(fp, *abs_file_offset, BLOCKSIZE_LARGE, block_l);
    if (size == 0)
        return -2;
    offset = 0;
    dte_offset = 0;
    nr_of_entries = (uint32_t)(dte->Size/entry_size);

    debug_info("offset: 0x%zx\n", offset);
    debug_info("abs_file_offset: 0x%zx\n", *abs_file_offset);
    debug_info("start_file_offset: 0x%zx\n", start_file_offset);
    debug_info("dte->Size: 0x%x\n", dte->Size);
    debug_info("nrEntries: 0x%x\n", nr_of_entries);

    PE_printDebugTableHeader();

    while ( dte_offset < dte->Size )
    {
        if ( !checkFileSpace(offset, start_file_offset, dte->Size - dte_offset, file_size) )
            return -1;
        if ( !checkLargeBlockSpace(&offset, abs_file_offset, dte->Size - dte_offset, block_l, fp) )
            return -2;
        ptr = &block_l[offset];
       
    debug_info("offset: 0x%zx\n", offset);
    debug_info("abs_file_offset: 0x%zx\n", *abs_file_offset);
    debug_info("dte->Size: 0x%x\n", dte->Size);
    debug_info("nrEntries: 0x%x\n", nr_of_entries);

        s = PE_fillDebugTableEntry(&entry, offset, ptr);
        if ( s != 0 )
            break;

        PE_printDebugTableEntry(&entry, entry_id+1, nr_of_entries, (*abs_file_offset)+offset);

        if ( extended )
        {
            switch ( entry.Type )
            {
                case PE_IMAGE_DEBUG_TYPE_CODEVIEW:
                    PE_parseCodeViewDbgH(&entry, file_size, start_file_offset, abs_file_offset, fp, block_s);
                    break;

                case PE_IMAGE_DEBUG_TYPE_VC_FEATURE:
                    PE_parseVcFeatureDbgH(&entry, file_size, start_file_offset, fp, block_s);
                    break;

                case PE_IMAGE_DEBUG_TYPE_POGO:
                    PE_parsePogoDbgH(&entry, file_size, start_file_offset, fp, block_s);
                    break;

                case PE_IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS:
                    PE_parseExDllCharacteristicsDbgH(&entry, file_size, start_file_offset, fp, block_s);
                    break;

                case PE_IMAGE_DEBUG_TYPE_REPRO:
                    PE_printPresenceOnlyDbgH("Reproducible (deterministic) build", &entry);
                    break;

                case PE_IMAGE_DEBUG_TYPE_ILTCG:
                    PE_printPresenceOnlyDbgH("Incremental link time code generation", &entry);
                    break;
                    
                case PE_IMAGE_DEBUG_TYPE_EMBEDED_PDB:
                    PE_parseEmbededPdbDbgH(&entry, file_size, start_file_offset, fp, block_s);
                    break;

                case PE_IMAGE_DEBUG_TYPE_PDB_CHECK_SUM:
                    PE_parsePdbCheckSumDbgH(&entry, file_size, start_file_offset, fp, block_s);
                    break;

                case PE_IMAGE_DEBUG_TYPE_R2R_PERF_MAP:
                    PE_parseR2rPerfMapDbgH(&entry, file_size, start_file_offset, fp, block_s);
                    break;
                    
                default:
                    break;
            }
        }

        dte_offset += entry_size;
        offset += entry_size;
        entry_id++;
    }
    printf("\n");

    return 0;
}

int PE_fillDebugTableEntry(
    PE_DEBUG_TABLE_ENTRY* entry,
    size_t offset,
    uint8_t* ptr
)
{
    memset(entry, 0, PE_DEBUG_TABLE_ENTRY_SIZE);

    entry->Characteristics = GetIntXValueAtOffset(uint32_t, ptr, PeImageDebugTableEntryOffsets.Characteristics);
    entry->TimeDateStamp = GetIntXValueAtOffset(uint32_t, ptr, PeImageDebugTableEntryOffsets.TimeDateStamp);
    entry->MajorVersion = GetIntXValueAtOffset(uint16_t, ptr, PeImageDebugTableEntryOffsets.MajorVersion);
    entry->MinorVersion = GetIntXValueAtOffset(uint16_t, ptr, PeImageDebugTableEntryOffsets.MinorVersion);
    entry->Type = GetIntXValueAtOffset(uint32_t, ptr, PeImageDebugTableEntryOffsets.Type);
    entry->SizeOfData = GetIntXValueAtOffset(uint32_t, ptr, PeImageDebugTableEntryOffsets.SizeOfData);
    entry->AddressOfRawData = GetIntXValueAtOffset(uint32_t, ptr, PeImageDebugTableEntryOffsets.AddressOfRawData);
    entry->PointerToRawData = GetIntXValueAtOffset(uint32_t, ptr, PeImageDebugTableEntryOffsets.PointerToRawData);

    return 0;
}

int PE_parseCodeViewDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    size_t* abs_file_offset,
    FILE* fp,
    uint8_t* block_s
)
{
    size_t size;
    size_t offset;
    size_t min_size;
    size_t i;
    size_t term;
    PE_CODEVIEW_DBG_H entry;
    PE_CODEVIEW_TYPE type;
    const struct _PE_CODEVIEW_DBG_H_OFFSETS* offsets;
    uint8_t* ptr = NULL;

    if ( dte->PointerToRawData == 0 )
    {
        header_info("INFO: CodeView entry has no PointerToRawData!\n");
        return -4;
    }

    if ( !checkFileSpace(dte->PointerToRawData, start_file_offset, dte->SizeOfData, file_size) )
        return -1;

    offset = dte->PointerToRawData + start_file_offset;
    size = readFile(fp, offset, BLOCKSIZE_SMALL, block_s);
    if ( size == 0 )
        return -2;
    ptr = block_s;
    // bound the path to the record, not to the block
    term = ( (size_t)dte->SizeOfData < size ) ? (size_t)dte->SizeOfData : size;
    if ( term >= BLOCKSIZE_SMALL )
        term = BLOCKSIZE_SMALL - 1;
    block_s[term] = 0;

    memset(&entry, 0, sizeof(entry));
    entry.Signature = GetIntXValueAtOffset(uint32_t, ptr, 0);

    switch ( entry.Signature )
    {
        case PE_RDS_SIG:
            type = PE_CODEVIEW_TYPE_RSDS;
            offsets = &PeCodeViewRsdsOffsets;
            min_size = PE_CODEVIEW_RSDS_MIN_SIZE;
            break;

        case PE_NB10_SIG:
            type = PE_CODEVIEW_TYPE_NB10;
            offsets = &PeCodeViewNb10Offsets;
            min_size = PE_CODEVIEW_NB10_MIN_SIZE;
            break;

        case PE_MTOC_SIG:
            type = PE_CODEVIEW_TYPE_MTOC;
            offsets = &PeCodeViewMtocOffsets;
            min_size = PE_CODEVIEW_MTOC_MIN_SIZE;
            break;

        default:
            header_info("INFO: Unsupported CodeView signature 0x%x!\n", entry.Signature);
            return -3;
    }

    // the path needs at least a terminating zero behind the fixed part
    if ( dte->SizeOfData <= min_size || size <= min_size )
    {
        header_info("INFO: CodeView data of 0x%x bytes too small for %s!\n",
                    dte->SizeOfData, PE_getCodeViewTypeString(type));
        return -5;
    }

    if ( type == PE_CODEVIEW_TYPE_RSDS || type == PE_CODEVIEW_TYPE_MTOC )
    {
        for ( i = 0; i < GUID_BIN_SIZE; i++ )
            entry.Guid[i] = GetIntXValueAtOffset(uint8_t, ptr, offsets->Guid+i);
    }

    if ( type == PE_CODEVIEW_TYPE_NB10 )
    {
        entry.Offset = GetIntXValueAtOffset(uint32_t, ptr, offsets->Offset);
        entry.TimeDateStamp = GetIntXValueAtOffset(uint32_t, ptr, offsets->TimeDateStamp);
    }

    if ( type == PE_CODEVIEW_TYPE_RSDS || type == PE_CODEVIEW_TYPE_NB10 )
        entry.Age = GetIntXValueAtOffset(uint32_t, ptr, offsets->Age);

    entry.PathPtr = (char*)&ptr[offsets->Path];

    PE_printCodeViewDbgH(&entry, type, offsets, start_file_offset);

    return 0;
}

// the preamble every typed debug entry needs:
// a usable raw data pointer, enough data for the type, and strings bounded to the record
static int PE_readDbgData(
    PE_DEBUG_TABLE_ENTRY* dte,
    uint32_t min_size,
    const char* label,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s,
    size_t* read_size
)
{
    size_t offset;
    size_t size;
    size_t term;

    if ( dte->PointerToRawData == 0 )
    {
        header_info("INFO: %s entry has no PointerToRawData!\n", label);
        return -4;
    }

    if ( dte->SizeOfData < min_size )
    {
        header_info("INFO: %s data of 0x%x bytes too small!\n", label, dte->SizeOfData);
        return -5;
    }

    if ( !checkFileSpace(dte->PointerToRawData, start_file_offset, dte->SizeOfData, file_size) )
        return -1;

    offset = dte->PointerToRawData + start_file_offset;
    size = readFile(fp, offset, BLOCKSIZE_SMALL, block_s);
    if ( size == 0 )
        return -2;

    term = ( (size_t)dte->SizeOfData < size ) ? (size_t)dte->SizeOfData : size;
    if ( term >= BLOCKSIZE_SMALL )
        term = BLOCKSIZE_SMALL - 1;
    block_s[term] = 0;

    *read_size = size;

    return 0;
}

int PE_parseVcFeatureDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
)
{
    struct _PE_VC_FEATURE_DBG_H_OFFSETS offsets = PeVcFeatureDbgHOffsets;
    PE_VC_FEATURE_DBG_H entry;
    size_t size;
    int s;

    s = PE_readDbgData(dte, PE_VC_FEATURE_DBG_H_SIZE, "VC Feature", start_file_offset, file_size, fp, block_s, &size);
    if ( s != 0 )
        return s;

    entry.PreVCplusplusCount = GetIntXValueAtOffset(uint32_t, block_s, offsets.PreVCplusplusCount);
    entry.CAndCplusplusCount = GetIntXValueAtOffset(uint32_t, block_s, offsets.CAndCplusplusCount);
    entry.GuardStackCount = GetIntXValueAtOffset(uint32_t, block_s, offsets.GuardStackCount);
    entry.SdlCount = GetIntXValueAtOffset(uint32_t, block_s, offsets.SdlCount);
    entry.GuardCount = GetIntXValueAtOffset(uint32_t, block_s, offsets.GuardCount);

    PE_printVcFeatureDbgH(&entry, dte->PointerToRawData + start_file_offset);

    return 0;
}

int PE_parsePogoDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
)
{
    struct _PE_POGO_DBG_H_OFFSETS offsets = PePogoDbgHOffsets;
    PE_POGO_DBG_H_ENTRY entry;
    size_t base_fo;
    size_t entry_fo;
    size_t size;
    size_t term;
    size_t name_ln;
    uint32_t pos;
    uint32_t sig;
    uint32_t entry_id = 0;
    uint8_t sig_a[4];
    int s;

    s = PE_readDbgData(dte, PE_POGO_DBG_H_SIG_SIZE + PE_POGO_DBG_H_ENTRY_MIN_SIZE, "POGO", start_file_offset, file_size, fp, block_s, &size);
    if ( s != 0 )
        return s;

    base_fo = dte->PointerToRawData + start_file_offset;
    sig = GetIntXValueAtOffset(uint32_t, block_s, offsets.Signature);
    memcpy(sig_a, &block_s[offsets.Signature], 4);
    PE_printPogoDbgHHeader(sig, sig_a, base_fo);

    pos = PE_POGO_DBG_H_SIG_SIZE;
    while ( pos + PE_POGO_DBG_H_ENTRY_MIN_SIZE <= dte->SizeOfData )
    {
        // a fresh block per entry, so a name never crosses the block end
        entry_fo = base_fo + pos;
        size = readFile(fp, entry_fo, BLOCKSIZE_SMALL, block_s);
        if ( size == 0 )
            return -2;

        term = dte->SizeOfData - pos;
        if ( term > size )
            term = size;
        if ( term >= BLOCKSIZE_SMALL )
            term = BLOCKSIZE_SMALL - 1;
        block_s[term] = 0;

        entry.Rva = GetIntXValueAtOffset(uint32_t, block_s, offsets.Rva);
        entry.Size = GetIntXValueAtOffset(uint32_t, block_s, offsets.Size);
        entry.NamePtr = (char*)&block_s[offsets.Name];

        PE_printPogoDbgHEntry(&entry, ++entry_id, entry_fo);

        name_ln = strlen(entry.NamePtr);
        pos += (uint32_t)(offsets.Name + name_ln + 1);
        pos = (pos + 3) & ~3u; // the next entry starts 4 byte aligned
    }

    return 0;
}

int PE_parseExDllCharacteristicsDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
)
{
    size_t size;
    uint32_t flags;
    int s;

    s = PE_readDbgData(dte, sizeof(uint16_t), "Extended DLL Characteristics", start_file_offset, file_size, fp, block_s, &size);
    if ( s != 0 )
        return s;

    // documented as a dword, but seen as a word
    if ( dte->SizeOfData >= PE_EX_DLLCHARACTERISTICS_DBG_H_SIZE )
        flags = GetIntXValueAtOffset(uint32_t, block_s, 0);
    else
        flags = GetIntXValueAtOffset(uint16_t, block_s, 0);

    PE_printExDllCharacteristicsDbgH(flags);

    return 0;
}

int PE_parseEmbededPdbDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
)
{
    struct _PE_EMBEDED_PDB_DBG_H_OFFSETS offsets = PeEmbededPdbDbgHOffsets;
    PE_EMBEDED_PDB_DBG_H entry;
    size_t size;
    int s;

    s = PE_readDbgData(dte, PE_EMBEDED_PDB_DBG_H_MIN_SIZE, "Embedded PDB", start_file_offset, file_size, fp, block_s, &size);
    if ( s != 0 )
        return s;

    entry.Signature = GetIntXValueAtOffset(uint32_t, block_s, offsets.Signature);
    if ( entry.Signature != PE_MPDB_SIG )
    {
        header_info("INFO: Unsupported embedded pdb signature 0x%x!\n", entry.Signature);
        return -3;
    }
    entry.UncompressedSize = GetIntXValueAtOffset(uint32_t, block_s, offsets.UncompressedSize);

    // the deflate stream itself is not expanded
    PE_printEmbededPdbDbgH(&entry, dte->SizeOfData - offsets.PortablePdbImage, dte->PointerToRawData + start_file_offset);

    return 0;
}

int PE_parsePdbCheckSumDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
)
{
    PE_PDB_CHECK_SUM_DBG_H entry;
    size_t size;
    size_t name_ln;
    int s;

    s = PE_readDbgData(dte, PE_PDB_CHECK_SUM_DBG_H_MIN_SIZE, "PDB Checksum", start_file_offset, file_size, fp, block_s, &size);
    if ( s != 0 )
        return s;

    entry.AlgorithmName = (char*)block_s;
    name_ln = strlen(entry.AlgorithmName);
    if ( name_ln + 1 >= dte->SizeOfData )
    {
        header_info("INFO: PDB Checksum has no checksum behind the algorithm name!\n");
        return -5;
    }
    entry.Checksum = &block_s[name_ln+1];

    PE_printPdbCheckSumDbgH(&entry, (uint32_t)(dte->SizeOfData - name_ln - 1), dte->PointerToRawData + start_file_offset);

    return 0;
}

int PE_parseR2rPerfMapDbgH(
    PE_DEBUG_TABLE_ENTRY* dte,
    size_t file_size,
    size_t start_file_offset,
    FILE* fp,
    uint8_t* block_s
)
{
    struct _PE_R2R_PERF_MAP_DBG_H_OFFSETS offsets = PeR2rPerfMapDbgHOffsets;
    PE_R2R_PERF_MAP_DBG_H entry;
    size_t size;
    size_t i;
    int s;

    s = PE_readDbgData(dte, PE_R2R_PERF_MAP_DBG_H_MIN_SIZE, "R2R PerfMap", start_file_offset, file_size, fp, block_s, &size);
    if ( s != 0 )
        return s;

    entry.Magic = GetIntXValueAtOffset(uint32_t, block_s, offsets.Magic);
    if ( entry.Magic != PE_R2RM_SIG )
    {
        header_info("INFO: Unsupported r2r perf map magic 0x%x!\n", entry.Magic);
        return -3;
    }
    for ( i = 0; i < 0x10; i++ )
        entry.Signature[i] = GetIntXValueAtOffset(uint8_t, block_s, offsets.Signature+i);
    entry.Version = GetIntXValueAtOffset(uint32_t, block_s, offsets.Version);

    PE_printR2rPerfMapDbgH(&entry, (char*)&block_s[offsets.Path], dte->PointerToRawData + start_file_offset);

    return 0;
}
    
#endif
