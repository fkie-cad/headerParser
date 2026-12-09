#ifndef HEADER_PARSER_PE_IMAGE_CLR_TABLE_H
#define HEADER_PARSER_PE_IMAGE_CLR_TABLE_H

#include "../../Globals.h"
#include "../../utils/blockio.h"
#include "../PEImageDirectoryParserDecls.h"
#include "../PEHeader.h"
#include "../PEHeaderOffsets.h"

int PE_parseImageClrTable(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    SVAS* svas,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s
);

int PE_fillClrDataDirectory(PEDataDirectory* dd, uint8_t* ptr, uint8_t offset);

int PE_checkClrHeader(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    SVAS* svas,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s
);



int PE_fillClrDataDirectory(PEDataDirectory* dd, uint8_t* ptr, uint8_t offset)
{
    dd->VirtualAddress = GetIntXValueAtOffset(uint32_t, ptr, offset);
    dd->Size = GetIntXValueAtOffset(uint32_t, ptr, offset+4);

    return 0;
}

int PE_parseImageClrTable(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    SVAS* svas,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s
)
{
    struct _PE_IMAGE_COR20_HEADER_OFFSETS offsets = PeImageCor20HeaderOffsets;
    PE_IMAGE_COR20_HEADER cor;
    PE_IMAGE_COR20_METADATA meta;
    size_t term;
    size_t table_fo;
    size_t size;
    size_t meta_fo;
    uint8_t* ptr = NULL;

    if ( oh->NumberOfRvaAndSizes <= IMG_DIR_ENTRY_CLR_RUNTIME_HEADER )
    {
        header_error("ERROR: Data Directory too small for CLR entry!\n");
        return -1;
    }

    table_fo = PE_getDataDirectoryEntryFileOffset(oh->DataDirectory, IMG_DIR_ENTRY_CLR_RUNTIME_HEADER, nr_of_sections, "CLR", svas);
    if ( table_fo == RVA_2_FOA_NOT_FOUND )
        return -3;

    if ( !checkFileSpace(table_fo, start_file_offset, PE_IMAGE_COR20_HEADER_SIZE, file_size) )
        return -1;

    table_fo += start_file_offset;
    size = readFile(fp, table_fo, BLOCKSIZE_SMALL, block_s);
    if ( size == 0 )
        return -2;
    ptr = block_s;

    memset(&cor, 0, sizeof(cor));
    cor.cb = GetIntXValueAtOffset(uint32_t, ptr, offsets.cb);
    if ( cor.cb != PE_IMAGE_COR20_HEADER_SIZE )
        header_info("INFO: Unexpected CLR header size of 0x%x!\n", cor.cb);

    cor.MajorRuntimeVersion = GetIntXValueAtOffset(uint16_t, ptr, offsets.MajorRuntimeVersion);
    cor.MinorRuntimeVersion = GetIntXValueAtOffset(uint16_t, ptr, offsets.MinorRuntimeVersion);
    PE_fillClrDataDirectory(&cor.MetaData, ptr, offsets.MetaData);
    cor.Flags = GetIntXValueAtOffset(uint32_t, ptr, offsets.Flags);
    cor.EntryPointToken = GetIntXValueAtOffset(uint32_t, ptr, offsets.EntryPointToken);
    PE_fillClrDataDirectory(&cor.Resources, ptr, offsets.Resources);
    PE_fillClrDataDirectory(&cor.StrongNameSignature, ptr, offsets.StrongNameSignature);
    PE_fillClrDataDirectory(&cor.CodeManagerTable, ptr, offsets.CodeManagerTable);
    PE_fillClrDataDirectory(&cor.VTableFixups, ptr, offsets.VTableFixups);
    PE_fillClrDataDirectory(&cor.ExportAddressTableJumps, ptr, offsets.ExportAddressTableJumps);
    PE_fillClrDataDirectory(&cor.ManagedNativeHeader, ptr, offsets.ManagedNativeHeader);

    meta_fo = PE_Rva2FoaA(cor.MetaData.VirtualAddress, start_file_offset, svas, nr_of_sections);

    PE_printImageClrTable(&cor, table_fo, meta_fo);
    
    if ( meta_fo != RVA_2_FOA_NOT_FOUND
        && checkFileSpace(meta_fo, start_file_offset, PE_IMAGE_COR20_METADATA_MIN_SIZE, file_size) )
    {
        size = readFile(fp, meta_fo + start_file_offset, BLOCKSIZE_SMALL, block_s);
        
        if ( size >= PE_IMAGE_COR20_METADATA_MIN_SIZE )
        {
            meta.Signature = GetIntXValueAtOffset(uint32_t, block_s, PeImageCor20MetaDataOffsets.Signature);
            meta.MajorVersion = GetIntXValueAtOffset(uint16_t, block_s, PeImageCor20MetaDataOffsets.MajorVersion);
            meta.MinorVersion = GetIntXValueAtOffset(uint16_t, block_s, PeImageCor20MetaDataOffsets.MinorVersion);
            meta.Length = GetIntXValueAtOffset(uint32_t, block_s, PeImageCor20MetaDataOffsets.Length);

            // Length is attacker controlled, so bound it by what was actually read
            term = (size_t)PeImageCor20MetaDataOffsets.Version + meta.Length;
            if ( term >= BLOCKSIZE_SMALL || term >= size )
                term = ( size < BLOCKSIZE_SMALL ) ? size - 1 : BLOCKSIZE_SMALL - 1;
            block_s[term] = 0;

            meta.VersionPtr = (char*)&block_s[PeImageCor20MetaDataOffsets.Version];
            PE_printImageClrMetaData(&meta, meta_fo + start_file_offset);
        }
    }
    
    return 0;
}

/**
 * Confirm that the CLR data directory really points to a COR20 header
 * with a CLI metadata root behind it.
 *
 * @return int 0 on a valid .Net image, a negative value naming the failed step otherwise
 */
int PE_checkClrHeader(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    SVAS* svas,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s
)
{
    struct _PE_IMAGE_COR20_HEADER_OFFSETS offsets = PeImageCor20HeaderOffsets;
    PEDataDirectory* dte;
    size_t table_fo;
    size_t meta_fo;
    size_t size;
    uint32_t cb;
    uint32_t meta_rva;
    uint32_t meta_sig;

    if ( oh->NumberOfRvaAndSizes <= IMG_DIR_ENTRY_CLR_RUNTIME_HEADER )
        return -1;

    dte = &oh->DataDirectory[IMG_DIR_ENTRY_CLR_RUNTIME_HEADER];
    if ( dte->VirtualAddress == 0 || dte->Size < PE_IMAGE_COR20_HEADER_SIZE )
        return -1;

    table_fo = PE_Rva2Foa(dte->VirtualAddress, svas, nr_of_sections);
    if ( table_fo == RVA_2_FOA_NOT_FOUND )
        return -2;
    if ( !checkFileSpace(table_fo, start_file_offset, PE_IMAGE_COR20_HEADER_SIZE, file_size) )
        return -2;

    size = readFile(fp, table_fo + start_file_offset, BLOCKSIZE_SMALL, block_s);
    if ( size < PE_IMAGE_COR20_HEADER_SIZE )
        return -3;

    cb = GetIntXValueAtOffset(uint32_t, block_s, offsets.cb);
    if ( cb != PE_IMAGE_COR20_HEADER_SIZE )
        return -4;

    meta_rva = GetIntXValueAtOffset(uint32_t, block_s, offsets.MetaData);
    if ( meta_rva == 0 )
        return -5;

    meta_fo = PE_Rva2Foa(meta_rva, svas, nr_of_sections);
    if ( meta_fo == RVA_2_FOA_NOT_FOUND )
        return -5;
    if ( !checkFileSpace(meta_fo, start_file_offset, PE_IMAGE_COR20_METADATA_MIN_SIZE, file_size) )
        return -6;

    size = readFile(fp, meta_fo + start_file_offset, BLOCKSIZE_SMALL, block_s);
    if ( size < PE_IMAGE_COR20_METADATA_MIN_SIZE )
        return -6;

    meta_sig = GetIntXValueAtOffset(uint32_t, block_s, PeImageCor20MetaDataOffsets.Signature);
    if ( meta_sig != PE_CLR_METADATA_SIG )
        return -7;

    return 0;
}

#endif
