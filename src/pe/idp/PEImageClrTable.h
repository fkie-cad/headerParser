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

    return 0;
}

#endif
    