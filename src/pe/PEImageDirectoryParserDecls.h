#ifndef HEADER_PARSER_PE_IMAGE_DIRECTORY_PARSER_DECLS_H
#define HEADER_PARSER_PE_IMAGE_DIRECTORY_PARSER_DECLS_H

#include <stdint.h>
#include <stdlib.h>

#include "PEImageDirectoryParserTypes.h"
#include "PEHeader.h"

size_t PE_getDataDirectoryEntryFileOffset(
    PEDataDirectory* data_directory,
    enum ImageDirectoryEntries entry_id,
    uint16_t nr_of_sections,
    const char* label,
    SVAS* svas
);

size_t PE_Rva2Foa(
    uint32_t va, 
    SVAS* svas, 
    uint16_t svas_size
);

size_t PE_Rva2FoaA(
    uint32_t va, 
    size_t start_file_offset, 
    SVAS* svas, 
    uint16_t svas_size
);

size_t PE_Va2FoaA(
    uint64_t va, 
    uint64_t image_base, 
    size_t start_file_offset, 
    SVAS* svas, 
    uint16_t svas_size
);

#endif