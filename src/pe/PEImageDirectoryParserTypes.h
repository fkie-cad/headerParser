#ifndef HEADER_PARSER_PE_IMAGE_DIRECTORY_PARSER_TYPES_H
#define HEADER_PARSER_PE_IMAGE_DIRECTORY_PARSER_TYPES_H

#include <stdlib.h>

#define RVA_2_FOA_NOT_FOUND ((size_t)-1)

typedef struct LoadConfigTableOffsets {
    size_t seh;
    size_t fun;
    size_t iat;
    size_t jmp;
    size_t ehc;
} LoadConfigTableOffsets, *PLoadConfigTableOffsets;

#endif