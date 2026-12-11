#ifndef HEADER_PARSER_AR_HEADER_H
#define HEADER_PARSER_AR_HEADER_H

#include <stdint.h>

#define MAGIC_AR_BYTES_LN (8)
static const unsigned char MAGIC_AR_BYTES[MAGIC_AR_BYTES_LN] = { '!', '<', 'a', 'r', 'c', 'h', '>', '\n' };

#define AR_MEMBER_HEADER_SIZE (60)
#define AR_MEMBER_NAME_OFFSET (0)
#define AR_MEMBER_NAME_SIZE (16)
#define AR_MEMBER_SIZE_OFFSET (48)
#define AR_MEMBER_SIZE_SIZE (10)
#define AR_MEMBER_FMAG_OFFSET (58)

#define AR_BSD_LONG_NAME_PREFIX "#1/"
#define AR_BSD_LONG_NAME_PREFIX_LN (3)

// upper bound of regular members, that are parsed to find a known header
#define AR_MAX_MEMBERS_TO_PROBE (32)

typedef struct ArMemberHeader {
    char name[AR_MEMBER_NAME_SIZE + 1]; // 0
    uint64_t size; // ar_size, BSD long name included
    size_t header_offset; // absolute file offset of the member header
    size_t data_offset; // absolute file offset of the member data, BSD long name skipped
    uint64_t data_size; // size of the member data, BSD long name excluded
} ArMemberHeader;

#endif
