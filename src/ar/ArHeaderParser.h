#ifndef HEADER_PARSER_AR_HEADER_PARSER_H
#define HEADER_PARSER_AR_HEADER_PARSER_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../Globals.h"
#include "../print.h"
#include "../utils/blockio.h"
#include "../utils/common_fileio.h"
#include "ArHeader.h"


static void parseArArchive(
    PHeaderData hd,
    PGlobalParams gp,
    PPEParams pep,
    PElfParams elfp,
    PDexParams dexp
);
static int AR_parseDecimalField(const uint8_t* field, size_t field_size, uint64_t* value);
static int AR_readMemberHeader(size_t member_offset, PHPFile file, uint8_t* block_s, ArMemberHeader* member);
static uint8_t AR_isSpecialMember(const ArMemberHeader* member);
static size_t AR_getNextMemberOffset(const ArMemberHeader* member);
static void AR_trimMemberName(char* name);



static uint8_t ar_parse_depth = 0;

/**
 * Parse an ar archive (.a, .lib).
 * The archive itself carries no architecture info,
 * so the first member with a known header is parsed and its data is reported.
 */
void parseArArchive(PHeaderData hd, PGlobalParams gp, PPEParams pep, PElfParams elfp, PDexParams dexp)
{
    size_t member_offset = gp->file.abs_offset + MAGIC_AR_BYTES_LN;
    uint32_t probed_members = 0;
    ArMemberHeader member;
    int s = 0;

    hd->headertype = HEADER_TYPE_NONE;

    // a nested archive member is not parsed again
    if ( ar_parse_depth > 0 )
        return;
    ar_parse_depth++;

    while ( member_offset < gp->file.size && probed_members < AR_MAX_MEMBERS_TO_PROBE )
    {
        s = AR_readMemberHeader(member_offset, &gp->file, gp->data.block_sub, &member);
        if ( s != 0 )
        {
            header_info("INFO: No valid ar member header at 0x%zx.\n", member_offset);
            break;
        }

        if ( !AR_isSpecialMember(&member) && member.data_size >= MIN_FILE_SIZE )
        {
            probed_members++;

            gp->file.start_offset = member.data_offset;
            gp->file.abs_offset = member.data_offset;
            if ( readFile(gp->file.handle, member.data_offset, BLOCKSIZE_LARGE, gp->data.block_main) == 0 )
                break;

            parseHeader(FORCE_NONE, hd, gp, pep, elfp, dexp);
            if ( hd->headertype != HEADER_TYPE_NONE )
            {
                header_info("INFO: ar archive: header data taken from member \"%s\" at 0x%zx.\n",
                            member.name, member.data_offset);
                break;
            }
        }

        member_offset = AR_getNextMemberOffset(&member);
    }

    // it is an archive in any case, even if no member was recognized (e.g. MS import libraries)
    hd->headertype = HEADER_TYPE_AR;

    ar_parse_depth--;
}

/**
 * Parse a left aligned, space padded ascii decimal field.
 */
int AR_parseDecimalField(const uint8_t* field, size_t field_size, uint64_t* value)
{
    size_t i = 0;
    uint8_t has_digits = 0;

    *value = 0;

    while ( i < field_size && field[i] == ' ' )
        i++;

    // at most 16 digits fit into the fields, so uint64_t can't overflow
    while ( i < field_size && field[i] >= '0' && field[i] <= '9' )
    {
        *value = *value * 10 + (uint64_t)(field[i] - '0');
        has_digits = 1;
        i++;
    }

    while ( i < field_size && field[i] == ' ' )
        i++;

    return ( has_digits && i == field_size ) ? 0 : -1;
}

/**
 * Read and check the member header at member_offset.
 *
 * @return int 0 on success
 */
int AR_readMemberHeader(size_t member_offset, PHPFile file, uint8_t* block_s, ArMemberHeader* member)
{
    size_t read_size = 0;
    size_t name_read_size = 0;
    uint64_t bsd_name_size = 0;
    int s = 0;

    memset(member, 0, sizeof(*member));

    if ( !checkFileSpace(member_offset, 0, AR_MEMBER_HEADER_SIZE, file->size) )
        return -1;

    read_size = readFile(file->handle, member_offset, AR_MEMBER_HEADER_SIZE, block_s);
    if ( read_size != AR_MEMBER_HEADER_SIZE )
        return -2;

    if ( block_s[AR_MEMBER_FMAG_OFFSET] != '`' || block_s[AR_MEMBER_FMAG_OFFSET + 1] != '\n' )
        return -3;

    memcpy(member->name, &block_s[AR_MEMBER_NAME_OFFSET], AR_MEMBER_NAME_SIZE);
    member->name[AR_MEMBER_NAME_SIZE] = 0;

    s = AR_parseDecimalField(&block_s[AR_MEMBER_SIZE_OFFSET], AR_MEMBER_SIZE_SIZE, &member->size);
    if ( s != 0 )
        return -4;

    member->header_offset = member_offset;
    member->data_offset = member_offset + AR_MEMBER_HEADER_SIZE;
    member->data_size = member->size;

    if ( !checkFileSpace64(0, member->data_offset, member->size, file->size) )
        return -5;

    // BSD long name: "#1/<len>", the name is stored in the first <len> bytes of the data
    if ( memcmp(member->name, AR_BSD_LONG_NAME_PREFIX, AR_BSD_LONG_NAME_PREFIX_LN) == 0 )
    {
        s = AR_parseDecimalField((const uint8_t*)&member->name[AR_BSD_LONG_NAME_PREFIX_LN],
                                 AR_MEMBER_NAME_SIZE - AR_BSD_LONG_NAME_PREFIX_LN,
                                 &bsd_name_size);
        if ( s != 0 || bsd_name_size > member->size )
            return -6;

        name_read_size = ( bsd_name_size < AR_MEMBER_NAME_SIZE ) ? (size_t)bsd_name_size : AR_MEMBER_NAME_SIZE;
        read_size = readFile(file->handle, member->data_offset, name_read_size, (uint8_t*)member->name);
        member->name[read_size] = 0;

        member->data_offset += (size_t)bsd_name_size;
        member->data_size -= bsd_name_size;
    }

    AR_trimMemberName(member->name);

    return 0;
}

/**
 * Symbol tables, long name tables, etc. don't contain an object header.
 */
uint8_t AR_isSpecialMember(const ArMemberHeader* member)
{
    const char* name = member->name;

    // "/" (SysV/GNU symbol table, MS linker members), "//" (long names), "/SYM64/", "/<ECSYMBOLS>/"
    // "/123" is a regular member with a long name
    if ( name[0] == '/'
        && ( name[1] == '\0' || name[1] == '/' || name[1] == '<' || strncmp(&name[1], "SYM64/", 6) == 0 ) )
        return 1;

    // BSD symbol tables, binutils dependency member
    if ( strncmp(name, "__.SYMDEF", 9) == 0 || strncmp(name, "__.LIBDEP", 9) == 0 )
        return 1;

    return 0;
}

/**
 * Member data is padded to an even offset.
 * member->size is checked against the file size in AR_readMemberHeader.
 */
size_t AR_getNextMemberOffset(const ArMemberHeader* member)
{
    size_t next_offset = member->header_offset + AR_MEMBER_HEADER_SIZE + (size_t)member->size;
    next_offset += next_offset & 1u;
    return next_offset;
}

/**
 * Strip the space padding and the GNU name terminator "/".
 * Special names ("/", "//", "/SYM64/", ...) keep their slashes.
 */
void AR_trimMemberName(char* name)
{
    size_t name_ln = strnlen(name, AR_MEMBER_NAME_SIZE);

    while ( name_ln > 0 && name[name_ln - 1] == ' ' )
        name_ln--;

    if ( name_ln > 1 && name[0] != '/' && name[name_ln - 1] == '/' )
        name_ln--;

    name[name_ln] = 0;
}

#endif