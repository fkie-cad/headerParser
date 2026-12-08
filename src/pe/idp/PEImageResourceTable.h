#ifndef HEADER_PARSER_PE_IMAGE_RESOURCE_TABLE_H
#define HEADER_PARSER_PE_IMAGE_RESOURCE_TABLE_H

#include <stdint.h>

#include "../PEImageDirectoryParserDecls.h"

#define PE_MAX_RES_DIR_LEVEL (0x20)

// A well formed resource tree stores every directory entry in 8 disjoint bytes of the resource data directory, 
// so the total number of entries is bound by its size. 
// Cycles and inflated entry counts are not, hence the cap.
#define PE_MIN_RES_ENTRY_BUDGET (0x1000)

typedef struct PeResDirFrame {
    size_t offset;                  // file offset of the next entry to parse
    uint32_t next;                  // index of the next entry in this directory
    uint16_t nr_of_named_entries;
    uint16_t nr_of_id_entries;
    uint16_t level;
 } PeResDirFrame, *PPeResDirFrame;

 

void PE_parseImageResourceTable(
    PE64OptHeader* oh,
    uint16_t nr_of_sections,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s,
    SVAS* svas
);

int PE_fillImageResourceDirectory(
    PE_IMAGE_RESOURCE_DIRECTORY* rd,
    size_t offset,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s
);

int PE_iterateImageResourceDirectory(
    size_t offset,
    size_t table_fo,
    uint16_t nr_of_named_entries,
    uint16_t nr_of_id_entries,
    uint16_t level,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s,
    SVAS* svas,
    uint16_t nr_of_sections,
    size_t entry_budget
);

int PE_parseResourceDirectoryEntry(
    uint16_t id, 
    size_t offset, 
    size_t table_fo, 
    uint16_t nr_of_entries, 
    uint16_t level,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s,
    SVAS* svas,
    uint16_t nr_of_sections,
    PPeResDirFrame child, // out
    int* has_child // out
);

int PE_fillImageResourceDirectoryEntry(
    PE_IMAGE_RESOURCE_DIRECTORY_ENTRY* re,
    size_t offset,
    size_t table_fo,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s
);

int PE_fillImageResourceDataEntry(
    PE_IMAGE_RESOURCE_DATA_ENTRY* de,
    size_t offset,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s
);



/**
 * Parse ImageResourceTable, i.e. DataDirectory[RESOURCE]
 *
 * @param oh
 * @param nr_of_sections
 */
void PE_parseImageResourceTable(PE64OptHeader* oh,
                                uint16_t nr_of_sections,
                                size_t start_file_offset,
                                size_t file_size,
                                FILE* fp,
                                uint8_t* block_s,
                                SVAS* svas)
{
    PE_IMAGE_RESOURCE_DIRECTORY rd;
    size_t table_fo;
    int s;
    size_t entry_budget;
    PEDataDirectory* dte;
    
    if ( oh->NumberOfRvaAndSizes <= IMG_DIR_ENTRY_RESOURCE )
    {
        header_error("ERROR: Data Directory too small for RESOURCE entry!\n");
        return;
    }

    dte = &oh->DataDirectory[IMG_DIR_ENTRY_RESOURCE];
    entry_budget = dte->Size / PE_RESOURCE_ENTRY_SIZE;
    if ( entry_budget < PE_MIN_RES_ENTRY_BUDGET )
        entry_budget = PE_MIN_RES_ENTRY_BUDGET;
    
    table_fo = PE_getDataDirectoryEntryFileOffset(oh->DataDirectory, IMG_DIR_ENTRY_RESOURCE, nr_of_sections, "Resource", svas);
    if ( table_fo == RVA_2_FOA_NOT_FOUND )
    {
        return;
    }

    // fill root PE_IMAGE_RESOURCE_DIRECTORY info
    s = PE_fillImageResourceDirectory(&rd, table_fo, start_file_offset, file_size, fp, block_s);
    if ( s != 0 )
        return;

    //if ( rd.Characteristics != 0 && rd.MajorVersion != 0 && rd.MinorVersion != 0 )
    //{
    //    return;
    //}

    PE_printImageResourceDirectory(&rd, table_fo, 0);

    PE_iterateImageResourceDirectory(
        table_fo + PE_RESOURCE_DIRECTORY_SIZE, 
        table_fo, 
        rd.NumberOfNamedEntries,
        rd.NumberOfIdEntries, 
        0, 
        start_file_offset, 
        file_size, 
        fp, 
        block_s, 
        svas, 
        nr_of_sections,
        entry_budget
    );
}

int PE_fillImageResourceDirectory(PE_IMAGE_RESOURCE_DIRECTORY* rd,
                                  size_t offset,
                                  size_t start_file_offset,
                                  size_t file_size,
                                  FILE* fp,
                                  uint8_t* block_s)
{
    size_t size;
    uint8_t* ptr = NULL;
    struct Pe_Image_Resource_Directory_Offsets offsets = PeImageResourceDirectoryOffsets;

    if ( !checkFileSpace(offset, start_file_offset, PE_RESOURCE_DIRECTORY_SIZE, file_size))
        return -1;

    offset = offset + start_file_offset;
    size = readFile(fp, offset, BLOCKSIZE_SMALL, block_s);
    if ( size == 0 )
        return -2;
    offset = 0;

    ptr = &block_s[offset];
    
    memset(rd, 0, PE_RESOURCE_DIRECTORY_SIZE);
    rd->Characteristics = GetIntXValueAtOffset(uint32_t, ptr, offsets.Characteristics);
    rd->TimeDateStamp = GetIntXValueAtOffset(uint32_t, ptr, offsets.TimeDateStamp);
    rd->MajorVersion = GetIntXValueAtOffset(uint16_t, ptr, offsets.MajorVersion);
    rd->MinorVersion = GetIntXValueAtOffset(uint16_t, ptr, offsets.MinorVersion);
    rd->NumberOfNamedEntries = GetIntXValueAtOffset(uint16_t, ptr, offsets.NumberOfNamedEntries);
    rd->NumberOfIdEntries = GetIntXValueAtOffset(uint16_t, ptr, offsets.NumberOfIdEntries);
    // follows immediately and will be iterated on its own.
//	rd->DirectoryEntries[0].Name = *((uint32_t*) &ptr[offsets.DirectoryEntries + PeImageResourceDirectoryEntryOffsets.Name]);
//	rd->DirectoryEntries[0].OffsetToData = *((uint32_t*) &ptr[offsets.DirectoryEntries + PeImageResourceDirectoryEntryOffsets.OffsetToData]);

    return 0;
}

int PE_iterateImageResourceDirectory(
    size_t offset,
    size_t table_fo,
    uint16_t nr_of_named_entries,
    uint16_t nr_of_id_entries,
    uint16_t level,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s,
    SVAS* svas,
    uint16_t nr_of_sections,
    size_t entry_budget
)
{
    Fifo stack;
    PeResDirFrame frame;
    PeResDirFrame child;
    PPeResDirFrame act;
    PFifoEntryData act_e;
    uint32_t nr_of_entries;
    uint16_t id;
    uint16_t n;
    int has_child;
    int s;

    Fifo_init(&stack);

    frame.offset = offset;
    frame.next = 0;
    frame.nr_of_named_entries = nr_of_named_entries;
    frame.nr_of_id_entries = nr_of_id_entries;
    frame.level = level;

    if ( Fifo_push_front(&stack, &frame, sizeof(frame)) == 0 )
        return -1;

    while ( !Fifo_empty(&stack) )
    {
        act_e = Fifo_front(&stack);
        act = (PPeResDirFrame)act_e->bytes;

        debug_info("offset: 0x%zx\n", act->offset);
        debug_info("level: 0x%x\n", act->level);

        // the two headers are emitted where the recursion emitted them:
        // before the first named entry and before the first id entry
        if ( act->next == 0 )
            PE_printImageResourceDirectoryEntryHeader(0, act->nr_of_named_entries, act->level);
        if ( act->next == act->nr_of_named_entries )
            PE_printImageResourceDirectoryEntryHeader(1, act->nr_of_id_entries, act->level);

        nr_of_entries = (uint32_t)act->nr_of_named_entries + act->nr_of_id_entries;

        if ( act->next >= nr_of_entries )
        {
            Fifo_pop_front(&stack);
            continue;
        }

        if ( act->next < act->nr_of_named_entries )
        {
            id = (uint16_t)act->next;
            n = act->nr_of_named_entries;
        }
        else
        {
            id = (uint16_t)(act->next - act->nr_of_named_entries);
            n = act->nr_of_id_entries;
        }
     
        if ( entry_budget == 0 )
        {
            header_error("ERROR: Maximum number of resource directory entries reached!\n");
            break;
        }
        entry_budget--;
     
        has_child = 0;
        s = PE_parseResourceDirectoryEntry(id, act->offset, table_fo, n, act->level,
                                           start_file_offset, file_size, fp, block_s,
                                           svas, nr_of_sections, &child, &has_child);
        if ( s != 0 )
        {
            // the recursion broke out of the current loop only,
            // so skip to the id entries, or finish this directory
            if ( act->next < act->nr_of_named_entries )
                act->next = act->nr_of_named_entries;
            else
                act->next = nr_of_entries;
            continue;
        }

        // advance before pushing: the push changes the stack front,
        // act stays valid but is no longer the top
        act->next++;
        act->offset += PE_RESOURCE_ENTRY_SIZE;
        
        if ( has_child )
        {
            if ( child.level >= PE_MAX_RES_DIR_LEVEL )
            {
                header_error("ERROR: Maximum resource directory level reached!\n");
            }
            else if ( Fifo_push_front(&stack, &child, sizeof(child)) == 0 )
            {
                Fifo_clear(&stack);
                return -1;
            }
        }
    }

    Fifo_clear(&stack);

    return 0;
}


int PE_parseResourceDirectoryEntry(
    uint16_t id, 
    size_t offset, 
    size_t table_fo, 
    uint16_t nr_of_entries, 
    uint16_t level,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s,
    SVAS* svas,
    uint16_t nr_of_sections,
    PPeResDirFrame child,
    int* has_child
)
{
    PE_IMAGE_RESOURCE_DIRECTORY rd;
    PE_IMAGE_RESOURCE_DIRECTORY_ENTRY re;
    PE_IMAGE_RESOURCE_DATA_ENTRY de;
    
    int s;
    size_t dir_offset = 0;
    size_t fotd;
    *has_child = 0;
    
    s = PE_fillImageResourceDirectoryEntry(&re, offset, table_fo, start_file_offset, file_size, fp, block_s);
    if ( s != 0 ) 
        return s;

    PE_printImageResourceDirectoryEntry(&re, table_fo, offset, level, id, nr_of_entries, start_file_offset, file_size, fp, block_s);

    dir_offset = table_fo + re.OFFSET_UNION.DATA_STRUCT.OffsetToDirectory;
    if ( dir_offset > file_size )
    {
        header_error("ERROR: dir offset (0x%zx) beyond file size (0x%zx)!\n", dir_offset, file_size);
        return ERROR_DATA_BEYOND_FILE_SIZE;
    }

    if ( re.OFFSET_UNION.DATA_STRUCT.DataIsDirectory )
    {
        s = PE_fillImageResourceDirectory(&rd, dir_offset, start_file_offset, file_size, fp, block_s);
        if ( s != 0 )
            return -2;
        PE_printImageResourceDirectory(&rd, dir_offset, level+1);

        dir_offset = dir_offset + PE_RESOURCE_DIRECTORY_SIZE;
        if ( dir_offset > file_size )
        {
            header_error("ERROR: next dir offset (0x%zx) beyond file size (0x%zx)!\n", dir_offset, file_size);
            return ERROR_DATA_BEYOND_FILE_SIZE;
        }

        child->offset = dir_offset;
        child->next = 0;
        child->nr_of_named_entries = rd.NumberOfNamedEntries;
        child->nr_of_id_entries = rd.NumberOfIdEntries;
        child->level = (uint16_t)(level + 1);
        
        *has_child = 1;
    }
    else
    {
        s = PE_fillImageResourceDataEntry(&de, dir_offset, start_file_offset, file_size, fp, block_s);
        if ( s != 0 ) 
            return s;
        
        fotd = PE_Rva2FoaA(de.OffsetToData, start_file_offset, svas, nr_of_sections);
        PE_printImageResourceDataEntry(&de, fotd, dir_offset, level);
    }
    
    return 0;
}

int PE_fillImageResourceDirectoryEntry(
    PE_IMAGE_RESOURCE_DIRECTORY_ENTRY* re,
    size_t offset,
    size_t table_fo,
    size_t start_file_offset,
    size_t file_size,
    FILE* fp,
    uint8_t* block_s
)
{
    struct Pe_Image_Resource_Directory_Entry_Offsets entry_offsets = PeImageResourceDirectoryEntryOffsets;
    uint8_t* ptr = NULL;
    size_t size;

    if ( !checkFileSpace(offset, start_file_offset, PE_RESOURCE_ENTRY_SIZE, file_size))
        return -1;

    offset += start_file_offset;
    size = readFile(fp, offset, BLOCKSIZE_SMALL, block_s);
    if ( size == 0 )
        return -2;

    ptr = block_s;

    memset(re, 0, PE_RESOURCE_ENTRY_SIZE);
    re->NAME_UNION.Name = GetIntXValueAtOffset(uint32_t, ptr, entry_offsets.Name);
    re->OFFSET_UNION.OffsetToData = GetIntXValueAtOffset(uint32_t, ptr, entry_offsets.OffsetToData);

    return 0;
}

int PE_fillImageResourceDataEntry(PE_IMAGE_RESOURCE_DATA_ENTRY* de,
                                  size_t offset,
                                  size_t start_file_offset,
                                  size_t file_size,
                                  FILE* fp,
                                  uint8_t* block_s)
{
    uint8_t* ptr;
    size_t size;
    
    if ( !checkFileSpace(offset, start_file_offset, PE_RESOURCE_DATA_ENTRY_SIZE, file_size) )
        return -1;
    
    offset += start_file_offset;
    size = readFile(fp, offset, BLOCKSIZE_SMALL, block_s);
    if ( size == 0 )
        return -2;
    
    ptr = block_s;

    memset(de, 0, PE_RESOURCE_ENTRY_SIZE);
    de->OffsetToData = GetIntXValueAtOffset(uint32_t, ptr, PeImageResourceDataEntryOffsets.OffsetToData);
    de->Size = GetIntXValueAtOffset(uint32_t, ptr, PeImageResourceDataEntryOffsets.Size);
    de->CodePage = GetIntXValueAtOffset(uint32_t, ptr, PeImageResourceDataEntryOffsets.CodePage);
    de->Reserved = GetIntXValueAtOffset(uint32_t, ptr, PeImageResourceDataEntryOffsets.Reserved);

    return 0;
}

#endif
