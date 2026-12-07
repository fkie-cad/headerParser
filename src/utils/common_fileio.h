#ifndef COMMON_FILEIO_H
#define COMMON_FILEIO_H

#include <stdlib.h>
#include <stdint.h>

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>

#include "../Globals.h"



static 
size_t getSizeFP(FILE* fi)
{
    size_t pos=0;
    size_t file_size=0;
    int s = 0;

//    int errsv;
//    errno = 0;
    if ( !fi )
    {
        EPrint("Passed file pointer is NULL. (0x%x)\n", 1);
        return 0;
    }

    pos = ftell(fi);

    s = fseek(fi, 0, SEEK_END);
    if ( s != 0)
        return 0;
    
    file_size = ftell(fi);
    
    s = fseek(fi, pos, SEEK_SET);
    if ( s != 0)
        return 0;

    return file_size;
}

/**
 * Read from fi at begin size bytes into data[size]
 *
 * @param fi
 * @param begin
 * @param size
 * @param data
 * @return
 */
static 
size_t readFile(FILE* fi, size_t begin, size_t size, uint8_t* data)
{
    size_t n = 0;
    int s = 0;

    s = fseek(fi, begin, SEEK_SET);
    if ( s != 0)
        return 0;

    n = fread(data, 1, size, fi);

    return n;
}

/**
 * Read from fi at begin size bytes into data**
 *
 * Allocates a buffer.
 * Caller is responsible for freeing it.
 * On failure *data is NULL and 0 is returned.
 *
 * @param fi FILE* opened FILE*
 * @param begin size_t offset into file
 * @param size size_t size to read
 * @param file_size size_t size of the file, an upper bound for the allocation
 * @param data uint8_t**
 * @return size_t number of read bytes
 */
static 
size_t readFileA(FILE* fi, size_t begin, size_t size, size_t file_size, uint8_t** data)
{
    size_t n = 0;
    int s = 0;

    *data = NULL;

    // the buffer is filled from the file, so it is never usefully larger than it
    if ( size == 0 || size > file_size )
    {
        return 0;
    }

    *data = (uint8_t*) malloc(size);
    if ( !(*data) )
    {
        return 0;
    }

    if ( begin )
    {
        s = fseek(fi, begin, SEEK_SET);
        if ( s != 0 )
        {
            free(*data);
            *data = NULL;
            return 0;
        }
    }

    n = fread(*data, 1, size, fi);

    return n;
}

#endif
