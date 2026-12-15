#ifndef SHARED_FILES_H
#define SHARED_FILES_H


#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <stdio.h>
#include <sys/stat.h>
#include <errno.h>



#define WIN_PATH_SEPARATOR ('\\')
#define LIN_PATH_SEPARATOR ('/')

#ifdef _WIN32
#define PATH_SEPARATOR WIN_PATH_SEPARATOR
#else
#define PATH_SEPARATOR LIN_PATH_SEPARATOR
#endif



/*
 * Crop trailing slash of a path.
 *
 * @param	path char* the path
 */
void cropTrailingSlash(char* path)
{
    size_t n = strlen(path);
    if (n == 0)
        return;
    if ( path[n-1] == '/' )
        path[n-1] = 0;
#ifdef _WIN32
    if ( path[n-1] == '\\' )
        path[n-1] = 0;
#endif
}
/**
* Get file size the POSIX way in bytes.
* Does not open the file.
* Faster than the fstream method.
*
* @param	path char* the file source
* @param	size size_t* out: the file size
* @return	int error code
*/
int getFileSize(const char* path, size_t* size)
{
    if (path == NULL || size == NULL)
        return EINVAL;

#if defined(_WIN32)
    struct _stat64 st;
    if (_stat64(path, &st) != 0)
        return errno ? errno : EIO;
    if ((st.st_mode & S_IFMT) != S_IFREG)
        return EINVAL; // directory, device, ...
#else
    struct stat st;
    if (stat(path, &st) != 0)
        return errno ? errno : EIO;
    if (!S_ISREG(st.st_mode))
        return EINVAL; // directory, char device, fifo, ...
#endif

    if ( st.st_size < 0 || (uintmax_t)st.st_size > (uintmax_t)SIZE_MAX )
        return EFBIG;

    *size = (size_t)st.st_size;
    return 0;
}
/**
* Check if a file exists.
*
* @param path
* @return
*/
int fileExists(const char* path)
{
#if defined(_WIN32)
    struct _stat64 s;
#else
    struct stat s;
#endif
    if ( path == NULL )
        return 0;

#if defined(_WIN32)
    if ( _stat64(path, &s) == 0 )
#else
    if ( stat(path, &s) == 0 )
#endif
    {
        if ( (s.st_mode & S_IFMT) == S_IFREG )
            return 1;
    }

    return 0;
}

/**
 * Check if a dir exists.
 *
 * @param path
 * @return
 */
int dirExists(const char* path)
{
#if defined(_WIN32)
    struct _stat64 s;
#else
    struct stat s;
#endif
    if ( path == NULL )
        return 0;
    
#if defined(_WIN32)
    if (_stat64(path, &s) == 0 )
#else
    if (stat(path, &s) == 0 )
#endif
    {
        if ( (s.st_mode & S_IFMT) == S_IFDIR )
            return 1;
    }

    return 0;
}

/**
 * Check if a path (dir or file) exists.
 *
 * @param path
 * @return
 */
int checkPath(const char* path, int is_dir)
{
    if (is_dir)
        return dirExists(path);
    else
        return fileExists(path);
}

size_t getBaseNameOffset(
    const char* file_path,
    size_t file_path_ln
)
{
    if ( file_path_ln == 0 )
        return 0;
    size_t i = file_path_ln - 1;
    while ( 1 )
    {
        if ( file_path[i] == '/' 
#ifdef _WIN32 
            || file_path[i] == '\\' 
#endif
            )
        {
            return i + 1;
        }

        if ( i > 0 )
            i--;
        else
            break;
    }
    return 0;
}

/**
 * Extract the base file name out of a file_path.
 * "Light" version just pointing to the file_name in the memory of file_path.
 *
 * @param file_path char*
 * @param file_name char**
 */
size_t getBaseName(
    const char* file_path,
    size_t file_path_ln, 
    const char** base_name
)
{
    if ( base_name == NULL )
        return 0;
    if ( file_path == 0 || file_path[0] == 0 || file_path_ln == 0 || base_name == NULL )
    {
        *base_name = NULL;
        return 0;
    }

    size_t offset = getBaseNameOffset(file_path, file_path_ln);
    if ( offset >= file_path_ln )
    {
        *base_name = NULL;
        return 0;
    }	
    *base_name = &file_path[offset];
    return file_path_ln - offset;
}

/**
 * Extract the base file name out of a file_path.
 * (C)opying the found name into file_name.
 * Make sure, file_name char[] has a capacity of file_name_ln.
 * If file_name[] will be zero terminated and may be cropped if buffer is too small.
 *
 * @param file_path char*
 * @param file_name char*
 */
void getBaseNameC(const char* file_path, char* file_name, size_t* file_name_ln)
{
    size_t offset;
    size_t file_path_ln = strnlen(file_path, *file_name_ln);
    size_t fn;

    if ( file_path_ln == 0 )
    {
        *file_name_ln = 0;
        file_name[0] = 0;
        return;
    }

    offset = getBaseNameOffset(file_path, strlen(file_path));
    if ( file_path_ln < offset )
    {
        *file_name_ln = 0;
        file_name[0] = 0;
        return;
    }
    fn = file_path_ln - offset;
    memcpy(file_name, &file_path[offset], fn);
    file_name[fn] = 0;

    *file_name_ln = fn;
}

/**
 * Extract the base file name out of a file_path.
 * Copying the found name into file_name (a)llocated char*.
 * Caller is responsible for freeing it!
 *
 * @param 	file_path char*
 * @return	char* the file name
 */
char* getBaseNameA(const char* file_path, size_t *file_name_ln)
{
    size_t offset;
    char* file_name;
    size_t file_path_ln = strnlen(file_path, *file_name_ln);

    if ( file_path_ln == 0 ) return NULL;

    offset = getBaseNameOffset(file_path, strlen(file_path));
    *file_name_ln = file_path_ln - offset;
    file_name = (char*) malloc(*file_name_ln+1);
    if ( !file_name )
    {
        *file_name_ln = 0;
        return NULL;
    }
    memcpy(file_name, &file_path[offset], *file_name_ln);
    file_name[*file_name_ln] = 0;

    return file_name;
}



//char* getDirOfBinary(int pid)
//{
//	if ( pid == 0 )
//		pid = getpid();
//
//	char szTmp[32] = {0};
//	char pBuf[512] = {0};
//	size_t len = 512;
//	sprintf(szTmp, "/proc/%d/exe", pid);
//	int bytes = readlink(szTmp, pBuf, len);
//	if ( bytes < len - 1 )
//		bytes = len - 1;
//	if(bytes >= 0)
//		pBuf[bytes] = '\0';
//
////		printf("szTmp: %s\n", szTmp);
////		printf("pBuf: %s\n", pBuf);
//	char* bin = char*(pBuf);
//	size_t slash = bin.rfind("/");
//	if ( slash == char*::npos )
//		slash = bin.size();
//	char* bin_dir = bin.substr(0, slash);
////		printf("bin_dir: %s\n", bin_dir);
//
//	return bin_dir;
//}

#endif
