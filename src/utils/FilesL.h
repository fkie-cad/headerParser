#pragma once

#include <stdint.h>


/**
 * Get full path and base name
 *
 * @param src char* the path.
 * @param full_path char* Allocated pointer to the full path buffer.
 * @param path char* Pointer to the base_name in the full_path. No allocation required.
 */
size_t GetFullPathNameA(const char* src, size_t max, char* full_path, char** base_name);