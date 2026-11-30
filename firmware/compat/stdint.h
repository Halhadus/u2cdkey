/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
/* TC32 GCC defines int32_t as long; the vendor ABI declares it as int.
 * Both are 32 bits, but C requires matching typedef types in one translation unit. */
#ifdef MCU_CORE_B87
#undef __INT32_TYPE__
#undef __UINT32_TYPE__
#define __INT32_TYPE__ int
#define __UINT32_TYPE__ unsigned int
#endif
#include_next <stdint.h>
