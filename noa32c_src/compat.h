/* Compatibility header for the C89 reconstruction of noa32c.exe.
   Builds with MinGW-w64 gcc (x86_64) and with MSVC 6 (x86).
   The reconstructed program deliberately uses the original 32-bit data
   layout mapped below 4 GB, so 32-bit pointer slots remain valid. */
#ifndef NOA32C_COMPAT_H
#define NOA32C_COMPAT_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>

/* C89 compatibility types */
#ifndef _BYTE
typedef unsigned char _BYTE;
#endif
#ifndef _WORD
typedef unsigned short _WORD;
#endif
#ifndef _DWORD
typedef unsigned int _DWORD;
#endif
#ifndef _UNKNOWN
typedef unsigned char _UNKNOWN;
#endif

typedef short es_int16;
typedef int es_int32;
typedef unsigned short es_uint16;
typedef unsigned int es_uint32;
#ifdef _MSC_VER
typedef __int64 es_int64;
typedef unsigned __int64 es_uint64;
#define ESL_I64_C(x) x##i64
#else
typedef long long es_int64;
typedef unsigned long long es_uint64;
#define ESL_I64_C(x) x##LL
#endif
typedef es_uint64 _QWORD;
typedef int esl_bool;
#ifndef true
#define true 1
#endif
#ifndef false
#define false 0
#endif

#define __PAIR64__(hi, lo) ((((es_uint64)(unsigned int)(hi)) << 32) | (unsigned int)(lo))
#define __SPAIR64__(hi, lo) ((es_int64)((((es_uint64)(unsigned int)(hi)) << 32) | (unsigned int)(lo)))
#define SHIDWORD(x) ((int)(((es_uint64)(x) >> 32) & 0xFFFFFFFFu))
#define SHIWORD(x) ((short)((((unsigned int)(x)) >> 16) & 0xFFFFu))

#ifdef __thiscall
#undef __thiscall
#endif
/* Original static data image is mapped at this fixed low address
   (original addresses 0x423000..0x432fff are relocated by ORIG_DATA_DELTA). */
#define ORIG_DATA_BASE 0x50000000u
#define ORIG_DATA_DELTA (ORIG_DATA_BASE - 0x423000u)
#define OD(x) ((unsigned int)(x) + ORIG_DATA_DELTA)

#define __thiscall __cdecl
#ifdef __stdcall
#undef __stdcall
#endif
#define __stdcall __cdecl

typedef struct esl_type_info type_info;
typedef void stdiobuf;
typedef void filebuf;
typedef unsigned int esl_handle;

/* Lvalue byte/word extraction macros matching the original compiler's */
#undef LOBYTE
#undef HIBYTE
#undef LOWORD
#undef HIWORD
#undef LODWORD
#undef HIDWORD
#define LOBYTE(w) (*((unsigned char *)&(w)))
#define HIBYTE(w) (*((unsigned char *)&(w) + sizeof(w) - 1))
#define LOWORD(w) (*((unsigned short *)&(w)))
#define HIWORD(w) (*((unsigned short *)&(w) + 1))
#define LODWORD(l) (*((unsigned int *)&(l)))
#define HIDWORD(l) (*((unsigned int *)&(l) + 1))
#ifndef BYTE1
#define BYTE1(w) (*((unsigned char *)&(w) + 1))
#endif
#undef BYTE1
#undef BYTE2
#undef BYTE3
#define BYTE1(w) (*((unsigned char *)&(w) + 1))
#define BYTE2(w) (*((unsigned char *)&(w) + 2))
#define BYTE3(w) (*((unsigned char *)&(w) + 3))

/* Heap/API prototypes (implemented in runtime.c) */
unsigned char *__cdecl eslHeapAllocate(char *a1, int a2, int a3);
void __cdecl eslHeapFree(int *a1, int a2);
unsigned char *__cdecl eslHeapReallocate(char *a1, float *a2, int a3, int a4);
char *__cdecl eslHeapCreate(int a1, int a2, int a3);
LPVOID __cdecl eslHeapDestroy(LPVOID lpAddress);
char *eslGetGlobalHeap(void);
LPVOID eslFreeGlobalHeap(void);
int __cdecl eslHeapGetLength(int a1, int a2);
void __cdecl eslHeapLock(char *a1);
void __cdecl eslHeapUnlock(char *a1);
void __cdecl eslHeapDump(char *a1, int a2);
_DWORD *__cdecl eslStackHeapCreate(int a1, int a2);
BOOL __cdecl eslStackHeapDestroy(LPVOID lpAddress);
int __cdecl eslStackHeapAllocate(int a1, int a2);
BOOL __cdecl eslStackHeapFree(int a1);

/* Low-32-bit memory helpers */
void esl_vcall_dtor(void *obj, int flag);
void *esl_vslot(void *vtable, int index);
char *type_info_raw_name(void *ti);

/* Collapsed functions reconstructed from the original binary */
void __cdecl sub_401D20(void *this, char a2);
void __cdecl sub_403E10(void *this);
void __cdecl sub_403EB0(void *this, char a2);
void __cdecl sub_403F10(void *this);
void __cdecl sub_403FB0(void *this);
int __cdecl nullsub_1(unsigned int x);
void __cdecl sub_408A00(void);
void __cdecl sub_409BB0(void *this);
void __cdecl sub_40B9B0(void *this);
int __cdecl sub_40BB80(void *this, void *a2);
int __cdecl sub_40BB90(_DWORD *a1, int a2);
void __cdecl sub_40D990(void);
void __cdecl sub_40DCC0(void *this, char a2);
void __cdecl sub_40E330(void *this);
void __cdecl sub_40E3D0(void *this, char a2);
void __cdecl sub_40FA10(void *this);
int __cdecl sub_40FAB0(void);
void __cdecl sub_4107A0(void *this);
void __cdecl sub_411860(void *this, char a2);
void __cdecl sub_411960(void *this);
char *__cdecl sub_414940(void *this);
void __cdecl sub_417E60(void *this);
void __cdecl sub_417F00(void *this, char a2);
void __cdecl sub_418935(void);
int __cdecl sub_422000(int a1);
void __cdecl sub_4221E0(void);
int __cdecl sub_422210(unsigned char *a1, unsigned char a2, unsigned int a3);
void __cdecl sub_4222D6(float *a1, float *a2, unsigned int a3);

int __cdecl sub_407620(_DWORD *this, int a2);
void __cdecl sub_417820(_DWORD *this);
void *__cdecl memset32(void *dst, unsigned int val, size_t count);
void init_orig_image(void);
void load_orig_data(void);

#endif
