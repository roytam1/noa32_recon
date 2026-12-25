/* Runtime support: low-memory allocator, reconstructed destructors/helpers,
   original data image initialization, and main wrapper. */
#include "compat.h"
#include "orig_protos.h"

/* ------------------------------------------------------------------ */
/* Low-32-bit bump allocator (address region below 4 GB)              */
/* ------------------------------------------------------------------ */
#define ARENA_BASE   0x20000000u
#define ARENA_SIZE   0x30000000u

static unsigned char *arena_base = 0;
static unsigned int arena_off = 0;
static unsigned int arena_committed = 0;
static char global_heap_dummy[64];

static void arena_init(void)
{
    if (arena_base != 0)
        return;
    arena_base = (unsigned char *)VirtualAlloc((LPVOID)ARENA_BASE, ARENA_SIZE,
                                               MEM_RESERVE, PAGE_NOACCESS);
    if (arena_base == 0) {
        /* try a smaller reserve */
        arena_base = (unsigned char *)VirtualAlloc((LPVOID)ARENA_BASE, 0x10000000u,
                                                   MEM_RESERVE, PAGE_NOACCESS);
    }
    arena_committed = 0;
    arena_off = 0;
}

static void *low_alloc_zero(unsigned int size)
{
    unsigned int total;
    unsigned int need;
    unsigned char *p;

    if (arena_base == 0)
        arena_init();
    if (arena_base == 0)
        return 0;
    total = (size + 16u + 15u) & ~15u;
    if (arena_off + total < arena_off || arena_off + total > ARENA_SIZE)
        return 0;
    need = arena_off + total;
    if (need > arena_committed) {
        unsigned int newc;
        newc = (need + 0xFFFFu) & ~0xFFFFu;
        if (newc > ARENA_SIZE)
            newc = ARENA_SIZE;
        if (!VirtualAlloc(arena_base + arena_committed, newc - arena_committed,
                          MEM_COMMIT, PAGE_READWRITE))
            return 0;
        arena_committed = newc;
    }
    p = arena_base + arena_off;
    arena_off += total;
    memset(p, 0, total);
    *(unsigned int *)p = 0x45534C41u; /* 'ESLA' */
    *(unsigned int *)(p + 4) = size;
    return (void *)(p + 16);
}

unsigned char *__cdecl eslHeapAllocate(char *a1, int a2, int a3)
{
    unsigned int sz;
    (void)a1;
    (void)a3;
    if (a2 < 0)
        return 0;
    sz = (unsigned int)a2;
    if (sz == 0)
        sz = 16;
    return (unsigned char *)low_alloc_zero(sz);
}

void __cdecl eslHeapFree(int *a1, int a2)
{
    (void)a1;
    (void)a2;
    /* Bump allocator: freed blocks stay in the arena. */
}

unsigned char *__cdecl eslHeapReallocate(char *a1, float *a2, int a3, int a4)
{
    void *oldp;
    void *newp;
    unsigned int oldsz;
    unsigned int newsz;
    (void)a1;
    (void)a4;
    oldp = (void *)a2;
    if (a3 < 0)
        return 0;
    newsz = (unsigned int)a3;
    if (oldp == 0)
        return eslHeapAllocate(0, a3, 0);
    oldsz = 0;
    if (*((unsigned int *)oldp - 4) == 0x45534C41u)
        oldsz = *((unsigned int *)oldp - 3);
    newp = low_alloc_zero(newsz ? newsz : 16);
    if (newp == 0)
        return 0;
    if (oldsz > newsz)
        oldsz = newsz;
    if (oldsz != 0 && oldp != 0)
        memcpy(newp, oldp, oldsz);
    return (unsigned char *)newp;
}

int __cdecl eslHeapGetLength(int a1, int a2)
{
    void *p;
    (void)a1;
    p = (void *)(unsigned long)(unsigned int)a2;
    if (p == 0)
        return 0;
    if (*((unsigned int *)p - 4) != 0x45534C41u)
        return 0;
    return (int)*((unsigned int *)p - 3);
}

char *__cdecl eslHeapCreate(int a1, int a2, int a3)
{
    unsigned int sz;
    (void)a2;
    (void)a3;
    sz = (a1 > 0) ? (unsigned int)a1 : 0x10000u;
    return (char *)low_alloc_zero(sz);
}

LPVOID __cdecl eslHeapDestroy(LPVOID paddr)
{
    (void)paddr;
    return 0;
}

char *eslGetGlobalHeap(void)
{
    return global_heap_dummy;
}

LPVOID eslFreeGlobalHeap(void)
{
    return global_heap_dummy;
}

void __cdecl eslHeapLock(char *a1) { (void)a1; }
void __cdecl eslHeapUnlock(char *a1) { (void)a1; }
void __cdecl eslHeapDump(char *a1, int a2) { (void)a1; (void)a2; }

_DWORD *__cdecl eslStackHeapCreate(int a1, int a2)
{
    return (_DWORD *)low_alloc_zero((a1 > 0) ? (unsigned int)a1 : 0x10000u);
}

BOOL __cdecl eslStackHeapDestroy(LPVOID paddr) { (void)paddr; return 1; }

int __cdecl eslStackHeapAllocate(int a1, int a2)
{
    (void)a1;
    if (a2 < 0) return 0;
    return (int)(unsigned long)low_alloc_zero((unsigned int)a2);
}

BOOL __cdecl eslStackHeapFree(int a1) { (void)a1; return 1; }

/* ------------------------------------------------------------------ */
/* 4-byte pointer slot / virtual dispatch helpers                     */
/* ------------------------------------------------------------------ */
void esl_vcall_dtor(void *obj, int flag)
{
    unsigned int *p = (unsigned int *)obj;
    unsigned int vt;
    unsigned int fn;
    if (p == 0)
        return;
    vt = *p;
    if (vt == 0)
        return;
    fn = *(unsigned int *)(unsigned long)vt;
    if (fn == 0)
        return;
    ((void (__cdecl *)(void *, int))(unsigned long)fn)(obj, flag);
}

void *esl_vslot(void *vtable, int index)
{
    unsigned int v;
    v = *(unsigned int *)((unsigned char *)vtable + index * 4);
    return (void *)(unsigned long)v;
}

char *type_info_raw_name(void *ti)
{
    return (char *)ti + 8;
}

char *__cdecl sub_414940(void *this_)
{
    return (char *)this_ + 8;
}

int __cdecl nullsub_1(unsigned int x)
{
    (void)x;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Reconstructed collapsed functions                                  */
/* ------------------------------------------------------------------ */
void __cdecl sub_401D20(void *this_, char a2)
{
    unsigned int *p = (unsigned int *)this_;
    *p = OD(0x4231FCu);
    if (a2 & 1)
        eslHeapFree(0, (int)(unsigned long)this_);
}

static void iobase_dtor_A(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    unsigned int i, n, arr, obj;
    *p = OD(0x423234u);
    n = p[2];
    arr = p[1];
    i = 0;
    if (n > 0) {
        while (i < n) {
            if (i < n) {
                obj = *(unsigned int *)(unsigned long)(arr + 4u * i);
                if (obj != 0) {
                    sub_40B6C0((int *)(unsigned long)obj);
                    sub_418160((int)obj);
                }
            }
            i++;
            n = p[2];
        }
    }
    sub_409A30((int *)this_);
    arr = p[1];
    *p = OD(0x423224u);
    if (arr != 0)
        eslHeapFree(0, arr);
    *p = OD(0x4231FCu);
}

static void iobase_dtor_B(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    unsigned int i, n, arr, obj;
    *p = OD(0x423714u);
    n = p[2];
    arr = p[1];
    i = 0;
    if (n > 0) {
        while (i < n) {
            obj = *(unsigned int *)(unsigned long)(arr + 4u * i);
            if (obj != 0) {
                sub_40A370((_DWORD *)(unsigned long)obj);
                sub_418160((int)obj);
            }
            i++;
            n = p[2];
        }
    }
    sub_409A30((int *)this_);
    arr = p[1];
    *p = OD(0x423224u);
    if (arr != 0)
        eslHeapFree(0, arr);
    *p = OD(0x4231FCu);
}

static void iobase_dtor_C(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    unsigned int i, n, arr, obj;
    *p = OD(0x4238B0u);
    n = p[2];
    arr = p[1];
    i = 0;
    if (n > 0) {
        while (i < n) {
            obj = (i < n) ? *(unsigned int *)(unsigned long)(arr + 4u * i) : 0;
            if (obj != 0) {
                unsigned int inner;
                inner = *(unsigned int *)(unsigned long)obj;
                eslHeapFree(0, (int)inner);
                sub_418160((int)obj);
            }
            i++;
            n = p[2];
        }
    }
    sub_409A30((int *)this_);
    arr = p[1];
    *p = OD(0x423224u);
    if (arr != 0)
        eslHeapFree(0, arr);
    *p = OD(0x4231FCu);
}

static void iobase_dtor_D(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    unsigned int i, n, arr, obj;
    *p = OD(0x423BD4u);
    n = p[2];
    arr = p[1];
    i = 0;
    if (n > 0) {
        while (i < n) {
            obj = (i < n) ? *(unsigned int *)(unsigned long)(arr + 4u * i) : 0;
            if (obj != 0)
                esl_vcall_dtor((void *)(unsigned long)obj, 1);
            i++;
            n = p[2];
        }
    }
    sub_409A30((int *)this_);
    arr = p[1];
    *p = OD(0x423224u);
    if (arr != 0)
        eslHeapFree(0, arr);
    *p = OD(0x4231FCu);
}

void __cdecl sub_403E10(void *this_) { iobase_dtor_A(this_); }
void __cdecl sub_403F10(void *this_) { iobase_dtor_A(this_); }

void __cdecl sub_403EB0(void *this_, char a2)
{
    iobase_dtor_A(this_);
    if (a2 & 1)
        eslHeapFree(0, (int)(unsigned long)this_);
}

void __cdecl sub_403FB0(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    unsigned int v = p[1];
    *p = OD(0x423224u);
    if (v != 0)
        eslHeapFree(0, (int)v);
    *p = OD(0x4231FCu);
}

void __cdecl sub_408A00(void) {}
void __cdecl sub_40D990(void) {}

void __cdecl sub_409BB0(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    *p = OD(0x4236E0u);
    sub_409D30((int *)this_);
    sub_40E710((char *)this_);
}

void __cdecl sub_40B9B0(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    *p = OD(0x423758u);
    sub_40BB00((_DWORD *)this_, 0, 0);
    sub_409BB0(this_);
}

int __cdecl sub_40BB80(void *this_, void *a2)
{
    return sub_409F80((_DWORD *)this_, (int *)a2);
}

int __cdecl sub_40BB90(_DWORD *a1, int a2)
{
    return sub_40A110(a1, a2);
}

void __cdecl sub_40DCC0(void *this_, char a2)
{
    sub_409BB0(this_);
    if (a2 & 1)
        eslHeapFree(0, (int)(unsigned long)this_);
}

void __cdecl sub_40E330(void *this_) { iobase_dtor_B(this_); }

void __cdecl sub_40E3D0(void *this_, char a2)
{
    sub_40E3F0(this_);
    if (a2 & 1)
        eslHeapFree(0, (int)(unsigned long)this_);
}

void __cdecl sub_40FA10(void *this_) { iobase_dtor_C(this_); }

void __cdecl sub_417E60(void *this_) { iobase_dtor_D(this_); }

void __cdecl sub_417F00(void *this_, char a2)
{
    sub_4175F0((int *)this_);
    if (a2 & 1)
        eslHeapFree(0, (int)(unsigned long)this_);
}

void __cdecl sub_4107A0(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    static const int offs[] = { 0x14, 0x34, 0x4c, 0x58, 0x60, 0x64, 0x68, 0x6c, 0x74 };
    int i;
    *p = OD(0x423AE4u);
    eslHeapFree(0, (int)p[0x14/4]);
    for (i = 1; i < (int)(sizeof(offs)/sizeof(offs[0])); ++i) {
        unsigned int v;
        v = *(unsigned int *)((unsigned char *)this_ + offs[i]);
        if (v != 0)
            eslHeapFree(0, (int)v);
    }
    {
        unsigned int v = *(unsigned int *)((unsigned char *)this_ + 0x78);
        if (v != 0)
            esl_vcall_dtor((void *)(unsigned long)v, 1);
    }
    *p = OD(0x4231FCu);
}

void __cdecl sub_411860(void *this_, char a2)
{
    sub_4107A0(this_);
    if (a2 & 1)
        eslHeapFree(0, (int)(unsigned long)this_);
}

void __cdecl sub_411960(void *this_)
{
    unsigned int *p = (unsigned int *)this_;
    static const int offs[] = { 0x2c, 0x48, 0x50, 0x58, 0x5c, 0x60, 0x64, 0x6c };
    int i;
    *p = OD(0x423AFCu);
    eslHeapFree(0, (int)p[0x14/4]);
    for (i = 0; i < (int)(sizeof(offs)/sizeof(offs[0])); ++i) {
        unsigned int v;
        v = *(unsigned int *)((unsigned char *)this_ + offs[i]);
        if (v != 0)
            eslHeapFree(0, (int)v);
    }
    {
        unsigned int v = *(unsigned int *)((unsigned char *)this_ + 0x70);
        if (v != 0)
            esl_vcall_dtor((void *)(unsigned long)v, 1);
    }
    *p = OD(0x4231FCu);
}

void __cdecl sub_418935(void)
{
    abort();
}

int __cdecl sub_40FAB0(void)
{
    double pi, q, step, cur;
    float f;
    int e, i, n;
    pi = *(double *)(unsigned long)OD(0x4238c0u);
    q  = *(double *)(unsigned long)OD(0x4238d8u);
    f = (float)cos(pi * q);
    *(float *)(unsigned long)OD(0x42D9D0u) = f;
    *(float *)(unsigned long)OD(0x42E998u) = f + f;
    for (e = 1; e < 12; ++e) {
        n = 1 << e;
        step = pi / (*(double *)(unsigned long)OD(0x4238d0u) * (double)n);
        cur = step;
        {
            unsigned int arrv = *(unsigned int *)(unsigned long)(OD(0x428370u) + 4u * (unsigned int)e);
            float *arr = (float *)(unsigned long)arrv;
            for (i = 0; i < n; ++i) {
                arr[i] = (float)cos(cur);
                cur += step + step;
            }
        }
    }
    return 0;
}

int __cdecl sub_422000(int a1)
{
    (void)a1;
    *(unsigned int *)(unsigned long)OD(0x432000u) = 0;
    return 0;
}

void __cdecl sub_4221E0(void) {}

int __cdecl sub_422210(unsigned char *a1, unsigned char a2, unsigned int a3)
{
    memset(a1, a2, a3);
    return (int)a2;
}

void __cdecl sub_4222D6(float *a1, float *a2, unsigned int a3)
{
    memmove(a1, a2, a3);
}

int __cdecl sub_407620(_DWORD *this_, int a2)
{
    return sub_407490(this_, a2);
}

void __cdecl sub_417820(_DWORD *this_)
{
    sub_4068D0(this_);
}

void *__cdecl memset32(void *dst, unsigned int val, size_t count)
{
    unsigned int *p = (unsigned int *)dst;
    size_t i;
    for (i = 0; i < count; ++i)
        p[i] = val;
    return dst;
}

/* ------------------------------------------------------------------ */
/* Program entry: prepare low-memory argv copy and call orig_main     */
/* ------------------------------------------------------------------ */
int main(int argc, char **argv)
{
    unsigned int *low_argv;
    int i;

    init_orig_image();
    low_argv = (unsigned int *)low_alloc_zero((unsigned int)((argc + 1) * sizeof(unsigned int)));
    if (low_argv == 0)
        return 1;
    for (i = 0; i < argc; ++i) {
        const char *s = argv[i];
        unsigned int len = (unsigned int)strlen(s) + 1u;
        char *dst = (char *)low_alloc_zero(len);
        if (dst == 0)
            return 1;
        memcpy(dst, s, len);
        low_argv[i] = (unsigned int)(unsigned long)dst;
    }
    low_argv[argc] = 0;
    return orig_main(argc, (int)(unsigned long)low_argv);
}

