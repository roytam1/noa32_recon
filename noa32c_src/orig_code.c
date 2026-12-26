/* Reconstructed from IDA/Hex-Rays output; C89-compatible. */
#include "compat.h"
#include "orig_globals.h"
#include "orig_protos.h"

/* Encoder-only ratio heuristics.  They use existing ERISA-N run tokens and
   decoder-supported overlapping matches; the archive format is unchanged.
   The fixed-point Q8 cost helper replaces the original integer bit-cost
   estimate in token/literal decisions without changing model updates. */
#define ERISA_RUN_MIN_LEN 8
#define ERISA_OVERLAP_MIN_EXT 8
static const unsigned char erisa_log2_q8[256] = {
  0, 1, 3, 4, 6, 7, 9, 10, 11, 13, 14, 16, 17, 18, 20, 21,
  22, 24, 25, 26, 28, 29, 30, 32, 33, 34, 36, 37, 38, 40, 41, 42,
  44, 45, 46, 47, 49, 50, 51, 52, 54, 55, 56, 57, 59, 60, 61, 62,
  63, 65, 66, 67, 68, 69, 71, 72, 73, 74, 75, 77, 78, 79, 80, 81,
  82, 84, 85, 86, 87, 88, 89, 90, 92, 93, 94, 95, 96, 97, 98, 99,
  100, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 116, 117,
  118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133,
  134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149,
  150, 151, 152, 153, 154, 155, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164,
  165, 166, 167, 168, 169, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 178,
  179, 180, 181, 182, 183, 184, 185, 185, 186, 187, 188, 189, 190, 191, 192, 192,
  193, 194, 195, 196, 197, 198, 198, 199, 200, 201, 202, 203, 203, 204, 205, 206,
  207, 208, 208, 209, 210, 211, 212, 212, 213, 214, 215, 216, 216, 217, 218, 219,
  220, 220, 221, 222, 223, 224, 224, 225, 226, 227, 228, 228, 229, 230, 231, 231,
  232, 233, 234, 234, 235, 236, 237, 238, 238, 239, 240, 241, 241, 242, 243, 244,
  244, 245, 246, 247, 247, 248, 249, 249, 250, 251, 252, 252, 253, 254, 255, 255
};
static int erisa_ilog2_16(unsigned int x)
{
  int n = 0;
  if ( x & 0xFF00u ) { n += 8; x >>= 8; }
  if ( x & 0x00F0u ) { n += 4; x >>= 4; }
  if ( x & 0x000Cu ) { n += 2; x >>= 2; }
  if ( x & 0x0002u ) { n += 1; }
  return n;
}
static int erisa_cost_q8_weight(unsigned int total, unsigned int weight)
{
  unsigned int mt, mw, q;
  int et, ew, e;
  if ( weight >= total )
    return 0;
  et = erisa_ilog2_16(total);
  ew = erisa_ilog2_16(weight);
  e = et - ew;
  mt = total << (14 - et);
  mw = weight << (14 - ew);
  if ( mt < mw )
  {
    mt <<= 1;
    --e;
  }
  q = (mt << 8) / mw;
  if ( q > 511 )
    q = 511;
  return e * 256 + (int)erisa_log2_q8[q - 256];
}
static int erisa_cost_q8_model(unsigned int *model, short sym)
{
  int idx = sub_404AB0((int)model, sym);
  if ( idx < 0 )
    return 0;
  return erisa_cost_q8_weight(*model, LOWORD(model[idx + 4]));
}

/* Fast auxiliary bigram index for the ERISA-N match finder.  It mirrors the
   original per-previous-byte lookup buckets: for each window position c
   currently containing a pair (window[c], window[c+1]) it keeps a list of
   positions ordered newest first.  Candidate ranks are derived from the
   per-byte occurrence counters, so the encoder chooses exactly the same
   match rank/length as the original scan while avoiding scanning stale or
   first-byte-mismatching candidates. */
static int          erisa_pair_head[65536];
static int          erisa_pair_prev[65536];
static int          erisa_pair_next[65536];
static unsigned char erisa_pair_inlist[65536];
static unsigned int erisa_pair_pos_occ[65536];
static unsigned int erisa_pair_byte_count[256];
static unsigned int erisa_pair_total;

static void erisa_pair_reset(void)
{
  int i;
  for (i = 0; i < 65536; ++i) {
    erisa_pair_head[i] = -1;
    erisa_pair_inlist[i] = 0;
  }
  for (i = 0; i < 256; ++i)
    erisa_pair_byte_count[i] = 0;
  erisa_pair_total = 0;
  /* The original zero-filled lookup buckets initially refer to position 0
     (window[0..] all zero), so expose the initial (0,0) pair at rank 1. */
  erisa_pair_prev[0] = -1;
  erisa_pair_next[0] = -1;
  erisa_pair_pos_occ[0] = 0;
  erisa_pair_inlist[0] = 1;
  erisa_pair_head[0] = 0;
}

static void erisa_pair_unlink(int pos, int key)
{
  int pv = erisa_pair_prev[pos];
  int nx = erisa_pair_next[pos];
  if (pv >= 0)
    erisa_pair_next[pv] = nx;
  else
    erisa_pair_head[key] = nx;
  if (nx >= 0)
    erisa_pair_prev[nx] = pv;
  erisa_pair_inlist[pos] = 0;
}

static void erisa_pair_before_overwrite(int ctx, int pos)
{
  unsigned char *window;
  int key;
  if (!erisa_pair_inlist[pos])
    return;
  window = (unsigned char *)(unsigned long)(*(unsigned int *)(ctx + 80));
  key = ((int)window[pos] << 8) | (int)window[(pos + 1) & 0xFFFF];
  erisa_pair_unlink(pos, key);
}

static void erisa_pair_after_write(int ctx, int pos, unsigned char byt)
{
  unsigned char *window;
  window = (unsigned char *)(unsigned long)(*(unsigned int *)(ctx + 80));
  if (erisa_pair_total > 0) {
    int prev = (pos - 1) & 0xFFFF;
    int key = ((int)window[prev] << 8) | (int)byt;
    int head = erisa_pair_head[key];
    erisa_pair_prev[prev] = -1;
    erisa_pair_next[prev] = head;
    if (head >= 0)
      erisa_pair_prev[head] = prev;
    erisa_pair_head[key] = prev;
    erisa_pair_inlist[prev] = 1;
  }
  {
    unsigned int count = ++erisa_pair_byte_count[byt];
    erisa_pair_pos_occ[pos] = count;
  }
  ++erisa_pair_total;
}

/* Cached BSHF block-permutation tables for the common <=32-byte key case.
   For each block offset the original cipher derives a 256-bit permutation;
   the table below turns that permutation into a byte-table lookup so a
   32-byte block is transformed with 32 table lookups and 128 ORs. */
static es_uint64 bshf_perm_table[32][32][256][4];
static unsigned char bshf_perm_valid[32];
static unsigned char bshf_perm_dir;

static void bshf_perm_reset(void)
{
  int i;
  for (i = 0; i < 32; ++i)
    bshf_perm_valid[i] = 0;
  bshf_perm_dir = 0;
}

static void bshf_perm_generate(const unsigned char *key, int key_len,
                               int offset, unsigned char *seq)
{
  unsigned char used[32];
  unsigned char s = 0;
  int i, pos = offset;
  memset(used, 0, sizeof(used));
  for (i = 0; i < 256; ++i)
  {
    int byte;
    unsigned char mask;
    s = (unsigned char)(s + key[pos]);
    ++pos;
    if (pos >= key_len)
      pos = 0;
    byte = s >> 3;
    mask = (unsigned char)(0x80 >> (s & 7));
    while (used[byte] == 0xFF)
    {
      s = (unsigned char)(s + 8);
      byte = s >> 3;
    }
    while (used[byte] & mask)
    {
      s = (unsigned char)(s + 1);
      mask >>= 1;
      if (mask == 0)
      {
        mask = 0x80;
        s = (unsigned char)(s + 8);
        byte = s >> 3;
      }
    }
    used[byte] |= mask;
    seq[i] = s;
  }
}

static unsigned char *bshf_perm_prepare(int ctx, int dir, int offset)
{
  unsigned char seq[256];
  unsigned char dest_of_src[256];
  const unsigned char *key;
  int key_len;
  int i, j, v;
  if (dir != bshf_perm_dir)
  {
    for (i = 0; i < 32; ++i)
      bshf_perm_valid[i] = 0;
    bshf_perm_dir = (unsigned char)dir;
  }
  if (!bshf_perm_valid[offset])
  {
    key = (const unsigned char *)(unsigned long)(*(unsigned int *)(ctx + 8));
    key_len = *(int *)(ctx + 12);
    bshf_perm_generate(key, key_len, offset, seq);
    if (dir == 1)
    {
      for (i = 0; i < 256; ++i)
        dest_of_src[seq[i]] = (unsigned char)i;
    }
    else
    {
      for (i = 0; i < 256; ++i)
        dest_of_src[i] = seq[i];
    }
    for (j = 0; j < 32; ++j)
    {
      for (i = 0; i < 4; ++i)
        bshf_perm_table[offset][j][0][i] = 0;
      for (v = 1; v < 256; ++v)
      {
        unsigned int low = (unsigned int)v & (~(unsigned int)v + 1u);
        int p = 0;
        int src;
        int dest;
        int w, sh;
        es_uint64 mask;
        unsigned int x = low;
        while ((x & 1u) == 0)
        {
          x >>= 1;
          ++p;
        }
        src = j * 8 + (7 - p);
        dest = dest_of_src[src];
        w = dest >> 6;
        sh = ((dest >> 3) & 7) * 8 + (7 - (dest & 7));
        mask = ((es_uint64)1) << sh;
        for (i = 0; i < 4; ++i)
          bshf_perm_table[offset][j][v][i] =
            bshf_perm_table[offset][j][v ^ (int)low][i];
        bshf_perm_table[offset][j][v][w] |= mask;
      }
    }
    bshf_perm_valid[offset] = 1;
  }
  return (unsigned char *)&bshf_perm_table[offset][0][0][0];
}

static int bshf_perm_apply(int ctx, int dir, int offset)
{
  unsigned char *tbl = bshf_perm_prepare(ctx, dir, offset);
  unsigned char *ctxp = (unsigned char *)(unsigned long)ctx;
  const unsigned char *in = ctxp + 56;
  unsigned char *out = ctxp + 24;
  es_uint64 o0 = 0, o1 = 0, o2 = 0, o3 = 0;
  int j;
  for (j = 0; j < 32; ++j)
  {
    const es_uint64 *e =
      (const es_uint64 *)(tbl + ((j * 256 + (int)in[j]) * 32));
    o0 |= e[0];
    o1 |= e[1];
    o2 |= e[2];
    o3 |= e[3];
  }
  memcpy(out, &o0, 8);
  memcpy(out + 8, &o1, 8);
  memcpy(out + 16, &o2, 8);
  memcpy(out + 24, &o3, 8);
  return 256;
}

int __cdecl orig_main(int argc, int argv)
{
  char v3;
  const char *v4;
  int v6;
  int v7;
  _DWORD v8[20];
  int v9;
  sub_4040C0();
  sub_401110(v8);
  v9 = 0;
  v4 = (const char *)sub_401200((int)v8, argc, (int)argv);
  if ( !LOBYTE(v8[0]) )
    printf(off_427040);
  if ( v4 )
  {
    printf(v4);
    v9 = -1;
    sub_401180(v8);
    return 1;
  }
  else if ( BYTE1(v8[0]) )
  {
    printf(off_427044);
    v9 = -1;
    sub_401180(v8);
    return 0;
  }
  else
  {
    if ( BYTE2(v8[0]) )
      v6 = sub_4016E0((int)v8);
    else
      v6 = sub_401D40((int)v8, 0);
    v9 = -1;
    v7 = v6;
    sub_401180(v8);
    return v7;
  }
}

_DWORD *__thiscall sub_401110(_DWORD *this)
{
  this[4] = 0;
  this[5] = 0;
  this[6] = 0;
  this[3] = &off_4231E4;
  this[8] = 0;
  this[9] = 0;
  this[10] = 0;
  this[7] = &off_4231E4;
  this[12] = 0;
  this[13] = 0;
  this[14] = 0;
  this[11] = &off_4231E4;
  this[15] = &off_4231E4;
  this[16] = 0;
  this[17] = 0;
  this[18] = 0;
  *(_BYTE *)this = 0;
  *((_BYTE *)this + 1) = 0;
  *((_BYTE *)this + 2) = 1;
  *((_BYTE *)this + 3) = 1;
  *((_BYTE *)this + 4) = 0;
  *((_BYTE *)this + 5) = 0;
  *((_BYTE *)this + 6) = 0;
  *((_BYTE *)this + 7) = 0;
  this[2] = -2147483632;
  this[19] = GetTickCount();
  return this;
}

void __thiscall sub_401180(_DWORD *this)
{
  int v2;
  int v3;
  int v4;
  int v5;
  v2 = this[16];
  this[15] = &off_42320C;
  if ( v2 )
  {
    eslHeapFree(0, v2);
    this[16] = 0;
  }
  this[15] = &off_4231FC;
  v3 = this[12];
  this[11] = &off_42320C;
  if ( v3 )
  {
    eslHeapFree(0, v3);
    this[12] = 0;
  }
  this[11] = &off_4231FC;
  v4 = this[8];
  this[7] = &off_42320C;
  if ( v4 )
  {
    eslHeapFree(0, v4);
    this[8] = 0;
  }
  this[7] = &off_4231FC;
  v5 = this[4];
  this[3] = &off_42320C;
  if ( v5 )
  {
    eslHeapFree(0, v5);
    this[4] = 0;
  }
  this[3] = &off_4231FC;
}

void *__thiscall sub_401200(int this, int a2, int a3)
{
  int v3;
  int v4;
  int v5;
  int v7;
  _BYTE *v8;
  _BYTE *v9;
  _BYTE *v10;
  int v11;
  int v12;
  int v13;
  int v14;
  int v15;
  int v16;
  int v17;
  int v18;
  int v19;
  int v20;
  int v21;
  int v22;
  int v23;
  int v24;
  int v25;
  _DWORD *v27;
  _BYTE *v28;
  int v29;
  unsigned int j;
  _BYTE *v31;
  int v32;
  unsigned int i;
  _BYTE *v34;
  int v35;
  char v36;
  int v37;
  _DWORD v38_obj[4];
  int v41;
  v3 = a2;
  v4 = 1;
  v5 = a3;
  v36 = 0;
  if ( a2 <= 1 )
    goto LABEL_75;
  v7 = 2;
  v37 = 2;
  while ( 1 )
  {
    v8 = ((_BYTE *)(unsigned long)(*(unsigned int *)(v5 + 4 * v4)));
    if ( *v8 != 47 )
      break;
    sub_4036D0(v38_obj, v8 + 1);
    v38_obj[0] = &off_4231E4;
    v41 = 0;
    if ( !sub_403FE0(v38_obj, aP) )
    {
      *(_BYTE *)(this + 2) = 1;
      goto LABEL_69;
    }
    if ( !sub_403FE0(v38_obj, asc_42754C) )
    {
      *(_BYTE *)(this + 2) = 0;
      goto LABEL_69;
    }
    if ( !sub_403FE0(v38_obj, aR) )
    {
      *(_BYTE *)(this + 3) = 0;
      goto LABEL_69;
    }
    if ( sub_403FE0(v38_obj, aPass) )
    {
      if ( !sub_403FE0(v38_obj, aGp) )
      {
        *(_BYTE *)(this + 4) = 1;
        goto LABEL_69;
      }
      if ( sub_403FE0(v38_obj, asc_427538) )
      {
        if ( !sub_403FE0(v38_obj, aD) )
        {
          *(_BYTE *)(this + 5) = 1;
          goto LABEL_69;
        }
        if ( !sub_403FE0(v38_obj, aRaw_1) )
        {
          *(_DWORD *)(this + 8) = 0;
          goto LABEL_69;
        }
        if ( v38_obj[2] )
        {
          v12 = 0;
          while ( 1 )
          {
            v13 = *(char *)(v38_obj[1] + v12) - byte_427528[v12];
            if ( v13 )
              break;
            if ( ++v12 >= v38_obj[2] )
            {
              v11 = byte_427528[v12];
              goto LABEL_29;
            }
          }
        }
        else
        {
          v11 = byte_427528[0];
LABEL_29:
          v13 = -v11;
        }
        if ( !v13 )
        {
          *(_DWORD *)(this + 8) = -2147483632;
          goto LABEL_69;
        }
        if ( v38_obj[2] )
        {
          v15 = 0;
          while ( 1 )
          {
            v16 = *(char *)(v38_obj[1] + v15) - byte_427520[v15];
            if ( v16 )
              break;
            if ( ++v15 >= v38_obj[2] )
            {
              v14 = byte_427520[v15];
              goto LABEL_38;
            }
          }
        }
        else
        {
          v14 = byte_427520[0];
LABEL_38:
          v16 = -v14;
        }
        if ( !v16 )
        {
          *(_DWORD *)(this + 8) = 0x40000000;
          goto LABEL_69;
        }
        if ( v38_obj[2] )
        {
          v18 = 0;
          while ( 1 )
          {
            v19 = *(char *)(v38_obj[1] + v18) - byte_427514[v18];
            if ( v19 )
              break;
            if ( ++v18 >= v38_obj[2] )
            {
              v17 = byte_427514[v18];
              goto LABEL_47;
            }
          }
        }
        else
        {
          v17 = byte_427514[0];
LABEL_47:
          v19 = -v17;
        }
        if ( !v19 )
        {
          *(_DWORD *)(this + 8) = -1073741808;
          goto LABEL_69;
        }
        if ( v38_obj[2] )
        {
          v21 = 0;
          while ( 1 )
          {
            v22 = *(char *)(v38_obj[1] + v21) - byte_42750C[v21];
            if ( v22 )
              break;
            if ( ++v21 >= v38_obj[2] )
            {
              v20 = byte_42750C[v21];
              goto LABEL_56;
            }
          }
        }
        else
        {
          v20 = byte_42750C[0];
LABEL_56:
          v22 = -v20;
        }
        if ( !v22 )
        {
          *(_BYTE *)(this + 7) = 1;
          goto LABEL_69;
        }
        if ( v38_obj[2] )
        {
          v24 = 0;
          while ( 1 )
          {
            v25 = *(char *)(v38_obj[1] + v24) - byte_427508[v24];
            if ( v25 )
              break;
            if ( ++v24 >= v38_obj[2] )
            {
              v23 = byte_427508[v24];
              goto LABEL_65;
            }
          }
        }
        else
        {
          v23 = byte_427508[0];
LABEL_65:
          v25 = -v23;
        }
        if ( !v25 )
        {
          *(_BYTE *)(this + 1) = 1;
          goto LABEL_69;
        }
      }
      else
      {
        *(_BYTE *)(this + 6) = 1;
        if ( v7 < a2 )
        {
          v10 = ((_BYTE *)(unsigned long)(*(unsigned int *)(v5 + 4 * v4++ + 4)));
          v37 = v7 + 1;
          sub_403AD0((_DWORD *)(this + 28), v10);
          goto LABEL_69;
        }
      }
    }
    else if ( v7 < a2 )
    {
      v9 = ((_BYTE *)(unsigned long)(*(unsigned int *)(v5 + 4 * v4++ + 4)));
      v37 = v7 + 1;
      sub_403AD0((_DWORD *)(this + 12), v9);
      goto LABEL_69;
    }
    v36 = 1;
LABEL_69:
    v41 = -1;
    v38_obj[0] = &off_42320C;
    if ( v38_obj[1] )
    {
      eslHeapFree(0, v38_obj[1]);
      v38_obj[1] = 0;
    }
    ++v4;
    v7 = v37 + 1;
    v38_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    ++v37;
    if ( v4 >= a2 )
      break;
    v5 = a3;
  }
  if ( v36 )
    return &unk_4274D8;
  v3 = a2;
LABEL_75:
  if ( *(_BYTE *)(this + 1) )
    return 0;
  if ( v4 + 2 <= v3 )
  {
    v31 = ((_BYTE *)(unsigned long)(*(unsigned int *)(a3 + 4 * v4)));
    if ( v31 != ((_BYTE *)(unsigned long)(*(unsigned int *)(this + 48))) )
    {
      *(_DWORD *)(this + 52) = 0;
      if ( v31 && *v31 )
      {
        do
        {
          v32 = *(_DWORD *)(this + 52) + 1;
          *(_DWORD *)(this + 52) = v32;
        }
        while ( v31[v32] );
      }
      (((void (__thiscall *)(int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)(this + 44) + 16))))(
        this + 44,
        (*(_DWORD *)(this + 52) >> 1) + *(_DWORD *)(this + 52) + 1);
      for ( i = 0; i < *(_DWORD *)(this + 52); ++i )
        *(_BYTE *)(i + *(_DWORD *)(this + 48)) = v31[i];
      *(_BYTE *)(i + *(_DWORD *)(this + 48)) = 0;
    }
    v27 = (_DWORD *)(this + 60);
    v34 = ((_BYTE *)(unsigned long)(*(unsigned int *)(a3 + 4 * v4 + 4)));
    if ( v34 != ((_BYTE *)(unsigned long)(*(unsigned int *)(this + 64))) )
    {
      *(_DWORD *)(this + 68) = 0;
      if ( v34 && *v34 )
      {
        do
        {
          v35 = *(_DWORD *)(this + 68) + 1;
          *(_DWORD *)(this + 68) = v35;
        }
        while ( v34[v35] );
      }
      (((void (__thiscall *)(int, int))(unsigned long)(*(unsigned int *)(*v27 + 16))))(
        this + 60,
        (*(_DWORD *)(this + 68) >> 1) + *(_DWORD *)(this + 68) + 1);
      for ( j = 0; j < *(_DWORD *)(this + 68); ++j )
        *(_BYTE *)(j + *(_DWORD *)(this + 64)) = v34[j];
LABEL_102:
      *(_BYTE *)(j + v27[1]) = 0;
    }
    return 0;
  }
  else
  {
    if ( v4 >= v3 )
      return &unk_4274B0;
    if ( *(_BYTE *)(this + 2) && *(_BYTE *)(this + 6) )
    {
      v27 = (_DWORD *)(this + 60);
      v28 = ((_BYTE *)(unsigned long)(*(unsigned int *)(a3 + 4 * v4)));
      if ( v28 != ((_BYTE *)(unsigned long)(*(unsigned int *)(this + 64))) )
      {
        *(_DWORD *)(this + 68) = 0;
        if ( v28 && *v28 )
        {
          do
          {
            v29 = *(_DWORD *)(this + 68) + 1;
            *(_DWORD *)(this + 68) = v29;
          }
          while ( v28[v29] );
        }
        (((void (__thiscall *)(int, int))(unsigned long)(*(unsigned int *)(*v27 + 16))))(
          this + 60,
          (*(_DWORD *)(this + 68) >> 1) + *(_DWORD *)(this + 68) + 1);
        for ( j = 0; j < *(_DWORD *)(this + 68); ++j )
          *(_BYTE *)(j + *(_DWORD *)(this + 64)) = v28[j];
        goto LABEL_102;
      }
      return 0;
    }
    return &unk_427488;
  }
}

int __thiscall sub_4016E0(int this)
{
  int v2;
  int v3;
  int v4;
  _DWORD *v5;
  int v6;
  esl_bool v7;
  _DWORD *v8;
  int *v9;
  _DWORD *v10;
  int v11;
  esl_bool v12;
  _DWORD *v13;
  int v14;
  esl_bool v15;
  unsigned int v17;
  unsigned int v18;
  int v19;
  char v20;
  CHAR *v21;
  int *v22;
  int v23;
  _DWORD *v24;
  CHAR *v26;
  CHAR *v27;
  CHAR *v28;
  _DWORD v29_obj[4];
  _DWORD v33_obj[4];
  int v35;
  int v36;
  _DWORD v37[4];
  int v38[7];
  _DWORD v39[4];
  esl_handle v40[14];
  esl_handle v41[14];
  int v42[14];
  _DWORD v43[36];
  int v44;
  sub_40CDF0(v38);
  v2 = *(_DWORD *)(this + 52);
  v3 = 0;
  v44 = 0;
  if ( v2 )
  {
    sub_4036B0(v29_obj);
    v29_obj[0] = &off_4231E4;
    LOBYTE(v44) = 1;
    if ( v29_obj[3] <= 0x400 )
      sub_403750(v29_obj, 1025);
    GetCurrentDirectoryA(0x400u, ((LPSTR)(unsigned long)v29_obj[1]));
    v4 = 0;
    v29_obj[2] = 0;
    if ( *((LPSTR)(unsigned long)v29_obj[1]) )
    {
      do
        v29_obj[2] = ++v4;
      while ( ((LPSTR)(unsigned long)v29_obj[1])[v4] );
    }
    v5 = sub_403860((_DWORD *)(this + 44), v39, 1);
    LOBYTE(v44) = 2;
    v6 = sub_403FE0(v5, byte_4275F8);
    LOBYTE(v44) = 1;
    v7 = v6 == 0;
    sub_4020E0(v39);
    if ( v7 )
    {
      v8 = sub_403860(v29_obj, v37, 2);
      LOBYTE(v44) = 3;
      v9 = sub_403B40(v8, v39, this + 44);
      LOBYTE(v44) = 4;
      sub_403A80((int *)(this + 44), v9);
      LOBYTE(v44) = 3;
      sub_4020E0(v39);
    }
    else
    {
      v10 = sub_403790((_DWORD *)(this + 44), v37, 1u, 2);
      LOBYTE(v44) = 5;
      v11 = sub_403FE0(v10, asc_4275F4);
      LOBYTE(v44) = 1;
      v12 = v11 != 0;
      sub_4020E0(v37);
      if ( !v12 )
      {
LABEL_20:
        sub_402110(this, (int)v38, ((LPCSTR)(unsigned long)(*(unsigned int *)(this + 48))));
        LOBYTE(v44) = 0;
        sub_4020E0(v29_obj);
        goto LABEL_27;
      }
      v13 = sub_403970(v29_obj, v37, 1);
      LOBYTE(v44) = 6;
      v14 = sub_403FE0(v13, byte_4275F8);
      LOBYTE(v44) = 1;
      v15 = v14 != 0;
      sub_4020E0(v37);
      if ( v15 )
      {
        if ( byte_4275F8[0] )
        {
          while ( byte_4275F9[v3++] )
            ;
        }
        v17 = v29_obj[2];
        v18 = v3 + v29_obj[2];
        v29_obj[2] += v3;
        if ( v29_obj[2] >= v29_obj[3] )
        {
          ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v29_obj[0], 4))(v29_obj, (v18 >> 1) + v18 + 1);
          v18 = v29_obj[2];
        }
        v19 = 0;
        if ( v3 > 0 )
        {
          do
          {
            v20 = byte_4275F8[v19];
            v21 = &((LPSTR)(unsigned long)v29_obj[1])[v19++];
            v21[v17] = v20;
          }
          while ( v19 < v3 );
          v18 = v29_obj[2];
        }
        ((LPSTR)(unsigned long)v29_obj[1])[v18] = 0;
      }
      v22 = sub_403B40(v29_obj, v37, this + 44);
      LOBYTE(v44) = 7;
      sub_403A80((int *)(this + 44), v22);
    }
    LOBYTE(v44) = 1;
    sub_4020E0(v37);
    goto LABEL_20;
  }
  sub_40E760((int)v42);
  v26 = ((CHAR *)(unsigned long)(*(unsigned int *)(this + 32)));
  LOBYTE(v44) = 8;
  if ( sub_40E800((int)v42, v26, 18) )
  {
    printf(aS, *(_DWORD *)(this + 32));
LABEL_23:
    LOBYTE(v44) = 0;
    sub_40E790((int)v42);
LABEL_40:
    v44 = -1;
    sub_40CE10(v38);
    return 1;
  }
  if ( sub_40CF10(v38, v42) )
  {
    printf(aS_10, *(_DWORD *)(this + 32));
    goto LABEL_23;
  }
  LOBYTE(v44) = 0;
  sub_40E790((int)v42);
LABEL_27:
  sub_404080(v33_obj);
  v35 = 0;
  v36 = 0;
  v33_obj[0] = &off_423244;
  LOBYTE(v44) = 9;
  v23 = sub_40D9A0(v38);
  sub_402BE0(v33_obj, v23);
  sub_40E760((int)v40);
  v27 = ((CHAR *)(unsigned long)(*(unsigned int *)(this + 64)));
  LOBYTE(v44) = 10;
  if ( sub_40E800((int)v40, v27, 5) )
  {
    printf(aS, *(_DWORD *)(this + 64));
    LOBYTE(v44) = 9;
    sub_40E790((int)v40);
    v33_obj[0] = &off_423234;
    LOBYTE(v44) = 11;
LABEL_39:
    sub_404040((int *)v33_obj);
    LOBYTE(v44) = 0;
    sub_403FB0(v33_obj);
    goto LABEL_40;
  }
  sub_40B980(v43);
  LOBYTE(v44) = 12;
  if ( sub_40BA00(v43, 9, (int)v40, (int)v33_obj) )
  {
    printf(&byte_427580);
    LOBYTE(v44) = 10;
    sub_40B9B0((void *)v43);
    LOBYTE(v44) = 9;
    sub_40E790((int)v40);
    v33_obj[0] = &off_423234;
    LOBYTE(v44) = 13;
    goto LABEL_39;
  }
  v24 = (_DWORD *)sub_402580((_BYTE *)this, (int)v43, v38);
  sub_40BB00(v43, 9, v24);
  sub_40EA10(v40);
  if ( *(_DWORD *)(this + 52) && *(_DWORD *)(this + 36) )
  {
    sub_40E760((int)v41);
    v28 = ((CHAR *)(unsigned long)(*(unsigned int *)(this + 32)));
    LOBYTE(v44) = 14;
    if ( sub_40E800((int)v41, v28, 5) )
    {
      printf(aS, *(_DWORD *)(this + 32));
      LOBYTE(v44) = 12;
      sub_40E790((int)v41);
      LOBYTE(v44) = 10;
      sub_40B9B0((void *)v43);
      LOBYTE(v44) = 9;
      sub_40E790((int)v40);
      v33_obj[0] = &off_423234;
      LOBYTE(v44) = 15;
      sub_404040((int *)v33_obj);
      v33_obj[0] = &off_423224;
      if ( v33_obj[1] )
        eslHeapFree(0, v33_obj[1]);
      v33_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      goto LABEL_40;
    }
    if ( !sub_40CFF0(v38, (int)v41) )
    {
      printf(&byte_427554);
      LOBYTE(v44) = 12;
      sub_40E790((int)v41);
      LOBYTE(v44) = 10;
      sub_40B9B0((void *)v43);
      LOBYTE(v44) = 9;
      sub_40E790((int)v40);
      v33_obj[0] = &off_423234;
      LOBYTE(v44) = 16;
      goto LABEL_39;
    }
    sub_40EA10(v41);
    LOBYTE(v44) = 12;
    sub_40E790((int)v41);
  }
  LOBYTE(v44) = 10;
  sub_40B9B0((void *)v43);
  LOBYTE(v44) = 9;
  sub_40E790((int)v40);
  v33_obj[0] = &off_423234;
  LOBYTE(v44) = 17;
  sub_404040((int *)v33_obj);
  v33_obj[0] = &off_423224;
  if ( v33_obj[1] )
    eslHeapFree(0, v33_obj[1]);
  v33_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  v44 = -1;
  sub_40CE10(v38);
  return (int)v24;
}

int __cdecl sub_401D40(int a1, char a2)
{
  int v3;
  CHAR *v4;
  esl_handle *v5;
  CHAR *v6;
  unsigned int v8;
  unsigned int i;
  _DWORD *v10;
  unsigned int v11;
  int v12;
  int v13;
  int v14;
  int v15;
  esl_bool v16;
  int v17;
  unsigned int v19;
  unsigned int v20;
  int v21;
  char v22;
  int v23;
  int v24;
  int v25;
  _DWORD v26_obj[4];
  int *v30;
  _DWORD v31_obj[4];
  int v33[7];
  esl_handle v34[14];
  esl_handle v35[14];
  int v36[36];
  int v37;
  v30 = 0;
  sub_40CDF0(v33);
  v3 = *(_DWORD *)(a1 + 36);
  v37 = 0;
  if ( v3 )
  {
    sub_40E760((int)v35);
    v4 = ((CHAR *)(unsigned long)(*(unsigned int *)(a1 + 32)));
    LOBYTE(v37) = 1;
    if ( sub_40E800((int)v35, v4, 18) )
    {
      printf(aS_0, *(_DWORD *)(a1 + 32));
      v5 = v35;
LABEL_12:
      LOBYTE(v37) = 0;
      sub_40E790((int)v5);
      v37 = -1;
      sub_40CE10(v33);
      return 1;
    }
    if ( sub_40CF10(v33, (int *)v35) )
    {
      printf(&byte_42762C);
      v5 = v35;
      goto LABEL_12;
    }
    sub_40EA10(v35);
    LOBYTE(v37) = 0;
    v30 = v33;
    sub_40E790((int)v35);
  }
  sub_40E760((int)v34);
  v6 = ((CHAR *)(unsigned long)(*(unsigned int *)(a1 + 48)));
  LOBYTE(v37) = 2;
  if ( sub_40E800((int)v34, v6, 18) )
  {
    printf(aS_0, *(_DWORD *)(a1 + 48));
LABEL_11:
    v5 = v34;
    goto LABEL_12;
  }
  sub_40B980(v36);
  LOBYTE(v37) = 3;
  if ( sub_40BA00(v36, a2, (int)v34, 0) )
  {
    printf(&byte_4275FC);
    LOBYTE(v37) = 2;
    sub_40B9B0((void *)v36);
    goto LABEL_11;
  }
  v8 = *(_DWORD *)(a1 + 68);
  v25 = *(_DWORD *)(a1 + 72);
  LOBYTE(v37) = 4;
  v26_obj[1] = 0;
  v26_obj[2] = v8;
  v26_obj[0] = &off_42320C;
  sub_403750(v26_obj, v25);
  for ( i = 0; i < v26_obj[2]; *(_BYTE *)(v26_obj[1] + i - 1) = *(_BYTE *)(i + *(_DWORD *)(a1 + 64) - 1) )
    ++i;
  *(_BYTE *)(v26_obj[1] + i) = 0;
  v26_obj[0] = &off_4231E4;
  LOBYTE(v37) = 5;
  v10 = sub_403970(v26_obj, v31_obj, 1);
  v11 = v10[2];
  if ( v11 )
  {
    v13 = 0;
    v14 = v10[1];
    while ( 1 )
    {
      v15 = *(char *)(v14 + v13) - byte_4275F8[v13];
      if ( v15 )
        break;
      if ( ++v13 >= v11 )
      {
        v12 = byte_4275F8[v13];
        goto LABEL_22;
      }
    }
  }
  else
  {
    v12 = byte_4275F8[0];
LABEL_22:
    v15 = -v12;
  }
  v16 = v15 != 0;
  v31_obj[0] = &off_42320C;
  if ( v31_obj[1] )
  {
    eslHeapFree(0, v31_obj[1]);
    v31_obj[1] = 0;
  }
  v31_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  if ( v16 )
  {
    v17 = 0;
    if ( byte_4275F8[0] )
    {
      while ( byte_4275F9[v17++] )
        ;
    }
    v19 = v26_obj[2];
    v20 = v17 + v26_obj[2];
    v26_obj[2] += v17;
    if ( v26_obj[2] >= v26_obj[3] )
    {
      ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v26_obj[0], 4))(v26_obj, (v20 >> 1) + v20 + 1);
      v20 = v26_obj[2];
    }
    v21 = 0;
    if ( v17 > 0 )
    {
      do
      {
        v22 = byte_4275F8[v21];
        v23 = v21 + v26_obj[1];
        ++v21;
        *(_BYTE *)(v23 + v19) = v22;
      }
      while ( v21 < v17 );
      v20 = v26_obj[2];
    }
    *(_BYTE *)(v20 + v26_obj[1]) = 0;
  }
  v24 = sub_402D40((_BYTE *)a1, v36, v30, v26_obj);
  sub_40BB00(v36, v16, (_DWORD *)a1);
  sub_40EA10(v34);
  v26_obj[0] = &off_42320C;
  if ( v26_obj[1] )
  {
    eslHeapFree(0, v26_obj[1]);
    v26_obj[1] = 0;
  }
  v26_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  LOBYTE(v37) = 2;
  sub_40B9B0((void *)v36);
  LOBYTE(v37) = 0;
  sub_40E790((int)v34);
  v37 = -1;
  sub_40CE10(v33);
  return v24;
}

void __thiscall sub_4020E0(_DWORD *this)
{
  int v2;
  v2 = this[1];
  *this = &off_42320C;
  if ( v2 )
  {
    eslHeapFree(0, v2);
    this[1] = 0;
  }
  *this = &off_4231FC;
}

void __thiscall sub_402110(int this, int a2, LPCSTR lpFileName)
{
  _DWORD *v4;
  esl_handle v5;
  char v6;
  int *v7;
  _DWORD v8_obj[4];
  esl_handle hFindFile;
  _DWORD v11_obj[4];
  _DWORD v13_obj[4];
  int v15[4];
  _DWORD v16_obj[4];
  _DWORD v18_obj[4];
  _DWORD v19[4];
  struct _WIN32_FIND_DATAA FindFileData;
  int v21;
  sub_4036D0(v16_obj, lpFileName);
  v16_obj[0] = &off_4231E4;
  v21 = 0;
  sub_4058F0(v16_obj, v11_obj);
  LOBYTE(v21) = 1;
  hFindFile = FindFirstFileA(lpFileName, &FindFileData);
  if ( hFindFile != (esl_handle)-1 )
  {
    do
    {
      if ( (FindFileData.dwFileAttributes & 0x10) != 0 )
      {
        if ( *(_BYTE *)(this + 5)
          && strcmp(FindFileData.cFileName, asc_427688)
          && strcmp(FindFileData.cFileName, asc_427684) )
        {
          sub_40D850((_DWORD *)a2, FindFileData.cFileName);
          sub_40D9B0((_DWORD *)a2, (int)FindFileData.cFileName);
          v4 = sub_403CA0(v11_obj, v19, FindFileData.cFileName);
          LOBYTE(v21) = 2;
          sub_403CA0(v4, v18_obj, asc_42767C);
          LOBYTE(v21) = 4;
          sub_4020E0(v19);
          sub_402110(this, a2, ((LPCSTR)(unsigned long)v18_obj[1]));
          sub_40DA10((_DWORD *)a2);
          LOBYTE(v21) = 1;
          sub_4020E0(v18_obj);
        }
      }
      else
      {
        sub_403CA0(v11_obj, v13_obj, FindFileData.cFileName);
        LOBYTE(v21) = 5;
        sub_4036B0(v8_obj);
        v8_obj[0] = &off_4231E4;
        v6 = *(_BYTE *)(this + 4);
        LOBYTE(v21) = 6;
        if ( v6 )
        {
          v7 = sub_4023F0((_DWORD *)this, v15, (unsigned char *)FindFileData.cFileName);
          LOBYTE(v21) = 7;
          sub_403A80((int *)v8_obj, v7);
          v15[0] = (int)&off_42320C;
          LOBYTE(v21) = 8;
          if ( v15[1] )
            sub_407F30(v15);
          LOBYTE(v21) = 6;
          v15[0] = (int)&off_4231FC;
        }
        else
        {
          sub_403A80((int *)v8_obj, (int *)(this + 12));
        }
        sub_40D6D0((_DWORD *)a2, ((_BYTE *)(unsigned long)v13_obj[1]), *(_DWORD *)(this + 8), ((char *)(unsigned long)v8_obj[1]));
        v8_obj[0] = &off_42320C;
        if ( ((char *)(unsigned long)v8_obj[1]) )
        {
          eslHeapFree(0, (int)((char *)(unsigned long)v8_obj[1]));
          v8_obj[1] = (unsigned int)(unsigned long)(0);
        }
        v8_obj[0] = (int (__stdcall **)(char))&off_4231FC;
        LOBYTE(v21) = 1;
        v13_obj[0] = &off_42320C;
        if ( ((_BYTE *)(unsigned long)v13_obj[1]) )
        {
          eslHeapFree(0, (int)((_BYTE *)(unsigned long)v13_obj[1]));
          v13_obj[1] = (unsigned int)(unsigned long)(0);
        }
        v13_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      }
      v5 = hFindFile;
    }
    while ( FindNextFileA(hFindFile, &FindFileData) );
    FindClose(v5);
  }
  v11_obj[0] = &off_42320C;
  if ( v11_obj[1] )
  {
    eslHeapFree(0, v11_obj[1]);
    v11_obj[1] = 0;
  }
  v11_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  v16_obj[0] = &off_42320C;
  if ( v16_obj[1] )
    eslHeapFree(0, v16_obj[1]);
}

_DWORD *__thiscall sub_4023F0(_DWORD *this, _DWORD *a2, unsigned char *a3)
{
  unsigned char v4;
  signed int v5;
  int i;
  int v7;
  signed int v8;
  _BYTE *v9;
  esl_bool v10;
  int v11;
  signed int v12;
  int v13;
  unsigned char *v14;
  int v15;
  unsigned int v16;
  int v17;
  esl_bool v18;
  int v20;
  _DWORD v21_obj[4];
  int v25;
  v4 = *a3;
  v5 = 0;
  for ( i = 0; v4; v4 = a3[i] )
  {
    v7 = (v4 << (8 * (i++ & 3))) ^ this[19];
    this[19] = v7;
  }
  v21_obj[1] = (unsigned int)(unsigned long)(0);
  v21_obj[2] = 0;
  v21_obj[3] = 0;
  v21_obj[0] = &off_4231E4;
  v25 = 0;
  v8 = sub_402560((int)this, 0x10u) + 8;
  ((void (__thiscall *)(int (__stdcall ***)(char), int))esl_vslot((void *)(unsigned long)v21_obj[0], 4))(v21_obj, v8 + 1);
  v9 = ((_BYTE *)(unsigned long)v21_obj[1]);
  v10 = v8 < 0;
  v11 = (int)((_BYTE *)(unsigned long)v21_obj[1]);
  if ( v8 > 0 )
  {
    do
      *(_BYTE *)(v11 + v5++) = byte_423180[sub_402560((int)this, 0x60u)];
    while ( v5 < v8 );
    v9 = ((_BYTE *)(unsigned long)v21_obj[1]);
    v10 = v8 < 0;
  }
  if ( v10 )
  {
    v12 = 0;
    v21_obj[2] = 0;
    if ( *v9 )
    {
      do
        v21_obj[2] = ++v12;
      while ( v9[v12] );
    }
  }
  else
  {
    v12 = v8;
    v9[v8] = 0;
    v21_obj[2] = v8;
  }
  v13 = v21_obj[3];
  v20 = v21_obj[3];
  a2[1] = 0;
  a2[2] = v12;
  *a2 = &off_42320C;
  v14 = eslHeapAllocate(0, v20, 0);
  a2[1] = v14;
  *v14 = 0;
  v15 = a2[2];
  v16 = 0;
  a2[3] = v13;
  if ( v15 )
  {
    do
    {
      *(_BYTE *)(v16 + a2[1]) = ((_BYTE *)(unsigned long)v21_obj[1])[v16];
      ++v16;
    }
    while ( v16 < a2[2] );
  }
  *(_BYTE *)(v16 + a2[1]) = 0;
  v17 = (int)((_BYTE *)(unsigned long)v21_obj[1]);
  v18 = ((_BYTE *)(unsigned long)v21_obj[1]) == 0;
  *a2 = &off_4231E4;
  v21_obj[0] = &off_42320C;
  if ( !v18 )
    eslHeapFree(0, v17);
  return a2;
}

unsigned int __thiscall sub_402560(int this, unsigned int a2)
{
  *(_DWORD *)(this + 76) = 5 * (*(_DWORD *)(this + 76) + 556137019);
  return *(unsigned short *)(this + 78) % a2;
}

int __thiscall sub_402580(_BYTE *this, int a2, _DWORD *a3)
{
  _DWORD *v3;
  int v4;
  unsigned int v5;
  unsigned int v6;
  int v7;
  int v8;
  int v9;
  _BYTE *v10;
  _BYTE *v11;
  DWORD v12;
  DWORD v13;
  unsigned int v14;
  void *v15;
  DWORD v16;
  unsigned int v17;
  int v18;
  DWORD v19;
  int v20;
  int v21;
  int v22;
  unsigned int v23;
  void *v24;
  DWORD v25;
  unsigned int v26;
  _DWORD *v28;
  unsigned int v29;
  _DWORD *v30;
  CHAR *v31;
  unsigned char *v32;
  DWORD v33;
  _DWORD v34_obj[4];
  _BYTE *v36;
  int v37;
  unsigned int v38;
  int v39;
  int v40[7];
  int v41;
  es_int64 v42[2];
  LARGE_INTEGER PerformanceCount;
  LARGE_INTEGER v44;
  _DWORD v45[4];
  LARGE_INTEGER Frequency;
  _DWORD v47[4];
  esl_handle v48[14];
  int v49;
  v3 = a3;
  v36 = this;
  v4 = sub_40D9A0(a3);
  v5 = *(_DWORD *)(v4 + 8);
  v6 = 0;
  v39 = v4;
  v38 = 0;
  if ( !v5 )
    return 0;
  while ( 1 )
  {
    if ( v6 >= v5 )
    {
      v37 = 0;
      v7 = 0;
    }
    else
    {
      v7 = *(_DWORD *)(*(_DWORD *)(v4 + 4) + 4 * v6);
      v37 = v7;
    }
    if ( (*(_BYTE *)(v7 + 16) & 0x10) == 0 )
      break;
    sub_40D9B0(v3, *(_DWORD *)(v7 + 4));
    sub_404080(v40);
    v40[0] = (int)&off_423244;
    v40[5] = 0;
    v40[6] = 0;
    v49 = 0;
    v8 = sub_40D9A0(v3);
    sub_402BE0(v40, v8);
    if ( sub_40BBC0((int *)a2, ((_BYTE *)(unsigned long)(*(unsigned int *)(v7 + 4))), (int)v40) )
    {
      v28 = sub_40DA20(v3, v42);
      printf(aS_3, v28[1]);
      LODWORD(v42[0]) = &off_42320C;
      LOBYTE(v49) = 1;
      if ( HIDWORD(v42[0]) )
        sub_407F30((int *)v42);
      v40[0] = (int)&off_423234;
      v49 = 2;
      sub_404040(v40);
      v49 = -1;
      sub_403FB0(v40);
      return 1;
    }
    v9 = sub_402580(this, a2, v3);
    sub_40BC90((_DWORD *)a2, v9, v3);
    sub_40DA10(v3);
    v40[0] = (int)&off_423234;
    if ( v9 )
    {
      v49 = 3;
      sub_404040(v40);
      v49 = -1;
      sub_403FB0(v40);
      return v9;
    }
    v49 = 4;
    sub_404040(v40);
    v49 = -1;
    sub_403FB0(v40);
LABEL_42:
    v5 = *(_DWORD *)(v39 + 8);
    if ( ++v38 >= v5 )
      return 0;
    v4 = v39;
    v6 = v38;
  }
  sub_40E760((int)v48);
  v31 = ((CHAR *)(unsigned long)(*(unsigned int *)(v7 + 4)));
  v49 = 5;
  if ( sub_40E800((int)v48, v31, 18) )
  {
    printf(aS, *(_DWORD *)(v7 + 4));
LABEL_58:
    v49 = -1;
    sub_40E790((int)v48);
    return 1;
  }
  v41 = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 36))))(a2);
  v32 = ((unsigned char *)(unsigned long)(*(unsigned int *)(v7 + 28)));
  v10 = (_BYTE *)sub_405750((_DWORD *)v7);
  if ( sub_40BCF0(a2, v10, v32, (unsigned char *)1) )
  {
    v29 = sub_405750((_DWORD *)v7);
    printf(aS_4, v29);
    goto LABEL_58;
  }
  v11 = (_BYTE *)sub_405750((_DWORD *)v7);
  sub_4036D0(v34_obj, v11);
  v34_obj[0] = &off_4231E4;
  LOBYTE(v49) = 6;
  v12 = sub_40EB80(v48);
  v33 = v12;
  v13 = 0;
  QueryPerformanceCounter(&PerformanceCount);
  if ( v12 )
  {
    while ( 1 )
    {
      if ( !v36[7] )
        printf(aS_1, ((_BYTE *)(unsigned long)v34_obj[1]), v13, v12);
      v14 = v12 - v13;
      if ( v14 > 0x4000 )
        v14 = 0x4000;
      sub_407920(v47);
      LOBYTE(v49) = 7;
      v15 = (void *)sub_407C60(v47, v14);
      v16 = sub_40EB00(v48, v15, v14);
      v17 = (((int (__thiscall *)(int, void *, DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 24))))(a2, v15, v16);
      if ( v17 < v14 )
        break;
      v13 += v17;
      LOBYTE(v49) = 6;
      sub_407A00(v47);
      v12 = v33;
      if ( v13 >= v33 )
      {
        v7 = v37;
        goto LABEL_21;
      }
    }
    printf(asc_42768C);
    v30 = v47;
    goto LABEL_55;
  }
LABEL_21:
  QueryPerformanceCounter(&v44);
  sub_40C340((_DWORD *)a2);
  v18 = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 36))))(a2);
  v19 = -16 - v41 + v18;
  if ( !v36[3] || v19 < v12 || (v20 = *(_DWORD *)(v7 + 20), v20 != -2147483632) && v20 != -1073741808 )
  {
LABEL_36:
    sub_40EA10(v48);
    if ( v36[7] )
    {
      QueryPerformanceFrequency(&Frequency);
      v42[0] = v44.QuadPart - PerformanceCount.QuadPart;
      printf(aS_2, ((_BYTE *)(unsigned long)v34_obj[1]), (double)(v44.QuadPart - PerformanceCount.QuadPart) * 1000.0 / (double)Frequency.QuadPart);
    }
    else
    {
      printf(aS_9, ((_BYTE *)(unsigned long)v34_obj[1]), v13, v12);
    }
    v34_obj[0] = &off_42320C;
    if ( ((_BYTE *)(unsigned long)v34_obj[1]) )
    {
      eslHeapFree(0, (int)((_BYTE *)(unsigned long)v34_obj[1]));
      v34_obj[1] = (unsigned int)(unsigned long)(0);
    }
    v34_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    v49 = -1;
    sub_40E790((int)v48);
    v3 = a3;
    goto LABEL_42;
  }
  v13 = 0;
  (((void (__thiscall *)(int, int, _DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 32))))(a2, v41, 0);
  (((void (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 40))))(a2);
  sub_40EBB0(v48, 0, 0);
  v21 = sub_40B840(((_DWORD *)(unsigned long)(*(unsigned int *)(a2 + 104))), ((_BYTE *)(unsigned long)v34_obj[1]));
  v22 = *(_DWORD *)(v21 + 12);
  if ( v22 == -2147483632 )
  {
    *(_DWORD *)(v21 + 12) = 0;
  }
  else if ( v22 == -1073741808 )
  {
    *(_DWORD *)(v21 + 12) = 0x40000000;
  }
  if ( !sub_40BCF0(a2, ((_BYTE *)(unsigned long)v34_obj[1]), ((unsigned char *)(unsigned long)(*(unsigned int *)(v7 + 28))), (unsigned char *)1) )
  {
    if ( v12 )
    {
      while ( 1 )
      {
        v23 = v12 - v13;
        if ( v23 > 0x4000 )
          v23 = 0x4000;
        sub_407920(v45);
        LOBYTE(v49) = 8;
        v24 = (void *)sub_407C60(v45, v23);
        v25 = sub_40EB00(v48, v24, v23);
        v26 = (((int (__thiscall *)(int, void *, DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 24))))(a2, v24, v25);
        if ( v26 < v23 )
          break;
        v13 += v26;
        LOBYTE(v49) = 6;
        sub_407A00(v45);
        v12 = v33;
        if ( v13 >= v33 )
          goto LABEL_35;
      }
      printf(asc_42768C);
      v30 = v45;
LABEL_55:
      LOBYTE(v49) = 6;
      sub_407A00(v30);
      v34_obj[0] = &off_42320C;
      if ( ((_BYTE *)(unsigned long)v34_obj[1]) )
      {
        eslHeapFree(0, (int)((_BYTE *)(unsigned long)v34_obj[1]));
        v34_obj[1] = (unsigned int)(unsigned long)(0);
      }
      v34_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      goto LABEL_58;
    }
LABEL_35:
    sub_40C340((_DWORD *)a2);
    goto LABEL_36;
  }
  printf(aS_4, ((_BYTE *)(unsigned long)v34_obj[1]));
  v34_obj[0] = &off_42320C;
  if ( ((_BYTE *)(unsigned long)v34_obj[1]) )
  {
    eslHeapFree(0, (int)((_BYTE *)(unsigned long)v34_obj[1]));
    v34_obj[1] = (unsigned int)(unsigned long)(0);
  }
  v34_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  v49 = -1;
  sub_40E790((int)v48);
  return 1;
}

void *__thiscall sub_402BC0(void *this, char a2)
{
  sub_403FB0(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

unsigned int __stdcall sub_402BE0(_DWORD *a1, int a2)
{
  int v2;
  unsigned int result;
  int v4;
  _BYTE *v5;
  int v6;
  CHAR *v7;
  int v8;
  _DWORD v9_obj[2];
  struct _SYSTEMTIME v13;
  esl_handle v14[14];
  int v15;
  v2 = 0;
  result = *(_DWORD *)(a2 + 8);
  if ( result )
  {
    while ( 1 )
    {
      v4 = *(_DWORD *)(*(_DWORD *)(a2 + 4) + 4 * v2);
      v9_obj[0] = 0;
      (*((char *)((char *)v9_obj + 4))) = 0;
      (*((char *)((char *)v9_obj + 5))) = 0;
      (*((WORD *)((char *)v9_obj + 6))) = 0;
      if ( (*(_BYTE *)(v4 + 16) & 0x10) != 0 )
        goto LABEL_8;
      sub_40E760((int)v14);
      v7 = ((CHAR *)(unsigned long)(*(unsigned int *)(v4 + 4)));
      v15 = 0;
      if ( !sub_40E800((int)v14, v7, 0) )
        break;
      printf(aS, *(_DWORD *)(v4 + 4));
      v15 = -1;
      sub_40E790((int)v14);
LABEL_9:
      result = *(_DWORD *)(a2 + 8);
      if ( ++v2 >= result )
        return result;
    }
    if ( !sub_40EC20(v14, 0, 0, &v13) )
    {
      LOBYTE(v9_obj[0]) = v13.wSecond;
      BYTE1(v9_obj[0]) = v13.wMinute;
      BYTE2(v9_obj[0]) = v13.wHour;
      HIBYTE(v9_obj[0]) = v13.wDayOfWeek;
      (*((char *)((char *)v9_obj + 4))) = v13.wDay;
      (*((char *)((char *)v9_obj + 5))) = v13.wMonth;
      (*((WORD *)((char *)v9_obj + 6))) = v13.wYear;
    }
    sub_40EA10(v14);
    v15 = -1;
    sub_40E790((int)v14);
LABEL_8:
    v8 = *(_DWORD *)(v4 + 20);
    v6 = *(_DWORD *)(v4 + 16);
    v5 = (_BYTE *)sub_405750((_DWORD *)v4);
    sub_40B890(a1, v5, v6, v8, v9_obj);
    goto LABEL_9;
  }
  return result;
}

int __thiscall sub_402D40(_BYTE *this, int *a2, _DWORD *a3, _DWORD *a4)
{
  int v4;
  int *v5;
  _DWORD *v6;
  int v7;
  unsigned int v8;
  unsigned int v9;
  unsigned int v10;
  int *v11;
  int v12;
  int v14;
  _DWORD *v15;
  _DWORD *v16;
  unsigned char *v17;
  _DWORD *v18;
  unsigned int v19;
  unsigned int v20;
  unsigned int v21;
  const void *v22;
  DWORD v23;
  DWORD v24;
  unsigned int v25;
  esl_bool v26;
  WORD v27;
  WORD v28;
  WORD v29;
  WORD v30;
  int v31;
  unsigned int v32;
  int *v33;
  _BYTE *v34;
  _BYTE *v35;
  _DWORD v36_obj[4];
  unsigned int v38;
  _BYTE *v39;
  _DWORD v40_obj[4];
  int v43;
  int v44;
  unsigned int v45;
  int v46;
  unsigned int v47;
  SYSTEMTIME v48;
  LONGLONG v49;
  int v50[4];
  LARGE_INTEGER PerformanceCount;
  LARGE_INTEGER v52;
  int v53[4];
  int v54[4];
  _DWORD v55[4];
  LARGE_INTEGER Frequency;
  esl_handle v57[14];
  int i;
  v4 = (int)this;
  v39 = this;
  sub_404080(v40_obj);
  v40_obj[0] = &off_423244;
  v43 = 0;
  v44 = 0;
  v5 = a2;
  i = 0;
  sub_40BBA0(a2, v40_obj);
  v6 = a3;
  v7 = 0;
  v46 = 0;
  if ( a3 )
  {
    v7 = sub_40D9A0(a3);
    v46 = v7;
  }
  v8 = v40_obj[2];
  v9 = 0;
  v47 = 0;
  if ( !v40_obj[2] )
  {
LABEL_4:
    v40_obj[0] = &off_423234;
    v10 = 0;
    i = 15;
    if ( v8 )
    {
      do
      {
        v11 = (int *)sub_403540(v40_obj, v10);
        v12 = (int)v11;
        if ( v11 )
        {
          sub_40B6C0(v11);
          sub_418160(v12);
        }
        ++v10;
      }
      while ( v10 < v40_obj[2] );
    }
    sub_409A30((int *)v40_obj);
    v40_obj[0] = &off_423224;
    if ( v40_obj[1] )
      eslHeapFree(0, v40_obj[1]);
    return 0;
  }
  while ( 1 )
  {
    if ( v9 >= v8 )
      v14 = 0;
    else
      v14 = *(_DWORD *)(v40_obj[1] + 4 * v9);
    if ( (*(_BYTE *)(v14 + 8) & 0x10) != 0 )
    {
      if ( sub_40BBC0(v5, ((_BYTE *)(unsigned long)(*(unsigned int *)(v14 + 44))), 0) )
      {
        printf(aS_6, *(_DWORD *)(v14 + 44));
        v40_obj[0] = &off_423234;
        i = 1;
        sub_404040((int *)v40_obj);
        sub_403FB0(v40_obj);
        return 1;
      }
      LOBYTE(v4) = 0;
      if ( v6 )
        LOBYTE(v4) = sub_40D9B0(v6, *(_DWORD *)(v14 + 44)) == 0;
      v15 = sub_403CA0(a4, v53, ((_BYTE *)(unsigned long)(*(unsigned int *)(v14 + 44))));
      CreateDirectoryA((LPCSTR)v15[1], 0);
      v53[0] = (int)&off_42320C;
      LOBYTE(i) = 2;
      if ( v53[1] )
        sub_407F30(v53);
      v34 = ((_BYTE *)(unsigned long)(*(unsigned int *)(v14 + 44)));
      LOBYTE(i) = 0;
      v53[0] = (int)&off_4231FC;
      v16 = sub_403CA0(a4, v54, v34);
      LOBYTE(i) = 3;
      sub_403CA0(v16, v50, byte_4275F8);
      v54[0] = (int)&off_42320C;
      LOBYTE(i) = 6;
      if ( v54[1] )
        sub_407F30(v54);
      LOBYTE(i) = 5;
      v54[0] = (int)&off_4231FC;
      sub_402D40(this, v5, (_BYTE)v4 != 0 ? a3 : 0, v50);
      if ( (_BYTE)v4 )
        sub_40DA10(a3);
      sub_40BC90(v5, v4, &off_42320C);
      v50[0] = (int)&off_42320C;
      LOBYTE(i) = 7;
      if ( v50[1] )
        sub_407F30(v50);
      LOBYTE(i) = 0;
      v50[0] = (int)&off_4231FC;
      goto LABEL_53;
    }
    v17 = 0;
    if ( v7 )
    {
      v18 = sub_403560(v7, *(_DWORD *)(v14 + 44));
      if ( v18 )
        v17 = (unsigned char *)v18[7];
    }
    else
    {
      v17 = ((unsigned char *)(unsigned long)(*(unsigned int *)(v4 + 16)));
    }
    sub_40E760((int)v57);
    v35 = ((_BYTE *)(unsigned long)(*(unsigned int *)(v14 + 44)));
    LOBYTE(i) = 8;
    sub_403CA0(a4, v36_obj, v35);
    LOBYTE(i) = 9;
    if ( sub_40E800((int)v57, ((LPCSTR)(unsigned long)v36_obj[1]), 5) )
    {
      printf(aS_0, ((LPCSTR)(unsigned long)v36_obj[1]));
      v36_obj[0] = &off_42320C;
      if ( ((LPCSTR)(unsigned long)v36_obj[1]) )
      {
        eslHeapFree(0, (int)((LPCSTR)(unsigned long)v36_obj[1]));
        v36_obj[1] = (unsigned int)(unsigned long)(0);
      }
      v36_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      LOBYTE(i) = 0;
      sub_40E790((int)v57);
      v40_obj[0] = &off_423234;
      i = 10;
      goto LABEL_65;
    }
    QueryPerformanceCounter(&PerformanceCount);
    if ( sub_40BCF0((int)v5, ((_BYTE *)(unsigned long)(*(unsigned int *)(v14 + 44))), v17, (unsigned char *)1) )
    {
      printf(aS_7, *(_DWORD *)(v14 + 44));
      sub_40EA10(v57);
      DeleteFileA(((LPCSTR)(unsigned long)v36_obj[1]));
      v36_obj[0] = &off_42320C;
      if ( ((LPCSTR)(unsigned long)v36_obj[1]) )
      {
        eslHeapFree(0, (int)((LPCSTR)(unsigned long)v36_obj[1]));
        v36_obj[1] = (unsigned int)(unsigned long)(0);
      }
      v36_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      LOBYTE(i) = 0;
      sub_40E790((int)v57);
      v40_obj[0] = &off_423234;
      i = 11;
      goto LABEL_65;
    }
    v19 = (((int (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*v5 + 28))))(v5);
    v20 = 0;
    v45 = v19;
    v38 = 0;
    if ( v19 )
      break;
LABEL_44:
    if ( v20 == v19 )
    {
      if ( v39[7] )
      {
        QueryPerformanceCounter(&v52);
        QueryPerformanceFrequency(&Frequency);
        v49 = v52.QuadPart - PerformanceCount.QuadPart;
        printf(
          aS_2,
          *(_DWORD *)(v14 + 44),
          (double)(v52.QuadPart - PerformanceCount.QuadPart) * 1000.0 / (double)Frequency.QuadPart);
      }
      else
      {
        printf(aS_9, *(_DWORD *)(v14 + 44), v20, v19);
      }
    }
    v27 = *(unsigned char *)(v14 + 24);
    v28 = *(unsigned char *)(v14 + 26);
    v48.wMinute = *(unsigned char *)(v14 + 25);
    v48.wSecond = v27;
    v29 = *(unsigned char *)(v14 + 27);
    v48.wDay = *(unsigned char *)(v14 + 28);
    v48.wHour = v28;
    v30 = *(unsigned char *)(v14 + 29);
    v48.wDayOfWeek = v29;
    v48.wYear = *(_WORD *)(v14 + 30);
    v48.wMonth = v30;
    sub_40ECD0(v57, 0, 0, &v48);
    sub_40EA10(v57);
    if ( sub_40C340(a2) || v20 < v19 )
    {
      v31 = *(_DWORD *)(v14 + 12);
      if ( v31 == -2147483632 || v31 == -1073741808 )
      {
        printf(aS_8, *(_DWORD *)(v14 + 44));
        printf(&byte_427788);
      }
      else
      {
        printf(aS_8, *(_DWORD *)(v14 + 44));
      }
      DeleteFileA(((LPCSTR)(unsigned long)v36_obj[1]));
      v36_obj[0] = &off_42320C;
      if ( ((LPCSTR)(unsigned long)v36_obj[1]) )
      {
        eslHeapFree(0, (int)((LPCSTR)(unsigned long)v36_obj[1]));
        v36_obj[1] = (unsigned int)(unsigned long)(0);
      }
      v36_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      LOBYTE(i) = 0;
      sub_40E790((int)v57);
      v40_obj[0] = &off_423234;
      v32 = 0;
      for ( i = 14; v32 < v40_obj[2]; ++v32 )
      {
        v33 = (int *)sub_403540(v40_obj, v32);
        if ( v33 )
          sub_4040A0(v33, 1);
      }
      sub_409A30((int *)v40_obj);
      sub_403FB0(v40_obj);
      return 1;
    }
    v36_obj[0] = &off_42320C;
    if ( ((LPCSTR)(unsigned long)v36_obj[1]) )
    {
      eslHeapFree(0, (int)((LPCSTR)(unsigned long)v36_obj[1]));
      v36_obj[1] = (unsigned int)(unsigned long)(0);
    }
    v36_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    LOBYTE(i) = 0;
    sub_40E790((int)v57);
    v5 = a2;
LABEL_53:
    v8 = v40_obj[2];
    if ( ++v47 >= v40_obj[2] )
      goto LABEL_4;
    v6 = a3;
    v4 = (int)v39;
    v9 = v47;
    v7 = v46;
  }
  while ( 1 )
  {
    if ( !v39[7] )
      printf(aS_5, *(_DWORD *)(v14 + 44), v20, v19);
    v21 = v19 - v20;
    if ( v21 > 0x4000 )
      v21 = 0x4000;
    sub_407920(v55);
    LOBYTE(i) = 12;
    v22 = (const void *)sub_407C60(v55, v21);
    v23 = (((int (__thiscall *)(int *, const void *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 20))))(a2, v22, v21);
    v24 = sub_40EB40(v57, v22, v23);
    if ( v24 < v23 )
      break;
    LOBYTE(i) = 9;
    if ( v24 < v21 )
    {
      sub_407A00(v55);
      v19 = v45;
      v20 = v38;
      goto LABEL_44;
    }
    v38 += v24;
    v25 = v38;
    sub_407A00(v55);
    v20 = v25;
    v26 = v25 < v45;
    v19 = v45;
    if ( !v26 )
      goto LABEL_44;
  }
  printf(asc_4277D8);
  LOBYTE(i) = 9;
  sub_407A00(v55);
  v36_obj[0] = &off_42320C;
  if ( ((LPCSTR)(unsigned long)v36_obj[1]) )
  {
    eslHeapFree(0, (int)((LPCSTR)(unsigned long)v36_obj[1]));
    v36_obj[1] = (unsigned int)(unsigned long)(0);
  }
  v36_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  LOBYTE(i) = 0;
  sub_40E790((int)v57);
  v40_obj[0] = &off_423234;
  i = 13;
LABEL_65:
  sub_404040((int *)v40_obj);
  v40_obj[0] = &off_423224;
  if ( v40_obj[1] )
    eslHeapFree(0, v40_obj[1]);
  return 1;
}

int __thiscall sub_403540(_DWORD *this, unsigned int a2)
{
  if ( a2 >= this[2] )
    return 0;
  else
    return *(_DWORD *)(this[1] + 4 * a2);
}

_DWORD *__stdcall sub_403560(int a1, int a2)
{
  unsigned int v2;
  unsigned int v3;
  _DWORD *v5;
  _BYTE *v6;
  unsigned int v7;
  int v8;
  unsigned int v9;
  int v10;
  unsigned int v11;
  _DWORD v12_obj[4];
  int v16;
  v2 = *(_DWORD *)(a1 + 8);
  v3 = 0;
  v11 = 0;
  if ( !v2 )
    return 0;
  while ( 1 )
  {
    if ( v3 >= v2 )
      v5 = 0;
    else
      v5 = ((_DWORD *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(a1 + 4) + 4 * v3)));
    v6 = (_BYTE *)sub_405750(v5);
    v7 = 0;
    v12_obj[1] = (unsigned int)(unsigned long)(0);
    v12_obj[0] = &off_42320C;
    v12_obj[2] = 0;
    if ( v6 && *v6 )
    {
      do
        v12_obj[2] = ++v7;
      while ( v6[v7] );
    }
    v8 = (v7 >> 1) + v7 + 1;
    v12_obj[1] = (unsigned int)(unsigned long)(eslHeapAllocate(0, v8, 0));
    *((unsigned char *)(unsigned long)v12_obj[1]) = 0;
    v9 = 0;
    for ( v12_obj[3] = v8; v9 < v12_obj[2]; ++v9 )
      ((unsigned char *)(unsigned long)v12_obj[1])[v9] = v6[v9];
    ((unsigned char *)(unsigned long)v12_obj[1])[v9] = 0;
    v12_obj[0] = &off_4231E4;
    v16 = 0;
    v10 = sub_4056B0(v12_obj, a2);
    v12_obj[0] = &off_42320C;
    if ( !v10 )
      break;
    v16 = -1;
    if ( ((unsigned char *)(unsigned long)v12_obj[1]) )
    {
      eslHeapFree(0, (int)((unsigned char *)(unsigned long)v12_obj[1]));
      v12_obj[1] = (unsigned int)(unsigned long)(0);
    }
    v12_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    v2 = *(_DWORD *)(a1 + 8);
    if ( ++v11 >= v2 )
      return 0;
    v3 = v11;
  }
  if ( ((unsigned char *)(unsigned long)v12_obj[1]) )
    eslHeapFree(0, (int)((unsigned char *)(unsigned long)v12_obj[1]));
  return v5;
}

_DWORD *__thiscall sub_4036B0(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_42320C;
  return result;
}

_DWORD *__thiscall sub_4036D0(_DWORD *this, _BYTE *a2)
{
  int v3;
  int v4;
  unsigned char *v5;
  int v6;
  unsigned int v7;
  this[1] = 0;
  *this = &off_42320C;
  this[2] = 0;
  if ( a2 && *a2 )
  {
    do
    {
      v3 = this[2] + 1;
      this[2] = v3;
    }
    while ( a2[v3] );
  }
  v4 = (this[2] >> 1) + this[2] + 1;
  v5 = eslHeapAllocate(0, v4, 0);
  this[1] = v5;
  *v5 = 0;
  v6 = this[2];
  v7 = 0;
  this[3] = v4;
  if ( v6 )
  {
    do
    {
      *(_BYTE *)(v7 + this[1]) = a2[v7];
      ++v7;
    }
    while ( v7 < this[2] );
  }
  *(_BYTE *)(v7 + this[1]) = 0;
  return this;
}

unsigned char *__thiscall sub_403750(_DWORD *this, int a2)
{
  float *v3;
  unsigned char *result;
  v3 = (float *)this[1];
  if ( v3 )
  {
    result = eslHeapReallocate(0, v3, a2, 0);
    this[3] = a2;
    this[1] = result;
  }
  else
  {
    result = eslHeapAllocate(0, a2, 0);
    this[1] = result;
    *result = 0;
    this[3] = a2;
  }
  return result;
}

_DWORD *__thiscall sub_403790(_DWORD *this, _DWORD *a2, unsigned int a3, int a4)
{
  int v4;
  int v5;
  unsigned int v6;
  unsigned int v7;
  _DWORD *result;
  _BYTE *v9;
  int v10;
  int v12;
  unsigned char *v13;
  int v14;
  unsigned int v15;
  v4 = this[1];
  if ( !v4 )
    goto LABEL_7;
  v5 = a4;
  if ( a4 == -1 )
  {
    v6 = this[2];
    if ( a3 < v6 )
      v5 = v6 - a3;
  }
  v7 = this[2];
  if ( v7 < a3 + v5 )
  {
    if ( v7 <= a3 )
    {
LABEL_7:
      result = a2;
      a2[1] = 0;
      a2[2] = 0;
      a2[3] = 0;
      *a2 = &off_4231E4;
      return result;
    }
    v5 = v7 - a3;
  }
  v9 = (_BYTE *)(a3 + v4);
  a2[1] = 0;
  a2[2] = v5;
  *a2 = &off_42320C;
  if ( v5 < 0 )
  {
    v10 = 0;
    if ( v9 && *v9 )
    {
      while ( v9[++v10] )
        ;
    }
    a2[2] = v10;
  }
  v12 = (a2[2] >> 1) + a2[2] + 1;
  v13 = eslHeapAllocate(0, v12, 0);
  a2[1] = v13;
  *v13 = 0;
  v14 = a2[2];
  v15 = 0;
  a2[3] = v12;
  if ( v14 )
  {
    do
    {
      *(_BYTE *)(v15 + a2[1]) = v9[v15];
      ++v15;
    }
    while ( v15 < a2[2] );
  }
  *(_BYTE *)(v15 + a2[1]) = 0;
  *a2 = &off_4231E4;
  return a2;
}

_DWORD *__thiscall sub_403860(_DWORD *this, _DWORD *a2, int a3)
{
  _BYTE *v3;
  _DWORD *result;
  int v5;
  int v7;
  unsigned char *v8;
  int v9;
  unsigned int v10;
  int v11;
  int v13;
  unsigned char *v14;
  int v15;
  v3 = (_BYTE *)this[1];
  if ( v3 )
  {
    v5 = this[2];
    *a2 = &off_42320C;
    a2[1] = 0;
    if ( v5 >= (unsigned int)a3 )
    {
      a2[2] = a3;
      if ( a3 < 0 )
      {
        v11 = 0;
        if ( *v3 )
        {
          while ( v3[++v11] )
            ;
        }
        a2[2] = v11;
      }
      v13 = (a2[2] >> 1) + a2[2] + 1;
      v14 = eslHeapAllocate(0, v13, 0);
      a2[1] = v14;
      *v14 = 0;
      v15 = a2[2];
      v10 = 0;
      a2[3] = v13;
      if ( v15 )
      {
        do
        {
          *(_BYTE *)(v10 + a2[1]) = v3[v10];
          ++v10;
        }
        while ( v10 < a2[2] );
      }
    }
    else
    {
      a2[2] = v5;
      if ( v5 < 0 )
      {
        v5 = 0;
        if ( *v3 )
        {
          while ( v3[++v5] )
            ;
        }
        a2[2] = v5;
      }
      v7 = ((unsigned int)v5 >> 1) + v5 + 1;
      v8 = eslHeapAllocate(0, v7, 0);
      a2[1] = v8;
      *v8 = 0;
      v9 = a2[2];
      v10 = 0;
      a2[3] = v7;
      if ( v9 )
      {
        do
        {
          *(_BYTE *)(v10 + a2[1]) = v3[v10];
          ++v10;
        }
        while ( v10 < a2[2] );
      }
    }
    *(_BYTE *)(v10 + a2[1]) = 0;
    *a2 = &off_4231E4;
    return a2;
  }
  else
  {
    result = a2;
    a2[1] = 0;
    a2[2] = 0;
    a2[3] = 0;
    *a2 = &off_4231E4;
  }
  return result;
}

_DWORD *__thiscall sub_403970(_DWORD *this, _DWORD *a2, int a3)
{
  _BYTE *v3;
  _DWORD *result;
  int v5;
  int v7;
  unsigned char *v8;
  int v9;
  unsigned int v10;
  _BYTE *v11;
  int v12;
  int v14;
  unsigned char *v15;
  int v16;
  v3 = (_BYTE *)this[1];
  if ( v3 )
  {
    v5 = this[2];
    *a2 = &off_42320C;
    a2[1] = 0;
    if ( v5 >= (unsigned int)a3 )
    {
      a2[2] = a3;
      v11 = &v3[v5 - a3];
      if ( a3 < 0 )
      {
        v12 = 0;
        if ( v11 && *v11 )
        {
          while ( v11[++v12] )
            ;
        }
        a2[2] = v12;
      }
      v14 = (a2[2] >> 1) + a2[2] + 1;
      v15 = eslHeapAllocate(0, v14, 0);
      a2[1] = v15;
      *v15 = 0;
      v16 = a2[2];
      v10 = 0;
      a2[3] = v14;
      if ( v16 )
      {
        do
        {
          *(_BYTE *)(v10 + a2[1]) = v11[v10];
          ++v10;
        }
        while ( v10 < a2[2] );
      }
    }
    else
    {
      a2[2] = v5;
      if ( v5 < 0 )
      {
        v5 = 0;
        if ( *v3 )
        {
          while ( v3[++v5] )
            ;
        }
        a2[2] = v5;
      }
      v7 = ((unsigned int)v5 >> 1) + v5 + 1;
      v8 = eslHeapAllocate(0, v7, 0);
      a2[1] = v8;
      *v8 = 0;
      v9 = a2[2];
      v10 = 0;
      a2[3] = v7;
      if ( v9 )
      {
        do
        {
          *(_BYTE *)(v10 + a2[1]) = v3[v10];
          ++v10;
        }
        while ( v10 < a2[2] );
      }
    }
    *(_BYTE *)(v10 + a2[1]) = 0;
    *a2 = &off_4231E4;
    return a2;
  }
  else
  {
    result = a2;
    a2[1] = 0;
    a2[2] = 0;
    a2[3] = 0;
    *a2 = &off_4231E4;
  }
  return result;
}

int *__thiscall sub_403A80(int *this, int *a2)
{
  int v3;
  unsigned int i;
  if ( this != a2 )
  {
    v3 = *this;
    this[2] = a2[2];
    ((void (__stdcall *)(void *, int))(unsigned long)(*(unsigned int *)(v3 + 16)))(this, a2[3]);
    for ( i = 0; i < this[2]; ++i )
      *(_BYTE *)(i + this[1]) = *(_BYTE *)(i + a2[1]);
    *(_BYTE *)(i + this[1]) = 0;
  }
  return this;
}

_DWORD *__thiscall sub_403AD0(_DWORD *this, _BYTE *a2)
{
  int v3;
  unsigned int i;
  if ( a2 != (_BYTE *)this[1] )
  {
    this[2] = 0;
    if ( a2 && *a2 )
    {
      do
      {
        v3 = this[2] + 1;
        this[2] = v3;
      }
      while ( a2[v3] );
    }
    (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, (this[2] >> 1) + this[2] + 1);
    for ( i = 0; i < this[2]; ++i )
      *(_BYTE *)(i + this[1]) = a2[i];
    *(_BYTE *)(i + this[1]) = 0;
  }
  return this;
}

_DWORD *__thiscall sub_403B40(_DWORD *this, _DWORD *a2, int a3)
{
  unsigned int i;
  unsigned int v5;
  unsigned int j;
  unsigned int v7;
  unsigned int v8;
  unsigned char *v9;
  int v10;
  unsigned int v11;
  int v12;
  esl_bool v13;
  int v15;
  int v16;
  _DWORD v17_obj[4];
  int v21;
  v17_obj[1] = 0;
  v16 = this[3];
  v17_obj[2] = this[2];
  v17_obj[0] = &off_42320C;
  sub_403750(v17_obj, v16);
  for ( i = 0; i < v17_obj[2]; *(_BYTE *)(v17_obj[1] + i - 1) = *(_BYTE *)(i + this[1] - 1) )
    ++i;
  *(_BYTE *)(v17_obj[1] + i) = 0;
  v17_obj[0] = &off_4231E4;
  v21 = 0;
  v5 = v17_obj[2] + *(_DWORD *)(a3 + 8);
  if ( v5 >= v17_obj[3] )
    sub_403750(v17_obj, (v5 >> 1) + v5 + 1);
  for ( j = 0; j < *(_DWORD *)(a3 + 8); ++j )
    *(_BYTE *)(v17_obj[2] + v17_obj[1] + j) = *(_BYTE *)(j + *(_DWORD *)(a3 + 4));
  v17_obj[2] = v5;
  *(_BYTE *)(v17_obj[1] + v5) = 0;
  a2[2] = v17_obj[2];
  v7 = v17_obj[3];
  v15 = v17_obj[3];
  a2[1] = 0;
  *a2 = &off_42320C;
  v8 = v7;
  v9 = eslHeapAllocate(0, v15, 0);
  a2[1] = v9;
  *v9 = 0;
  v10 = a2[2];
  v11 = 0;
  a2[3] = v8;
  if ( v10 )
  {
    do
    {
      *(_BYTE *)(v11 + a2[1]) = *(_BYTE *)(v17_obj[1] + v11);
      ++v11;
    }
    while ( v11 < a2[2] );
  }
  *(_BYTE *)(v11 + a2[1]) = 0;
  v12 = v17_obj[1];
  v13 = v17_obj[1] == 0;
  *a2 = &off_4231E4;
  v17_obj[0] = &off_42320C;
  if ( !v13 )
    eslHeapFree(0, v12);
  return a2;
}

_DWORD *__thiscall sub_403CA0(_DWORD *this, _DWORD *a2, _BYTE *a3)
{
  unsigned int i;
  int v5;
  unsigned int v7;
  unsigned int v8;
  int v9;
  char v10;
  int v11;
  unsigned int v12;
  unsigned int v13;
  unsigned int v14;
  unsigned char *v15;
  int v16;
  unsigned int v17;
  int v18;
  esl_bool v19;
  int v21;
  int v22;
  _DWORD v23_obj[4];
  int v27;
  v23_obj[1] = 0;
  v22 = this[3];
  v23_obj[2] = this[2];
  v23_obj[0] = &off_42320C;
  sub_403750(v23_obj, v22);
  for ( i = 0; i < v23_obj[2]; *(_BYTE *)(v23_obj[1] + i - 1) = *(_BYTE *)(i + this[1] - 1) )
    ++i;
  *(_BYTE *)(v23_obj[1] + i) = 0;
  v23_obj[0] = &off_4231E4;
  v5 = 0;
  v27 = 0;
  if ( a3 && *a3 )
  {
    while ( a3[++v5] )
      ;
  }
  v7 = v23_obj[2];
  v8 = v5 + v23_obj[2];
  v23_obj[2] += v5;
  if ( v23_obj[2] >= v23_obj[3] )
  {
    sub_403750(v23_obj, (v8 >> 1) + v8 + 1);
    v8 = v23_obj[2];
  }
  v9 = 0;
  if ( v5 > 0 )
  {
    do
    {
      v10 = a3[v9];
      v11 = v9 + v23_obj[1];
      ++v9;
      *(_BYTE *)(v11 + v7) = v10;
    }
    while ( v9 < v5 );
    v8 = v23_obj[2];
  }
  *(_BYTE *)(v23_obj[1] + v8) = 0;
  v12 = v23_obj[3];
  v13 = v23_obj[2];
  v21 = v23_obj[3];
  a2[1] = 0;
  a2[2] = v13;
  *a2 = &off_42320C;
  v14 = v12;
  v15 = eslHeapAllocate(0, v21, 0);
  a2[1] = v15;
  *v15 = 0;
  v16 = a2[2];
  a2[3] = v14;
  v17 = 0;
  if ( v16 )
  {
    do
    {
      *(_BYTE *)(v17 + a2[1]) = *(_BYTE *)(v23_obj[1] + v17);
      ++v17;
    }
    while ( v17 < a2[2] );
  }
  *(_BYTE *)(v17 + a2[1]) = 0;
  v18 = v23_obj[1];
  v19 = v23_obj[1] == 0;
  *a2 = &off_4231E4;
  v23_obj[0] = &off_42320C;
  if ( !v19 )
    eslHeapFree(0, v18);
  return a2;
}

_DWORD *__thiscall sub_403ED0(_DWORD *this, char a2)
{
  sub_4020E0(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

void *__cdecl sub_403EF0(void *this, char a2)
{
  sub_403F10(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

int __thiscall sub_403FE0(_DWORD *this, char *a2)
{
  unsigned int v2;
  int result;
  int v4;
  int v5;
  v2 = this[2];
  if ( v2 )
  {
    if ( a2 )
    {
      v4 = 0;
      v5 = this[1];
      while ( 1 )
      {
        result = *(char *)(v5 + v4) - a2[v4];
        if ( result )
          break;
        if ( ++v4 >= v2 )
          return -a2[v4];
      }
    }
    else
    {
      return *(char *)this[1];
    }
  }
  else if ( a2 )
  {
    return -*a2;
  }
  else
  {
    return 0;
  }
  return result;
}

void __thiscall sub_404040(int *this)
{
  unsigned int i;
  int v3;
  int v4;
  for ( i = 0; i < this[2]; ++i )
  {
    v3 = this[1];
    v4 = *(_DWORD *)(v3 + 4 * i);
    if ( v4 )
    {
      sub_40B6C0(((int *)(unsigned long)(*(unsigned int *)(v3 + 4 * i))));
      sub_418160(v4);
    }
  }
  sub_409A30(this);
}

_DWORD *__thiscall sub_404080(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  this[4] = 0;
  *this = &off_423260;
  return result;
}

int *__thiscall sub_4040A0(int *this, char a2)
{
  sub_40B6C0(this);
  if ( (a2 & 1) != 0 )
    sub_418160((int)this);
  return this;
}

int sub_4040C0()
{
  sub_422000(0);
  sub_4221E0();
  return sub_40FAB0();
}

int __thiscall sub_4044E0(int this)
{
  int result;
  result = 0x8000;
  memset32((void *)(this + 4104), 0x8000, 0x100u);
  *(_DWORD *)(this + 5128) = 0x8000;
  *(_DWORD *)(this + 5132) = 512;
  *(_WORD *)(this + 4096) = 0;
  *(_WORD *)(this + 4098) = 0x8000;
  *(_DWORD *)(this + 4100) = 0x8000;
  return result;
}

void __thiscall sub_404520(int this, int a2)
{
  ++*(_WORD *)(this + 8 * a2);
  sub_404570((_DWORD *)this, a2);
  if ( *(_WORD *)(this + 4096) >= 0x4000u )
    sub_4047B0(this);
}

int __thiscall sub_404550(_DWORD *this, int a2)
{
  int result;
  result = this[2 * a2 + 1];
  LOWORD(this[2 * a2]) = LOWORD(this[2 * result]) + LOWORD(this[2 * result + 2]);
  return result;
}

void __thiscall sub_404570(_DWORD *this, int a2)
{
  int i;
  int j;
  int v4;
  int v5;
  int v6;
  int v7;
  int v8;
  unsigned short v9;
  int v10;
  int v11;
  short v12;
  for ( i = a2; i < 512; sub_404550(this, i) )
  {
    for ( j = i + 1; j < 512; ++j )
    {
      if ( LOWORD(this[2 * j]) >= LOWORD(this[2 * i]) )
        break;
    }
    v4 = j - 1;
    if ( i == v4 )
    {
      i = HIWORD(this[2 * i]);
    }
    else
    {
      v5 = this[2 * i + 1];
      if ( v5 < 0 )
      {
        v6 = v5 & 0x7FFFFFFF;
        if ( v6 == 0x7FFFFFFF )
          this[1282] = v4;
        else
          this[(unsigned char)v6 + 1026] = v4;
      }
      else
      {
        HIWORD(this[2 * v5]) = v4;
        HIWORD(this[2 * v5 + 2]) = v4;
      }
      v7 = this[2 * v4 + 1];
      if ( v7 < 0 )
      {
        v8 = v7 & 0x7FFFFFFF;
        if ( v8 == 0x7FFFFFFF )
          this[1282] = i;
        else
          this[(unsigned char)v8 + 1026] = i;
      }
      else
      {
        HIWORD(this[2 * v7]) = i;
        HIWORD(this[2 * v7 + 2]) = i;
      }
      v9 = HIWORD(this[2 * v4]);
      v10 = this[2 * v4];
      v12 = HIWORD(this[2 * i]);
      v11 = this[2 * v4 + 1];
      this[2 * v4] = this[2 * i];
      this[2 * v4 + 1] = this[2 * i + 1];
      this[2 * i] = v10;
      this[2 * i + 1] = v11;
      HIWORD(this[2 * v4]) = v9;
      HIWORD(this[2 * i]) = v12;
      i = v9;
    }
  }
}

void __thiscall sub_4046A0(int this, int a2)
{
  int v2;
  int v3;
  int v4;
  int v5;
  int v6;
  int v7;
  short v8;
  _WORD *v9;
  int v10;
  v2 = *(_DWORD *)(this + 5132);
  if ( v2 <= 0 )
  {
    v10 = this + 8 * v2;
    if ( *(_DWORD *)(v10 + 4) == -1 )
      v10 = this + 8 * v2 + 8;
    *(_DWORD *)(v10 + 4) = a2 | 0x80000000;
  }
  else
  {
    v3 = v2 - 2;
    *(_DWORD *)(this + 5132) = v3;
    *(_WORD *)(this + 8 * v3) = 1;
    *(_DWORD *)(this + 8 * v3 + 4) = a2 | 0x80000000;
    *(_DWORD *)(this + 4 * (unsigned char)a2 + 4104) = v3;
    v4 = v3 + 1;
    if ( *(_DWORD *)(this + 4100) == 0x8000 )
    {
      *(_WORD *)(this + 8 * v3 + 2) = 512;
      *(_DWORD *)(this + 5128) = v4;
      *(_WORD *)(this + 8 * v4) = 1;
      *(_WORD *)(this + 8 * v4 + 2) = 512;
      *(_DWORD *)(this + 8 * v4 + 4) = -1;
      *(_WORD *)(this + 4096) = 2;
      *(_DWORD *)(this + 4100) = v3;
    }
    else
    {
      v5 = v3 + 2;
      *(_DWORD *)(this + 8 * v4) = *(_DWORD *)(this + 8 * (v3 + 2));
      v6 = *(_DWORD *)(this + 8 * (v3 + 2) + 4);
      *(_DWORD *)(this + 8 * v4 + 4) = v6;
      if ( v6 < 0 )
      {
        v7 = v6 & 0x7FFFFFFF;
        if ( v7 == 0x7FFFFFFF )
          *(_DWORD *)(this + 5128) = v4;
        else
          *(_DWORD *)(this + 4 * (unsigned char)v7 + 4104) = v4;
      }
      v8 = *(_WORD *)(this + 8 * v4);
      v9 = (_WORD *)(this + 8 * v4 + 2);
      *(_WORD *)(this + 8 * v5) = *(_WORD *)(this + 8 * v3) + v8;
      *(_WORD *)(this + 8 * v5 + 2) = *v9;
      *(_DWORD *)(this + 8 * v5 + 4) = v3;
      *v9 = v3 + 2;
      *(_WORD *)(this + 8 * v3 + 2) = v3 + 2;
      sub_404570((_DWORD *)this, v3 + 2);
    }
  }
}

int __thiscall sub_4047B0(int this)
{
  int v1;
  int v2;
  _DWORD *v3;
  unsigned short *v4;
  int v5;
  int v6;
  unsigned short *v7;
  int v8;
  _DWORD *v9;
  _DWORD *v10;
  int v11;
  int v12;
  unsigned short *v13;
  int v14;
  int result;
  unsigned short v16;
  unsigned short *v17;
  int v18;
  _DWORD *v19;
  int v20;
  v1 = 511;
  v2 = 512;
  if ( *(int *)(this + 5132) <= 511 )
  {
    v3 = (_DWORD *)(this + 4096);
    v4 = (unsigned short *)(this + 4088);
    do
    {
      if ( *((int *)v4 + 1) < 0 )
      {
        *v4 = (*v4 + 1) >> 1;
        *v3 = *(_DWORD *)v4;
        v3[1] = *((_DWORD *)v4 + 1);
        --v2;
        v3 -= 2;
      }
      --v1;
      v4 -= 4;
    }
    while ( v1 >= *(_DWORD *)(this + 5132) );
  }
  v5 = *(_DWORD *)(this + 5132);
  v6 = v2 + 1;
  v7 = (unsigned short *)(this + 8 * v6);
  v18 = v5 + 1;
  v8 = this + 8 * (v5 + 1);
  v9 = v7 + 4;
  while ( 1 )
  {
    v10 = v9 + 4;
    *(_DWORD *)(v8 - 8) = *(_DWORD *)v7;
    *(_DWORD *)(v8 - 4) = *((_DWORD *)v7 + 1);
    *(_DWORD *)v8 = *(v10 - 4);
    *(_DWORD *)(v8 + 4) = *(v10 - 3);
    v19 = v10;
    v11 = *(_DWORD *)(v8 - 4);
    v12 = v6 + 2;
    v13 = v7 + 8;
    v20 = v12;
    if ( v11 < 0 )
    {
      v14 = v11 & 0x7FFFFFFF;
      if ( v14 == 0x7FFFFFFF )
        *(_DWORD *)(this + 5128) = v5;
      else
        *(_DWORD *)(this + 4 * (unsigned char)v14 + 4104) = v5;
    }
    else
    {
      *(_WORD *)(this + 8 * v11 + 2) = v5;
      *(_WORD *)(this + 8 * v11 + 10) = v5;
    }
    result = *(_DWORD *)(v8 + 4);
    if ( result < 0 )
    {
      result &= ~0x80000000;
      if ( result == 0x7FFFFFFF )
      {
        result = v18;
        *(_DWORD *)(this + 5128) = v18;
      }
      else
      {
        result = (unsigned char)result;
        *(_DWORD *)(this + 4 * (unsigned char)result + 4104) = v18;
      }
    }
    else
    {
      *(_WORD *)(this + 8 * result + 2) = v5 + 1;
      *(_WORD *)(this + 8 * result + 10) = v5 + 1;
    }
    v16 = *(_WORD *)(v8 - 8) + *(_WORD *)v8;
    if ( v12 > 512 )
      break;
    if ( v16 <= *v13 )
    {
LABEL_22:
      *(_WORD *)(this + 8 * v12 - 8) = v16;
      *(_DWORD *)(this + 8 * v12 - 4) = v5;
    }
    else
    {
      v17 = v13;
      while ( 1 )
      {
        ++v12;
        *((_DWORD *)v17 - 2) = *(_DWORD *)v17;
        *((_DWORD *)v17 - 1) = *((_DWORD *)v17 + 1);
        v17 += 4;
        if ( v12 > 512 )
          break;
        if ( v16 <= *v17 )
          goto LABEL_22;
      }
      *(_WORD *)(this + 4096) = v16;
      *(_DWORD *)(this + 4100) = v5;
    }
    v7 = v13 - 4;
    v5 += 2;
    v8 += 16;
    v18 += 2;
    v9 = v19 - 2;
    v6 = v20 - 1;
  }
  *(_WORD *)(this + 4096) = v16;
  *(_WORD *)(this + 4098) = 0x8000;
  *(_DWORD *)(this + 4100) = v5;
  *(_WORD *)(v8 - 6) = 512;
  *(_WORD *)(v8 + 2) = 512;
  return result;
}

_WORD *__thiscall sub_404970(char *this)
{
  int v1;
  _WORD *v2;
  unsigned char v3;
  _WORD *result;
  int v5;
  *(_DWORD *)this = 257;
  *((_DWORD *)this + 1) = 257;
  v1 = 0;
  v2 = this + 18;
  do
  {
    *(v2 - 1) = 1;
    v3 = v1++;
    *v2 = v3;
    v2 += 2;
  }
  while ( v1 < 256 );
  *((_WORD *)this + 520) = 1;
  *((_WORD *)this + 521) = -1;
  result = this + 1058;
  v5 = 128;
  do
  {
    *(result - 1) = 0;
    *result = -1;
    result += 2;
    --v5;
  }
  while ( v5 );
  return result;
}

int __thiscall sub_4049D0(unsigned int *this, short a2)
{
  unsigned int v3;
  unsigned int v4;
  int result;
  v3 = LOWORD(this[sub_404AB0((int)this, a2) + 4]);
  v4 = *this;
  result = 0;
  if ( (unsigned short)v3 < v4 )
  {
    do
    {
      v3 *= 2;
      ++result;
    }
    while ( v3 < v4 );
  }
  return result;
}

_WORD *__thiscall sub_404A00(int *this)
{
  int v1;
  unsigned int v2;
  unsigned short *v3;
  unsigned short v4;
  int v5;
  int v6;
  unsigned int v7;
  _WORD *result;
  int v9;
  v1 = this[1];
  v2 = 0;
  *this = 0;
  if ( v1 )
  {
    v3 = (unsigned short *)(this + 4);
    do
    {
      v4 = *v3;
      v3 += 2;
      v5 = (v4 + 1) >> 1;
      *(v3 - 2) = v5;
      v6 = (unsigned short)v5 + *this;
      v7 = this[1];
      ++v2;
      *this = v6;
    }
    while ( v2 < v7 );
  }
  result = this + 264;
  v9 = 128;
  do
  {
    *result >>= 1;
    result += 2;
    --v9;
  }
  while ( v9 );
  return result;
}

int __thiscall sub_404A50(int *this, int a2)
{
  unsigned short v2;
  short v3;
  int v4;
  int v5;
  int v6;
  unsigned int v7;
  v2 = ++LOWORD(this[a2 + 4]);
  v3 = HIWORD(this[a2 + 4]);
  v4 = a2 - 1;
  if ( a2 - 1 >= 0 )
  {
    v5 = (int)&this[v4 + 4];
    do
    {
      if ( *(_WORD *)v5 >= v2 )
        break;
      --v4;
      *(_DWORD *)(v5 + 4) = *(_DWORD *)v5;
      v5 -= 4;
    }
    while ( v4 >= 0 );
  }
  v6 = v4 + 1;
  LOWORD(this[v6 + 4]) = v2;
  HIWORD(this[v6 + 4]) = v3;
  v7 = *this + 1;
  *this = v7;
  if ( v7 >= 0x2000 )
    sub_404A00(this);
  return v6;
}

unsigned int __thiscall sub_404AB0(int this, short a2)
{
  unsigned int result;
  unsigned int v3;
  _WORD *v4;
  result = 0;
  if ( (short)*(_WORD *)(this + 18) != a2 )
  {
    v3 = *(_DWORD *)(this + 4);
    v4 = (_WORD *)(this + 18);
    while ( 1 )
    {
      ++result;
      v4 += 2;
      if ( result >= v3 )
        break;
      if ( (short)*v4 == a2 )
        return result;
    }
    return -1;
  }
  return result;
}

int __thiscall sub_404AE0(_DWORD *this, short a2)
{
  int result;
  result = this[1];
  this[1] = result + 1;
  ++*this;
  HIWORD(this[result + 4]) = a2;
  LOWORD(this[result + 4]) = 1;
  return result;
}

char *sub_404B10()
{
  return aEribshfbuffer;
}

BOOL __stdcall sub_404B20(_BYTE *a1)
{
  return !sub_405520(a1, aEribshfbuffer) || sub_408970(a1);
}

int __thiscall sub_404B60(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aEribshfbuffer) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

_DWORD *__thiscall sub_404B90(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[2] = 0;
  this[3] = 0;
  this[4] = 0;
  this[1] = &off_4231E4;
  *this = &off_423294;
  this[5] = 0;
  return result;
}

void __thiscall sub_404BB0(_DWORD *this)
{
  int v2;
  *this = &off_423294;
  v2 = this[2];
  this[1] = &off_42320C;
  if ( v2 )
  {
    eslHeapFree(0, v2);
    this[2] = 0;
  }
  this[1] = &off_4231FC;
  *this = &off_4231FC;
}

int __thiscall sub_404BF0(_DWORD *this)
{
  int v2;
  int v3;
  _DWORD *v4;
  _BYTE *v5;
  int v6;
  int v7;
  int v8;
  int v9;
  int result;
  int v11;
  int v12;
  int v13;
  if ( this[3] <= 32 )
  {
    v2 = this[5];
    v3 = this[3];
    this[5] = v2 + 1;
    if ( v2 + 1 >= v3 )
      this[5] = 0;
    return bshf_perm_apply((int)(unsigned long)this, 1, v2);
  }
  v2 = this[5];
  v3 = this[3];
  v12 = v3;
  v13 = this[2];
  this[5] = v2 + 1;
  if ( v2 + 1 >= v3 )
    this[5] = 0;
  v4 = this + 22;
  v5 = this + 22;
  do
  {
    *(v5 - 64) = 0;
    *v5++ = 0;
  }
  while ( ((unsigned int)(unsigned long)v5 - 88u - (unsigned int)(unsigned long)this) < 32u );
  LOBYTE(v6) = 0;
  v11 = 0;
  while ( 1 )
  {
    v7 = (unsigned char)(v6 + *(_BYTE *)(v13 + v2++));
    LOBYTE(v6) = v7;
    if ( v2 >= v3 )
      v2 = 0;
    v8 = v7 >> 3;
    v9 = 128 >> (v7 & 7);
    if ( *((_BYTE *)v4 + (v7 >> 3)) == 0xFF )
    {
      do
      {
        v6 = (unsigned char)(v6 + 8);
        v8 = v6 >> 3;
      }
      while ( *((_BYTE *)v4 + (v6 >> 3)) == 0xFF );
    }
    while ( ((unsigned char)v9 & *((_BYTE *)v4 + v8)) != 0 )
    {
      LOBYTE(v6) = v6 + 1;
      v9 >>= 1;
      if ( !v9 )
      {
        v9 = 128;
        v6 = (unsigned char)(v6 + 8);
        v8 = v6 >> 3;
      }
    }
    *((_BYTE *)v4 + v8) |= v9;
    if ( (*((_BYTE *)this + v8 + 56) & (unsigned char)v9) != 0 )
      *((_BYTE *)this + (v11 >> 3) + 24) |= 128 >> (v11 & 7);
    result = ++v11;
    if ( v11 >= 256 )
      break;
    v3 = v12;
  }
  return result;
}

int __thiscall sub_404CF0(_DWORD *this)
{
  int v2;
  int v3;
  _DWORD *v4;
  _BYTE *v5;
  int v6;
  int v7;
  int v8;
  int i;
  int result;
  int v11;
  int v12;
  int v13;
  int v14;
  if ( this[3] <= 32 )
  {
    v2 = this[5];
    v3 = this[3];
    this[5] = v2 + 1;
    if ( v2 + 1 >= v3 )
      this[5] = 0;
    return bshf_perm_apply((int)(unsigned long)this, 2, v2);
  }
  v2 = this[5];
  v3 = this[3];
  v13 = v3;
  v14 = this[2];
  this[5] = v2 + 1;
  if ( v2 + 1 >= v3 )
    this[5] = 0;
  v4 = this + 22;
  v5 = this + 22;
  do
  {
    *(v5 - 64) = 0;
    *v5++ = 0;
  }
  while ( ((unsigned int)(unsigned long)v5 - 88u - (unsigned int)(unsigned long)this) < 32u );
  LOBYTE(v6) = 0;
  v11 = 0;
  while ( 1 )
  {
    v7 = (unsigned char)(v6 + *(_BYTE *)(v14 + v2));
    v6 = v7;
    v12 = v2 + 1;
    if ( v2 + 1 >= v3 )
      v12 = 0;
    v8 = v7 >> 3;
    for ( i = 128 >> (v7 & 7); *((_BYTE *)v4 + (v6 >> 3)) == 0xFF; v8 = v6 >> 3 )
      v6 = (unsigned char)(v6 + 8);
    while ( ((unsigned char)i & *((_BYTE *)v4 + v8)) != 0 )
    {
      LOBYTE(v6) = v6 + 1;
      i >>= 1;
      if ( !i )
      {
        i = 128;
        v6 = (unsigned char)(v6 + 8);
        v8 = v6 >> 3;
      }
    }
    *((_BYTE *)v4 + v8) |= i;
    if ( ((unsigned char)(128 >> (v11 & 7)) & *((_BYTE *)this + (v11 >> 3) + 56)) != 0 )
      *((_BYTE *)this + v8 + 24) |= i;
    result = ++v11;
    if ( v11 >= 256 )
      break;
    v3 = v13;
    v2 = v12;
  }
  return result;
}

_DWORD *__thiscall sub_404E00(_DWORD *this, char a2)
{
  sub_404BB0(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

char *sub_404E20()
{
  return aEstring;
}

BOOL __stdcall sub_404E30(_BYTE *a1)
{
  return !sub_405520(a1, aEstring) || sub_408970(a1);
}

int __thiscall sub_404E70(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aEstring) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

char *sub_404EA0()
{
  return aEwidestring;
}

BOOL __stdcall sub_404EB0(_BYTE *a1)
{
  return !sub_405520(a1, aEwidestring) || sub_408970(a1);
}

int __thiscall sub_404EF0(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aEwidestring) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

_DWORD *__thiscall sub_404F20(_DWORD *this, wchar_t * lpWideCharStr, int cchWideChar)
{
  unsigned char *v4;
  int v5;
  int v6;
  int v8;
  int v9;
  float *v10;
  CHAR *v11;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_4231E4;
  if ( lpWideCharStr )
  {
    v8 = WideCharToMultiByte(0, 0, lpWideCharStr, cchWideChar, 0, 0, 0, 0);
    this[2] = v8;
    if ( cchWideChar == -1 )
      this[2] = v8 - 1;
    v9 = (this[2] >> 1) + this[2] + 1;
    v10 = (float *)this[1];
    if ( v10 )
    {
      v11 = (CHAR *)eslHeapReallocate(0, v10, v9, 0);
    }
    else
    {
      v11 = (CHAR *)eslHeapAllocate(0, v9, 0);
      *v11 = 0;
    }
    this[1] = v11;
    this[3] = v9;
    WideCharToMultiByte(0, 0, lpWideCharStr, cchWideChar, v11, v9, 0, 0);
    *(_BYTE *)(this[2] + this[1]) = 0;
    return this;
  }
  else
  {
    this[2] = 0;
    v4 = eslHeapAllocate(0, 1, 0);
    this[1] = v4;
    v5 = this[1];
    *v4 = 0;
    v6 = this[2];
    this[3] = 1;
    *(_BYTE *)(v6 + v5) = 0;
    return this;
  }
}

_DWORD *__thiscall sub_404FF0(_DWORD *this, int a2, int a3)
{
  int v3;
  unsigned int v5;
  int v6;
  unsigned char *v7;
  int v8;
  unsigned char *v9;
  es_uint64 v10;
  int v11;
  int v13;
  unsigned char *v14;
  int v15;
  v3 = a3;
  v5 = 0;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_4231E4;
  v13 = 0;
  v6 = 1;
  v15 = 10;
  if ( a3 < 16 )
    v3 = 16;
  v7 = eslHeapAllocate(0, v3, 0);
  this[3] = v3;
  v8 = a2;
  v9 = v7;
  v14 = v7;
  this[1] = v7;
  *v7 = 0;
  if ( a2 < 0 )
  {
    *v7 = 45;
    v13 = 1;
    v8 = -a2;
  }
  if ( a3 > 0 )
  {
    v6 = a3 - v13;
  }
  else if ( v8 >= ESL_I64_C(10) )
  {
    do
    {
      v10 = 10 * __PAIR64__(v5, v15);
      v15 *= 10;
      v5 = HIDWORD(v10);
      ++v6;
    }
    while ( v8 >= __SPAIR64__(HIDWORD(v10), v15) );
    v9 = v14;
  }
  this[2] = v6 + v13;
  v9[v6 + v13] = 0;
  if ( v6 )
  {
    v11 = (int)&v9[v6 + v13];
    do
    {
      *(_BYTE *)--v11 = v8 % 10 + 48;
      --v6;
      v8 = (v8 - v8 % 10) / 10;
    }
    while ( v6 );
  }
  return this;
}

_DWORD *__thiscall sub_405100(_DWORD *this, unsigned int a2, int a3)
{
  int v4;
  unsigned int v5;
  int v6;
  unsigned char *v7;
  unsigned int v8;
  char v9;
  unsigned char v10;
  int v12;
  v4 = 16;
  v5 = 0;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_4231E4;
  v6 = 1;
  v12 = 16;
  if ( a3 >= 16 )
    v12 = a3;
  v7 = eslHeapAllocate(0, v12, 0);
  v8 = a2;
  this[3] = v12;
  this[1] = v7;
  *v7 = 0;
  if ( a3 > 0 )
  {
    v6 = a3;
  }
  else if ( a2 >= 0x10 )
  {
    do
    {
      v5 = __PAIR64__(v5, v4) >> 28;
      v4 *= 16;
      ++v6;
    }
    while ( a2 >= __PAIR64__(v5, v4) );
  }
  this[2] = v6;
  for ( v7[v6] = 0; v6; v7[v6] = v10 )
  {
    --v6;
    v9 = v8 & 0xF;
    if ( (v8 & 0xF) >= 0xA )
      v10 = v9 + 55;
    else
      v10 = v9 + 48;
    v8 >>= 4;
  }
  return this;
}

_DWORD *__thiscall sub_4051B0(_DWORD *this, double a2, int a3)
{
  unsigned int v3;
  int v5;
  unsigned char *v6;
  int v7;
  int v8;
  es_uint64 v9;
  es_int64 v10;
  es_int64 v11;
  int v13;
  int v14;
  es_int64 v15;
  esl_bool v16;
  int v17;
  int v18;
  int v19;
  unsigned char *v20;
  unsigned int v21;
  es_int64 v22;
  es_int64 v23;
  int v24;
  int v25;
  int v26;
  int v27;
  int i;
  int v29;
  _BYTE *v30;
  float *v31;
  es_int64 v32;
  int v33;
  int v34;
  es_int64 v35;
  unsigned int v36;
  es_int64 v37;
  es_int64 v38;
  double v39;
  v3 = 0;
  v5 = 1;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_4231E4;
  v26 = 0;
  v29 = 1;
  v32 = ESL_I64_C(10);
  v6 = eslHeapAllocate(0, 32, 0);
  v31 = (float *)v6;
  this[1] = v6;
  *v6 = 0;
  this[3] = 32;
  if ( a2 < 0.0 )
  {
    a2 = -a2;
    *v6 = 45;
    v26 = 1;
  }
  v7 = a3;
  v34 = a3;
  if ( a3 <= 0 )
  {
    v7 = 9 - this[2];
    a3 = v7;
  }
  v35 = ESL_I64_C(1);
  if ( v7 > 0 )
  {
    v8 = v7;
    do
    {
      v9 = 10 * __PAIR64__(v3, v5);
      --v8;
      v3 = (10 * __PAIR64__(v3, v5)) >> 32;
      v5 *= 10;
    }
    while ( v8 );
    v35 = v9;
  }
  v39 = (double)v35;
  v10 = (es_int64)(v39 * a2 + 0.5) / __SPAIR64__(v3, v5);
  HIDWORD(v11) = HIDWORD(v10);
  v36 = v10;
  v38 = v10;
  if ( v10 >= 0 )
  {
    if ( v10 < 10 )
    {
      v13 = 1;
    }
    else
    {
      while ( 1 )
      {
        v10 = 10 * v32;
        v32 *= ESL_I64_C(10);
        v13 = ++v29;
        if ( v29 >= 19 )
          break;
        if ( SHIDWORD(v11) <= SHIDWORD(v10) )
        {
          LODWORD(v10) = (es_int64)(v39 * a2 + 0.5) / __SPAIR64__(v3, v5);
          if ( SHIDWORD(v11) < SHIDWORD(v10) )
            goto LABEL_17;
          if ( v36 < (unsigned int)v32 )
            break;
        }
      }
      LODWORD(v10) = (es_int64)(v39 * a2 + 0.5) / __SPAIR64__(v3, v5);
    }
LABEL_17:
    v14 = v13 + v26;
    v33 = v13 + v26;
    this[2] = v13 + v26;
    if ( v13 )
    {
      HIDWORD(v10) = (char *)v31 + v13 + v26;
      v27 = v13;
      while ( 1 )
      {
        v30 = (_BYTE *)(HIDWORD(v10) - 1);
        v15 = __SPAIR64__(HIDWORD(v11), v10) % 10;
        *v30 = v15 + 48;
        LODWORD(v11) = v36;
        v10 = (v11 - (int)v15) / 10;
        v36 = v10;
        v16 = v27 == 1;
        HIDWORD(v11) = HIDWORD(v10);
        --v27;
        if ( v16 )
          break;
        HIDWORD(v10) = v30;
      }
      v14 = v33;
    }
    *((_BYTE *)v31 + v14) = 46;
    v17 = v14 + 1;
    this[2] = v17;
    if ( a3 > 0 )
    {
      v18 = v17 + a3;
      if ( (unsigned int)(v17 + a3) >= 0x20 )
      {
        v19 = v18 + 1;
        v25 = v18 + 1;
        if ( v31 )
        {
          v20 = eslHeapReallocate(0, v31, v25, 0);
        }
        else
        {
          v20 = eslHeapAllocate(0, v25, 0);
          *v20 = 0;
        }
        this[1] = v20;
        this[3] = v19;
      }
      v21 = (es_int64)((a2 - (double)v38) * v39 + 0.5);
      v37 = (es_int64)((a2 - (double)v38) * v39 + 0.5);
      for ( i = 0; i < a3; ++i )
      {
        if ( !(HIDWORD(v37) | v21) && v34 <= 0 )
          break;
        v22 = __SPAIR64__(v3, v5) / 10;
        v3 = (es_uint64)(__SPAIR64__(v3, v5) / 10) >> 32;
        v5 = v22;
        v23 = __SPAIR64__(HIDWORD(v37), v21) / v22;
        v24 = this[2];
        *(_BYTE *)(v24 + this[1]) = v23 + 48;
        this[2] = v24 + 1;
        v21 = v37 - v23 * v5;
        v37 -= (int)v23 * __PAIR64__(v3, v5);
      }
    }
    *(_BYTE *)(this[2] + this[1]) = 0;
    return this;
  }
  else
  {
    v6[v26] = 48;
    v6[v26 + 1] = 46;
    v6[v26 + 2] = 48;
    v6[v26 + 3] = 0;
    this[2] = v26 + 4;
    return this;
  }
}

int *__thiscall sub_4054A0(int *this, wchar_t * lpWideCharStr)
{
  int v3;
  unsigned int v5;
  int v6;
  if ( lpWideCharStr )
  {
    v5 = WideCharToMultiByte(0, 0, lpWideCharStr, -1, 0, 0, 0, 0) - 1;
    v6 = *this;
    this[2] = v5;
    (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(v6 + 16))))(this, (v5 >> 1) + v5 + 1);
    WideCharToMultiByte(0, 0, lpWideCharStr, -1, (LPSTR)this[1], this[3], 0, 0);
  }
  else
  {
    v3 = *this;
    this[2] = 0;
    ((void (__stdcall *)(void *, int))(unsigned long)(*(unsigned int *)(v3 + 16)))(this, 1);
  }
  *(_BYTE *)(this[1] + this[2]) = 0;
  return this;
}

int __cdecl sub_405520(_BYTE *a1, _BYTE *a2)
{
  _BYTE *v2;
  int result;
  unsigned char v5;
  int v6;
  int v7;
  unsigned char v8;
  unsigned char v9;
  v2 = a1;
  if ( a1 )
  {
    if ( a2 )
    {
      v5 = *a1;
      v6 = 0;
      if ( *a1 )
      {
        v7 = (int)((unsigned char *)a2 - (unsigned char *)a1);
        while ( 1 )
        {
          v8 = v5;
          v9 = v2[v7];
          if ( v5 != v9 )
          {
            result = v5 - v9;
            if ( v8 != v9 )
              break;
          }
          v5 = v2[1];
          ++v6;
          ++v2;
          if ( !v5 )
            return -(unsigned char)a2[v6];
        }
      }
      else
      {
        return -(unsigned char)a2[v6];
      }
    }
    else
    {
      return *a1 != 0;
    }
  }
  else if ( a2 && *a2 )
  {
    return -1;
  }
  else
  {
    return 0;
  }
  return result;
}

int __cdecl sub_4055A0(char *a1, _BYTE *a2)
{
  int result;
  char v4;
  int v5;
  char *v6;
  int v7;
  char v8;
  unsigned char v9;
  unsigned char v10;
  if ( a1 )
  {
    if ( a2 )
    {
      v4 = *a1;
      v5 = 0;
      if ( *a1 )
      {
        v6 = a1;
        v7 = (int)((unsigned char *)a2 - (unsigned char *)a1);
        while ( 1 )
        {
          v8 = v6[v7];
          v9 = v4;
          v10 = v8;
          if ( v4 != v8 )
          {
            if ( v4 >= 97 && v4 <= 122 )
              v9 = v4 - 32;
            if ( v8 >= 97 && v8 <= 122 )
              v10 = v8 - 32;
            result = v9 - v10;
            if ( v9 != v10 )
              break;
          }
          v4 = v6[1];
          ++v5;
          ++v6;
          if ( !v4 )
            return -(unsigned char)a2[v5];
        }
      }
      else
      {
        return -(unsigned char)a2[v5];
      }
    }
    else
    {
      return *a1 != 0;
    }
  }
  else if ( a2 && *a2 )
  {
    return -1;
  }
  else
  {
    return 0;
  }
  return result;
}

int __thiscall sub_4056B0(_DWORD *this, int a2)
{
  int v2;
  int result;
  unsigned int v5;
  int v6;
  char v7;
  char v8;
  unsigned char v9;
  unsigned char v10;
  v2 = this[1];
  if ( !v2 )
    return -(a2 != 0);
  if ( !a2 )
    return (this[2] != 0) - 1;
  v5 = this[2];
  v6 = 0;
  if ( !v5 )
    return -*(char *)(v6 + a2);
  while ( 1 )
  {
    v7 = *(_BYTE *)(v2 + v6);
    v8 = *(_BYTE *)(v6 + a2);
    v9 = v7;
    v10 = v8;
    if ( v7 != v8 )
    {
      if ( v7 >= 97 && v7 <= 122 )
        v9 = v7 - 32;
      if ( v8 >= 97 && v8 <= 122 )
        v10 = v8 - 32;
      result = v9 - v10;
      if ( v9 != v10 )
        break;
    }
    if ( ++v6 >= v5 )
      return -*(char *)(v6 + a2);
  }
  return result;
}

unsigned int __thiscall sub_405750(_DWORD *this)
{
  unsigned int v2;
  BYTE v3;
  unsigned int v5;
  v2 = 0;
  v5 = 0;
  if ( !this[1] )
    (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, 16);
  if ( this[2] )
  {
    do
    {
      v3 = *(_BYTE *)(v2 + this[1]);
      if ( IsDBCSLeadByte(v3) )
      {
        ++v2;
      }
      else if ( v3 == 92 || v3 == 47 )
      {
        v5 = v2 + 1;
      }
      ++v2;
    }
    while ( v2 < this[2] );
  }
  return v5 + this[1];
}

_DWORD *__thiscall sub_4058F0(_DWORD *this, _DWORD *a2)
{
  unsigned int v3;
  int v4;
  BYTE v5;
  _BYTE *v6;
  int v7;
  int v9;
  unsigned char *v10;
  unsigned int v11;
  unsigned int v12;
  int v14;
  v3 = 0;
  v4 = 0;
  v14 = 0;
  if ( this[2] )
  {
    do
    {
      v5 = *(_BYTE *)(v3 + this[1]);
      if ( IsDBCSLeadByte(v5) )
      {
        ++v3;
      }
      else if ( v5 == 92 || v5 == 47 )
      {
        v14 = v3 + 1;
      }
      ++v3;
    }
    while ( v3 < this[2] );
    v4 = v14;
  }
  v6 = (_BYTE *)this[1];
  a2[1] = 0;
  a2[2] = v4;
  *a2 = &off_42320C;
  if ( v4 < 0 )
  {
    v7 = 0;
    if ( v6 && *v6 )
    {
      while ( v6[++v7] )
        ;
    }
    a2[2] = v7;
  }
  v9 = (a2[2] >> 1) + a2[2] + 1;
  v10 = eslHeapAllocate(0, v9, 0);
  v11 = a2[2];
  v12 = 0;
  a2[1] = v10;
  *v10 = 0;
  a2[3] = v9;
  if ( v11 )
  {
    memcpy(v10, v6, v11);
    v12 = v11;
  }
  v10[v12] = 0;
  *a2 = &off_4231E4;
  return a2;
}

int __thiscall sub_405B10(_DWORD *this, char a2, unsigned int a3)
{
  unsigned int v3;
  v3 = a3;
  if ( a3 >= this[2] )
    return -1;
  while ( IsDBCSLeadByte(*(_BYTE *)(v3 + this[1])) )
  {
    ++v3;
LABEL_5:
    if ( ++v3 >= this[2] )
      return -1;
  }
  if ( *(_BYTE *)(v3 + this[1]) != a2 )
    goto LABEL_5;
  return v3;
}

_DWORD *__thiscall sub_405C60(_DWORD *this, char * lpMultiByteStr, int cbMultiByte)
{
  unsigned char *v4;
  int v5;
  int v7;
  int v8;
  float *v9;
  WCHAR *v10;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_4232E8;
  if ( lpMultiByteStr )
  {
    v7 = MultiByteToWideChar(0, 1u, lpMultiByteStr, cbMultiByte, 0, 0);
    this[2] = v7;
    if ( cbMultiByte == -1 )
      this[2] = v7 - 1;
    v8 = (this[2] >> 1) + this[2] + 1;
    v9 = (float *)this[1];
    if ( v9 )
    {
      v10 = (WCHAR *)eslHeapReallocate(0, v9, 2 * v8, 0);
    }
    else
    {
      v10 = (WCHAR *)eslHeapAllocate(0, 2 * v8, 0);
      *v10 = 0;
    }
    this[1] = v10;
    this[3] = v8;
    MultiByteToWideChar(0, 1u, lpMultiByteStr, cbMultiByte, v10, v8);
    *(_WORD *)(this[1] + 2 * this[2]) = 0;
    return this;
  }
  else
  {
    this[2] = 0;
    v4 = eslHeapAllocate(0, 2, 0);
    v5 = this[2];
    this[1] = v4;
    *(_WORD *)v4 = 0;
    this[3] = 1;
    *(_WORD *)&v4[2 * v5] = 0;
    return this;
  }
}

int *__thiscall sub_405D30(int *this, int a2, int a3)
{
  _DWORD v5_obj[4];
  int v7;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  v7 = 0;
  *this = (int)&off_4232E8;
  sub_404FF0(v5_obj, a2, a3);
  LOBYTE(v7) = 1;
  sub_405F80(this, ((char *)(unsigned long)v5_obj[1]));
  v5_obj[0] = &off_42320C;
  if ( ((char *)(unsigned long)v5_obj[1]) )
    eslHeapFree(0, (int)((char *)(unsigned long)v5_obj[1]));
  return this;
}

int *__thiscall sub_405DC0(int *this, unsigned int a2, int a3)
{
  _DWORD v5_obj[4];
  int v7;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  v7 = 0;
  *this = (int)&off_4232E8;
  sub_405100(v5_obj, a2, a3);
  LOBYTE(v7) = 1;
  sub_405F80(this, ((char *)(unsigned long)v5_obj[1]));
  v5_obj[0] = &off_42320C;
  if ( ((char *)(unsigned long)v5_obj[1]) )
    eslHeapFree(0, (int)((char *)(unsigned long)v5_obj[1]));
  return this;
}

int *__thiscall sub_405E50(int *this, double a2, int a3)
{
  _DWORD v5_obj[4];
  int v7;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  v7 = 0;
  *this = (int)&off_4232E8;
  sub_4051B0(v5_obj, a2, a3);
  LOBYTE(v7) = 1;
  sub_405F80(this, ((char *)(unsigned long)v5_obj[1]));
  v5_obj[0] = &off_42320C;
  if ( ((char *)(unsigned long)v5_obj[1]) )
    eslHeapFree(0, (int)((char *)(unsigned long)v5_obj[1]));
  return this;
}

int __thiscall sub_405EE0(_DWORD *this, unsigned short *a2)
{
  int v2;
  int result;
  unsigned int v4;
  unsigned int v5;
  unsigned short *v6;
  int v7;
  unsigned short v8;
  unsigned short v9;
  v2 = this[1];
  if ( !v2 )
    return -(a2 != 0);
  if ( !a2 )
    return (this[2] != 0) - 1;
  v4 = this[2];
  v5 = 0;
  if ( !v4 )
    return -a2[v5];
  v6 = a2;
  v7 = v2 - (_DWORD)a2;
  while ( 1 )
  {
    v8 = *(unsigned short *)((char *)v6 + v7);
    v9 = *v6;
    if ( v8 != *v6 )
    {
      if ( v8 >= 0x61u && v8 <= 0x7Au )
        v8 -= 32;
      if ( v9 >= 0x61u && v9 <= 0x7Au )
        v9 -= 32;
      result = v8 - v9;
      if ( result )
        break;
    }
    ++v5;
    ++v6;
    if ( v5 >= v4 )
      return -a2[v5];
  }
  return result;
}

int *__thiscall sub_405F80(int *this, char * lpMultiByteStr)
{
  int v3;
  unsigned int v5;
  int v6;
  if ( lpMultiByteStr )
  {
    v5 = MultiByteToWideChar(0, 1u, lpMultiByteStr, -1, 0, 0) - 1;
    v6 = *this;
    this[2] = v5;
    (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(v6 + 16))))(this, (v5 >> 1) + v5 + 1);
    MultiByteToWideChar(0, 1u, lpMultiByteStr, -1, (LPWSTR)this[1], this[3]);
  }
  else
  {
    v3 = *this;
    this[2] = 0;
    ((void (__stdcall *)(void *, int))(unsigned long)(*(unsigned int *)(v3 + 16)))(this, 1);
  }
  *(_WORD *)(this[1] + 2 * this[2]) = 0;
  return this;
}

int __thiscall sub_406000(_DWORD *this)
{
  unsigned int v2;
  unsigned int v3;
  unsigned int v4;
  _WORD *v5;
  v2 = 0;
  if ( !this[1] )
    (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, 16);
  v3 = this[2];
  v4 = 0;
  if ( v3 )
  {
    v5 = (_WORD *)this[1];
    do
    {
      if ( *v5 == 92 || *v5 == 47 )
        v2 = v4 + 1;
      ++v4;
      ++v5;
    }
    while ( v4 < v3 );
  }
  return this[1] + 2 * v2;
}

int __thiscall sub_4062D0(_DWORD *this, short a2, unsigned int a3)
{
  unsigned int v3;
  int result;
  _WORD *i;
  v3 = this[2];
  result = a3;
  if ( a3 >= v3 )
    return -1;
  for ( i = (_WORD *)(this[1] + 2 * a3); (short)*i != a2; ++i )
  {
    if ( ++result >= v3 )
      return -1;
  }
  return result;
}

int __thiscall sub_406300(_DWORD *this, short *a2, unsigned int a3)
{
  int result;
  int v4;
  short v5;
  _WORD *v6;
  result = a3;
  if ( a3 >= this[2] )
    return -1;
  while ( 1 )
  {
    v4 = 0;
    if ( *a2 )
    {
      v5 = *a2;
      v6 = (_WORD *)(this[1] + 2 * result);
      do
      {
        if ( *v6 != v5 )
          break;
        v5 = a2[++v4];
        ++v6;
      }
      while ( v5 );
    }
    if ( !a2[v4] )
      break;
    if ( (unsigned int)++result >= this[2] )
      return -1;
  }
  return result;
}

void __thiscall sub_406360(_DWORD *this)
{
  _WORD *v1;
  unsigned int v2;
  _WORD *v3;
  unsigned int v4;
  unsigned int v5;
  unsigned int v6;
  short *v7;
  short v8;
  _WORD *v9;
  v1 = (_WORD *)this[1];
  v9 = v1;
  if ( v1 )
  {
    v2 = 0;
    if ( this[2] )
    {
      v3 = (_WORD *)this[1];
      while ( *v3 <= 0x20u )
      {
        ++v2;
        ++v3;
        if ( v2 >= this[2] )
          goto LABEL_13;
      }
      if ( v2 )
      {
        v4 = this[2] - v2;
        v5 = 0;
        this[2] = v4;
        v6 = v4;
        if ( v4 )
        {
          v7 = &v1[v2];
          v5 = v6;
          do
          {
            v8 = *v7++;
            *v1++ = v8;
            --v6;
          }
          while ( v6 );
          v1 = v9;
        }
        v1[v5] = 0;
      }
    }
LABEL_13:
    if ( v2 >= this[2] )
    {
      this[2] = 0;
      *v1 = 0;
    }
  }
}

void __thiscall sub_4063E0(_DWORD *this)
{
  _WORD *v1;
  int v2;
  _WORD *i;
  int v4;
  v1 = (_WORD *)this[1];
  if ( v1 )
  {
    v2 = this[2] - 1;
    if ( v2 < 0 )
      goto LABEL_8;
    for ( i = &v1[v2]; *i <= 0x20u; --i )
    {
      if ( --v2 < 0 )
      {
        *v1 = 0;
        this[2] = 0;
        return;
      }
    }
    v4 = v2 + 1;
    this[2] = v4;
    v1[v4] = 0;
    if ( v4 < 0 )
    {
LABEL_8:
      this[2] = 0;
      *v1 = 0;
    }
  }
}

char *sub_406430()
{
  return aEstreamwidestr;
}

BOOL __stdcall sub_406440(_BYTE *a1)
{
  return !sub_405520(a1, aEstreamwidestr) || sub_404EB0(a1);
}

int __thiscall sub_406480(void *this, _BYTE *a2)
{
  if ( sub_405520(a2, aEstreamwidestr) )
    return sub_404EF0(this, a2);
  else
    return (int)this;
}

_DWORD *__thiscall sub_4064B0(_DWORD *this)
{
  _DWORD *result;
  _DWORD *v2;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  this[4] = 0;
  v2 = this + 5;
  *result = &off_423318;
  *v2 = -1;
  v2[1] = 2080440319;
  v2[2] = 2013265920;
  v2[3] = -134217727;
  result[9] = 0;
  result[10] = 1476400004;
  result[11] = 671088640;
  result[12] = 671088640;
  return result;
}

_DWORD *__thiscall sub_4065E0(_DWORD *this, _DWORD *a2)
{
  int v3;
  int v4;
  unsigned char *v5;
  unsigned int v6;
  unsigned int v7;
  char *v8;
  unsigned char *v9;
  char *v10;
  int i;
  _DWORD *result;
  v3 = a2[3];
  v4 = a2[2];
  this[1] = 0;
  this[2] = v4;
  *this = &off_423300;
  v5 = eslHeapAllocate(0, 2 * v3, 0);
  v6 = this[2];
  v7 = 0;
  this[1] = v5;
  *(_WORD *)v5 = 0;
  this[3] = v3;
  if ( v6 )
  {
    v8 = (char *)a2[1];
    memcpy(v5, v8, 4 * (v6 >> 1));
    v10 = &v8[4 * (v6 >> 1)];
    v9 = &v5[4 * (v6 >> 1)];
    for ( i = v6 & 1; i; --i )
    {
      *(_WORD *)v9 = *(_WORD *)v10;
      v10 += 2;
      v9 += 2;
    }
    v7 = v6;
  }
  *(_WORD *)&v5[2 * v7] = 0;
  this[4] = 0;
  this[5] = -1;
  *this = &off_423318;
  this[6] = 2080440319;
  this[7] = 2013265920;
  this[8] = -134217727;
  this[9] = 0;
  this[10] = 1476400004;
  this[11] = 671088640;
  result = this;
  this[12] = 671088640;
  return result;
}

_DWORD *__thiscall sub_406780(_DWORD *this, _WORD *a2)
{
  int v3;
  int v4;
  unsigned char *v5;
  unsigned int v6;
  unsigned int v7;
  unsigned char *v8;
  _WORD *v9;
  int i;
  this[1] = 0;
  *this = &off_423300;
  this[2] = 0;
  if ( a2 && *a2 )
  {
    v3 = 0;
    do
      ++v3;
    while ( a2[v3] );
    this[2] = v3;
  }
  v4 = (this[2] >> 1) + this[2] + 1;
  v5 = eslHeapAllocate(0, 2 * v4, 0);
  v6 = this[2];
  v7 = 0;
  this[1] = v5;
  *(_WORD *)v5 = 0;
  this[3] = v4;
  if ( v6 )
  {
    memcpy(v5, a2, 4 * (v6 >> 1));
    v9 = &a2[2 * (v6 >> 1)];
    v8 = &v5[4 * (v6 >> 1)];
    for ( i = v6 & 1; i; --i )
    {
      *(_WORD *)v8 = *v9++;
      v8 += 2;
    }
    v7 = v6;
  }
  *(_WORD *)&v5[2 * v7] = 0;
  this[4] = 0;
  this[5] = -1;
  *this = &off_423318;
  this[6] = 2080440319;
  this[7] = 2013265920;
  this[8] = -134217727;
  this[9] = 0;
  this[10] = 1476400004;
  this[11] = 671088640;
  this[12] = 671088640;
  return this;
}

void __thiscall sub_4068D0(_DWORD *this)
{
  int v2;
  v2 = this[1];
  *this = &off_423300;
  if ( v2 )
  {
    eslHeapFree(0, v2);
    this[1] = 0;
  }
  *this = &off_4231FC;
}

_WORD *__thiscall sub_406900(int *this)
{
  int v2;
  _WORD *result;
  v2 = *this;
  this[2] = 1;
  ((void (__stdcall *)(void *, int))(unsigned long)(*(unsigned int *)(v2 + 16)))(this, 15);
  result = (_WORD *)this[1];
  this[4] = 0;
  *result = 0;
  result[1] = 0;
  return result;
}

int *__thiscall sub_406A80(int *this, char * lpMultiByteStr)
{
  sub_405F80(this, lpMultiByteStr);
  this[4] = 0;
  return this;
}

int __thiscall sub_406AA0(void *this, int a2)
{
  int v2;
  int v4;
  v2 = a2;
  v4 = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 36))))(a2);
  if ( (((int (__thiscall *)(int, int *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v2 + 20))))(v2, &a2, 2) == 2 && (_WORD)a2 == 0xFEFF )
    return (((int (__thiscall *)(void *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)this + 36))))(this, v2);
  (((void (__thiscall *)(int, int, _DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)v2 + 32))))(v2, v4, 0);
  return (((int (__thiscall *)(void *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)this + 32))))(this, v2);
}

int __thiscall sub_406B00(int *this, int a2)
{
  int v4;
  unsigned int v5;
  CHAR *v6;
  _DWORD v8[4];
  int v9;
  sub_407920(v8);
  v9 = 0;
  v4 = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 36))))(a2);
  v5 = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 28))))(a2) - v4;
  v6 = (CHAR *)sub_407C60(v8, v5 + 1);
  if ( (((int (__thiscall *)(int, CHAR *, unsigned int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 20))))(a2, v6, v5) >= v5 )
  {
    v6[v5] = 0;
    sub_406A80(this, v6);
    this[4] = 0;
    v9 = -1;
    sub_407A00(v8);
    return 0;
  }
  else
  {
    v9 = -1;
    sub_407A00(v8);
    return 1;
  }
}

int __thiscall sub_406BC0(int *this, int a2)
{
  int v4;
  int v5;
  int v6;
  unsigned int v7;
  unsigned int v8;
  v4 = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 36))))(a2);
  v5 = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 28))))(a2);
  v6 = *this;
  v7 = (unsigned int)(v5 - v4) >> 1;
  this[2] = v7;
  (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(v6 + 16))))(this, v7 + 1);
  v8 = 2 * this[2];
  if ( (((int (__thiscall *)(int, int, unsigned int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 20))))(a2, this[1], v8) < v8 )
    return 1;
  *(_WORD *)(v8 + this[1]) = 0;
  this[4] = 0;
  return 0;
}

int __thiscall sub_406C30(_DWORD *this)
{
  unsigned int v1;
  int v2;
  int v3;
  unsigned int v4;
  v1 = this[2];
  if ( this[4] >= v1 )
    return 1;
  v2 = this[1];
  while ( 1 )
  {
    v3 = this[4];
    if ( *(_WORD *)(v2 + 2 * v3) > 0x20u )
      break;
    v4 = v3 + 1;
    this[4] = v4;
    if ( v4 >= v1 )
      return 1;
  }
  return 0;
}

BOOL __thiscall sub_406C60(_DWORD *this)
{
  unsigned int v1;
  int v2;
  int v3;
  short v4;
  unsigned int v5;
  unsigned int v7;
  unsigned int v8;
  v1 = this[2];
  if ( this[4] >= v1 )
    return 1;
  v2 = this[1];
  while ( 1 )
  {
    v3 = this[4];
    v4 = *(_WORD *)(v2 + 2 * v3);
    v5 = v3 + 1;
    this[4] = v5;
    if ( v4 == 10 )
    {
      if ( v5 >= v1 )
        return 1;
      if ( *(_WORD *)(v2 + 2 * v5) == 13 )
      {
        v7 = v5 + 1;
        this[4] = v7;
        return v7 >= v1;
      }
      return 0;
    }
    if ( v4 == 13 )
      break;
    if ( v5 >= v1 )
      return 1;
  }
  if ( v5 >= v1 )
    return 1;
  if ( *(_WORD *)(v2 + 2 * v5) != 10 )
    return 0;
  v8 = v5 + 1;
  this[4] = v8;
  return v8 >= v1;
}

unsigned int __thiscall sub_406CD0(_DWORD *this)
{
  unsigned int v1;
  unsigned int result;
  int v3;
  v1 = this[2];
  result = this[4];
  if ( result < v1 )
  {
    v3 = this[1];
    do
    {
      result = this[4];
      if ( *(_WORD *)(v3 + 2 * result) <= 0x20u )
        break;
      this[4] = ++result;
    }
    while ( result < v1 );
  }
  return result;
}

unsigned int __thiscall sub_406D00(_DWORD *this, short a2, int a3)
{
  unsigned int v3;
  unsigned int result;
  int v5;
  v3 = this[2];
  result = this[4];
  if ( result < v3 )
  {
    v5 = this[1];
    do
    {
      result = this[4];
      if ( (short)*(_WORD *)(v5 + 2 * result) == a2 )
        break;
      this[4] = ++result;
    }
    while ( result < v3 );
  }
  return result;
}

short __thiscall sub_406D30(_DWORD *this, _DWORD *a2)
{
  int v3;
  int v4;
  unsigned int v5;
  unsigned int v6;
  unsigned int v7;
  char v8;
  unsigned int i;
  char v10;
  v3 = this[4];
  v4 = this[1];
  v5 = v3 + 1;
  v6 = *(unsigned short *)(v4 + 2 * v3);
  this[4] = v3 + 1;
  if ( (v6 & 0xFFFFFF80) != 0 || (this[(v6 >> 5) + 9] & (1 << (v6 & 0x1F))) == 0 )
  {
    if ( (v6 & 0xFFFFFF80) != 0 || (this[(v6 >> 5) + 5] & (1 << (v6 & 0x1F))) == 0 )
    {
      LOWORD(v7) = (_WORD)a2;
      if ( a2 )
        *a2 = 0;
      for ( i = this[2]; v5 < i; this[4] = ++v5 )
      {
        v7 = *(unsigned short *)(v4 + 2 * v5);
        if ( (v7 & 0xFFFFFF80) == 0 )
        {
          v10 = v7 & 0x1F;
          v7 >>= 5;
          if ( (this[v7 + 5] & (1 << v10)) != 0 )
            break;
        }
      }
    }
    else
    {
      LOWORD(v7) = (_WORD)a2;
      if ( a2 )
        *a2 = 1;
      if ( v5 < this[2] )
      {
        do
        {
          LOWORD(v7) = *(_WORD *)(v4 + 2 * v5);
          if ( (unsigned short)v7 <= 0x20u )
            break;
          v7 = *(unsigned short *)(v4 + 2 * v5);
          if ( (v7 & 0xFFFFFF80) == 0 && (this[(v7 >> 5) + 9] & (1 << (v7 & 0x1F))) != 0 )
            break;
          if ( (v7 & 0xFFFFFF80) != 0 )
            break;
          v8 = v7 & 0x1F;
          v7 >>= 5;
          if ( (this[v7 + 5] & (1 << v8)) == 0 )
            break;
          v7 = this[2];
          this[4] = ++v5;
        }
        while ( v5 < v7 );
      }
    }
  }
  else
  {
    LOWORD(v7) = (_WORD)a2;
    if ( a2 )
      *a2 = 2;
  }
  return v7;
}

_DWORD *__thiscall sub_406E80(_DWORD *this, _DWORD *a2)
{
  _DWORD *result;
  int v4;
  _WORD *v5;
  int v6;
  int v7;
  unsigned char *v8;
  unsigned int v9;
  unsigned int v10;
  unsigned char *v11;
  _WORD *v12;
  int i;
  if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
  {
    result = a2;
    a2[1] = 0;
    a2[2] = 0;
    a2[3] = 0;
    *a2 = &off_4232E8;
  }
  else
  {
    v4 = this[4];
    (((void (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 48))))(this);
    v5 = (_WORD *)(this[1] + 2 * v4);
    v6 = this[4] - v4;
    a2[1] = 0;
    a2[2] = v6;
    *a2 = &off_423300;
    if ( v6 < 0 )
    {
      v6 = 0;
      if ( v5 && *v5 )
      {
        do
          ++v6;
        while ( v5[v6] );
      }
      a2[2] = v6;
    }
    v7 = ((unsigned int)v6 >> 1) + v6 + 1;
    v8 = eslHeapAllocate(0, 2 * v7, 0);
    v9 = a2[2];
    v10 = 0;
    a2[1] = v8;
    *(_WORD *)v8 = 0;
    a2[3] = v7;
    if ( v9 )
    {
      memcpy(v8, v5, 4 * (v9 >> 1));
      v12 = &v5[2 * (v9 >> 1)];
      v11 = &v8[4 * (v9 >> 1)];
      for ( i = v9 & 1; i; --i )
      {
        *(_WORD *)v11 = *v12++;
        v11 += 2;
      }
      v10 = v9;
    }
    *(_WORD *)&v8[2 * v10] = 0;
    *a2 = &off_4232E8;
    return a2;
  }
  return result;
}

_DWORD *__thiscall sub_406F40(_DWORD *this, _DWORD *a2, int a3, int a4)
{
  int v5;
  int v6;
  _WORD *v7;
  int v8;
  int v9;
  unsigned char *v10;
  unsigned int v11;
  unsigned int v12;
  unsigned char *v13;
  _WORD *v14;
  int i;
  v5 = this[4];
  (((void (__thiscall *)(_DWORD *, int, int))(unsigned long)(*(unsigned int *)(*this + 52))))(this, a3, a4);
  v6 = this[4] - v5;
  v7 = (_WORD *)(this[1] + 2 * v5);
  ++this[4];
  a2[1] = 0;
  a2[2] = v6;
  *a2 = &off_423300;
  if ( v6 < 0 )
  {
    v8 = 0;
    if ( v7 && *v7 )
    {
      do
        ++v8;
      while ( v7[v8] );
    }
    a2[2] = v8;
  }
  v9 = (a2[2] >> 1) + a2[2] + 1;
  v10 = eslHeapAllocate(0, 2 * v9, 0);
  v11 = a2[2];
  v12 = 0;
  a2[1] = v10;
  *(_WORD *)v10 = 0;
  a2[3] = v9;
  if ( v11 )
  {
    memcpy(v10, v7, 4 * (v11 >> 1));
    v14 = &v7[2 * (v11 >> 1)];
    v13 = &v10[4 * (v11 >> 1)];
    for ( i = v11 & 1; i; --i )
    {
      *(_WORD *)v13 = *v14++;
      v13 += 2;
    }
    v12 = v11;
  }
  *(_WORD *)&v10[2 * v12] = 0;
  *a2 = &off_4232E8;
  return a2;
}

_DWORD *__thiscall sub_407000(_DWORD *this, _DWORD *a2, _DWORD *a3)
{
  _DWORD *result;
  int v5;
  _WORD *v6;
  int v7;
  int v8;
  unsigned char *v9;
  unsigned int v10;
  unsigned int v11;
  unsigned char *v12;
  _WORD *v13;
  int i;
  if ( a3 )
    *a3 = -1;
  if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
  {
    result = a2;
    a2[1] = 0;
    a2[2] = 0;
    a2[3] = 0;
    *a2 = &off_4232E8;
  }
  else
  {
    v5 = this[4];
    (((void (__thiscall *)(_DWORD *, _DWORD *))(unsigned long)(*(unsigned int *)(*this + 56))))(this, a3);
    v6 = (_WORD *)(this[1] + 2 * v5);
    v7 = this[4] - v5;
    a2[1] = 0;
    a2[2] = v7;
    *a2 = &off_423300;
    if ( v7 < 0 )
    {
      v7 = 0;
      if ( v6 && *v6 )
      {
        do
          ++v7;
        while ( v6[v7] );
      }
      a2[2] = v7;
    }
    v8 = ((unsigned int)v7 >> 1) + v7 + 1;
    v9 = eslHeapAllocate(0, 2 * v8, 0);
    v10 = a2[2];
    v11 = 0;
    a2[1] = v9;
    *(_WORD *)v9 = 0;
    a2[3] = v8;
    if ( v10 )
    {
      memcpy(v9, v6, 4 * (v10 >> 1));
      v13 = &v6[2 * (v10 >> 1)];
      v12 = &v9[4 * (v10 >> 1)];
      for ( i = v10 & 1; i; --i )
      {
        *(_WORD *)v12 = *v13++;
        v12 += 2;
      }
      v11 = v10;
    }
    *(_WORD *)&v9[2 * v11] = 0;
    *a2 = &off_4232E8;
    return a2;
  }
  return result;
}

int __thiscall sub_4070D0(_DWORD *this)
{
  int v2;
  int v3;
  int v4;
  unsigned short v5;
  unsigned int v6;
  int v7;
  int v8;
  int v9;
  short v10;
  int v12;
  int v13;
  v2 = this[4];
  v13 = v2;
  if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
    return -1;
  v3 = this[4];
  v4 = this[1];
  v5 = *(_WORD *)(v4 + 2 * v3);
  v6 = v3 + 1;
  this[4] = v3 + 1;
  if ( v5 == 43 || v5 == 45 )
  {
    if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
    {
LABEL_53:
      this[4] = v2;
      return -1;
    }
    v7 = this[4];
    v4 = this[1];
    v5 = *(_WORD *)(v4 + 2 * v7);
    v6 = v7 + 1;
    this[4] = v7 + 1;
  }
  if ( v5 != 46 && (v5 < 0x30u || v5 > 0x39u) )
    goto LABEL_53;
  v8 = -1;
  v9 = 0;
  v10 = -1;
  while ( 1 )
  {
    if ( (v5 < 0x30u || v5 > 0x39u) && (v5 < 0x41u || v5 > 0x46u) && (v5 < 0x61u || v5 > 0x66u) )
    {
      if ( v5 != 46 )
        break;
      if ( ++v9 > 1 )
        break;
    }
    v12 = -1;
    if ( v5 < 0x30u || v5 > 0x39u )
    {
      if ( v5 < 0x41u || v5 > 0x46u )
      {
        if ( v5 >= 0x61u )
          v12 = v5 - 87;
      }
      else
      {
        v12 = v5 - 55;
      }
    }
    else
    {
      v12 = v5 - 48;
    }
    if ( v12 > v8 )
      v8 = v12;
    v10 = v5;
    if ( v6 >= this[2] )
      break;
    v5 = *(_WORD *)(v4 + 2 * v6++);
    this[4] = v6;
  }
  this[4] = v13;
  if ( v8 >= 0 )
  {
    if ( v8 < 8 && (v5 == 79 || v5 == 111) )
      return 8;
    if ( v8 < 10 && (v5 == 84 || v5 == 116) )
      return 10;
    if ( v8 < 16 && (v5 == 72 || v5 == 104) )
      return 16;
    if ( v8 < 2 && (v10 == 66 || v10 == 98) )
      return 2;
    if ( ((unsigned short)v10 >= 0x30u && (unsigned short)v10 <= 0x39u || v10 == 46) && v8 < 10 )
      return 0;
  }
  return -1;
}

double __thiscall sub_4072A0(_DWORD *this, int a2)
{
  int v2;
  esl_bool v3;
  double result;
  unsigned int v6;
  unsigned short v7;
  unsigned int v8;
  int v9;
  int v10;
  int v11;
  double v12;
  char v13;
  int v14;
  double v15;
  double v16;
  double v17;
  v2 = a2;
  v3 = a2 < 0;
  if ( !a2 )
  {
    v2 = (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 72))))(this);
    a2 = v2;
    v3 = v2 < 0;
  }
  if ( v3 )
    return 0.0;
  if ( !v2 )
    a2 = 10;
  v13 = 0;
  if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
    return 0.0;
  v6 = this[4];
  v7 = *(_WORD *)(this[1] + 2 * v6);
  v8 = v6 + 1;
  this[4] = v6 + 1;
  if ( v7 == 43 )
    goto LABEL_12;
  if ( v7 == 45 )
  {
    v13 = 1;
LABEL_12:
    if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
      return 0.0;
    v6 = this[4];
    v7 = *(_WORD *)(this[1] + 2 * v6);
    v8 = v6 + 1;
    this[4] = v6 + 1;
  }
  v9 = 0;
  v14 = 0;
  v15 = 0.0;
  v17 = (double)a2;
  v16 = 1.0;
  while ( v7 >= 0x30u && v7 <= 0x39u )
  {
    v10 = v7 - 48;
LABEL_40:
    if ( v10 >= a2 )
      goto LABEL_28;
    v9 = v14;
    if ( v14 )
    {
      v16 = 1.0 / v17 * v16;
      v12 = v16 * (double)v10 + v15;
    }
    else
    {
      v12 = v17 * v15 + (double)v10;
    }
    v15 = v12;
LABEL_45:
    v6 = v8;
    if ( v8 >= this[2] )
      goto LABEL_28;
    ++v8;
    v7 = *(_WORD *)(this[1] + 2 * v8 - 2);
    this[4] = v8;
  }
  if ( v7 >= 0x41u && v7 <= 0x46u )
  {
    v10 = v7 - 55;
    goto LABEL_40;
  }
  if ( v7 >= 0x61u && v7 <= 0x66u )
  {
    v10 = v7 - 87;
    goto LABEL_40;
  }
  if ( v7 == 46 )
  {
    v11 = v9++;
    v14 = v9;
    if ( !v11 )
      goto LABEL_45;
  }
LABEL_28:
  if ( v7 != 66 && v7 != 98 && v7 != 79 && v7 != 111 && v7 != 84 && v7 != 116 && v7 != 72 && v7 != 104 )
    this[4] = v6;
  result = v15;
  if ( v13 )
    return -v15;
  return result;
}

int __thiscall sub_407490(_DWORD *this, int a2)
{
  int v2;
  esl_bool v3;
  es_int64 v5;
  unsigned int v6;
  unsigned short v7;
  unsigned int v8;
  unsigned int v9;
  int v10;
  char v12;
  unsigned int v13;
  v2 = a2;
  v3 = a2 < 0;
  if ( !a2 )
  {
    v2 = (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 72))))(this);
    a2 = v2;
    v3 = v2 < 0;
  }
  if ( v3 )
  {
    LODWORD(v5) = 0;
    return v5;
  }
  if ( !v2 )
    a2 = 10;
  v12 = 0;
  if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
  {
    LODWORD(v5) = 0;
    return v5;
  }
  v6 = this[4];
  v7 = *(_WORD *)(this[1] + 2 * v6);
  v8 = v6 + 1;
  this[4] = v6 + 1;
  if ( v7 == 43 )
    goto LABEL_12;
  if ( v7 == 45 )
  {
    v12 = 1;
LABEL_12:
    if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
    {
      LODWORD(v5) = 0;
      return v5;
    }
    v6 = this[4];
    v7 = *(_WORD *)(this[1] + 2 * v6);
    v8 = v6 + 1;
    this[4] = v6 + 1;
  }
  LODWORD(v5) = 0;
  v9 = 0;
  v13 = 0;
  while ( 1 )
  {
    if ( v7 >= 0x30u && v7 <= 0x39u )
    {
      v10 = v7 - 48;
      goto LABEL_25;
    }
    if ( v7 >= 0x41u && v7 <= 0x46u )
    {
      v10 = v7 - 55;
      goto LABEL_25;
    }
    if ( v7 < 0x61u || v7 > 0x66u )
      break;
    v10 = v7 - 87;
LABEL_25:
    LODWORD(v5) = v10 + a2 * v13;
    v9 = (v10 + a2 * __PAIR64__(v9, v13)) >> 32;
    v13 = v5;
    v6 = v8;
    if ( v8 >= this[2] )
      break;
    ++v8;
    v7 = *(_WORD *)(this[1] + 2 * v8 - 2);
    this[4] = v8;
  }
  if ( v7 != 66 && v7 != 98 && v7 != 79 && v7 != 111 && v7 != 84 && v7 != 116 && v7 != 72 && v7 != 104 )
    this[4] = v6;
  HIDWORD(v5) = v9;
  if ( v12 )
    return -v5;
  return v5;
}

short __thiscall sub_407630(_DWORD *this, short *a2)
{
  int v3;
  short *v4;
  short result;
  short v6;
  if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 40))))(this) )
    return 0;
  v3 = this[4];
  v4 = a2;
  result = *(_WORD *)(this[1] + 2 * v3);
  v6 = *a2;
  if ( !*a2 )
    return 0;
  while ( 1 )
  {
    ++v4;
    if ( v6 == result )
      break;
    v6 = *v4;
    if ( !*v4 )
      return 0;
  }
  this[4] = v3 + 1;
  return result;
}

char *sub_407750()
{
  return aEstreambuffer;
}

BOOL __stdcall sub_407760(_BYTE *a1)
{
  return !sub_405520(a1, aEstreambuffer) || sub_408970(a1);
}

int __thiscall sub_4077A0(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aEstreambuffer) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

void __thiscall sub_4077D0(int *this)
{
  if ( this[1] )
    eslHeapFree(0, this[1]);
}

_DWORD *__thiscall sub_4077F0(_DWORD *this, _DWORD *a2, unsigned int a3)
{
  unsigned int v3;
  _DWORD *result;
  v3 = a3;
  if ( a3 > this[3] )
    v3 = this[3];
  result = a2;
  *a2 = this[1] + this[2];
  a2[1] = v3;
  return result;
}

unsigned int __thiscall sub_407820(_DWORD *this, unsigned int a2)
{
  unsigned int v2;
  unsigned int v3;
  unsigned int result;
  v2 = this[3];
  v3 = a2;
  if ( a2 > v2 )
    v3 = this[3];
  result = v2 - v3;
  this[2] += v3;
  this[3] = result;
  return result;
}

int __thiscall sub_407840(int this, int a2)
{
  unsigned int v3;
  float *v4;
  int v5;
  int v6;
  int v7;
  int v9;
  int v10;
  int v11;
  int v12;
  v3 = *(_DWORD *)(this + 12);
  if ( v3 + a2 <= *(_DWORD *)(this + 16) )
  {
    v9 = *(_DWORD *)(this + 8);
    if ( v9 && v3 )
      sub_4222D6(((float *)(unsigned long)(*(unsigned int *)(this + 4))), (float *)(*(_DWORD *)(this + 4) + v9), v3);
    v10 = *(_DWORD *)(this + 4);
    v11 = *(_DWORD *)(this + 12);
    *(_DWORD *)(this + 8) = 0;
    return v11 + v10;
  }
  else
  {
    v12 = (v3 + a2 + 4095) & 0xFFFFF000;
    *(_DWORD *)(this + 16) = v12;
    v4 = (float *)eslHeapAllocate(0, v12, 0);
    v5 = *(_DWORD *)(this + 4);
    if ( v5 )
    {
      sub_4222D6(v4, (float *)(v5 + *(_DWORD *)(this + 8)), *(_DWORD *)(this + 12));
      eslHeapFree(0, *(_DWORD *)(this + 4));
    }
    v6 = *(_DWORD *)(this + 12);
    *(_DWORD *)(this + 4) = v4;
    v7 = *(_DWORD *)(this + 4);
    *(_DWORD *)(this + 8) = 0;
    return v6 + v7;
  }
}

unsigned int __thiscall sub_4078E0(_DWORD *this, int a2)
{
  int v2;
  unsigned int result;
  int v4;
  int v5;
  v2 = this[3];
  result = this[4];
  v4 = this[2];
  if ( a2 + v4 + v2 <= result )
  {
    v5 = a2 + v2;
  }
  else
  {
    result = result - v4 - v2;
    v5 = result + v2;
  }
  this[3] = v5;
  return result;
}

_DWORD *__thiscall sub_407920(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_423378;
  return result;
}

_DWORD *__thiscall sub_407940(_DWORD *this, float *a2, unsigned int a3)
{
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_423378;
  sub_407D00(this, a2, a3);
  return this;
}

_DWORD *__thiscall sub_4079A0(_DWORD *this, int a2)
{
  *this = &off_423378;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  sub_407D00(this, ((float *)(unsigned long)(*(unsigned int *)(a2))), *(_DWORD *)(a2 + 4));
  return this;
}

void __thiscall sub_407A00(_DWORD *this)
{
  *this = &off_423378;
  sub_407A50(this);
  *this = &off_4231FC;
}

void __thiscall sub_407A50(_DWORD *this)
{
  int *v2;
  int v3;
  v2 = (int *)this[1];
  if ( v2 )
  {
    do
    {
      v3 = *v2;
      sub_4077D0(v2);
      sub_418160((int)v2);
      v2 = (int *)v3;
    }
    while ( v3 );
  }
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
}

int __thiscall sub_407A90(_DWORD *this)
{
  return this[3];
}

_DWORD *__thiscall sub_407AA0(_DWORD *this, _DWORD *a2, unsigned int a3)
{
  _DWORD *v4;
  _DWORD *result;
  unsigned int v6;
  unsigned char *v7;
  unsigned char *v8;
  int v9;
  int v10;
  int v11;
  v4 = (_DWORD *)this[1];
  if ( v4 )
  {
    v6 = a3;
    if ( !a3 || a3 > this[3] )
      v6 = this[3];
    if ( v4[3] < v6 )
    {
      v7 = sub_418140(20);
      if ( v7 )
      {
        *(_DWORD *)v7 = 0;
        *((_DWORD *)v7 + 1) = 0;
        *((_DWORD *)v7 + 2) = 0;
        *((_DWORD *)v7 + 3) = 0;
        *((_DWORD *)v7 + 4) = 0;
        v8 = v7;
      }
      else
      {
        v8 = 0;
      }
      v9 = sub_407840((int)v8, v6);
      v10 = sub_407B80(this, v9, v6);
      this[3] += v10;
      sub_4078E0(v8, v10);
      v11 = this[1];
      this[1] = v8;
      *(_DWORD *)v8 = v11;
      if ( !this[2] )
        this[2] = v8;
      sub_4077F0(v8, a2, v6);
      return a2;
    }
    else
    {
      sub_4077F0(v4, a2, v6);
      return a2;
    }
  }
  else
  {
    result = a2;
    *a2 = 0;
    a2[1] = 0;
  }
  return result;
}

unsigned int __thiscall sub_407B60(int this, unsigned int a2)
{
  unsigned int result;
  if ( a2 )
  {
    result = sub_407820(((_DWORD *)(unsigned long)(*(unsigned int *)(this + 4))), a2);
    *(_DWORD *)(this + 12) -= a2;
  }
  return result;
}

unsigned int __thiscall sub_407B80(_DWORD *this, int a2, unsigned int a3)
{
  unsigned int v3;
  unsigned int v4;
  _DWORD *v6;
  unsigned int v7;
  int *v8;
  int *v9;
  int v10;
  int v11;
  _DWORD v13_obj[2];
  int v15;
  v3 = a3;
  v4 = 0;
  if ( a3 )
  {
    while ( 1 )
    {
      v6 = (_DWORD *)this[1];
      if ( !v6 )
        break;
      sub_4077F0(v6, v13_obj, v6[3]);
      v7 = v13_obj[1];
      v15 = 0;
      if ( v13_obj[1] + v4 > v3 )
        v7 = v3 - v4;
      sub_4222D6((float *)(v4 + a2), ((void *)(unsigned long)v13_obj[0]), v7);
      v8 = (int *)this[1];
      sub_407820(v8, v7);
      v10 = v8[3];
      v4 += v7;
      this[3] -= v7;
      if ( !v10 )
      {
        v11 = *v8;
        if ( v8 )
        {
          sub_4077D0(v9);
          sub_418160((int)v8);
        }
        this[1] = v11;
        if ( !v11 )
          this[2] = 0;
      }
      v15 = -1;
      if ( v4 >= a3 )
        break;
      v3 = a3;
    }
  }
  return v4;
}

int __thiscall sub_407C60(_DWORD *this, unsigned int a2)
{
  int v3;
  int result;
  unsigned char *v5;
  int v6;
  int *v7;
  v3 = this[2];
  if ( v3 && *(_DWORD *)(v3 + 16) - *(_DWORD *)(v3 + 12) >= a2 )
    return sub_407840(v3, a2);
  v5 = sub_418140(20);
  if ( v5 )
  {
    *(_DWORD *)v5 = 0;
    *((_DWORD *)v5 + 1) = 0;
    *((_DWORD *)v5 + 2) = 0;
    *((_DWORD *)v5 + 3) = 0;
    *((_DWORD *)v5 + 4) = 0;
    v6 = (int)v5;
  }
  else
  {
    v6 = 0;
  }
  result = sub_407840(v6, a2);
  v7 = (int *)this[2];
  this[2] = v6;
  if ( v7 )
    *v7 = v6;
  else
    this[1] = v6;
  return result;
}

int __thiscall sub_407CE0(int this, int a2)
{
  int result;
  sub_4078E0(((_DWORD *)(unsigned long)(*(unsigned int *)(this + 8))), a2);
  result = a2 + *(_DWORD *)(this + 12);
  *(_DWORD *)(this + 12) = result;
  return result;
}

unsigned int __thiscall sub_407D00(_DWORD *this, float *a2, unsigned int a3)
{
  float *v4;
  v4 = (float *)sub_407C60(this, a3);
  sub_4222D6(v4, a2, a3);
  sub_407CE0((int)this, a3);
  return a3;
}

void __thiscall sub_407E60(_DWORD *this)
{
  int v2;
  v2 = this[1];
  *this = &off_423300;
  if ( v2 )
  {
    eslHeapFree(0, v2);
    this[1] = 0;
  }
  *this = &off_4231FC;
}

_DWORD *__thiscall sub_407E90(_DWORD *this, char a2)
{
  sub_4068D0(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

_DWORD *__thiscall sub_407EB0(_DWORD *this, char a2)
{
  sub_407A00(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

unsigned char *__thiscall sub_407EE0(_DWORD *this, int a2)
{
  float *v3;
  unsigned char *result;
  v3 = (float *)this[1];
  if ( v3 )
  {
    result = eslHeapReallocate(0, v3, 2 * a2, 0);
    this[3] = a2;
    this[1] = result;
  }
  else
  {
    result = eslHeapAllocate(0, 2 * a2, 0);
    this[3] = a2;
    this[1] = result;
    *(_WORD *)result = 0;
  }
  return result;
}

void __thiscall sub_407F30(int *this)
{
  if ( this[1] )
  {
    eslHeapFree(0, this[1]);
    this[1] = 0;
  }
}

_DWORD *__thiscall sub_407F50(_DWORD *this, char a2)
{
  sub_407E60(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

int __stdcall sub_407FE0(int *a1)
{
  _DWORD *v1;
  int *v2;
  int v3;
  esl_bool v4;
  int v5;
  int v7;
  _BYTE *v8;
  int v9;
  int i;
  int v11;
  int v12;
  int v13;
  int v14;
  HMODULE ModuleHandleA;
  int v16;
  LPSTR v17;
  char *v18;
  DWORD CurrentThreadId;
  DWORD v20;
  int v21;
  int v22;
  int v23;
  int v24;
  int v25;
  int v26;
  int j;
  int v28;
  int v29;
  int v30;
  int v31;
  int v32;
  int v33;
  int v34;
  int v35;
  int v36;
  int v37;
  int v38;
  int v39;
  int v40;
  int v41;
  int v42;
  int v43;
  CHAR *v44;
  int v45;
  int v46;
  _DWORD v47_obj[4];
  _DWORD v51_obj[4];
  int *v55;
  int v56[7];
  esl_handle v57[14];
  struct tagOFNA v58;
  int v59;
  v1 = (_DWORD *)a1[1];
  v55 = (int *)*a1;
  v2 = v55;
  sub_4036B0(v47_obj);
  v47_obj[0] = &off_4231E4;
  v3 = *v2;
  v4 = *v2 == -2147483644;
  v59 = 0;
  if ( v4 )
  {
    v5 = v1[48];
    BYTE1(v5) &= ~1u;
    v59 = -1;
    v1[48] = v5;
    sub_4020E0(v47_obj);
    return -1;
  }
  if ( v3 == -2147483645 )
  {
    if ( v47_obj[3] <= 0x400 )
      sub_403750(v47_obj, 1025);
    sprintf(((char *)(unsigned long)v47_obj[1]), &byte_423388, v2[3]);
    v7 = 0;
    v47_obj[2] = 0;
    if ( *((char *)(unsigned long)v47_obj[1]) )
    {
      do
        v47_obj[2] = ++v7;
      while ( ((char *)(unsigned long)v47_obj[1])[v7] );
    }
    if ( MessageBoxA(0, ((char *)(unsigned long)v47_obj[1]), &Caption, 0x10004u) != 6 )
    {
      v8 = (_BYTE *)v1[46];
      if ( *v8 == 0xCC )
        v1[46] = v8 + 1;
      goto LABEL_14;
    }
    v59 = -1;
    sub_4020E0(v47_obj);
    return 0;
  }
  if ( v3 == -1073741818 )
  {
LABEL_14:
    v59 = -1;
    sub_4020E0(v47_obj);
    return -1;
  }
  v9 = dword_4279A8;
  for ( i = 0; v9 != -1; v9 = dword_4279B0[2 * i++] )
  {
    if ( v9 == v3 )
      break;
  }
  v11 = (int)(unsigned long)(*(unsigned int *)(OD(0x4279ACu) + 8u * (unsigned int)i));
  if ( v47_obj[3] <= 0x400 )
    sub_403750(v47_obj, 1025);
  sprintf(((char *)(unsigned long)v47_obj[1]), &byte_4233D0, v11, v1[47], v1[46]);
  v12 = 0;
  v47_obj[2] = 0;
  if ( *((char *)(unsigned long)v47_obj[1]) )
  {
    do
      v47_obj[2] = ++v12;
    while ( ((char *)(unsigned long)v47_obj[1])[v12] );
  }
  v13 = MessageBoxA(0, ((char *)(unsigned long)v47_obj[1]), &byte_427A74, 0x10003u);
  if ( v13 == 2 )
    ExitProcess(0xFFFFFFFF);
  if ( v13 == 7 )
  {
    v47_obj[0] = &off_42320C;
    v59 = 4;
    if ( ((char *)(unsigned long)v47_obj[1]) )
      sub_407F30((int *)v47_obj);
    return -1;
  }
  memset(&v58, 0, 0x4Cu);
  sub_403AD0(v47_obj, byte_42B9BC);
  v58.lStructSize = 76;
  v58.lpstrFilter = aErrorLogFileLo;
  if ( v47_obj[3] <= 0x400 )
    ((void (__thiscall *)(int (__stdcall ***)(char), int))esl_vslot((void *)(unsigned long)v47_obj[0], 4))(v47_obj, 1025);
  v58.nMaxFile = 1024;
  v58.lpstrFile = ((char *)(unsigned long)v47_obj[1]);
  v58.lpstrTitle = (LPCSTR)&unk_427AAC;
  v58.lpstrDefExt = (LPCSTR)&unk_427AC0;
  v58.Flags = 2054;
  InitCommonControls();
  if ( !GetSaveFileNameA(&v58) )
  {
    v47_obj[0] = &off_42320C;
    v59 = 5;
    goto LABEL_36;
  }
  v14 = 0;
  v47_obj[2] = 0;
  if ( *((char *)(unsigned long)v47_obj[1]) )
  {
    do
      v47_obj[2] = ++v14;
    while ( ((char *)(unsigned long)v47_obj[1])[v14] );
  }
  sub_40E760((int)v57);
  LOBYTE(v59) = 6;
  if ( sub_40E800((int)v57, ((char *)(unsigned long)v47_obj[1]), 5) )
  {
    LOBYTE(v59) = 0;
    sub_40E790((int)v57);
    v47_obj[0] = &off_42320C;
    v59 = 7;
LABEL_36:
    if ( ((char *)(unsigned long)v47_obj[1]) )
      sub_407F30((int *)v47_obj);
    return 0;
  }
  v51_obj[1] = (unsigned int)(unsigned long)(0);
  v51_obj[2] = 0;
  v51_obj[3] = 0;
  v51_obj[0] = &off_4231E4;
  LOBYTE(v59) = 8;
  sub_403750(v51_obj, 1025);
  v44 = ((LPSTR)(unsigned long)v51_obj[1]);
  ModuleHandleA = GetModuleHandleA(0);
  GetModuleFileNameA(ModuleHandleA, v44, 0x400u);
  v16 = 0;
  v51_obj[2] = 0;
  if ( *((LPSTR)(unsigned long)v51_obj[1]) )
  {
    do
      v51_obj[2] = ++v16;
    while ( ((LPSTR)(unsigned long)v51_obj[1])[v16] );
  }
  v17 = ((LPSTR)(unsigned long)v51_obj[1]);
  if ( v47_obj[3] <= 0x400 )
    ((void (__thiscall *)(int (__stdcall ***)(char), int))esl_vslot((void *)(unsigned long)v47_obj[0], 4))(v47_obj, 1025);
  v46 = v1[50];
  v45 = v1[35];
  v43 = v1[36];
  v42 = v1[37];
  v41 = v1[38];
  v40 = v1[49];
  v39 = v1[45];
  v38 = v1[39];
  v37 = v1[40];
  v36 = v1[42];
  v35 = v1[43];
  v18 = ((char *)(unsigned long)v47_obj[1]);
  v34 = v1[41];
  v33 = v1[44];
  v32 = v1[46];
  v31 = v1[47];
  v30 = *v55;
  CurrentThreadId = GetCurrentThreadId();
  sprintf(
    v18,
    &byte_423550,
    v17,
    CurrentThreadId,
    v30,
    v11,
    v31,
    v32,
    v33,
    v34,
    v35,
    v36,
    v37,
    v38,
    v39,
    v40,
    v41,
    v42,
    v43,
    v45,
    v46);
  v20 = 0;
  v47_obj[2] = 0;
  if ( *((char *)(unsigned long)v47_obj[1]) )
  {
    do
      v47_obj[2] = ++v20;
    while ( ((char *)(unsigned long)v47_obj[1])[v20] );
  }
  sub_40EB40(v57, ((char *)(unsigned long)v47_obj[1]), v20);
  sub_403AD0(v47_obj, byte_427AC4);
  sub_40EB40(v57, ((char *)(unsigned long)v47_obj[1]), v47_obj[2]);
  sub_408650((int)v57, v1[46], (int)aEip0000h, -256, 256);
  sub_403AD0(v47_obj, byte_427AE4);
  sub_40EB40(v57, ((char *)(unsigned long)v47_obj[1]), v47_obj[2]);
  sub_408650((int)v57, v1[49], (int)aEsp0000h, 0, 512);
  sub_403AD0(v47_obj, byte_427B04);
  sub_40EB40(v57, ((char *)(unsigned long)v47_obj[1]), v47_obj[2]);
  v21 = v1[41];
  v22 = v1[43];
  v56[0] = v1[44];
  v23 = v1[42];
  v56[1] = v21;
  v24 = v1[40];
  v56[2] = v22;
  v25 = v1[39];
  v56[3] = v23;
  v26 = v1[45];
  v56[4] = v24;
  v56[5] = v25;
  v56[6] = v26;
  for ( j = 0; j < 7; ++j )
  {
    v28 = v56[j];
    if ( (v28 & 0xFFFF0000) != 0 )
      sub_408650((int)v57, v28, (int)off_427A40[j], 0, 128);
  }
  sub_40EA10(v57);
  v29 = MessageBoxA(0, &Text, &byte_427B18, 0x10004u);
  v51_obj[0] = &off_42320C;
  if ( v29 != 6 )
  {
    if ( ((LPSTR)(unsigned long)v51_obj[1]) )
    {
      eslHeapFree(0, (int)((LPSTR)(unsigned long)v51_obj[1]));
      v51_obj[1] = (unsigned int)(unsigned long)(0);
    }
    v51_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    LOBYTE(v59) = 0;
    sub_40E790((int)v57);
    v47_obj[0] = &off_42320C;
    if ( ((char *)(unsigned long)v47_obj[1]) )
      eslHeapFree(0, (int)((char *)(unsigned long)v47_obj[1]));
    return 0;
  }
  if ( ((LPSTR)(unsigned long)v51_obj[1]) )
  {
    eslHeapFree(0, (int)((LPSTR)(unsigned long)v51_obj[1]));
    v51_obj[1] = (unsigned int)(unsigned long)(0);
  }
  v51_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  LOBYTE(v59) = 0;
  sub_40E790((int)v57);
  v47_obj[0] = &off_42320C;
  if ( ((char *)(unsigned long)v47_obj[1]) )
    eslHeapFree(0, (int)((char *)(unsigned long)v47_obj[1]));
  return -1;
}

int __cdecl sub_408650(int a1, int a2, int a3, int a4, int a5)
{
  int v5;
  char *v6;
  char *v7;
  int v8;
  int v9;
  int v10;
  unsigned char v11;
  int v12;
  _DWORD *v13;
  _DWORD *v14;
  _DWORD *v15;
  esl_bool v16;
  int v18;
  int v19;
  _DWORD v20_obj[4];
  _DWORD v24_obj[4];
  _DWORD v28_obj[4];
  _DWORD v32[4];
  _DWORD v33[4];
  _DWORD v34[4];
  _DWORD v35[5];
  int v36;
  v5 = a4;
  v18 = a4;
  if ( a4 < a5 )
  {
    while ( 1 )
    {
      sub_4036B0(v24_obj);
      v24_obj[0] = &off_4231E4;
      v36 = 0;
      sub_4036B0(v20_obj);
      v20_obj[0] = &off_4231E4;
      LOBYTE(v36) = 1;
      sub_4036B0(v28_obj);
      v28_obj[0] = &off_4231E4;
      LOBYTE(v36) = 2;
      if ( v24_obj[3] <= 0x10 )
        ((void (__thiscall *)(int (__stdcall ***)(char), int))esl_vslot((void *)(unsigned long)v24_obj[0], 4))(v24_obj, 17);
      v6 = ((char *)(unsigned long)v24_obj[1]);
      if ( v20_obj[3] <= 0x80 )
        ((void (__thiscall *)(int (__stdcall ***)(char), int))esl_vslot((void *)(unsigned long)v20_obj[0], 4))(v20_obj, 129);
      v7 = ((char *)(unsigned long)v20_obj[1]);
      if ( v28_obj[3] <= 0x20 )
        ((void (__thiscall *)(int (__stdcall ***)(char), int))esl_vslot((void *)(unsigned long)v28_obj[0], 4))(v28_obj, 33);
      v19 = v28_obj[1];
      if ( v5 )
        sprintf(v6, "%08XH : ", a2 + v5);
      else
        sprintf(v6, "%9s : ", a3);
      v8 = 0;
      v24_obj[2] = 0;
      if ( *((char *)(unsigned long)v24_obj[1]) )
      {
        do
          v24_obj[2] = ++v8;
        while ( ((char *)(unsigned long)v24_obj[1])[v8] );
      }
      v9 = 0;
      v10 = a2 + v5;
      do
      {
        v11 = *(_BYTE *)(v9 + v10);
        sprintf(v7, "%02X ", v11);
        if ( v11 >= 0x20u )
          *(_BYTE *)(v9 + v19) = v11;
        else
          *(_BYTE *)(v9 + v19) = 46;
        ++v9;
        v7 += 3;
        v36 = 2;
      }
      while ( v9 < 16 );
      v12 = 0;
      v20_obj[2] = 0;
      if ( *((char *)(unsigned long)v20_obj[1]) )
      {
        do
          v20_obj[2] = ++v12;
        while ( ((char *)(unsigned long)v20_obj[1])[v12] );
      }
      *(_BYTE *)(v28_obj[1] + 16) = 0;
      v28_obj[2] = 16;
      v13 = sub_403B40(v24_obj, v35, (int)v20_obj);
      LOBYTE(v36) = 5;
      v14 = sub_403CA0(v13, v34, asc_427D58);
      LOBYTE(v36) = 6;
      v15 = sub_403B40(v14, v33, (int)v28_obj);
      LOBYTE(v36) = 7;
      sub_403CA0(v15, v32, asc_427D60);
      LOBYTE(v36) = 11;
      sub_4020E0(v33);
      LOBYTE(v36) = 10;
      sub_4020E0(v34);
      LOBYTE(v36) = 9;
      sub_4020E0(v35);
      (((void (__thiscall *)(int, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)a1 + 24))))(a1, v32[1], v32[2]);
      LOBYTE(v36) = 2;
      sub_4020E0(v32);
      LOBYTE(v36) = 1;
      sub_4020E0(v28_obj);
      v20_obj[0] = &off_42320C;
      LOBYTE(v36) = 12;
      if ( ((char *)(unsigned long)v20_obj[1]) )
        sub_407F30((int *)v20_obj);
      v24_obj[0] = &off_42320C;
      v20_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      v36 = 13;
      if ( ((char *)(unsigned long)v24_obj[1]) )
        sub_407F30((int *)v24_obj);
      v36 = -1;
      v16 = v18 + 16 < a5;
      v24_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      v18 += 16;
      if ( !v16 )
        break;
      v5 = v18;
    }
  }
  return (((int (__thiscall *)(int, char *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a1 + 24))))(a1, asc_427D64, 4);
}

char *sub_408960()
{
  return aEslobject;
}

BOOL __stdcall sub_408970(_BYTE *a1)
{
  return sub_405520(a1, aEslobject) == 0;
}

int __cdecl sub_408990(int a1, int a2, _BYTE *a3)
{
  return sub_408970(a3) ? a1 : 0;
}

unsigned char *__cdecl sub_4089E0(int a1)
{
  return eslHeapAllocate(0, a1, 0);
}

void __cdecl sub_408A30(int a1)
{
  eslHeapFree(0, a1);
}

char *sub_409750()
{
  return aEptrarray;
}

BOOL __stdcall sub_409760(_BYTE *a1)
{
  return !sub_405520(a1, aEptrarray) || sub_408970(a1);
}

int __thiscall sub_4097A0(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aEptrarray) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

void __thiscall sub_409870(_DWORD *this, unsigned int a2, unsigned int a3)
{
  unsigned int v4;
  float *v5;
  unsigned int v6;
  unsigned char *v7;
  int v8;
  unsigned int v9;
  v4 = a3;
  if ( a3 )
  {
    this[4] = a3;
  }
  else
  {
    v4 = this[4];
    if ( !v4 )
    {
      v4 = this[2] >> 1;
      if ( !v4 )
        v4 = 1;
    }
  }
  v5 = (float *)this[1];
  if ( !v5 || a2 > this[3] )
  {
    v6 = v4 + a2 - a2 % v4;
    this[3] = v6;
    if ( v5 )
      v7 = eslHeapReallocate(0, v5, 4 * v6, 0);
    else
      v7 = eslHeapAllocate(0, 4 * v6, 0);
    this[1] = v7;
  }
  v8 = this[1];
  if ( v8 )
  {
    v9 = this[2];
    this[2] = a2;
    if ( v9 < a2 )
      memset((void *)(v8 + 4 * v9), 0, 4 * (a2 - v9));
  }
  else
  {
    this[2] = a2;
  }
}

int __thiscall sub_409970(_DWORD *this, unsigned int a2, int a3)
{
  unsigned int v4;
  unsigned int v5;
  unsigned int v6;
  _DWORD *v7;
  unsigned int v8;
  int result;
  v4 = this[2];
  if ( a2 < v4 )
    v5 = v4 + 1;
  else
    v5 = a2 + 1;
  sub_409870(this, v5, 0);
  v6 = this[2] - 1;
  if ( v6 <= a2 )
  {
    result = a3;
    *(_DWORD *)(this[1] + 4 * a2) = a3;
  }
  else
  {
    v7 = (_DWORD *)(this[1] + 4 * v6);
    v8 = v6 - a2;
    do
    {
      *v7 = *(v7 - 1);
      --v7;
      --v8;
    }
    while ( v8 );
    result = this[1];
    *(_DWORD *)(result + 4 * a2) = a3;
  }
  return result;
}

void __thiscall sub_4099D0(_DWORD *this, unsigned int a2, unsigned int a3)
{
  unsigned int v3;
  unsigned int v4;
  unsigned int v5;
  int v6;
  int *v7;
  _DWORD *v8;
  unsigned int v9;
  int v10;
  v3 = this[2];
  if ( a2 < v3 )
  {
    v4 = a3;
    if ( a2 + a3 > v3 )
      v4 = v3 - a2;
    if ( v4 )
    {
      v5 = v4 + a2;
      if ( v4 + a2 < v3 )
      {
        v6 = this[1];
        v7 = (int *)(v6 + 4 * v5);
        v8 = (_DWORD *)(v6 + 4 * a2);
        v9 = v3 - v5;
        do
        {
          v10 = *v7++;
          *v8++ = v10;
          --v9;
        }
        while ( v9 );
      }
      sub_409870(this, v3 - v4, 0);
    }
  }
}

void __thiscall sub_409A30(int *this)
{
  if ( this[1] )
    eslHeapFree(0, this[1]);
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
}

char *sub_409B10()
{
  return aEmcfile;
}

BOOL __stdcall sub_409B20(_BYTE *a1)
{
  return !sub_405520(a1, aEmcfile) || sub_40E580(a1);
}

int __thiscall sub_409B60(void *this, _BYTE *a2)
{
  if ( sub_405520(a2, aEmcfile) )
    return sub_40E5C0(this, a2);
  else
    return (int)this;
}

int __thiscall sub_409B90(int this)
{
  sub_40E6F0((char *)this);
  *(_DWORD *)this = &off_4236E0;
  *(_DWORD *)(this + 32) = 0;
  *(_DWORD *)(this + 36) = 0;
  return this;
}

int __thiscall sub_409C00(_DWORD *this, _DWORD *a2, int a3)
{
  int v4;
  unsigned char *v6;
  int *v7;
  int v8;
  unsigned char *v9;
  unsigned char *v10;
  int v11;
  unsigned char *v12;
  int v13;
  int *v14;
  _DWORD *v15;
  int v16;
  sub_409D30(this);
  this[8] = a2;
  v4 = a2[7];
  this[7] = v4;
  if ( (v4 & 1) != 0 && a3 )
  {
    if ( (unsigned int)(((int (__thiscall *)(_DWORD *, int, int))(unsigned long)(*(unsigned int *)(*a2 + 24))))(a2, a3, 64) >= 0x40 )
    {
      v6 = sub_418140(32);
      v7 = (int *)this[8];
      this[9] = v6;
      *(_DWORD *)v6 = 0;
      v8 = *v7;
      *((_DWORD *)v6 + 1) = 1;
      v9 = v6;
      *((_DWORD *)v6 + 2) = (((int (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(v8 + 36))))(v7);
      *((_DWORD *)v9 + 4) = 0;
      *((_DWORD *)v9 + 5) = 0;
      *((_DWORD *)v9 + 6) = 0;
      *((_DWORD *)v9 + 7) = 0;
      return 0;
    }
    else
    {
      nullsub_1(&unk_427F34);
      return 1;
    }
  }
  else
  {
    LOBYTE(v4) = v4 & 0xFE;
    this[7] = v4;
    if ( (unsigned int)(((int (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*a2 + 20))))(a2, this + 10, 64) >= 0x40 )
    {
      if ( !this[13] && this[10] == dword_427DFC && this[11] == dword_427E00 )
      {
        v10 = sub_418140(32);
        v11 = this[8];
        *(_DWORD *)v10 = 0;
        this[9] = v10;
        *((_DWORD *)v10 + 1) = 0;
        v12 = v10;
        v13 = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v11 + 36))))(v11);
        v14 = (int *)this[8];
        v15 = (_DWORD *)this[9];
        *((_DWORD *)v12 + 2) = v13;
        *((_DWORD *)v12 + 4) = 0;
        v16 = *v14;
        *((_DWORD *)v12 + 5) = 0;
        v15[6] = (((int (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(v16 + 28))))(v14) - v15[2];
        v15[7] = 0;
        return 0;
      }
      else
      {
        nullsub_1(&unk_427F8C);
        return 1;
      }
    }
    else
    {
      nullsub_1(&unk_427F60);
      return 1;
    }
  }
}

void __thiscall sub_409D30(_DWORD *this)
{
  int v2;
  if ( this[8] )
  {
    if ( !this[9] )
      goto LABEL_7;
    while ( !(((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 48))))(this) && this[9] )
      ;
  }
  if ( this[9] )
  {
    do
    {
      v2 = *(_DWORD *)this[9];
      sub_418160(this[9]);
      this[9] = v2;
    }
    while ( v2 );
  }
LABEL_7:
  this[8] = 0;
}

_DWORD *__thiscall sub_409D80(_DWORD *this)
{
  unsigned char *v2;
  _DWORD *v3;
  int v4;
  int *v5;
  int v6;
  int v7;
  int v8;
  const void *v9;
  _DWORD *v10;
  _DWORD *v11;
  unsigned char *v12;
  int v13;
  int v14;
  _DWORD *v15;
  int v16;
  unsigned char *v17;
  int v18;
  v2 = sub_4089E0(104);
  if ( v2 )
    v3 = (_DWORD *)sub_409B90((int)v2);
  else
    v3 = 0;
  v4 = this[8];
  v3[7] = this[7];
  v5 = (int *)(((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v4 + 16))))(v4);
  v6 = this[8];
  v7 = *v5;
  v3[8] = v5;
  v8 = (((int (__thiscall *)(int, _DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)v6 + 36))))(v6, 0);
  (((void (__thiscall *)(_DWORD, int))(unsigned long)(*(unsigned int *)(v7 + 32))))(v3[8], v8);
  v9 = this + 10;
  v10 = (_DWORD *)this[9];
  memcpy(v3 + 10, v9, 0x40u);
  v3[9] = 0;
  if ( v10 )
  {
    v11 = v10;
    v12 = sub_418140(32);
    v13 = v10[1];
    v14 = v10[2];
    v15 = v12;
    v3[9] = v12;
    *((_DWORD *)v12 + 1) = v13;
    *((_DWORD *)v12 + 2) = v14;
    *((_DWORD *)v12 + 4) = v10[4];
    *((_DWORD *)v12 + 5) = v10[5];
    v16 = v10[7];
    v15[6] = v10[6];
    for ( v15[7] = v16; *v11; *((_DWORD *)v17 + 7) = v11[7] )
    {
      v17 = sub_418140(32);
      v11 = (_DWORD *)*v11;
      *v15 = v17;
      v15 = v17;
      v18 = v11[2];
      *((_DWORD *)v17 + 1) = v11[1];
      *((_DWORD *)v17 + 2) = v18;
      *((_DWORD *)v17 + 4) = v11[4];
      *((_DWORD *)v17 + 5) = v11[5];
      *((_DWORD *)v17 + 6) = v11[6];
    }
    *v15 = 0;
  }
  return v3;
}

int __cdecl sub_409EB0(_DWORD *a1, int a2, char *a3)
{
  int v3;
  char *v4;
  int v5;
  int i;
  int result;
  char v8;
  char *v9;
  unsigned int v10;
  v3 = dword_427E00;
  v4 = a3;
  *a1 = dword_427DFC;
  a1[1] = v3;
  a1[2] = a2;
  a1[3] = 0;
  if ( !a3 )
  {
    v5 = 0;
    for ( i = 33555456; i != -1; i = dword_423694[v5++] )
    {
      if ( i == a2 )
        break;
    }
    v4 = off_4236CC[v5];
  }
  for ( result = 0; result < 41; ++result )
  {
    v8 = v4[result];
    if ( !v8 )
      break;
    *((_BYTE *)a1 + result + 16) = v8;
  }
  if ( result < 48 )
  {
    v9 = (char *)a1 + result + 16;
    v10 = 48 - result;
    result = 0;
    memset(v9, 0, v10);
  }
  return result;
}

int __thiscall sub_409F80(_DWORD *this, int *a2)
{
  int v3;
  int v4;
  unsigned char *v6;
  int v7;
  unsigned char *v8;
  int v9;
  unsigned char *v10;
  int v11;
  int v12;
  int v13;
  int v14;
  _DWORD v15_obj[4];
  if ( (this[7] & 1) != 0 )
  {
    v15_obj[2] = 0;
    v15_obj[3] = 0;
    v3 = a2[1];
    v15_obj[0] = *a2;
    v4 = this[8];
    v15_obj[1] = v3;
    if ( (unsigned int)(((int (__thiscall *)(int, int *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v4 + 24))))(v4, v15_obj, 16) >= 0x10 )
    {
      v6 = sub_418140(32);
      v7 = this[8];
      v8 = v6;
      *(_DWORD *)v6 = this[9];
      *((_DWORD *)v6 + 1) = 1;
      *((_DWORD *)v6 + 2) = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v7 + 36))))(v7);
      v9 = v15_obj[0];
      this[9] = v8;
      *((_DWORD *)v8 + 4) = v9;
      *((_DWORD *)v8 + 5) = v15_obj[1];
      *((_DWORD *)v8 + 6) = v15_obj[2];
      *((_DWORD *)v8 + 7) = v15_obj[3];
      return 0;
    }
    else
    {
      return 1;
    }
  }
  else
  {
    if ( (unsigned int)(((int (__thiscall *)(_DWORD *, int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v15_obj, 16) >= 0x10 )
    {
      while ( (v15_obj[3] & v15_obj[2]) == -1 || !v15_obj[3] )
      {
        if ( !a2 || *a2 == v15_obj[0] && a2[1] == v15_obj[1] )
        {
          v10 = sub_418140(32);
          *(_DWORD *)v10 = this[9];
          v11 = this[8];
          *((_DWORD *)v10 + 1) = 0;
          *((_DWORD *)v10 + 2) = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v11 + 36))))(v11);
          v12 = v15_obj[0];
          this[9] = v10;
          *((_DWORD *)v10 + 4) = v12;
          *((_DWORD *)v10 + 5) = v15_obj[1];
          *((_DWORD *)v10 + 6) = v15_obj[2];
          *((_DWORD *)v10 + 7) = v15_obj[3];
          if ( (v15_obj[3] & v15_obj[2]) == -1 )
          {
            v13 = (((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)this[8] + 28))))(this[8]);
            v14 = *((_DWORD *)v10 + 2);
            *((_DWORD *)v10 + 7) = 0;
            *((_DWORD *)v10 + 6) = v13 - v14;
          }
          return 0;
        }
        (((void (__thiscall *)(_DWORD, int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)this[8] + 32))))(this[8], v15_obj[2], 1);
        if ( (unsigned int)(((int (__thiscall *)(_DWORD *, int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v15_obj, 16) < 0x10 )
          return 1;
      }
    }
    return 1;
  }
}

int __cdecl sub_40A110(_DWORD *a1, int a2)
{
  int v3;
  int v4;
  _DWORD *v5;
  int v6;
  int v7;
  _DWORD *v9;
  int v10;
  v3 = a1[9];
  if ( v3 )
  {
    v10 = a2;
    if ( *(_DWORD *)(v3 + 4) )
    {
      v4 = (((int (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 36))))(a1, a2);
      v5 = (_DWORD *)a1[9];
      if ( (es_uint64)(unsigned int)v4 > *((_QWORD *)v5 + 3) )
      {
        v5[6] = v4;
        v5[7] = 0;
      }
      v10 = 0;
      (((void (__thiscall *)(_DWORD, int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a1[8] + 32))))(a1[8], v5[2] - 16, 0);
      (((void (__thiscall *)(_DWORD, int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a1[8] + 24))))(a1[8], a1[9] + 16, 16);
    }
    v6 = *a1;
    v7 = (((int (__thiscall *)(_DWORD *, _DWORD, int))(unsigned long)(*(unsigned int *)(*a1 + 28))))(a1, 0, v10);
    (((void (__thiscall *)(_DWORD *, int, int))(unsigned long)(*(unsigned int *)(v6 + 32))))(a1, v7, 0);
    v9 = (_DWORD *)a1[9];
    a1[9] = *v9;
    sub_418160((int)v9);
  }
  return 0;
}

int __thiscall sub_40A190(int this, int a2, int a3)
{
  int v4;
  int v5;
  int v6;
  int v7;
  v4 = *(_DWORD *)(this + 36);
  v5 = (((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 36))))(*(_DWORD *)(this + 32));
  v6 = a3;
  v7 = v5 - *(_DWORD *)(v4 + 8);
  if ( (es_uint64)(unsigned int)(v7 + a3) > *(_QWORD *)(v4 + 24) )
    v6 = *(_DWORD *)(v4 + 24) - v7;
  if ( v6 < 0 )
    v6 = 0;
  return (((int (__thiscall *)(_DWORD, int, int))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 20))))(*(_DWORD *)(this + 32), a2, v6);
}

int __thiscall sub_40A1E0(int this, int a2, int a3)
{
  int v4;
  int v5;
  int v6;
  int v7;
  if ( (*(_BYTE *)(this + 28) & 1) != 0 )
  {
    v6 = a3;
  }
  else
  {
    v4 = *(_DWORD *)(this + 36);
    v5 = (((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 36))))(*(_DWORD *)(this + 32));
    v6 = a3;
    v7 = v5 - *(_DWORD *)(v4 + 8);
    if ( (es_uint64)(unsigned int)(v7 + a3) > *(_QWORD *)(v4 + 24) )
      v6 = *(_DWORD *)(v4 + 24) - v7;
  }
  if ( v6 < 0 )
    v6 = 0;
  return (((int (__thiscall *)(_DWORD, int, int))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 24))))(*(_DWORD *)(this + 32), a2, v6);
}

int __thiscall sub_40A240(_DWORD *this)
{
  return *(_DWORD *)(this[9] + 24);
}

int __thiscall sub_40A250(int this, unsigned int a2, int a3)
{
  _DWORD *v4;
  int v5;
  unsigned int v6;
  int v7;
  v4 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this + 36)));
  v5 = (((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 36))))(*(_DWORD *)(this + 32)) - v4[2];
  if ( v4[1] && (es_uint64)(unsigned int)v5 > *((_QWORD *)v4 + 3) )
  {
    v4[6] = v5;
    v4[7] = 0;
  }
  v6 = a2;
  if ( a3 != 1 )
  {
    if ( a3 != 2 )
      goto LABEL_8;
    v5 = v4[6];
  }
  v6 = v5 + a2;
LABEL_8:
  v7 = v4[7];
  if ( v4[1] )
  {
    if ( !v7 && v6 > v4[6] )
      *((_QWORD *)v4 + 3) = (int)v6;
  }
  else if ( !v7 && v6 > v4[6] )
  {
    v6 = v4[6];
  }
  return (((int (__thiscall *)(_DWORD, unsigned int, _DWORD))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 32))))(
           *(_DWORD *)(this + 32),
           v6 + v4[2],
           0)
       - *(_DWORD *)(*(_DWORD *)(this + 36) + 8);
}

int __thiscall sub_40A2F0(int this)
{
  return (((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 36))))(*(_DWORD *)(this + 32))
       - *(_DWORD *)(*(_DWORD *)(this + 36) + 8);
}

int __thiscall sub_40A310(int this)
{
  _DWORD *v2;
  int v3;
  int v4;
  v2 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this + 36)));
  v3 = (((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 36))))(*(_DWORD *)(this + 32));
  v4 = *(_DWORD *)(this + 32);
  v2[6] = v3 - v2[2];
  v2[7] = 0;
  return (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v4 + 40))))(v4);
}

_DWORD *__thiscall sub_40A340(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_4232E8;
  this[5] = 0;
  this[6] = 0;
  this[7] = 0;
  this[4] = &off_4232E8;
  return result;
}

void __thiscall sub_40A370(_DWORD *this)
{
  int v2;
  int v3;
  v2 = this[5];
  this[4] = &off_423300;
  if ( v2 )
  {
    eslHeapFree(0, v2);
    this[5] = 0;
  }
  this[4] = &off_4231FC;
  v3 = this[1];
  *this = &off_423300;
  if ( v3 )
  {
    eslHeapFree(0, v3);
    this[1] = 0;
  }
  *this = &off_4231FC;
}

void __thiscall sub_40A490(int *this, _WORD *a2)
{
  int *v2;
  _WORD *v3;
  unsigned char *v4;
  _DWORD *v5;
  int v6;
  unsigned char *v7;
  int *v8;
  unsigned short v9;
  int i;
  unsigned short v11;
  _WORD *v12;
  int j;
  int v14;
  unsigned int v15;
  unsigned int v16;
  int v17;
  short v18;
  short v19;
  int v20;
  int v21;
  _WORD *v22;
  int v23;
  unsigned int v24;
  _DWORD *v25;
  unsigned int v26;
  unsigned int v27;
  unsigned int v28;
  short v29;
  int v30;
  int v31;
  esl_bool v32;
  int v33;
  int v34;
  _DWORD v36_obj[4];
  _DWORD v40_obj[4];
  int v43;
  int *v44;
  v2 = this;
  sub_40AB70(this);
  v3 = a2;
  if ( a2 )
  {
    if ( *a2 == 35 )
    {
      if ( *a2 )
      {
        do
        {
          v7 = sub_418140(32);
          if ( v7 )
          {
            v8 = sub_40A340(v7);
            v44 = v8;
          }
          else
          {
            v44 = 0;
            v8 = 0;
          }
          v9 = v3[1];
          for ( i = 1; v9; v9 = v3[++i] )
          {
            if ( v9 > 0x20u )
              break;
          }
          v11 = v3[i];
          v12 = &v3[i];
          for ( j = i; v11; v11 = v3[++i] )
          {
            if ( v11 <= 0x20u )
              break;
          }
          sub_40DF80(v36_obj, v12, i - j);
          v36_obj[0] = &off_4232E8;
          v43 = 0;
          if ( v8 != (int *)v36_obj )
          {
            v14 = *v8;
            v33 = v36_obj[3];
            v8[2] = v36_obj[2];
            (((void (__thiscall *)(int *, int))(unsigned long)(*(unsigned int *)(v14 + 16))))(v8, v33);
            v15 = v8[2];
            v16 = 0;
            if ( v15 )
            {
              v17 = v8[1];
              do
              {
                ++v16;
                *(_WORD *)(v17 + 2 * v16 - 2) = *(_WORD *)(v36_obj[1] + 2 * v16 - 2);
              }
              while ( v16 < v15 );
              v2 = this;
            }
            *(_WORD *)(v8[1] + 2 * v16) = 0;
          }
          v43 = -1;
          v36_obj[0] = &off_423300;
          if ( v36_obj[1] )
          {
            eslHeapFree(0, v36_obj[1]);
            v36_obj[1] = 0;
          }
          v18 = v3[i];
          v36_obj[0] = (int (__stdcall **)(char))&off_4231FC;
          if ( v18 )
          {
            while ( 1 )
            {
              ++i;
              if ( v18 == 13 && v3[i] == 10 )
                break;
              v18 = v3[i];
              if ( !v18 )
                goto LABEL_31;
            }
            ++i;
          }
LABEL_31:
          v19 = v3[i];
          for ( v3 += i; v19; v40_obj[0] = (int (__stdcall **)(char))&off_4231FC )
          {
            v20 = 0;
            if ( v19 == 35 )
            {
              if ( v3[1] != 35 )
                break;
              v20 = 1;
            }
            v21 = v20;
            v22 = &v3[v20];
            v34 = v20;
            if ( *v22 )
            {
              while ( 1 )
              {
                ++v21;
                if ( *v22 == 13 && v3[v21] == 10 )
                  break;
                v22 = &v3[v21];
                if ( !*v22 )
                  goto LABEL_41;
              }
              ++v21;
LABEL_41:
              v34 = v21;
            }
            sub_40DF80(v40_obj, &v3[v20], v21 - v20);
            v40_obj[0] = &off_4232E8;
            v23 = v8[6];
            v24 = v8[7];
            v25 = v8 + 4;
            v26 = v40_obj[2] + v23;
            v43 = 1;
            if ( v26 >= v24 )
              (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*v25 + 16))))(v25, (v26 >> 1) + v26 + 1);
            v27 = 0;
            if ( v40_obj[2] )
            {
              do
              {
                v28 = v27 + v25[2];
                v29 = *(_WORD *)(v40_obj[1] + 2 * v27++);
                *(_WORD *)(v25[1] + 2 * v28) = v29;
              }
              while ( v27 < v40_obj[2] );
              v21 = v34;
            }
            v30 = v25[1];
            v25[2] = v26;
            v43 = -1;
            *(_WORD *)(v30 + 2 * v26) = 0;
            v40_obj[0] = &off_423300;
            if ( v40_obj[1] )
            {
              eslHeapFree(0, v40_obj[1]);
              v40_obj[1] = 0;
            }
            v19 = v3[v21];
            v8 = v44;
            v3 += v21;
            v2 = this;
          }
          sub_4063E0(v8 + 4);
          v31 = v2[2];
          sub_409870(v2, v31 + 1, 0);
          v32 = *v3 == 0;
          *(_DWORD *)(v2[1] + 4 * v31) = v8;
        }
        while ( !v32 );
      }
    }
    else
    {
      v4 = sub_418140(32);
      if ( v4 )
        v5 = sub_40A340(v4);
      else
        v5 = 0;
      sub_40E1C0(v5, aComment);
      sub_40E1C0(v5 + 4, a2);
      v6 = v2[2];
      sub_409870(v2, v6 + 1, 0);
      *(_DWORD *)(v2[1] + 4 * v6) = v5;
    }
  }
}

_WORD *__thiscall sub_40A7A0(_DWORD *this, _DWORD *a2)
{
  _DWORD *v3;
  _WORD *result;
  int v5;
  unsigned int v6;
  _DWORD *v7;
  unsigned int v8;
  unsigned int v9;
  unsigned int i;
  unsigned int v11;
  short v12;
  int v13;
  unsigned int j;
  int v15;
  unsigned int v16;
  short *v17;
  char v18;
  unsigned int v19;
  short *v20;
  short *v21;
  int k;
  unsigned int v23;
  _DWORD *v24;
  int v25;
  unsigned int v26;
  unsigned int v27;
  int v28;
  signed int v29;
  _DWORD *v30;
  _DWORD *v31;
  _DWORD *v32;
  int v33;
  esl_bool v34;
  _DWORD *v35;
  _DWORD v37[4];
  _DWORD v38[4];
  _DWORD v39[4];
  int v40;
  unsigned int v41;
  v3 = this;
  if ( a2[3] <= 1u )
    (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, 2);
  result = (_WORD *)a2[1];
  a2[2] = 1;
  v41 = 0;
  *result = -257;
  result[1] = 0;
  if ( v3[2] )
  {
    while ( 1 )
    {
      v5 = sub_403540(v3, v41);
      v6 = a2[3];
      v7 = (_DWORD *)v5;
      v8 = a2[2] + 1;
      v35 = v7;
      a2[2] = v8;
      if ( v8 >= v6 )
        (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, (v8 >> 1) + v8 + 1);
      *(_WORD *)(a2[1] + 2 * a2[2] - 2) = 35;
      *(_WORD *)(a2[1] + 2 * a2[2]) = 0;
      v9 = v7[2] + a2[2];
      if ( v9 >= a2[3] )
        (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, (v9 >> 1) + v9 + 1);
      for ( i = 0; i < v7[2]; *(_WORD *)(a2[1] + 2 * v11) = v12 )
      {
        v11 = i + a2[2];
        v12 = *(_WORD *)(v7[1] + 2 * i++);
      }
      v13 = a2[1];
      a2[2] = v9;
      *(_WORD *)(v13 + 2 * v9) = 0;
      for ( j = 0; word_42803C[j]; ++j )
        ;
      v15 = a2[2];
      v16 = a2[3];
      a2[2] = v15 + j;
      if ( v15 + j >= v16 )
        (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, ((v15 + j) >> 1) + v15 + j + 1);
      if ( (int)j > 0 )
      {
        v17 = (short *)(a2[1] + 2 * v15);
        v18 = j & 1;
        v19 = j >> 1;
        memcpy(v17, word_42803C, 4 * (j >> 1));
        v21 = &word_42803C[2 * (j >> 1)];
        v20 = &v17[2 * v19];
        for ( k = v18; k; --k )
          *v20++ = *v21++;
      }
      v23 = 0;
      *(_WORD *)(a2[1] + 2 * a2[2]) = 0;
      if ( (int)v7[6] > 0 )
      {
        v24 = v7 + 4;
        do
        {
          v25 = v24[1];
          if ( v25 && v23 < v24[2] && *(_WORD *)(v25 + 2 * v23) == 35 )
          {
            v26 = a2[3];
            v27 = a2[2] + 1;
            a2[2] = v27;
            if ( v27 >= v26 )
              (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, (v27 >> 1) + v27 + 1);
            *(_WORD *)(a2[1] + 2 * a2[2] - 2) = 35;
            *(_WORD *)(a2[1] + 2 * a2[2]) = 0;
          }
          v28 = sub_406300(v24, (short *)asc_428044, v23);
          if ( v28 < 0 )
            break;
          v29 = v28 + 2;
          v30 = sub_40E010(v24, v37, v23, v28 + 2 - v23);
          v40 = 0;
          sub_40E230(a2, (int)v30);
          v40 = -1;
          sub_407E60(v37);
          v23 = v29;
        }
        while ( v29 < v35[6] );
        v7 = v35;
      }
      v31 = sub_40E010(v7 + 4, v38, v23, -1);
      v40 = 1;
      sub_40E230(a2, (int)v31);
      v40 = -1;
      sub_407E60(v38);
      v32 = sub_40E0E0(a2, v39, 2);
      v40 = 2;
      v33 = sub_40E4F0(v32, asc_42804C);
      v40 = -1;
      v34 = v33 != 0;
      sub_407E60(v39);
      if ( v34 )
        sub_40E2A0(a2, asc_428054);
      result = (_WORD *)(v41 + 1);
      v41 = (unsigned int)result;
      if ( (unsigned int)result >= this[2] )
        break;
      v3 = this;
    }
  }
  return result;
}

void __thiscall sub_40AB70(int *this)
{
  unsigned int i;
  int v3;
  int v4;
  for ( i = 0; i < this[2]; ++i )
  {
    v3 = this[1];
    v4 = *(_DWORD *)(v3 + 4 * i);
    if ( v4 )
    {
      sub_40A370(((_DWORD *)(unsigned long)(*(unsigned int *)(v3 + 4 * i))));
      sub_418160(v4);
    }
  }
  sub_409A30(this);
}

int __thiscall sub_40ABB0(_DWORD *this, unsigned short *a2)
{
  unsigned int v3;
  unsigned int v4;
  unsigned short *v5;
  int v6;
  unsigned int v7;
  int v8;
  int v9;
  unsigned int v10;
  int v11;
  int v13;
  unsigned int v14;
  _DWORD *v15;
  v3 = 0;
  v4 = this[2];
  v15 = this;
  v13 = 0;
  v14 = v4;
  if ( v4 )
  {
    v5 = a2;
    while ( 1 )
    {
      if ( v3 >= v4 )
        v6 = 0;
      else
        v6 = *(_DWORD *)(this[1] + 4 * v3);
      v7 = *(_DWORD *)(v6 + 8);
      if ( v7 )
      {
        if ( !v5 )
        {
          v9 = *((unsigned short *)(unsigned long)(*(unsigned int *)(v6 + 4)));
          goto LABEL_18;
        }
        v10 = 0;
        v11 = *(_DWORD *)(v6 + 4) - (_DWORD)v5;
        do
        {
          v9 = *(unsigned short *)((char *)v5 + v11) - *v5;
          if ( v9 )
          {
            v5 = a2;
            v3 = v13;
            v4 = v14;
            goto LABEL_18;
          }
          ++v10;
          ++v5;
        }
        while ( v10 < v7 );
        v5 = a2;
        v3 = v13;
        v4 = v14;
        v8 = a2[v10];
      }
      else
      {
        if ( !v5 )
          return *(_DWORD *)(v6 + 20);
        v8 = *v5;
      }
      v9 = -v8;
LABEL_18:
      if ( !v9 )
        return *(_DWORD *)(v6 + 20);
      v13 = ++v3;
      if ( v3 >= v4 )
        return 0;
      this = v15;
    }
  }
  return 0;
}

int __thiscall sub_40AC80(_DWORD *this, int a2)
{
  return sub_40ABB0(this, off_427EEC[a2]);
}

int __thiscall sub_40ACA0(_DWORD *this)
{
  _WORD *v1;
  int v2;
  _DWORD v4[13];
  int v5;
  v1 = (_WORD *)sub_40AC80(this, 5);
  if ( !v1 )
    return 0;
  sub_406780(v4, v1);
  v5 = 0;
  v2 = sub_407620(v4, 0);
  v5 = -1;
  sub_4068D0(v4);
  return v2;
}

int __thiscall sub_40AD20(_DWORD *this, int *a2, int *a3, int *a4)
{
  _WORD *v4;
  int v5;
  int v6;
  int v7;
  _DWORD v9[13];
  int v10;
  *a2 = 0;
  *a3 = 0;
  *a4 = 0;
  v4 = (_WORD *)sub_40AC80(this, 6);
  if ( !v4 )
    return 1;
  sub_406780(v9, v4);
  v10 = 0;
  v5 = sub_4070D0(v9);
  if ( v5 < 0
    || (*a2 = sub_407620(v9, v5), sub_407630(v9, (short *)asc_42805C) != 47)
    || (v6 = sub_4070D0(v9), v6 < 0)
    || (*a3 = sub_407620(v9, v6), sub_407630(v9, (short *)asc_428060) != 47)
    || (v7 = sub_4070D0(v9), v7 < 0) )
  {
    v10 = -1;
    sub_4068D0(v9);
    return 1;
  }
  *a4 = sub_407620(v9, v7);
  v10 = -1;
  sub_4068D0(v9);
  return 0;
}

int __thiscall sub_40AE40(_DWORD *this)
{
  _WORD *v1;
  int v2;
  _DWORD v4[13];
  int v5;
  v1 = (_WORD *)sub_40AC80(this, 8);
  if ( !v1 )
    return 0;
  sub_406780(v4, v1);
  v5 = 0;
  v2 = sub_407620(v4, 0);
  v5 = -1;
  sub_4068D0(v4);
  return v2;
}

int *__thiscall sub_40AEC0(_DWORD *this, int *a2)
{
  int v2;
  _WORD *v3;
  int *result;
  int v5;
  int v6;
  int v7;
  _DWORD v8[13];
  int v9;
  v2 = 0;
  v3 = (_WORD *)sub_40AC80(this, 9);
  if ( v3 )
  {
    sub_406780(v8, v3);
    v9 = 0;
    v5 = sub_4070D0(v8);
    if ( v5 >= 0
      && (v2 = sub_407620(v8, v5), sub_407630(v8, (short *)asc_428064) == 44)
      && (v6 = sub_4070D0(v8), v6 >= 0) )
    {
      v7 = sub_407620(v8, v6);
      v9 = -1;
      *a2 = v2;
      a2[1] = v7;
      sub_4068D0(v8);
      return a2;
    }
    else
    {
      v9 = -1;
      *a2 = v2;
      a2[1] = 0;
      sub_4068D0(v8);
      return a2;
    }
  }
  else
  {
    result = a2;
    *a2 = 0;
    a2[1] = 0;
  }
  return result;
}

char *sub_40AFC0()
{
  return aErifile;
}

BOOL __stdcall sub_40AFD0(_BYTE *a1)
{
  return !sub_405520(a1, aErifile) || sub_409B20(a1);
}

int __thiscall sub_40B010(void *this, _BYTE *a2)
{
  if ( sub_405520(a2, aErifile) )
    return sub_409B60(this, a2);
  else
    return (int)this;
}

void __cdecl sub_40B0A0(void *this)
{
  int v2;
  int v3;
  int v4;
  v2 = *((_DWORD *)this + 341);
  *(_DWORD *)this = &off_423724;
  if ( v2 )
    eslHeapFree(0, v2);
  v3 = *((_DWORD *)this + 337);
  *((_DWORD *)this + 336) = &off_423300;
  if ( v3 )
  {
    eslHeapFree(0, v3);
    *((_DWORD *)this + 337) = 0;
  }
  *((_DWORD *)this + 336) = &off_4231FC;
  v4 = *((_DWORD *)this + 333);
  *((_DWORD *)this + 332) = &off_423300;
  if ( v4 )
  {
    eslHeapFree(0, v4);
    *((_DWORD *)this + 333) = 0;
  }
  *((_DWORD *)this + 332) = &off_4231FC;
  sub_40B9B0(this);
}

void *__thiscall sub_40B130(int *this, _DWORD *a2, int a3)
{
  int v4;
  void *result;
  int v6;
  esl_bool v7;
  int v8;
  int v9;
  int v10;
  int v11;
  int v12;
  int v13;
  unsigned int v14;
  int v15;
  unsigned char *v16;
  int v17;
  int v18;
  int v19;
  int v20;
  int v21;
  int v22;
  _WORD *v23;
  _DWORD *v24;
  int v25;
  unsigned int v26;
  unsigned int v27;
  char *v28;
  char *v29;
  _WORD *v30;
  int i;
  int *v32;
  int v33;
  int v34;
  int v35;
  int v36[4];
  int v37;
  v4 = this[341];
  this[26] = 0;
  this[340] = 0;
  if ( v4 )
  {
    eslHeapFree(0, v4);
    this[341] = 0;
  }
  result = (void *)sub_409C00(this, a2, 0);
  if ( result )
    return result;
  v6 = a3;
  if ( !a3 )
    return 0;
  result = (void *)(((int (__thiscall *)(int *, char *))(unsigned long)(*(unsigned int *)(*this + 44))))(this, aHeader);
  if ( result )
    return result;
  result = (void *)(((int (__thiscall *)(int *, char *))(unsigned long)(*(unsigned int *)(*this + 44))))(this, aFilehdr);
  if ( result )
    return result;
  if ( (unsigned int)(((int (__thiscall *)(int *, int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, this + 27, 20) < 0x14 )
    return &unk_428080;
  (((void (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*this + 48))))(this);
  v7 = (unsigned int)this[27] <= 0x20100;
  this[26] |= 1u;
  if ( !v7 )
    return &unk_4280AC;
  if ( (((int (__thiscall *)(int *, _DWORD))(unsigned long)(*(unsigned int *)(*this + 44))))(this, 0) )
    goto LABEL_62;
  do
  {
    v8 = this[9];
    v9 = *(_DWORD *)(v8 + 16);
    v10 = *(_DWORD *)(v8 + 20);
    if ( v9 == dword_4280D0 && v10 == dword_4280D4 )
    {
      if ( (((int (__thiscall *)(int *, int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, this + 32, 68) == 68 )
      {
        v11 = this[26];
        LOBYTE(v11) = v11 | 2;
        this[26] = v11;
      }
    }
    else if ( v9 == dword_4280DC && v10 == dword_4280E0 )
    {
      if ( (((int (__thiscall *)(int *, int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, this + 49, 68) == 68 )
      {
        v12 = this[26];
        LOBYTE(v12) = v12 | 4;
        this[26] = v12;
      }
    }
    else if ( v9 == dword_4280E8 && v10 == dword_4280EC )
    {
      if ( (((int (__thiscall *)(int *, int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, this + 66, 40) == 40 )
      {
        v13 = this[26];
        LOBYTE(v13) = v13 | 8;
        this[26] = v13;
      }
    }
    else if ( v9 == dword_4280F4 && v10 == dword_4280F8 )
    {
      v14 = (unsigned int)(((int (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*this + 28))))(this) >> 3;
      this[340] = v14;
      v15 = 8 * v14;
      v16 = eslHeapAllocate(0, 8 * v14, 0);
      v17 = *this;
      this[341] = (int)v16;
      if ( (((int (__thiscall *)(int *, unsigned char *, int))(unsigned long)(*(unsigned int *)(v17 + 20))))(this, v16, v15) == v15 )
      {
        v18 = this[26];
        LOBYTE(v18) = v18 | 0x80;
        this[26] = v18;
      }
    }
    else
    {
      if ( v9 == dword_428100 && v10 == dword_428104 )
      {
        v20 = this[26];
        v19 = 0;
        LOBYTE(v20) = v20 | 0x10;
LABEL_34:
        this[26] = v20;
        v21 = (((int (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*this + 28))))(this);
        sub_407920(v36);
        v37 = 0;
        v22 = sub_407C60(v36, v21 + 2);
        (((void (__thiscall *)(int *, int, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v22, v21);
        if ( v21 >= 2 && *(_BYTE *)v22 == 0xFF && *(_BYTE *)(v22 + 1) == 0xFE )
        {
          v23 = (_WORD *)(v22 + 2);
          v23[(v21 - 2) / 2] = 0;
          if ( v19 )
          {
            v24 = this + 336;
            if ( v23 != (_WORD *)this[337] )
            {
              this[338] = 0;
              if ( v23 && *v23 )
              {
                v25 = 0;
                do
                  ++v25;
                while ( v23[v25] );
LABEL_43:
                v24[2] = v25;
              }
LABEL_44:
              (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*v24 + 16))))(v24, (v24[2] >> 1) + v24[2] + 1);
              v26 = v24[2];
              v27 = 0;
              if ( v26 )
              {
                v28 = (char *)v24[1];
                memcpy(v28, v23, 4 * (v26 >> 1));
                v30 = &v23[2 * (v26 >> 1)];
                v29 = &v28[4 * (v26 >> 1)];
                for ( i = v26 & 1; i; --i )
                {
                  *(_WORD *)v29 = *v30++;
                  v29 += 2;
                }
                v27 = v26;
              }
              *(_WORD *)(v24[1] + 2 * v27) = 0;
            }
          }
          else
          {
            v24 = this + 332;
            if ( v23 != (_WORD *)this[333] )
            {
              this[334] = 0;
              if ( v23 && *v23 )
              {
                v25 = 0;
                do
                  ++v25;
                while ( v23[v25] );
                goto LABEL_43;
              }
              goto LABEL_44;
            }
          }
        }
        else
        {
          *(_BYTE *)(v22 + v21) = 0;
          v32 = this + 332;
          if ( v19 )
            v32 = this + 336;
          sub_405F80(v32, (char *)v22);
        }
        v37 = -1;
        sub_407A00(v36);
        goto LABEL_60;
      }
      if ( v9 == dword_42810C && v10 == dword_428110 )
      {
        v20 = this[26];
        v19 = 1;
        LOBYTE(v20) = v20 | 0x20;
        goto LABEL_34;
      }
    }
LABEL_60:
    (((void (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*this + 48))))(this);
  }
  while ( !(((int (__thiscall *)(int *, _DWORD))(unsigned long)(*(unsigned int *)(*this + 44))))(this, 0) );
  v6 = a3;
LABEL_62:
  (((void (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*this + 48))))(this);
  if ( (this[26] & 0xC) == 0 )
    return &unk_428118;
  if ( v6 == 1 )
    return 0;
  result = (void *)(((int (__thiscall *)(int *, char *))(unsigned long)(*(unsigned int *)(*this + 44))))(this, aStream);
  if ( !result )
  {
    if ( v6 == 2 )
      return 0;
    result = (void *)(((int (__thiscall *)(int *, _DWORD))(unsigned long)(*(unsigned int *)(*this + 44))))(this, 0);
    if ( !result )
    {
      while ( 1 )
      {
        v33 = this[9];
        v34 = *(_DWORD *)(v33 + 16);
        v35 = *(_DWORD *)(v33 + 20);
        if ( v34 == dword_42814C && v35 == dword_428150 )
          break;
        if ( v34 == dword_428158 && v35 == dword_42815C )
        {
          sub_422210((unsigned char *)this + 304, 0, 0x400u);
          (((void (__thiscall *)(int *, int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, this + 76, 1024);
          this[26] |= 0x40u;
        }
        (((void (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*this + 48))))(this);
        result = (void *)(((int (__thiscall *)(int *, _DWORD))(unsigned long)(*(unsigned int *)(*this + 44))))(this, 0);
        if ( result )
          return result;
      }
      return 0;
    }
  }
  return result;
}

_DWORD *__thiscall sub_40B5E0(_DWORD *this)
{
  _DWORD *result;
  result = this;
  *this = 0;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  this[4] = 0;
  this[5] = 0;
  *((_BYTE *)this + 24) = 0;
  *((_BYTE *)this + 25) = 0;
  *((_BYTE *)this + 26) = 0;
  *((_BYTE *)this + 27) = 0;
  *((_BYTE *)this + 28) = 0;
  *((_BYTE *)this + 29) = 0;
  *((_WORD *)this + 15) = 0;
  this[8] = 0;
  this[9] = 0;
  this[10] = 0;
  this[11] = 0;
  return result;
}

_DWORD *__thiscall sub_40B620(_DWORD *this, _DWORD *a2)
{
  int v3;
  int v4;
  int v5;
  int v6;
  int v7;
  int v8;
  unsigned int v9;
  int v10;
  const void *v11;
  int v12;
  unsigned char *v13;
  int v14;
  int v15;
  int v16;
  v3 = a2[1];
  v4 = a2[2];
  *this = *a2;
  v5 = a2[3];
  this[1] = v3;
  v6 = a2[4];
  this[3] = v5;
  v7 = a2[6];
  this[2] = v4;
  v8 = a2[5];
  this[6] = v7;
  v9 = a2[8];
  this[4] = v6;
  v10 = a2[7];
  this[5] = v8;
  this[7] = v10;
  this[8] = 0;
  this[9] = 0;
  this[10] = 0;
  this[11] = 0;
  if ( v9 )
  {
    v11 = (const void *)a2[9];
    if ( v11 )
      sub_40B6F0(this, v11, v9);
  }
  v12 = a2[10];
  if ( v12 )
  {
    if ( a2[11] )
    {
      this[10] = v12;
      v13 = eslHeapAllocate(0, v12, 0);
      v14 = this[10];
      v15 = 0;
      this[11] = v13;
      if ( v14 > 0 )
      {
        v16 = a2[11];
        do
        {
          v13[v15] = *(_BYTE *)(v16 + v15);
          ++v15;
        }
        while ( v15 < v14 );
      }
    }
  }
  return this;
}

void __thiscall sub_40B6C0(int *this)
{
  if ( this[9] )
    eslHeapFree(0, this[9]);
  if ( this[11] )
    eslHeapFree(0, this[11]);
}

unsigned char *__thiscall sub_40B6F0(_DWORD *this, const void *a2, unsigned int a3)
{
  unsigned char *result;
  unsigned char *v5;
  if ( this[9] )
    eslHeapFree(0, this[9]);
  this[8] = a3;
  result = eslHeapAllocate(0, a3, 0);
  this[9] = result;
  if ( a3 )
  {
    v5 = result;
    result = (unsigned char *)a3;
    memcpy(v5, a2, a3);
  }
  return result;
}

unsigned char *__thiscall sub_40B740(_DWORD *this, _BYTE *a2)
{
  int v3;
  unsigned char *result;
  unsigned char *v6;
  if ( this[11] )
    eslHeapFree(0, this[11]);
  v3 = 0;
  if ( *a2 )
  {
    while ( a2[++v3] )
      ;
  }
  this[10] = v3 + 1;
  result = eslHeapAllocate(0, v3 + 1, 0);
  this[11] = result;
  if ( v3 >= 0 )
  {
    v6 = result;
    result = (unsigned char *)(v3 + 1);
    memcpy(v6, a2, v3 + 1);
  }
  return result;
}

int __thiscall sub_40B7A0(_DWORD *this, int a2)
{
  int result;
  int v4;
  unsigned int v5;
  _DWORD *v6;
  _DWORD *v7;
  unsigned char *v8;
  int v9;
  int i;
  result = a2;
  v4 = *(_DWORD *)(a2 + 8);
  v5 = 0;
  for ( i = v4; (int)v5 < v4; ++v5 )
  {
    if ( v5 < *(_DWORD *)(result + 8) )
    {
      v6 = 0;
      v7 = ((_DWORD *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(result + 4) + 4 * v5)));
      if ( v7 )
      {
        v8 = sub_418140(48);
        if ( v8 )
          v6 = sub_40B620(v8, v7);
        v9 = this[2];
        sub_409870(this, v9 + 1, 0);
        result = a2;
        *(_DWORD *)(this[1] + 4 * v9) = v6;
        v4 = i;
      }
    }
  }
  return result;
}

int __thiscall sub_40B840(_DWORD *this, _BYTE *a2)
{
  int v3;
  int v4;
  v3 = 0;
  if ( !this[2] )
    return 0;
  while ( 1 )
  {
    v4 = *(_DWORD *)(this[1] + 4 * v3);
    if ( v4 )
    {
      if ( !sub_4055A0(((char *)(unsigned long)(*(unsigned int *)(v4 + 44))), a2) )
        break;
    }
    if ( (unsigned int)++v3 >= this[2] )
      return 0;
  }
  return v4;
}

int __thiscall sub_40B890(_DWORD *this, _BYTE *a2, int a3, int a4, _DWORD *a5)
{
  unsigned char *v6;
  _DWORD *v7;
  int v8;
  int v9;
  int result;
  v6 = sub_418140(48);
  if ( v6 )
    v7 = sub_40B5E0(v6);
  else
    v7 = 0;
  v7[2] = a3;
  v7[3] = a4;
  if ( a5 )
  {
    v8 = a5[1];
    v7[6] = *a5;
    v7[7] = v8;
  }
  sub_40B740(v7, a2);
  v9 = this[2];
  sub_409870(this, v9 + 1, 0);
  result = this[1];
  *(_DWORD *)(result + 4 * v9) = v7;
  return result;
}

char *sub_40B900()
{
  return aErisaarchive;
}

BOOL __stdcall sub_40B910(_BYTE *a1)
{
  return !sub_405520(a1, aErisaarchive) || sub_409B20(a1);
}

int __thiscall sub_40B950(void *this, _BYTE *a2)
{
  if ( sub_405520(a2, aErisaarchive) )
    return sub_409B60(this, a2);
  else
    return (int)this;
}

_DWORD *__thiscall sub_40B980(_DWORD *this)
{
  sub_409B90((int)this);
  *this = &off_423758;
  this[26] = 0;
  this[27] = 0;
  this[30] = 0;
  this[28] = 0;
  this[29] = 0;
  this[31] = 0;
  this[32] = 0;
  return this;
}

int __cdecl sub_40BA00(_DWORD *a1, int a2, int a3, int a4)
{
  int result;
  unsigned char *v6;
  unsigned char *v7;
  _DWORD v8[16];
  sub_40BB00(a1, a2, a1);
  if ( (*(_BYTE *)(a3 + 28) & 1) != 0 )
  {
    sub_409EB0(v8, 33555456, 0);
    result = sub_409C00(a1, (_DWORD *)a3, (int)v8);
    if ( result )
      return result;
    v6 = sub_4089E0(28);
    if ( v6 )
    {
      *((_DWORD *)v6 + 1) = 0;
      *((_DWORD *)v6 + 2) = 0;
      *((_DWORD *)v6 + 3) = 0;
      *((_DWORD *)v6 + 4) = 0;
      *((_DWORD *)v6 + 5) = 0;
      *((_DWORD *)v6 + 6) = 0;
      *(_DWORD *)v6 = &off_423244;
    }
    else
    {
      v6 = 0;
    }
    a1[26] = v6;
    *((_DWORD *)v6 + 6) = 1;
    sub_40B7A0(v6, a4);
    if ( sub_40C780(a1, a2, a1) )
      return 1;
  }
  else
  {
    result = sub_409C00(a1, (_DWORD *)a3, 0);
    if ( result )
      return result;
    v7 = sub_4089E0(28);
    if ( v7 )
    {
      *((_DWORD *)v7 + 1) = 0;
      *((_DWORD *)v7 + 2) = 0;
      *((_DWORD *)v7 + 3) = 0;
      *((_DWORD *)v7 + 4) = 0;
      *((_DWORD *)v7 + 5) = 0;
      *((_DWORD *)v7 + 6) = 0;
      *(_DWORD *)v7 = &off_423244;
    }
    else
    {
      v7 = 0;
    }
    a1[26] = v7;
    if ( sub_40C880(a1) )
      return 1;
  }
  return 0;
}

void __cdecl sub_40BB00(_DWORD *a1, int a2, _DWORD *a3)
{
  void (__thiscall ***v4)(_DWORD, int);
  int i;
  int v6;
  if ( a1[27] )
    sub_40C340(a1);
  v4 = (void (__thiscall ***)(_DWORD, int))a1[30];
  if ( v4 )
  {
    esl_vcall_dtor(v4, 1);
    a1[30] = 0;
  }
  for ( i = a1[26]; i; i = a1[26] )
  {
    if ( *(_DWORD *)(i + 24) )
    {
      (((void (__thiscall *)(_DWORD *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*a1 + 32))))(a1, 0, 0);
      if ( sub_40C780(a1, a2, a3) )
        break;
    }
    v6 = a1[26];
    a1[26] = *(_DWORD *)(v6 + 20);
    if ( v6 )
      esl_vcall_dtor(v6, 1);
    if ( !a1[26] )
      break;
    if ( (((int (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 48))))(a1, (int)a3) )
      break;
  }
  sub_409D30(a1);
}

int __thiscall sub_40BBA0(_DWORD *this, _DWORD *a2)
{
  int v2;
  v2 = this[26];
  if ( !v2 )
    return 1;
  sub_40B7A0(a2, v2);
  return 0;
}

int __thiscall sub_40BBC0(int *this, _BYTE *a2, int a3)
{
  unsigned char *v4;
  int v5;
  int v6;
  int v7;
  int v8;
  unsigned char *v9;
  v4 = 0;
  if ( this[27] )
    sub_40C340(this);
  v5 = sub_40B840((_DWORD *)this[26], a2);
  v6 = v5;
  if ( !v5 || (*(_BYTE *)(v5 + 8) & 0x10) == 0 )
    return 1;
  v7 = *this;
  if ( a3 )
  {
    *(_DWORD *)(v5 + 16) = (((int (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(v7 + 36))))(this);
    v8 = *this;
    *(_DWORD *)(v6 + 20) = 0;
    if ( (((int (__thiscall *)(int *, char *))(unsigned long)(*(unsigned int *)(v8 + 44))))(this, aFiledata) )
      return 1;
    v9 = sub_4089E0(28);
    if ( v9 )
    {
      *((_DWORD *)v9 + 1) = 0;
      *((_DWORD *)v9 + 2) = 0;
      *((_DWORD *)v9 + 3) = 0;
      *((_DWORD *)v9 + 4) = 0;
      *((_DWORD *)v9 + 5) = 0;
      *((_DWORD *)v9 + 6) = 0;
      *(_DWORD *)v9 = &off_423244;
      v4 = v9;
    }
    *((_DWORD *)v4 + 5) = this[26];
    *((_DWORD *)v4 + 6) = 1;
    sub_40B7A0(v4, a3);
    this[26] = (int)v4;
    if ( sub_40C780(this, v6, v4) )
      return 1;
  }
  else
  {
    (((void (__thiscall *)(int *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(v7 + 32))))(this, *(_DWORD *)(v5 + 16), 0);
    if ( (((int (__thiscall *)(int *, _DWORD))(unsigned long)(*(unsigned int *)(*this + 44))))(this, 0) || sub_40C880(this) )
      return 1;
  }
  return 0;
}

int __cdecl sub_40BC90(_DWORD *a1, int a2, _DWORD *a3)
{
  int v4;
  int v6;
  if ( a1[27] )
    sub_40C340(a1);
  v4 = a1[26];
  if ( !v4 )
    return 0;
  if ( *(_DWORD *)(v4 + 24) )
  {
    (((void (__thiscall *)(_DWORD *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*a1 + 32))))(a1, 0, 0);
    if ( sub_40C780(a1, a2, a3) )
      return 1;
  }
  v6 = a1[26];
  a1[26] = *(_DWORD *)(v6 + 20);
  if ( v6 )
    esl_vcall_dtor(v6, 1);
  return (((int (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 48))))(a1, (int)a3);
}

int __thiscall sub_40BCF0(int this, _BYTE *a2, unsigned char *a3, unsigned char *a4)
{
  unsigned char *v5;
  int v6;
  int *v7;
  int v8;
  int v9;
  int v10;
  unsigned char *v11;
  _DWORD *v12;
  int v13;
  int result;
  unsigned char *v15;
  _DWORD *v16;
  unsigned char *v17;
  _DWORD *v18;
  unsigned char *v19;
  _DWORD *v20;
  int v21;
  int v22;
  unsigned char *v23;
  _DWORD *v24;
  unsigned char *v25;
  int *v26;
  int v27;
  unsigned char *v28;
  int *v29;
  unsigned char *v30;
  _DWORD *v31;
  int v32;
  int v33;
  unsigned char *v34;
  unsigned int v35;
  unsigned int v36;
  unsigned int v37;
  unsigned int i;
  unsigned int v39;
  int v40;
  int v41;
  int v42;
  int v43;
  void (__thiscall ***v44)(_DWORD, int);
  unsigned char *v45;
  int v46;
  unsigned int v47;
  _DWORD v48_obj[1];
  int *v49;
  _DWORD v50[4];
  int v51;
  int *v52;
  v5 = 0;
  if ( *(_DWORD *)(this + 108) )
    sub_40C340((_DWORD *)this);
  v6 = sub_40B840(((_DWORD *)(unsigned long)(*(unsigned int *)(this + 104))), a2);
  v7 = (int *)v6;
  v49 = (int *)v6;
  if ( !v6 || (*(_BYTE *)(v6 + 8) & 0x10) != 0 )
    return 1;
  v8 = *(_DWORD *)this;
  if ( !*(_DWORD *)(*(_DWORD *)(this + 104) + 24) )
  {
    (((void (__thiscall *)(int, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(v8 + 32))))(this, *(_DWORD *)(v6 + 16), 0);
    if ( (((int (__thiscall *)(int, _DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)this + 44))))(this, 0) )
      return 1;
    v22 = v7[3];
    if ( v22 )
    {
      v52 = 0;
      v44 = 0;
      switch ( v22 )
      {
        case -2147483632:
          v23 = sub_4089E0(128);
          a3 = v23;
          v51 = 4;
          if ( v23 )
            v24 = sub_410740(v23, 0x10000);
          else
            v24 = 0;
          v43 = *(_DWORD *)(this + 32);
          v51 = -1;
          v44 = (void (__thiscall ***)(_DWORD, int))v24;
          sub_410890(v24, v43);
          sub_410F40((int)v24);
          break;
        case 1073741824:
          v25 = sub_4089E0(128);
          v51 = 5;
          if ( v25 )
            v26 = sub_410740(v25, 0x10000);
          else
            v26 = 0;
          v27 = *(_DWORD *)(this + 32);
          v51 = -1;
          v52 = v26;
          sub_410890(v26, v27);
          sub_411680(v26, a3);
          break;
        case -1073741808:
          v28 = sub_4089E0(128);
          v51 = 6;
          if ( v28 )
            v29 = sub_410740(v28, 0x10000);
          else
            v29 = 0;
          v52 = v29;
          sub_410890(v29, *(_DWORD *)(this + 32));
          sub_411680(v29, a3);
          v30 = sub_4089E0(128);
          a3 = v30;
          v51 = 7;
          if ( v30 )
            v31 = sub_410740(v30, 0x10000);
          else
            v31 = 0;
          v51 = -1;
          v44 = (void (__thiscall ***)(_DWORD, int))v31;
          sub_4108B0(v31, (int)v29);
          sub_410F40((int)v31);
          v7 = v49;
          v5 = 0;
          break;
        default:
          return 1;
      }
      if ( !a4 )
      {
        sub_407920(v50);
        v32 = *v7;
        v51 = 8;
        v46 = 0;
        v47 = v32;
        v45 = (unsigned char *)sub_407C60(v50, 0x4000u);
        a3 = 0;
        v33 = 0;
        v34 = sub_4089E0(48);
        a4 = v34;
        LOBYTE(v51) = 9;
        if ( v34 )
        {
          v5 = (unsigned char *)sub_40ED90((int)v34);
          a4 = v5;
        }
        else
        {
          a4 = 0;
        }
        LOBYTE(v51) = 8;
        sub_40EE00(v5, v32);
        if ( v32 )
        {
          while ( 1 )
          {
            v35 = v32 - v46;
            if ( v35 > 0x4000 )
              v35 = 0x4000;
            v36 = v44 ? sub_411260((int)v44, v45, v35) : sub_4117D0(v52, (int)v45, v35);
            v37 = v36;
            if ( v36 < v35 )
              break;
            for ( i = 0; i < v37; ++i )
            {
              *((_BYTE *)&a3 + v33) ^= v45[i];
              v33 = ((_BYTE)v33 + 1) & 3;
            }
            (((void (__thiscall *)(unsigned char *, unsigned char *, unsigned int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a4 + 24))))(
              a4,
              v45,
              v37);
            v39 = v37 + v46;
            v46 += v37;
            v40 = (((int (__thiscall *)(int, int, unsigned int))(unsigned long)(*(unsigned int *)(*(_DWORD *)this + 52))))(this, v46, v47);
            if ( v40 )
            {
              if ( v52 )
                esl_vcall_dtor(v52, 1);
              if ( v44 )
                esl_vcall_dtor(v44, 1);
              esl_vcall_dtor(a4, 1);
              v51 = -1;
              sub_407A00(v50);
              return v40;
            }
            if ( v39 >= v47 )
            {
              v5 = a4;
              goto LABEL_51;
            }
            v32 = v47;
          }
          if ( v52 )
            esl_vcall_dtor(v52, 1);
          if ( v44 )
            esl_vcall_dtor(v44, 1);
          if ( a4 )
            esl_vcall_dtor(a4, 1);
        }
        else
        {
LABEL_51:
          if ( v52 )
            esl_vcall_dtor(v52, 1);
          if ( v44 )
            esl_vcall_dtor(v44, 1);
          sub_40A250(this, 0xFFFFFFFC, 2);
          sub_40A190(this, (int)v48_obj, 4);
          if ( ((void *)(unsigned long)v48_obj[0]) == a3 )
          {
            (((void (__thiscall *)(unsigned char *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)v5 + 32))))(v5, 0, 0);
            *(_DWORD *)(this + 120) = v5;
            v51 = -1;
            sub_407A00(v50);
            result = 0;
            *(_DWORD *)(this + 108) = v49;
            return result;
          }
          if ( v5 )
            esl_vcall_dtor(v5, 1);
        }
        v51 = -1;
        sub_407A00(v50);
        return 1;
      }
      *(_DWORD *)(this + 132) = 0;
      *(_DWORD *)(this + 116) = v52;
      *(_DWORD *)(this + 112) = v44;
      *(_BYTE *)(this + 136) = 0;
      *(_BYTE *)(this + 137) = 0;
      *(_BYTE *)(this + 138) = 0;
      *(_BYTE *)(this + 139) = 0;
      *(_DWORD *)(this + 140) = 0;
    }
    goto LABEL_85;
  }
  *(_DWORD *)(v6 + 16) = (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(v8 + 36))))(this);
  v9 = *(_DWORD *)this;
  v7[5] = 0;
  if ( (((int (__thiscall *)(int, char *))(unsigned long)(*(unsigned int *)(v9 + 44))))(this, aFiledata_0) )
    return 1;
  *(_BYTE *)(this + 136) = 0;
  *(_BYTE *)(this + 137) = 0;
  *(_BYTE *)(this + 138) = 0;
  *(_BYTE *)(this + 139) = 0;
  v10 = v7[3];
  *(_DWORD *)(this + 132) = 0;
  *(_DWORD *)(this + 140) = 0;
  switch ( v10 )
  {
    case 0:
LABEL_85:
      *(_DWORD *)(this + 108) = v7;
      return 0;
    case -2147483632:
      v11 = sub_4089E0(120);
      a3 = v11;
      v51 = 0;
      if ( v11 )
        v12 = sub_411900(v11, 0x4000);
      else
        v12 = 0;
      v13 = *(_DWORD *)(this + 32);
      v51 = -1;
      *(_DWORD *)(this + 124) = v12;
      sub_411A50(v12, v13);
      sub_412220(*(_DWORD *)(this + 124), 3);
      *(_DWORD *)(this + 108) = v7;
      return 0;
    case 1073741824:
      v15 = sub_4089E0(120);
      v51 = 1;
      if ( v15 )
        v16 = sub_411900(v15, 0x4000);
      else
        v16 = 0;
      v41 = *(_DWORD *)(this + 32);
      v51 = -1;
      *(_DWORD *)(this + 128) = v16;
      sub_411A50(v16, v41);
      sub_412CB0(((_DWORD *)(unsigned long)(*(unsigned int *)(this + 128))), a3);
      *(_DWORD *)(this + 108) = v7;
      return 0;
  }
  if ( v10 != -1073741808 )
    return 1;
  v17 = sub_4089E0(120);
  v51 = 2;
  if ( v17 )
    v18 = sub_411900(v17, 0x4000);
  else
    v18 = 0;
  v42 = *(_DWORD *)(this + 32);
  v51 = -1;
  *(_DWORD *)(this + 128) = v18;
  sub_411A50(v18, v42);
  sub_412CB0(((_DWORD *)(unsigned long)(*(unsigned int *)(this + 128))), a3);
  v19 = sub_4089E0(120);
  a3 = v19;
  v51 = 3;
  if ( v19 )
    v20 = sub_411900(v19, 0x4000);
  else
    v20 = 0;
  v21 = *(_DWORD *)(this + 128);
  v51 = -1;
  *(_DWORD *)(this + 124) = v20;
  sub_411A70(v20, v21);
  sub_412220(*(_DWORD *)(this + 124), 3);
  *(_DWORD *)(this + 108) = v7;
  return 0;
}

int __thiscall sub_40C340(_DWORD *this)
{
  int v2;
  int v3;
  _DWORD *v4;
  void (__thiscall ***v5)(_DWORD, int);
  _DWORD *v6;
  void (__thiscall ***v7)(_DWORD, int);
  _DWORD *v8;
  int v9;
  int *v10;
  void (__thiscall ***v11)(_DWORD, int);
  void (__thiscall ***v12)(_DWORD, int);
  int v13;
  void (__thiscall ***v14)(_DWORD, int);
  int v16;
  v2 = 0;
  v3 = this[27];
  if ( v3 )
  {
    if ( *(_DWORD *)(this[9] + 4) )
    {
      if ( *(_DWORD *)(v3 + 12) )
      {
        v4 = (_DWORD *)this[31];
        if ( v4 )
        {
          sub_412C40(v4);
          v5 = (void (__thiscall ***)(_DWORD, int))this[31];
          if ( v5 )
            esl_vcall_dtor(v5, 1);
          this[31] = 0;
        }
        v6 = (_DWORD *)this[32];
        if ( v6 )
        {
          sub_412E80(v6);
          v7 = (void (__thiscall ***)(_DWORD, int))this[32];
          if ( v7 )
            esl_vcall_dtor(v7, 1);
          this[32] = 0;
        }
        (((void (__thiscall *)(_DWORD, _DWORD *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)this[8] + 24))))(this[8], this + 34, 4);
        v8 = (_DWORD *)this[27];
        *v8 = this[33];
        v8[1] = 0;
      }
      else
      {
        v9 = (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 28))))(this);
        v10 = (int *)this[27];
        *v10 = v9;
        v10[1] = 0;
      }
      goto LABEL_22;
    }
    v11 = (void (__thiscall ***)(_DWORD, int))this[28];
    if ( v11 )
    {
      esl_vcall_dtor(v11, 1);
    }
    else if ( !this[29] )
    {
LABEL_22:
      v13 = *this;
      this[27] = 0;
      (((void (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(v13 + 48))))(this);
      goto LABEL_23;
    }
    v12 = (void (__thiscall ***)(_DWORD, int))this[29];
    if ( v12 )
      esl_vcall_dtor(v12, 1);
    this[28] = 0;
    this[29] = 0;
    sub_40A250((int)this, 0xFFFFFFFC, 2);
    sub_40A190((int)this, (int)&v16, 4);
    if ( v16 != this[34] )
      v2 = 1;
    goto LABEL_22;
  }
LABEL_23:
  v14 = (void (__thiscall ***)(_DWORD, int))this[30];
  if ( v14 )
  {
    esl_vcall_dtor(v14, 1);
    this[30] = 0;
  }
  return v2;
}

int __cdecl sub_40C480(int *a1, int a2, _DWORD *a3, _BYTE *a4)
{
  int i;
  int v6;
  unsigned int v7;
  int v8;
  int *v9;
  _DWORD *v10;
  int *v11;
  _DWORD v14_obj[4];
  _DWORD v17_obj[4];
  _DWORD v19[4];
  _DWORD v20[4];
  int v21;
  if ( a1[27] )
    sub_40C340(a1);
  for ( i = a1[26]; i; i = a1[26] )
  {
    v6 = *(_DWORD *)(i + 20);
    if ( !v6 )
      break;
    if ( !*(_DWORD *)(v6 + 20) )
      break;
    sub_40BC90(a1, a2, a3);
  }
  sub_4036D0(v17_obj, a4);
  v17_obj[0] = &off_4231E4;
  v21 = 0;
  v7 = 0;
  while ( 1 )
  {
    sub_4036B0(v14_obj);
    v14_obj[0] = &off_4231E4;
    LOBYTE(v21) = 1;
    v8 = sub_405B10(v17_obj, 92, v7);
    if ( v8 >= 0 )
    {
      v11 = sub_403790(v17_obj, v20, v7, v8 - v7);
      LOBYTE(v21) = 3;
      sub_403A80((int *)v14_obj, v11);
      v10 = v20;
    }
    else
    {
      v9 = sub_403790(v17_obj, v19, v7, -1);
      LOBYTE(v21) = 2;
      sub_403A80((int *)v14_obj, v9);
      v10 = v19;
    }
    LOBYTE(v21) = 1;
    sub_4020E0(v10);
    if ( v14_obj[2] )
    {
      if ( sub_40BBC0(a1, ((_BYTE *)(unsigned long)v14_obj[1]), 0) )
        break;
    }
    if ( v8 < 0 )
    {
      v14_obj[0] = &off_42320C;
      LOBYTE(v21) = 6;
      if ( ((_BYTE *)(unsigned long)v14_obj[1]) )
        sub_407F30((int *)v14_obj);
      v17_obj[0] = &off_42320C;
      if ( v17_obj[1] )
        eslHeapFree(0, v17_obj[1]);
      return 0;
    }
    v7 = v8 + 1;
    LOBYTE(v21) = 0;
    v14_obj[0] = &off_42320C;
    if ( ((_BYTE *)(unsigned long)v14_obj[1]) )
    {
      eslHeapFree(0, (int)((_BYTE *)(unsigned long)v14_obj[1]));
      v14_obj[1] = (unsigned int)(unsigned long)(0);
    }
    v14_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  }
  v14_obj[0] = &off_42320C;
  LOBYTE(v21) = 4;
  if ( ((_BYTE *)(unsigned long)v14_obj[1]) )
    sub_407F30((int *)v14_obj);
  v14_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  v17_obj[0] = &off_42320C;
  v21 = 5;
  if ( v17_obj[1] )
    sub_407F30((int *)v17_obj);
  return 1;
}

int __cdecl sub_40C680(int *a1, int a2, _DWORD *a3, _BYTE *a4, unsigned char *a5, unsigned char *a6)
{
  int v7;
  _BYTE *v9;
  int v10;
  _BYTE *v11;
  _DWORD v12_obj[4];
  _DWORD v14_obj[4];
  int v16;
  sub_4036D0(v12_obj, a4);
  v12_obj[0] = &off_4231E4;
  v16 = 0;
  v11 = (_BYTE *)sub_4058F0(v12_obj, v14_obj)[1];
  LOBYTE(v16) = 1;
  v7 = sub_40C480(a1, a2, a3, v11);
  LOBYTE(v16) = 0;
  v14_obj[0] = &off_42320C;
  if ( v14_obj[1] )
    eslHeapFree(0, v14_obj[1]);
  if ( v7 )
  {
    v12_obj[0] = &off_42320C;
    if ( v12_obj[1] )
      eslHeapFree(0, v12_obj[1]);
    return 1;
  }
  else
  {
    v9 = (_BYTE *)sub_405750(v12_obj);
    v10 = sub_40BCF0((int)a1, v9, a5, a6);
    v12_obj[0] = &off_42320C;
    if ( v12_obj[1] )
      eslHeapFree(0, v12_obj[1]);
    return v10;
  }
}

BOOL __cdecl sub_40C780(_DWORD *a1, int a2, _DWORD *a3)
{
  _DWORD *orig_a3 = a3;
  int orig_a2 = a2;
  int v5;
  unsigned int i;
  int v7;
  _DWORD *v8;
  int v9;
  int v10;
  unsigned int v13;
  if ( (((int (__thiscall *)(_DWORD *, char *))(unsigned long)(*(unsigned int *)(*a1 + 44))))(a1, aDirentry) )
    return 1;
  v5 = *a1;
  v13 = *(_DWORD *)(a1[26] + 8);
  (((void (__thiscall *)(_DWORD *, unsigned int *, int))(unsigned long)(*(unsigned int *)(v5 + 24))))(a1, &v13, 4);
  for ( i = 0; i < v13; ++i )
  {
    v7 = a1[26];
    if ( i >= *(_DWORD *)(v7 + 8) )
      v8 = 0;
    else
      v8 = ((_DWORD *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(v7 + 4) + 4 * i)));
    (((void (__thiscall *)(_DWORD *, _DWORD *, int, _DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8, 8, a3, a2);
    (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8 + 2, 4);
    (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8 + 3, 4);
    (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8 + 4, 8);
    (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8 + 6, 8);
    (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8 + 8, 4);
    v9 = v8[8];
    if ( v9 )
      (((void (__thiscall *)(_DWORD *, _DWORD, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8[9], v9);
    a2 = 4;
    a3 = v8 + 10;
    (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8 + 10, 4);
    v10 = v8[10];
    if ( v10 )
      (((void (__thiscall *)(_DWORD *, _DWORD, int))(unsigned long)(*(unsigned int *)(*a1 + 24))))(a1, v8[11], v10);
  }
  return (((int (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*a1 + 48))))(a1, (int)orig_a3) != 0;
}

BOOL __thiscall sub_40C880(_DWORD *this)
{
  int v3;
  int v4;
  unsigned char *v5;
  unsigned char *v6;
  int v7;
  unsigned char *v8;
  _DWORD *v9;
  const void *v10;
  int v11;
  _BYTE *v12;
  int v13;
  _DWORD *v14;
  int v15;
  unsigned int v16;
  _DWORD v17_obj[2];
  unsigned char *v19;
  unsigned int v20;
  _DWORD v21_obj[4];
  _DWORD v25[4];
  int v26;
  memset(v17_obj, 0, sizeof(v17_obj));
  if ( (((int (__thiscall *)(_DWORD *, _DWORD))(unsigned long)(*(unsigned int *)(*this + 44))))(this, 0) )
    return 1;
  v3 = this[9];
  if ( *(_DWORD *)(v3 + 16) == dword_428188 && *(_DWORD *)(v3 + 20) == dword_42818C )
  {
    v4 = this[26];
    v5 = sub_4089E0(28);
    v6 = v5;
    v19 = v5;
    v26 = 0;
    if ( v5 )
    {
      sub_40DD20(v5);
      *((_DWORD *)v6 + 5) = 0;
      *((_DWORD *)v6 + 6) = 0;
      *(_DWORD *)v6 = &off_423244;
    }
    else
    {
      v6 = 0;
    }
    v7 = *this;
    v26 = -1;
    this[26] = v6;
    *((_DWORD *)v6 + 5) = v4;
    if ( (unsigned int)(((int (__thiscall *)(_DWORD *, unsigned int *, int))(unsigned long)(*(unsigned int *)(v7 + 20))))(this, &v20, 4) >= 4 )
    {
      v19 = 0;
      if ( v20 )
      {
        do
        {
          v8 = sub_418140(48);
          if ( v8 )
            v9 = sub_40B5E0(v8);
          else
            v9 = 0;
          (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v9, 8);
          (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v9 + 2, 4);
          (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v9 + 3, 4);
          (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v9 + 4, 8);
          (((void (__thiscall *)(_DWORD *, _DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v9 + 6, 8);
          (((void (__thiscall *)(_DWORD *, unsigned int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v17_obj, 4);
          if ( v17_obj[0] )
          {
            sub_407920(v25);
            v26 = 1;
            v10 = (const void *)sub_407C60(v25, v17_obj[0]);
            (((void (__thiscall *)(_DWORD *, const void *, unsigned int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, v10, v17_obj[0]);
            sub_40B6F0(v9, v10, v17_obj[0]);
            v26 = -1;
            sub_407A00(v25);
          }
          (((void (__thiscall *)(_DWORD *, int *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, ((int *)((char *)v17_obj + 4)), 4);
          if ( v17_obj[1] )
          {
            v21_obj[1] = (unsigned int)(unsigned long)(0);
            v21_obj[2] = 0;
            v21_obj[3] = 0;
            v21_obj[0] = &off_4231E4;
            v26 = 2;
            sub_403750(v21_obj, v17_obj[1] + 1);
            (((void (__thiscall *)(_DWORD *, _BYTE *, int))(unsigned long)(*(unsigned int *)(*this + 20))))(this, ((_BYTE *)(unsigned long)v21_obj[1]), v17_obj[1]);
            v11 = v17_obj[1];
            if ( v17_obj[1] >= 0 )
            {
              ((_BYTE *)(unsigned long)v21_obj[1])[v17_obj[1]] = 0;
              v21_obj[2] = v11;
              v12 = ((_BYTE *)(unsigned long)v21_obj[1]);
            }
            else
            {
              v12 = ((_BYTE *)(unsigned long)v21_obj[1]);
              v13 = 0;
              v21_obj[2] = 0;
              if ( *((_BYTE *)(unsigned long)v21_obj[1]) )
              {
                do
                  v21_obj[2] = ++v13;
                while ( ((_BYTE *)(unsigned long)v21_obj[1])[v13] );
              }
            }
            sub_40B740(v9, v12);
            v26 = -1;
            v21_obj[0] = &off_42320C;
            if ( ((_BYTE *)(unsigned long)v21_obj[1]) )
            {
              eslHeapFree(0, (int)((_BYTE *)(unsigned long)v21_obj[1]));
              v21_obj[1] = (unsigned int)(unsigned long)(0);
            }
            v21_obj[0] = (int (__stdcall **)(char))&off_4231FC;
          }
          v14 = (_DWORD *)this[26];
          v15 = v14[2];
          sub_409870(v14, v15 + 1, 0);
          v16 = (unsigned int)(v19 + 1);
          *(_DWORD *)(v14[1] + 4 * v15) = v9;
          v19 = (unsigned char *)v16;
        }
        while ( v16 < v20 );
      }
      return (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 48))))(this) != 0;
    }
    else
    {
      (((void (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 48))))(this);
      return 1;
    }
  }
  else
  {
    (((void (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*this + 48))))(this);
    return 1;
  }
}

int __stdcall sub_40CB50(int a1, int a2)
{
  return 0;
}

_DWORD *__thiscall sub_40CB60(_DWORD *this)
{
  int v1;
  v1 = this[30];
  if ( v1 )
    return (_DWORD *)(((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)v1 + 16))))(this[30]);
  else
    return sub_409D80(this);
}

unsigned int __thiscall sub_40CB80(int this, unsigned char *a2, int a3)
{
  int v4;
  unsigned int result;
  int v6;
  _DWORD *v7;
  unsigned int v8;
  int v9;
  unsigned int i;
  v4 = *(_DWORD *)(this + 120);
  if ( v4 )
    return (((int (__thiscall *)(int, unsigned char *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v4 + 20))))(v4, a2, a3);
  v6 = *(_DWORD *)(this + 112);
  if ( !v6 && !*(_DWORD *)(this + 116) )
    return sub_40A190(this, (int)a2, a3);
  v7 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this + 108)));
  v8 = a3;
  v9 = *(_DWORD *)(this + 132);
  if ( (es_uint64)(unsigned int)(v9 + a3) >= *(_QWORD *)v7 )
    v8 = *v7 - v9;
  if ( v6 )
    result = sub_411260(v6, a2, v8);
  else
    result = sub_4117D0(((int *)(unsigned long)(*(unsigned int *)(this + 116))), (int)a2, v8);
  for ( i = 0; i < result; *(_DWORD *)(this + 140) = ((unsigned char)*(_DWORD *)(this + 140) + 1) & 3 )
    *(_BYTE *)(*(_DWORD *)(this + 140) + this + 136) ^= a2[i++];
  *(_DWORD *)(this + 132) += result;
  return result;
}

unsigned int __thiscall sub_40CC40(_DWORD *this, unsigned char *a2, unsigned int a3)
{
  int v4;
  unsigned int result;
  unsigned int i;
  v4 = this[31];
  if ( !v4 && !this[32] )
    return sub_40A1E0((int)this, (int)a2, a3);
  if ( v4 )
    result = sub_412570(v4, a2, a3);
  else
    result = sub_412E00((_DWORD *)this[32], (int)a2, a3);
  for ( i = 0; i < result; this[35] = ((unsigned char)this[35] + 1) & 3 )
    *((_BYTE *)this + this[35] + 136) ^= a2[i++];
  this[33] += result;
  return result;
}

int __thiscall sub_40CCF0(int this)
{
  int v2;
  _DWORD *v4;
  int v5;
  int v6;
  v2 = *(_DWORD *)(this + 120);
  if ( v2 )
    return (((int (__thiscall *)(int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v2 + 28))))(v2);
  v4 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this + 36)));
  if ( v4[1] )
  {
    if ( *(_DWORD *)(this + 124) || *(_DWORD *)(this + 128) )
      return *(_DWORD *)(this + 132);
    v5 = (((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 36))))(*(_DWORD *)(this + 32)) - v4[2];
    if ( (es_uint64)(unsigned int)v5 > *((_QWORD *)v4 + 3) )
    {
      v4[6] = v5;
      v4[7] = 0;
      return v4[6];
    }
    return v4[6];
  }
  v6 = *(_DWORD *)(this + 108);
  if ( !v6 && !*(_DWORD *)(this + 112) && !*(_DWORD *)(this + 116) )
    return v4[6];
  return *(_DWORD *)v6;
}

int __thiscall sub_40CD70(int this, unsigned int a2, int a3)
{
  int v4;
  (((void (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*((_DWORD *)(unsigned long)(*(unsigned int *)(this + 32))) + 36))))(*(_DWORD *)(this + 32));
  v4 = *(_DWORD *)(this + 120);
  if ( v4 )
    return (((int (__thiscall *)(int, unsigned int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v4 + 32))))(v4, a2, a3);
  else
    return sub_40A250(this, a2, a3);
}

int __thiscall sub_40CDA0(_DWORD *this)
{
  int v1;
  v1 = this[30];
  if ( v1 )
    return (((int (__thiscall *)(_DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)v1 + 36))))(this[30]);
  if ( *(_DWORD *)(this[9] + 4) && (this[31] || this[32]) || this[28] || this[29] )
    return this[33];
  return sub_40A2F0((int)this);
}

_DWORD *__thiscall sub_40CDF0(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  this[4] = 0;
  this[5] = 0;
  *this = &off_423790;
  this[6] = this;
  return result;
}

void __thiscall sub_40CE10(int *this)
{
  unsigned int i;
  _DWORD *v3;
  void (__thiscall ***v4)(_DWORD, int);
  int v5;
  int v6;
  int v7;
  sub_40D070(this);
  *this = (int)&off_4237A0;
  for ( i = 0; i < this[2]; ++i )
  {
    v3 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this[1] + 4 * i)));
    if ( v3 )
    {
      v4 = (void (__thiscall ***)(_DWORD, int))v3[10];
      if ( v4 )
        esl_vcall_dtor(v4, 1);
      v5 = v3[7];
      v3[6] = &off_42320C;
      if ( v5 )
      {
        eslHeapFree(0, v5);
        v3[7] = 0;
      }
      v3[6] = &off_4231FC;
      v6 = v3[1];
      *v3 = &off_42320C;
      if ( v6 )
      {
        eslHeapFree(0, v6);
        v3[1] = 0;
      }
      *v3 = &off_4231FC;
      sub_418160((int)v3);
    }
  }
  sub_409A30(this);
  v7 = this[1];
  *this = (int)&off_423224;
  if ( v7 )
    eslHeapFree(0, v7);
  *this = (int)&off_4231FC;
}

void *__thiscall sub_40CF10(int *this, int *a2)
{
  unsigned int v3;
  int v4;
  int v5;
  int v6;
  int v7;
  int v8;
  void *v9;
  _DWORD v11[4];
  int v12[20];
  int v13;
  sub_412F50(v12);
  v13 = 0;
  sub_407920(v11);
  LOBYTE(v13) = 1;
  v3 = (((int (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*a2 + 28))))(a2);
  v4 = sub_407C60(v11, v3);
  v5 = *a2;
  v6 = v4;
  v7 = (((int (__thiscall *)(int *))(unsigned long)(*(unsigned int *)(*a2 + 28))))(a2);
  v8 = (((int (__thiscall *)(int *, int, int))(unsigned long)(*(unsigned int *)(v5 + 20))))(a2, v6, v7);
  sub_407CE0((int)v11, v8);
  v9 = sub_413360(v12, v11, 1, 0);
  if ( !v9 )
  {
    sub_40D070(this);
    v9 = (void *)sub_40D0C0(this, v12);
  }
  LOBYTE(v13) = 0;
  sub_407A00(v11);
  v13 = -1;
  sub_413050(v12);
  return v9;
}

int __thiscall sub_40CFF0(void *this, int a2)
{
  int v3;
  int v5[20];
  int v6;
  sub_412F50(v5);
  v6 = 0;
  v3 = sub_40D430(v5, (int)this);
  if ( !v3 )
    v3 = sub_4140A0(v5, a2, 0, 1, 0);
  v6 = -1;
  sub_413050(v5);
  return v3;
}

void __thiscall sub_40D070(int *this)
{
  unsigned int v2;
  int v3;
  int v4;
  int v5;
  v2 = 0;
  v3 = this[2];
  this[6] = (int)this;
  if ( v3 )
  {
    do
    {
      v4 = this[1];
      v5 = *(_DWORD *)(v4 + 4 * v2);
      if ( v5 )
      {
        sub_40DD60(((_DWORD *)(unsigned long)(*(unsigned int *)(v4 + 4 * v2))));
        sub_418160(v5);
      }
      ++v2;
    }
    while ( v2 < this[2] );
  }
  sub_409A30(this);
}

int __cdecl sub_40D0C0(_DWORD *a1, _DWORD *a2)
{
  _DWORD *v2;
  unsigned int v3;
  type_info *v4;
  type_info *v5;
  char *v6;
  unsigned char *v7;
  int *v8;
  int v9;
  int v10;
  int v11;
  char *v12;
  unsigned char *v13;
  int *v14;
  unsigned char *v15;
  unsigned char *v16;
  unsigned char *v17;
  int v19;
  WCHAR *v20;
  WCHAR *v21;
  WCHAR *v22;
  int v23;
  int v24;
  _DWORD v25_obj[4];
  int v28[4];
  _DWORD v29_obj[4];
  _DWORD v31_obj[4];
  int v33;
  v2 = a2;
  v3 = 0;
  v23 = 0;
  if ( sub_415800(a2) <= 0 )
    return 0;
  while ( 1 )
  {
    v4 = (type_info *)sub_415810(v2, v3);
    v5 = v4;
    if ( v4 )
    {
      v6 = (char *)type_info_raw_name(v4);
      if ( !sub_405EE0(v6, aFile) )
      {
        v7 = sub_418140(44);
        v8 = (int *)v7;
        v33 = 0;
        if ( v7 )
        {
          sub_4036B0(v7);
          *v8 = (int)&off_4231E4;
          LOBYTE(v33) = 1;
          v8[4] = 0;
          v8[5] = 0;
          sub_40DD40(v8 + 6);
          v8[10] = 0;
        }
        else
        {
          v8 = 0;
        }
        v33 = -1;
        v20 = (WCHAR *)sub_414E00(v5, v28, aName, byte_42B9C0)[1];
        v33 = 2;
        sub_4054A0(v8, v20);
        v28[0] = (int)&off_423300;
        v33 = 3;
        if ( v28[1] )
          sub_407F30(v28);
        v33 = -1;
        v28[0] = (int)&off_4231FC;
        v8[4] = 0;
        v8[5] = 0;
        sub_414E00(v5, v25_obj, aEncoding, byte_42B9C2);
        v33 = 4;
        if ( v25_obj[2] )
        {
          v9 = 0;
          while ( sub_405EE0(v25_obj, off_428194[v9]) )
          {
            if ( ++v9 >= 4 )
              goto LABEL_15;
          }
          v8[5] = dword_4236AC[v9];
        }
LABEL_15:
        v21 = (WCHAR *)sub_414E00(v5, v29_obj, aPassword, byte_42B9C4)[1];
        LOBYTE(v33) = 5;
        sub_4054A0(v8 + 6, v21);
        LOBYTE(v33) = 4;
        v29_obj[0] = &off_423300;
        if ( v29_obj[1] )
        {
          eslHeapFree(0, v29_obj[1]);
          v29_obj[1] = 0;
        }
        v29_obj[0] = (int (__stdcall **)(char))&off_4231FC;
        v10 = a1[2];
        sub_409870(a1, v10 + 1, 0);
        v11 = a1[1];
        v33 = -1;
        *(_DWORD *)(v11 + 4 * v10) = v8;
        v25_obj[0] = &off_423300;
        if ( v25_obj[1] )
        {
          eslHeapFree(0, v25_obj[1]);
          v25_obj[1] = 0;
        }
        v25_obj[0] = (int (__stdcall **)(char))&off_4231FC;
        goto LABEL_30;
      }
      v12 = (char *)type_info_raw_name(v5);
      if ( !sub_405EE0(v12, aDirectory) )
      {
        v13 = sub_418140(44);
        v14 = (int *)v13;
        v33 = 6;
        if ( v13 )
        {
          sub_4036B0(v13);
          *v14 = (int)&off_4231E4;
          LOBYTE(v33) = 7;
          v14[4] = 0;
          v14[5] = 0;
          sub_4036B0(v14 + 6);
          v14[6] = (int)&off_4231E4;
          v14[10] = 0;
        }
        else
        {
          v14 = 0;
        }
        v33 = -1;
        v22 = (WCHAR *)sub_414E00(v5, v31_obj, aName_0, byte_42B9C6)[1];
        v33 = 8;
        sub_4054A0(v14, v22);
        v33 = -1;
        v31_obj[0] = &off_423300;
        if ( v31_obj[1] )
        {
          eslHeapFree(0, v31_obj[1]);
          v31_obj[1] = 0;
        }
        v31_obj[0] = (int (__stdcall **)(char))&off_4231FC;
        v14[4] = 16;
        v14[5] = 0;
        v15 = sub_4089E0(24);
        v16 = v15;
        if ( v15 )
        {
          sub_40DD20(v15);
          *((_DWORD *)v16 + 5) = 0;
          *(_DWORD *)v16 = &off_423790;
          v17 = v16;
        }
        else
        {
          v17 = 0;
        }
        v14[10] = (int)v17;
        *((_DWORD *)v17 + 5) = a1;
        v24 = a1[2];
        sub_409870(a1, v24 + 1, 0);
        v19 = v14[10];
        *(_DWORD *)(a1[1] + 4 * v24) = v14;
        if ( sub_40D0C0(v19, v5) )
          return 1;
      }
    }
LABEL_30:
    v2 = a2;
    v3 = ++v23;
    if ( v23 >= sub_415800(a2) )
      return 0;
  }
}

int __cdecl sub_40D430(_DWORD *a1, int a2)
{
  int v2;
  unsigned int v3;
  unsigned int v5;
  int v6;
  unsigned char *v7;
  _DWORD *v8;
  unsigned char *v9;
  _DWORD *v10;
  int i;
  _WORD *v12;
  _WORD *v13;
  _WORD *v14;
  unsigned int v15;
  _DWORD v16_obj[4];
  int v18[4];
  _DWORD v19_obj[4];
  _DWORD v21_obj[4];
  int v23;
  v2 = a2;
  v3 = 0;
  v15 = 0;
  if ( *(int *)(a2 + 8) <= 0 )
    return 0;
  while ( 1 )
  {
    sub_4036B0(v16_obj);
    v16_obj[0] = &off_4231E4;
    v5 = *(_DWORD *)(v2 + 8);
    v23 = 0;
    v6 = v3 >= v5 ? 0 : *(_DWORD *)(*(_DWORD *)(v2 + 4) + 4 * v3);
    if ( (*(_BYTE *)(v6 + 16) & 0x10) != 0 )
      break;
    v9 = sub_4089E0(80);
    LOBYTE(v23) = 5;
    if ( v9 )
      v10 = sub_412F50(v9);
    else
      v10 = 0;
    LOBYTE(v23) = 0;
    sub_414950(v10, aFile_0);
    v13 = (_WORD *)sub_405C60(v19_obj, ((char *)(unsigned long)(*(unsigned int *)(v6 + 4))), -1)[1];
    LOBYTE(v23) = 6;
    sub_4152E0(v10, aName_2, v13);
    LOBYTE(v23) = 0;
    v19_obj[0] = &off_423300;
    if ( v19_obj[1] )
    {
      eslHeapFree(0, v19_obj[1]);
      v19_obj[1] = 0;
    }
    v19_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    sub_415A60(a1, (int)v10);
    for ( i = 0; i < 4; ++i )
    {
      if ( *(_DWORD *)(v6 + 20) == dword_4236BC[i] )
        sub_4152E0(v10, aEncoding_0, off_428254[i]);
    }
    if ( *(_DWORD *)(v6 + 32) )
    {
      v14 = (_WORD *)sub_405C60(v21_obj, ((char *)(unsigned long)(*(unsigned int *)(v6 + 28))), -1)[1];
      LOBYTE(v23) = 7;
      sub_4152E0(v10, aPassword_0, v14);
      v21_obj[0] = &off_423300;
      if ( v21_obj[1] )
      {
        eslHeapFree(0, v21_obj[1]);
        v21_obj[1] = 0;
      }
      v21_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    }
    v3 = v15;
LABEL_31:
    v23 = -1;
    v16_obj[0] = &off_42320C;
    if ( v16_obj[1] )
    {
      eslHeapFree(0, v16_obj[1]);
      v16_obj[1] = 0;
    }
    ++v3;
    v16_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    v15 = v3;
    if ( (signed int)v3 >= *(_DWORD *)(a2 + 8) )
      return 0;
    v2 = a2;
  }
  v7 = sub_4089E0(80);
  LOBYTE(v23) = 1;
  if ( v7 )
    v8 = sub_412F50(v7);
  else
    v8 = 0;
  LOBYTE(v23) = 0;
  sub_414950(v8, aDirectory_0);
  v12 = (_WORD *)sub_405C60(v18, ((char *)(unsigned long)(*(unsigned int *)(v6 + 4))), -1)[1];
  LOBYTE(v23) = 2;
  sub_4152E0(v8, aName_1, v12);
  v18[0] = (int)&off_423300;
  LOBYTE(v23) = 3;
  if ( v18[1] )
    sub_407F30(v18);
  LOBYTE(v23) = 0;
  v18[0] = (int)&off_4231FC;
  sub_415A60(a1, (int)v8);
  if ( !sub_40D430(v8, *(_DWORD *)(v6 + 40)) )
    goto LABEL_31;
  v16_obj[0] = &off_42320C;
  v23 = 4;
  if ( v16_obj[1] )
    sub_407F30((int *)v16_obj);
  return 1;
}

int __thiscall sub_40D6D0(_DWORD *this, _BYTE *a2, int a3, char *a4)
{
  unsigned char *v4;
  unsigned char *v5;
  _DWORD *v6;
  unsigned char *v7;
  int v8;
  unsigned int v10;
  unsigned int v11;
  char v12;
  int v13;
  unsigned int v15;
  unsigned int v16;
  _DWORD *v17;
  int v18;
  int result;
  v4 = sub_418140(44);
  v5 = v4;
  if ( v4 )
  {
    *((_DWORD *)v4 + 1) = 0;
    *((_DWORD *)v4 + 2) = 0;
    *((_DWORD *)v4 + 3) = 0;
    *(_DWORD *)v4 = &off_4231E4;
    v6 = v4 + 24;
    *((_DWORD *)v4 + 4) = 0;
    *((_DWORD *)v4 + 5) = 0;
    sub_4036B0((_DWORD *)v4 + 6);
    *v6 = &off_4231E4;
    *((_DWORD *)v5 + 10) = 0;
    v7 = v5;
  }
  else
  {
    v7 = 0;
  }
  if ( a2 != ((_BYTE *)(unsigned long)(*(unsigned int *)((char *)(v7) + (1)*4u))) )
  {
    *((_DWORD *)v7 + 2) = 0;
    if ( a2 && *a2 )
    {
      v8 = 0;
      while ( a2[++v8] )
        ;
      *((_DWORD *)v7 + 2) = v8;
    }
    (((void (__thiscall *)(unsigned char *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v7 + 16))))(
      v7,
      (*((_DWORD *)v7 + 2) >> 1) + *((_DWORD *)v7 + 2) + 1);
    v10 = *((_DWORD *)v7 + 2);
    v11 = 0;
    if ( v10 )
    {
      memcpy(((void *)(unsigned long)(*(unsigned int *)((char *)(v7) + (1)*4u))), a2, v10);
      v11 = v10;
    }
    *(_BYTE *)(v11 + *((_DWORD *)v7 + 1)) = 0;
  }
  *((_DWORD *)v7 + 4) = 0;
  *((_DWORD *)v7 + 5) = a3;
  if ( a4 && a4 != ((char *)(unsigned long)(*(unsigned int *)((char *)(v7) + (7)*4u))) )
  {
    v12 = *a4;
    *((_DWORD *)v7 + 8) = 0;
    if ( v12 )
    {
      v13 = 0;
      while ( a4[++v13] )
        ;
      *((_DWORD *)v7 + 8) = v13;
    }
    (((void (__thiscall *)(unsigned char *, int))(unsigned long)(*(unsigned int *)(*((_DWORD *)v7 + 6) + 16))))(
      v7 + 24,
      (*((_DWORD *)v7 + 8) >> 1) + *((_DWORD *)v7 + 8) + 1);
    v15 = *((_DWORD *)v7 + 8);
    v16 = 0;
    if ( v15 )
    {
      memcpy(((void *)(unsigned long)(*(unsigned int *)((char *)(v7) + (7)*4u))), a4, v15);
      v16 = v15;
    }
    *(_BYTE *)(v16 + *((_DWORD *)v7 + 7)) = 0;
  }
  v17 = (_DWORD *)this[6];
  v18 = v17[2];
  sub_409870(v17, v18 + 1, 0);
  result = v17[1];
  *(_DWORD *)(result + 4 * v18) = v7;
  return result;
}

int __thiscall sub_40D850(_DWORD *this, _BYTE *a2)
{
  unsigned char *v2;
  unsigned char *v3;
  _DWORD *v4;
  int v5;
  unsigned int v7;
  unsigned int v8;
  unsigned char *v9;
  _DWORD *v10;
  int v11;
  int result;
  v2 = sub_418140(44);
  v3 = v2;
  if ( v2 )
  {
    *((_DWORD *)v2 + 1) = 0;
    *((_DWORD *)v2 + 2) = 0;
    *((_DWORD *)v2 + 3) = 0;
    *(_DWORD *)v2 = &off_4231E4;
    v4 = v2 + 24;
    *((_DWORD *)v2 + 4) = 0;
    *((_DWORD *)v2 + 5) = 0;
    sub_4036B0((_DWORD *)v2 + 6);
    *v4 = &off_4231E4;
    *((_DWORD *)v3 + 10) = 0;
  }
  else
  {
    v3 = 0;
  }
  if ( a2 != ((_BYTE *)(unsigned long)(*(unsigned int *)((char *)(v3) + (1)*4u))) )
  {
    *((_DWORD *)v3 + 2) = 0;
    if ( a2 && *a2 )
    {
      v5 = 0;
      while ( a2[++v5] )
        ;
      *((_DWORD *)v3 + 2) = v5;
    }
    (((void (__thiscall *)(unsigned char *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v3 + 16))))(
      v3,
      (*((_DWORD *)v3 + 2) >> 1) + *((_DWORD *)v3 + 2) + 1);
    v7 = *((_DWORD *)v3 + 2);
    v8 = 0;
    if ( v7 )
    {
      memcpy(((void *)(unsigned long)(*(unsigned int *)((char *)(v3) + (1)*4u))), a2, v7);
      v8 = v7;
    }
    *(_BYTE *)(v8 + *((_DWORD *)v3 + 1)) = 0;
  }
  *((_DWORD *)v3 + 4) = 16;
  *((_DWORD *)v3 + 5) = 0;
  v9 = sub_4089E0(24);
  if ( v9 )
  {
    *((_DWORD *)v9 + 1) = 0;
    *((_DWORD *)v9 + 2) = 0;
    *((_DWORD *)v9 + 3) = 0;
    *((_DWORD *)v9 + 4) = 0;
    *((_DWORD *)v9 + 5) = 0;
    *(_DWORD *)v9 = &off_423790;
  }
  else
  {
    v9 = 0;
  }
  *((_DWORD *)v3 + 10) = v9;
  v10 = (_DWORD *)this[6];
  *((_DWORD *)v9 + 5) = v10;
  v11 = v10[2];
  sub_409870(v10, v11 + 1, 0);
  result = v10[1];
  *(_DWORD *)(result + 4 * v11) = v3;
  return result;
}

int __thiscall sub_40D9A0(_DWORD *this)
{
  return this[6];
}

int __thiscall sub_40D9B0(_DWORD *this, int a2)
{
  int v3;
  int v4;
  _DWORD *v5;
  v3 = this[6];
  v4 = 0;
  if ( !*(_DWORD *)(v3 + 8) )
    return 1;
  while ( 1 )
  {
    v5 = ((_DWORD *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(v3 + 4) + 4 * v4)));
    if ( !sub_4056B0(v5, a2) )
      break;
    v3 = this[6];
    if ( (unsigned int)++v4 >= *(_DWORD *)(v3 + 8) )
      return 1;
  }
  this[6] = v5[10];
  return 0;
}

int __thiscall sub_40DA10(_DWORD *this)
{
  int result;
  result = 0;
  this[6] = *(_DWORD *)(this[6] + 20);
  return result;
}

_DWORD *__thiscall sub_40DA20(_DWORD *this, _DWORD *a2)
{
  _DWORD *v2;
  int v3;
  _DWORD *v4;
  int v5;
  unsigned int v6;
  _DWORD *v7;
  _DWORD *v8;
  int *v9;
  unsigned int v10;
  int v11;
  int v12;
  _DWORD v14_obj[4];
  _DWORD v17_obj[4];
  _DWORD v19_obj[4];
  int v21;
  v2 = (_DWORD *)this[6];
  sub_4036D0(v14_obj, byte_42B9C8);
  v14_obj[0] = &off_4231E4;
  v3 = v2[5];
  v21 = 0;
  if ( v3 )
  {
    do
    {
      v4 = (_DWORD *)v2[5];
      v5 = 0;
      v6 = v4[2];
      if ( v6 )
      {
        while ( 1 )
        {
          v7 = ((_DWORD *)(unsigned long)(*(unsigned int *)(v4[1] + 4 * v5)));
          if ( (_DWORD *)v7[10] == v2 )
            break;
          if ( ++v5 >= v6 )
            goto LABEL_16;
        }
        v8 = sub_403CA0(v7, v19_obj, asc_428314);
        LOBYTE(v21) = 1;
        v9 = sub_403B40(v8, v17_obj, (int)v14_obj);
        LOBYTE(v21) = 2;
        if ( v14_obj != (int (__stdcall ***)(char))v9 )
        {
          v14_obj[2] = v9[2];
          ((void (__thiscall *)(int (__stdcall ***)(char), int))esl_vslot((void *)(unsigned long)v14_obj[0], 4))(v14_obj, v9[3]);
          v10 = 0;
          if ( v14_obj[2] )
          {
            v11 = v9[1];
            do
            {
              *(_BYTE *)(v14_obj[1] + v10) = *(_BYTE *)(v11 + v10);
              ++v10;
            }
            while ( v10 < v14_obj[2] );
          }
          *(_BYTE *)(v14_obj[1] + v10) = 0;
        }
        v17_obj[0] = &off_42320C;
        if ( v17_obj[1] )
        {
          eslHeapFree(0, v17_obj[1]);
          v17_obj[1] = 0;
        }
        v17_obj[0] = (int (__stdcall **)(char))&off_4231FC;
        LOBYTE(v21) = 0;
        v19_obj[0] = &off_42320C;
        if ( v19_obj[1] )
        {
          eslHeapFree(0, v19_obj[1]);
          v19_obj[1] = 0;
        }
        v19_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      }
LABEL_16:
      v2 = v4;
    }
    while ( v4[5] );
  }
  sub_40DF10(a2, (int)v14_obj);
  v12 = v14_obj[1];
  *a2 = &off_4231E4;
  v14_obj[0] = &off_42320C;
  if ( v12 )
    eslHeapFree(0, v12);
  return a2;
}

int __thiscall sub_40DBB0(_DWORD *this, _BYTE *a2)
{
  unsigned int v3;
  esl_bool v4;
  int v5;
  int v6;
  int v8;
  _DWORD v9_obj[4];
  _DWORD v12_obj[4];
  int v14;
  sub_4036D0(v9_obj, a2);
  v9_obj[0] = &off_4231E4;
  v3 = 0;
  v4 = v9_obj[2] <= 0;
  v14 = 0;
  this[6] = this;
  if ( v4 )
  {
LABEL_8:
    v9_obj[0] = &off_42320C;
    if ( v9_obj[1] )
      eslHeapFree(0, v9_obj[1]);
    return 0;
  }
  else
  {
    while ( 1 )
    {
      v5 = sub_405B10(v9_obj, 92, v3);
      if ( v5 < 0 )
        v5 = v9_obj[2];
      v8 = sub_403790(v9_obj, v12_obj, v3, v5 - v3)[1];
      LOBYTE(v14) = 1;
      v6 = sub_40D9B0(this, v8);
      LOBYTE(v14) = 0;
      v12_obj[0] = &off_42320C;
      if ( v12_obj[1] )
      {
        eslHeapFree(0, v12_obj[1]);
        v12_obj[1] = 0;
      }
      v12_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      if ( v6 )
        break;
      v3 = v5 + 1;
      if ( v5 + 1 >= v9_obj[2] )
        goto LABEL_8;
    }
    v9_obj[0] = &off_42320C;
    if ( v9_obj[1] )
      eslHeapFree(0, v9_obj[1]);
    return 1;
  }
}

void *__cdecl sub_40DCE0(void *this, char a2)
{
  sub_40B0A0(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

void *__cdecl sub_40DD00(void *this, char a2)
{
  sub_40B9B0(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

_DWORD *__thiscall sub_40DD20(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  this[4] = 0;
  *this = &off_423224;
  return result;
}

_DWORD *__thiscall sub_40DD40(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_4231E4;
  return result;
}

void __thiscall sub_40DD60(_DWORD *this)
{
  void (__thiscall ***v2)(_DWORD, int);
  int v3;
  int v4;
  v2 = (void (__thiscall ***)(_DWORD, int))this[10];
  if ( v2 )
    esl_vcall_dtor(v2, 1);
  v3 = this[7];
  this[6] = &off_42320C;
  if ( v3 )
  {
    eslHeapFree(0, v3);
    this[7] = 0;
  }
  this[6] = &off_4231FC;
  v4 = this[1];
  *this = &off_42320C;
  if ( v4 )
  {
    eslHeapFree(0, v4);
    this[1] = 0;
  }
  *this = &off_4231FC;
}

int *__thiscall sub_40DDF0(int *this, char a2)
{
  sub_40DE10(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

void __thiscall sub_40DE10(int *this)
{
  unsigned int i;
  _DWORD *v3;
  void (__thiscall ***v4)(_DWORD, int);
  int v5;
  int v6;
  int v7;
  *this = (int)&off_4237A0;
  for ( i = 0; i < this[2]; ++i )
  {
    v3 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this[1] + 4 * i)));
    if ( v3 )
    {
      v4 = (void (__thiscall ***)(_DWORD, int))v3[10];
      if ( v4 )
        esl_vcall_dtor(v4, 1);
      v5 = v3[7];
      v3[6] = &off_42320C;
      if ( v5 )
      {
        eslHeapFree(0, v5);
        v3[7] = 0;
      }
      v3[6] = &off_4231FC;
      v6 = v3[1];
      *v3 = &off_42320C;
      if ( v6 )
      {
        eslHeapFree(0, v6);
        v3[1] = 0;
      }
      *v3 = &off_4231FC;
      sub_418160((int)v3);
    }
  }
  sub_409A30(this);
  v7 = this[1];
  *this = (int)&off_423224;
  if ( v7 )
    eslHeapFree(0, v7);
  *this = (int)&off_4231FC;
}

_DWORD *__thiscall sub_40DF10(_DWORD *this, int a2)
{
  int v3;
  int v4;
  unsigned char *v5;
  unsigned int v6;
  v3 = *(_DWORD *)(a2 + 12);
  v4 = *(_DWORD *)(a2 + 8);
  this[1] = 0;
  this[2] = v4;
  *this = &off_42320C;
  v5 = eslHeapAllocate(0, v3, 0);
  v6 = this[2];
  this[1] = v5;
  *v5 = 0;
  this[3] = v3;
  if ( v6 )
  {
    memcpy(v5, ((const void *)(unsigned long)(*(unsigned int *)(a2 + 4))), v6);
    v5[v6] = 0;
  }
  else
  {
    *v5 = 0;
  }
  return this;
}

_DWORD *__thiscall sub_40DF80(_DWORD *this, _WORD *a2, int a3)
{
  unsigned int v3;
  int v5;
  unsigned char *v6;
  unsigned int v7;
  unsigned char *v8;
  _WORD *v9;
  int i;
  v3 = a3;
  this[1] = 0;
  this[2] = a3;
  *this = &off_423300;
  if ( a3 < 0 )
  {
    v3 = 0;
    if ( a2 && *a2 )
    {
      do
        ++v3;
      while ( a2[v3] );
    }
    this[2] = v3;
  }
  v5 = (v3 >> 1) + v3 + 1;
  v6 = eslHeapAllocate(0, 2 * v5, 0);
  v7 = this[2];
  this[1] = v6;
  *(_WORD *)v6 = 0;
  this[3] = v5;
  if ( v7 )
  {
    memcpy(v6, a2, 4 * (v7 >> 1));
    v9 = &a2[2 * (v7 >> 1)];
    v8 = &v6[4 * (v7 >> 1)];
    for ( i = v7 & 1; i; --i )
    {
      *(_WORD *)v8 = *v9++;
      v8 += 2;
    }
    *(_WORD *)&v6[2 * v7] = 0;
    return this;
  }
  else
  {
    *(_WORD *)v6 = 0;
    return this;
  }
}

_DWORD *__thiscall sub_40E010(_DWORD *this, _DWORD *a2, unsigned int a3, int a4)
{
  int v4;
  int v5;
  unsigned int v6;
  unsigned int v7;
  _DWORD *result;
  _WORD *v9;
  int v10;
  int v11;
  unsigned char *v12;
  unsigned int v13;
  unsigned int v14;
  unsigned char *v15;
  _WORD *v16;
  int i;
  v4 = this[1];
  if ( !v4 )
    goto LABEL_7;
  v5 = a4;
  if ( a4 == -1 )
  {
    v6 = this[2];
    if ( a3 < v6 )
      v5 = v6 - a3;
  }
  v7 = this[2];
  if ( v7 < a3 + v5 )
  {
    if ( v7 <= a3 )
    {
LABEL_7:
      result = a2;
      a2[1] = 0;
      a2[2] = 0;
      a2[3] = 0;
      *a2 = &off_4232E8;
      return result;
    }
    v5 = v7 - a3;
  }
  v9 = (_WORD *)(v4 + 2 * a3);
  a2[1] = 0;
  a2[2] = v5;
  *a2 = &off_423300;
  if ( v5 < 0 )
  {
    v10 = 0;
    if ( v9 && *v9 )
    {
      do
        ++v10;
      while ( v9[v10] );
    }
    a2[2] = v10;
  }
  v11 = (a2[2] >> 1) + a2[2] + 1;
  v12 = eslHeapAllocate(0, 2 * v11, 0);
  v13 = a2[2];
  v14 = 0;
  a2[1] = v12;
  *(_WORD *)v12 = 0;
  a2[3] = v11;
  if ( v13 )
  {
    memcpy(v12, v9, 4 * (v13 >> 1));
    v16 = &v9[2 * (v13 >> 1)];
    v15 = &v12[4 * (v13 >> 1)];
    for ( i = v13 & 1; i; --i )
    {
      *(_WORD *)v15 = *v16++;
      v15 += 2;
    }
    v14 = v13;
  }
  *(_WORD *)&v12[2 * v14] = 0;
  *a2 = &off_4232E8;
  return a2;
}

_DWORD *__thiscall sub_40E0E0(_DWORD *this, _DWORD *a2, int a3)
{
  _WORD *v3;
  _DWORD *result;
  int v5;
  int v6;
  int v7;
  unsigned char *v8;
  unsigned int v9;
  unsigned int v10;
  unsigned char *v11;
  _WORD *v12;
  int i;
  v3 = (_WORD *)this[1];
  if ( v3 )
  {
    v5 = this[2];
    *a2 = &off_423300;
    a2[1] = 0;
    if ( v5 >= (unsigned int)a3 )
    {
      a2[2] = a3;
      v3 += v5 - a3;
      if ( a3 < 0 )
      {
        v6 = 0;
        if ( v3 && *v3 )
        {
          do
            ++v6;
          while ( v3[v6] );
        }
        a2[2] = v6;
      }
      v5 = a2[2];
    }
    else
    {
      a2[2] = v5;
      if ( v5 < 0 )
      {
        v5 = 0;
        if ( *v3 )
        {
          do
            ++v5;
          while ( v3[v5] );
        }
        a2[2] = v5;
      }
    }
    v7 = ((unsigned int)v5 >> 1) + v5 + 1;
    v8 = eslHeapAllocate(0, 2 * v7, 0);
    v9 = a2[2];
    v10 = 0;
    a2[1] = v8;
    *(_WORD *)v8 = 0;
    a2[3] = v7;
    if ( v9 )
    {
      memcpy(v8, v3, 4 * (v9 >> 1));
      v12 = &v3[2 * (v9 >> 1)];
      v11 = &v8[4 * (v9 >> 1)];
      for ( i = v9 & 1; i; --i )
      {
        *(_WORD *)v11 = *v12++;
        v11 += 2;
      }
      v10 = v9;
    }
    *(_WORD *)&v8[2 * v10] = 0;
    *a2 = &off_4232E8;
    return a2;
  }
  else
  {
    result = a2;
    a2[1] = 0;
    a2[2] = 0;
    a2[3] = 0;
    *a2 = &off_4232E8;
  }
  return result;
}

_DWORD *__thiscall sub_40E1C0(_DWORD *this, _WORD *a2)
{
  int v3;
  unsigned int v4;
  unsigned int v5;
  char *v6;
  char *v7;
  _WORD *v8;
  int i;
  if ( a2 != (_WORD *)this[1] )
  {
    this[2] = 0;
    if ( a2 && *a2 )
    {
      v3 = 0;
      do
        ++v3;
      while ( a2[v3] );
      this[2] = v3;
    }
    (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, (this[2] >> 1) + this[2] + 1);
    v4 = this[2];
    v5 = 0;
    if ( v4 )
    {
      v6 = (char *)this[1];
      memcpy(v6, a2, 4 * (v4 >> 1));
      v8 = &a2[2 * (v4 >> 1)];
      v7 = &v6[4 * (v4 >> 1)];
      for ( i = v4 & 1; i; --i )
      {
        *(_WORD *)v7 = *v8++;
        v7 += 2;
      }
      v5 = v4;
    }
    *(_WORD *)(this[1] + 2 * v5) = 0;
  }
  return this;
}

_DWORD *__thiscall sub_40E230(_DWORD *this, int a2)
{
  unsigned int v3;
  unsigned int i;
  unsigned int v5;
  short v6;
  int v7;
  _DWORD *result;
  v3 = *(_DWORD *)(a2 + 8) + this[2];
  if ( v3 >= this[3] )
    (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, (v3 >> 1) + v3 + 1);
  for ( i = 0; i < *(_DWORD *)(a2 + 8); *(_WORD *)(this[1] + 2 * v5) = v6 )
  {
    v5 = i + this[2];
    v6 = *(_WORD *)(*(_DWORD *)(a2 + 4) + 2 * i++);
  }
  v7 = this[1];
  this[2] = v3;
  result = this;
  *(_WORD *)(v7 + 2 * v3) = 0;
  return result;
}

_DWORD *__thiscall sub_40E2A0(_DWORD *this, _WORD *a2)
{
  unsigned int v2;
  int v4;
  unsigned int v5;
  char *v6;
  char *v7;
  _WORD *v8;
  int i;
  v2 = 0;
  if ( a2 && *a2 )
  {
    do
      ++v2;
    while ( a2[v2] );
  }
  v4 = this[2];
  v5 = this[3];
  this[2] = v4 + v2;
  if ( v4 + v2 >= v5 )
    (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, ((v4 + v2) >> 1) + v4 + v2 + 1);
  if ( (int)v2 > 0 )
  {
    v6 = (char *)(this[1] + 2 * v4);
    memcpy(v6, a2, 4 * (v2 >> 1));
    v8 = &a2[2 * (v2 >> 1)];
    v7 = &v6[4 * (v2 >> 1)];
    for ( i = v2 & 1; i; --i )
    {
      *(_WORD *)v7 = *v8++;
      v7 += 2;
    }
  }
  *(_WORD *)(this[1] + 2 * this[2]) = 0;
  return this;
}

void *__cdecl sub_40E310(void *this, char a2)
{
  sub_40E330(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

void __thiscall sub_40E3F0(int *this)
{
  unsigned int i;
  _DWORD *v3;
  void (__thiscall ***v4)(_DWORD, int);
  int v5;
  int v6;
  int v7;
  *this = (int)&off_4237A0;
  for ( i = 0; i < this[2]; ++i )
  {
    v3 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this[1] + 4 * i)));
    if ( v3 )
    {
      v4 = (void (__thiscall ***)(_DWORD, int))v3[10];
      if ( v4 )
        esl_vcall_dtor(v4, 1);
      v5 = v3[7];
      v3[6] = &off_42320C;
      if ( v5 )
      {
        eslHeapFree(0, v5);
        v3[7] = 0;
      }
      v3[6] = &off_4231FC;
      v6 = v3[1];
      *v3 = &off_42320C;
      if ( v6 )
      {
        eslHeapFree(0, v6);
        v3[1] = 0;
      }
      *v3 = &off_4231FC;
      sub_418160((int)v3);
    }
  }
  sub_409A30(this);
  v7 = this[1];
  *this = (int)&off_423224;
  if ( v7 )
    eslHeapFree(0, v7);
  *this = (int)&off_4231FC;
}

int __thiscall sub_40E4F0(_DWORD *this, unsigned short *a2)
{
  unsigned int v2;
  int result;
  unsigned int v4;
  unsigned short *v5;
  int v6;
  v2 = this[2];
  if ( v2 )
  {
    if ( a2 )
    {
      v4 = 0;
      v5 = a2;
      v6 = this[1] - (_DWORD)a2;
      while ( 1 )
      {
        result = *(unsigned short *)((char *)v5 + v6) - *v5;
        if ( result )
          break;
        ++v4;
        ++v5;
        if ( v4 >= v2 )
          return -a2[v4];
      }
    }
    else
    {
      return *(unsigned short *)this[1];
    }
  }
  else if ( a2 )
  {
    return -*a2;
  }
  else
  {
    return 0;
  }
  return result;
}

char *sub_40E570()
{
  return aEslfileobject;
}

BOOL __stdcall sub_40E580(_BYTE *a1)
{
  return !sub_405520(a1, aEslfileobject) || sub_408970(a1);
}

int __thiscall sub_40E5C0(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aEslfileobject) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

char *sub_40E5F0()
{
  return aErawfile;
}

BOOL __stdcall sub_40E600(_BYTE *a1)
{
  return !sub_405520(a1, aErawfile) || sub_40E580(a1);
}

int __thiscall sub_40E640(void *this, _BYTE *a2)
{
  if ( sub_405520(a2, aErawfile) )
    return sub_40E5C0(this, a2);
  else
    return (int)this;
}

char *sub_40E670()
{
  return aEmemoryfile;
}

BOOL __stdcall sub_40E680(_BYTE *a1)
{
  return !sub_405520(a1, aEmemoryfile) || sub_40E580(a1);
}

int __thiscall sub_40E6C0(void *this, _BYTE *a2)
{
  if ( sub_405520(a2, aEmemoryfile) )
    return sub_40E5C0(this, a2);
  else
    return (int)this;
}

char *__thiscall sub_40E6F0(char *this)
{
  *((_DWORD *)this + 7) = 0;
  *(_DWORD *)this = &off_4237C4;
  InitializeCriticalSection((LPCRITICAL_SECTION)(this + 4));
  return this;
}

void __thiscall sub_40E710(char *this)
{
  *(_DWORD *)this = &off_4237C4;
  DeleteCriticalSection((LPCRITICAL_SECTION)(this + 4));
  *(_DWORD *)this = &off_4231FC;
}

void __thiscall sub_40E730(int this)
{
  EnterCriticalSection((LPCRITICAL_SECTION)(this + 4));
}

void __thiscall sub_40E740(int this)
{
  LeaveCriticalSection((LPCRITICAL_SECTION)(this + 4));
}

int sub_40E750()
{
  return 1;
}

int __thiscall sub_40E760(int this)
{
  sub_40E6F0((char *)this);
  *(_DWORD *)(this + 32) = -1;
  *(_DWORD *)(this + 40) = 0;
  *(_DWORD *)(this + 44) = 0;
  *(_DWORD *)(this + 48) = 0;
  *(_DWORD *)(this + 36) = &off_4231E4;
  *(_DWORD *)(this + 52) = 0;
  *(_DWORD *)this = &off_4237F0;
  return this;
}

void __thiscall sub_40E790(int this)
{
  int v2;
  *(_DWORD *)this = &off_4237F0;
  sub_40EA10((esl_handle *)this);
  v2 = *(_DWORD *)(this + 40);
  *(_DWORD *)(this + 36) = &off_42320C;
  if ( v2 )
  {
    eslHeapFree(0, v2);
    *(_DWORD *)(this + 40) = 0;
  }
  *(_DWORD *)(this + 36) = &off_4231FC;
  sub_40E710((char *)this);
}

int __thiscall sub_40E800(int this, LPCSTR lpFileName, int a3)
{
  DWORD v4;
  DWORD v5;
  DWORD v6;
  esl_handle FileA;
  int v8;
  LPSTR *v9;
  DWORD FullPathNameA;
  _BYTE *v11;
  int v12;
  sub_40EA10((esl_handle *)this);
  v4 = 0;
  v5 = 0;
  v6 = 3;
  if ( (a3 & 1) != 0 )
    v6 = 2;
  if ( (a3 & 2) != 0 )
    v4 = 0x80000000;
  if ( (a3 & 4) != 0 )
    v4 |= 0x40000000u;
  if ( (a3 & 0x10) != 0 )
    v5 = 1;
  if ( (a3 & 0x20) != 0 )
    LOBYTE(v5) = v5 | 2;
  FileA = CreateFileA(lpFileName, v4, v5, 0, v6, 0x80u, 0);
  *(_DWORD *)(this + 32) = FileA;
  if ( FileA == (esl_handle)-1 )
  {
    *(_DWORD *)(this + 28) = 0;
    return 1;
  }
  else
  {
    v8 = this + 36;
    *(_DWORD *)(this + 28) = a3;
    if ( *(_DWORD *)(this + 48) <= 0x100u )
      (((void (__thiscall *)(int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v8 + 16))))(this + 36, 257);
    v9 = (LPSTR *)(this + 52);
    FullPathNameA = GetFullPathNameA(lpFileName, 0x100u, ((LPSTR)(unsigned long)(*(unsigned int *)(this + 40))), (LPSTR *)(this + 52));
    if ( FullPathNameA >= 0x100 )
    {
      if ( FullPathNameA + 1 >= *(_DWORD *)(v8 + 12) )
        (((void (__thiscall *)(int, DWORD))(unsigned long)(*(unsigned int *)(*(_DWORD *)v8 + 16))))(v8, FullPathNameA + 2);
      GetFullPathNameA(lpFileName, FullPathNameA, ((LPSTR)(unsigned long)(*(unsigned int *)(v8 + 4))), v9);
    }
    v11 = ((_BYTE *)(unsigned long)(*(unsigned int *)(v8 + 4)));
    v12 = 0;
    *(_DWORD *)(v8 + 8) = 0;
    if ( *v11 )
    {
      while ( v11[++v12] )
        ;
      *(_DWORD *)(v8 + 8) = v12;
    }
    return 0;
  }
}

int __thiscall sub_40E900(int this, esl_handle hSourceHandle, int a3)
{
  int v4;
  unsigned int v5;
  unsigned int v6;
  esl_handle v7;
  esl_handle CurrentProcess;
  DWORD dwDesiredAccess;
  int v11[7];
  sub_40EA10((esl_handle *)this);
  dwDesiredAccess = 0;
  if ( (a3 & 2) != 0 )
    dwDesiredAccess = 0x80000000;
  if ( (a3 & 4) != 0 )
    dwDesiredAccess |= 0x40000000u;
  memset(&v11[1], 0, 12);
  v11[0] = (int)&off_4231E4;
  v11[6] = 0;
  if ( (int *)(this + 36) != v11 )
  {
    v4 = *(_DWORD *)(this + 36);
    *(_DWORD *)(this + 44) = 0;
    (((void (__thiscall *)(int, _DWORD))(unsigned long)(*(unsigned int *)(v4 + 16))))(this + 36, 0);
    v5 = *(_DWORD *)(this + 44);
    v6 = 0;
    if ( v5 )
    {
      memcpy(((void *)(unsigned long)(*(unsigned int *)(this + 40))), 0, v5);
      v6 = v5;
    }
    *(_BYTE *)(v6 + *(_DWORD *)(this + 40)) = 0;
  }
  *(_DWORD *)(this + 52) = *(_DWORD *)(this + 40);
  CurrentProcess = GetCurrentProcess();
  v7 = GetCurrentProcess();
  if ( DuplicateHandle(v7, hSourceHandle, CurrentProcess, (LPHANDLE)(this + 32), dwDesiredAccess, 1, 0) )
  {
    *(_DWORD *)(this + 28) = a3;
    return 0;
  }
  else
  {
    *(_DWORD *)(this + 28) = 0;
    *(_DWORD *)(this + 32) = -1;
    return 1;
  }
}

void __thiscall sub_40EA10(esl_handle *this)
{
  sub_40E730((int)this);
  if ( this[8] != (esl_handle)-1 )
  {
    CloseHandle(this[8]);
    this[8] = (esl_handle)-1;
  }
  sub_40E740((int)this);
}

int __thiscall sub_40EA40(void *this)
{
  int v1;
  unsigned char *v2;
  int v3;
  int v4;
  unsigned int v5;
  unsigned int v6;
  esl_handle v7;
  void *v9;
  esl_handle CurrentProcess;
  v1 = (int)this;
  sub_40E730((int)this);
  v2 = sub_4089E0(56);
  if ( v2 )
    v3 = sub_40E760((int)v2);
  else
    v3 = 0;
  if ( v3 + 36 != v1 + 36 )
  {
    v4 = *(_DWORD *)(v3 + 36);
    *(_DWORD *)(v3 + 44) = *(_DWORD *)(v1 + 44);
    (((void (__thiscall *)(int, _DWORD))(unsigned long)(*(unsigned int *)(v4 + 16))))(v3 + 36, *(_DWORD *)(v1 + 48));
    v5 = *(_DWORD *)(v3 + 44);
    v6 = 0;
    if ( v5 )
    {
      memcpy(((void *)(unsigned long)(*(unsigned int *)(v3 + 40))), ((const void *)(unsigned long)(*(unsigned int *)(v1 + 40))), v5);
      v1 = (int)this;
      v6 = v5;
    }
    *(_BYTE *)(v6 + *(_DWORD *)(v3 + 40)) = 0;
  }
  *(_DWORD *)(v3 + 52) = *(_DWORD *)(v1 + 40) + *(_DWORD *)(v3 + 40) - *(_DWORD *)(v1 + 52);
  *(_DWORD *)(v3 + 32) = -1;
  CurrentProcess = GetCurrentProcess();
  v9 = ((void *)(unsigned long)(*(unsigned int *)(v1 + 32)));
  v7 = GetCurrentProcess();
  DuplicateHandle(v7, v9, CurrentProcess, (LPHANDLE)(v3 + 32), 0, 1, 2u);
  sub_40E740(v1);
  return v3;
}

DWORD __thiscall sub_40EB00(_DWORD *this, LPVOID lpBuffer, DWORD nNumberOfBytesToRead)
{
  void *v5;
  DWORD NumberOfBytesRead;
  sub_40E730((int)this);
  v5 = (void *)this[8];
  NumberOfBytesRead = 0;
  ReadFile(v5, lpBuffer, nNumberOfBytesToRead, &NumberOfBytesRead, 0);
  sub_40E740((int)this);
  return NumberOfBytesRead;
}

DWORD __thiscall sub_40EB40(_DWORD *this, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite)
{
  void *v5;
  DWORD NumberOfBytesWritten;
  sub_40E730((int)this);
  v5 = (void *)this[8];
  NumberOfBytesWritten = 0;
  WriteFile(v5, lpBuffer, nNumberOfBytesToWrite, &NumberOfBytesWritten, 0);
  sub_40E740((int)this);
  return NumberOfBytesWritten;
}

DWORD __thiscall sub_40EB80(esl_handle *this)
{
  DWORD FileSize;
  sub_40E730((int)this);
  FileSize = GetFileSize(this[8], 0);
  sub_40E740((int)this);
  return FileSize;
}

DWORD __thiscall sub_40EBB0(esl_handle *this, LONG lDistanceToMove, DWORD dwMoveMethod)
{
  DWORD v4;
  sub_40E730((int)this);
  v4 = SetFilePointer(this[8], lDistanceToMove, 0, dwMoveMethod);
  sub_40E740((int)this);
  return v4;
}

DWORD __thiscall sub_40EBE0(esl_handle *this)
{
  DWORD v2;
  sub_40E730((int)this);
  v2 = SetFilePointer(this[8], 0, 0, 1u);
  sub_40E740((int)this);
  return v2;
}

BOOL __thiscall sub_40EC10(esl_handle *this)
{
  return !SetEndOfFile(this[8]);
}

int __thiscall sub_40EC20(_DWORD *this, LPSYSTEMTIME lpSystemTime, LPSYSTEMTIME a3, LPSYSTEMTIME a4)
{
  void *v4;
  struct _FILETIME LocalFileTime;
  struct _FILETIME CreationTime;
  struct _FILETIME LastAccessTime;
  struct _FILETIME LastWriteTime;
  v4 = (void *)this[8];
  if ( v4 == (void *)-1 )
    return 1;
  if ( !GetFileTime(v4, &CreationTime, &LastAccessTime, &LastWriteTime) )
    return 1;
  if ( lpSystemTime )
  {
    FileTimeToLocalFileTime(&CreationTime, &LocalFileTime);
    FileTimeToSystemTime(&LocalFileTime, lpSystemTime);
  }
  if ( a3 )
  {
    FileTimeToLocalFileTime(&LastAccessTime, &LocalFileTime);
    FileTimeToSystemTime(&LocalFileTime, a3);
  }
  if ( a4 )
  {
    FileTimeToLocalFileTime(&LastWriteTime, &LocalFileTime);
    FileTimeToSystemTime(&LocalFileTime, a4);
  }
  return 0;
}

BOOL __thiscall sub_40ECD0(esl_handle *this, SYSTEMTIME *lpSystemTime, SYSTEMTIME *a3, SYSTEMTIME *a4)
{
  struct _FILETIME *v5;
  struct _FILETIME *v6;
  FILETIME *lpCreationTime;
  struct _FILETIME FileTime;
  struct _FILETIME v10;
  struct _FILETIME v11;
  struct _FILETIME v12;
  if ( this[8] == (esl_handle)-1 )
    return 1;
  v5 = 0;
  v6 = 0;
  lpCreationTime = 0;
  if ( lpSystemTime )
  {
    SystemTimeToFileTime(lpSystemTime, &FileTime);
    LocalFileTimeToFileTime(&FileTime, &v10);
    lpCreationTime = &v10;
  }
  if ( a3 )
  {
    SystemTimeToFileTime(a3, &FileTime);
    LocalFileTimeToFileTime(&FileTime, &v11);
    v6 = &v11;
  }
  if ( a4 )
  {
    SystemTimeToFileTime(a4, &FileTime);
    LocalFileTimeToFileTime(&FileTime, &v12);
    v5 = &v12;
  }
  return !SetFileTime(this[8], lpCreationTime, v6, v5);
}

int __thiscall sub_40ED90(int this)
{
  sub_40E6F0((char *)this);
  *(_DWORD *)(this + 32) = 0;
  *(_DWORD *)this = &off_42381C;
  return this;
}

void __thiscall sub_40EDB0(char *this)
{
  *(_DWORD *)this = &off_42381C;
  sub_40EE80((int)this);
  sub_40E710(this);
}

int __thiscall sub_40EE00(_DWORD *this, int a2)
{
  sub_40EE80((int)this);
  sub_40E730((int)this);
  this[9] = 0;
  this[10] = 0;
  this[11] = a2;
  this[8] = eslHeapAllocate(0, a2, 0);
  this[7] = 7;
  sub_40E740((int)this);
  return 0;
}

void __thiscall sub_40EE80(int this)
{
  sub_40E730(this);
  if ( *(_DWORD *)(this + 32) )
  {
    if ( (*(_BYTE *)(this + 28) & 4) != 0 )
      eslHeapFree(0, *(_DWORD *)(this + 32));
    *(_DWORD *)(this + 32) = 0;
    *(_DWORD *)(this + 28) = 0;
  }
  sub_40E740(this);
}

_DWORD *__thiscall sub_40EEC0(_DWORD *this)
{
  unsigned char *v2;
  _DWORD *v3;
  sub_40E730((int)this);
  v2 = sub_4089E0(48);
  if ( v2 )
    v3 = (_DWORD *)sub_40ED90((int)v2);
  else
    v3 = 0;
  sub_40EE00(v3, this[9]);
  (((void (__thiscall *)(_DWORD *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*v3 + 24))))(v3, this[8], this[9]);
  (((void (__thiscall *)(_DWORD *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*v3 + 32))))(v3, 0, 0);
  sub_40E740((int)this);
  return v3;
}

unsigned int __thiscall sub_40EF20(_DWORD *this, float *a2, unsigned int a3)
{
  unsigned int v4;
  int v5;
  unsigned int v6;
  sub_40E730((int)this);
  v4 = a3;
  v5 = this[10];
  v6 = this[9];
  if ( v5 + a3 > v6 )
    v4 = v6 - v5;
  sub_4222D6(a2, (float *)(v5 + this[8]), v4);
  this[10] += v4;
  sub_40E740((int)this);
  return v4;
}

unsigned int __thiscall sub_40EF70(_DWORD *this, float *a2, unsigned int a3)
{
  unsigned int v4;
  unsigned int v5;
  float *v7;
  int v8;
  sub_40E730((int)this);
  v4 = a3 + this[10];
  if ( v4 > this[9] )
  {
    v5 = this[11];
    this[9] = v4;
    if ( v4 > v5 )
    {
      v8 = (v4 + a3 + 4095) & 0xFFFFF000;
      v7 = (float *)this[8];
      this[11] = v8;
      this[8] = eslHeapReallocate(0, v7, v8, 0);
    }
  }
  sub_4222D6((float *)(this[10] + this[8]), a2, a3);
  this[10] += a3;
  sub_40E740((int)this);
  return a3;
}

int __thiscall sub_40EFF0(_DWORD *this)
{
  return this[9];
}

int __thiscall sub_40F000(int this, int a2, int a3)
{
  int v4;
  sub_40E730(this);
  if ( a3 )
  {
    if ( a3 == 1 )
    {
      *(_DWORD *)(this + 40) += a2;
    }
    else if ( a3 == 2 )
    {
      *(_DWORD *)(this + 40) = a2 + *(_DWORD *)(this + 36);
    }
  }
  else
  {
    *(_DWORD *)(this + 40) = a2;
  }
  v4 = *(_DWORD *)(this + 40);
  if ( v4 >= 0 )
  {
    if ( (unsigned int)v4 > *(_DWORD *)(this + 36) && (*(_BYTE *)(this + 28) & 4) != 0 )
      *(_DWORD *)(this + 36) = v4;
    sub_40E740(this);
    return *(_DWORD *)(this + 40);
  }
  else
  {
    *(_DWORD *)(this + 40) = 0;
    sub_40E740(this);
    return *(_DWORD *)(this + 40);
  }
}

int __thiscall sub_40F080(_DWORD *this)
{
  return this[10];
}

int __thiscall sub_40F090(_DWORD *this)
{
  this[9] = this[10];
  return 0;
}

char *sub_40F0A0()
{
  return aEstreamfilebuf;
}

BOOL __stdcall sub_40F0B0(_BYTE *a1)
{
  if ( !sub_405520(a1, aEstreamfilebuf) )
    return 1;
  if ( sub_40E580(a1) )
    return 1;
  return sub_407760(a1);
}

int __thiscall sub_40F100(char *this, _BYTE *a2)
{
  void *v4;
  if ( !sub_405520(a2, aEstreamfilebuf) )
    return (int)this;
  if ( sub_40E580(a2) )
    return sub_40E5C0(this, a2);
  v4 = this + 32;
  if ( sub_407760(a2) )
    return sub_4077A0(v4, a2);
  else
    return 0;
}

int __thiscall sub_40F160(int this)
{
  sub_40E6F0((char *)this);
  sub_407920((_DWORD *)(this + 32));
  *(_DWORD *)(this + 32) = &off_423874;
  *(_DWORD *)this = &off_423848;
  *(_DWORD *)(this + 28) = 6;
  return this;
}

void __thiscall sub_40F1C0(char *this)
{
  _DWORD *v2;
  v2 = this + 32;
  *(_DWORD *)this = &off_423848;
  *v2 = &off_423874;
  sub_407A00(v2);
  sub_40E710(this);
}

int sub_40F210()
{
  unsigned char *v0;
  v0 = sub_4089E0(48);
  if ( v0 )
    return sub_40F160((int)v0);
  else
    return 0;
}

unsigned int __thiscall sub_40F270(_DWORD *this, int a2, unsigned int a3)
{
  return sub_407B80(this + 8, a2, a3);
}

unsigned int __thiscall sub_40F280(_DWORD *this, float *a2, unsigned int a3)
{
  return sub_407D00(this + 8, a2, a3);
}

int __thiscall sub_40F290(_DWORD *this)
{
  return sub_407A90(this + 8);
}

int __thiscall sub_40F2A0(_DWORD *this, unsigned int a2, int a3)
{
  unsigned int v4;
  _DWORD *v5;
  _DWORD v7_obj[2];
  if ( a3 == 2 )
    v4 = sub_407A90(this + 8) + a2;
  else
    v4 = a2;
  v5 = this + 8;
  sub_407AA0(v5, v7_obj, v4);
  sub_407B60((int)v5, v4);
  return 0;
}

int sub_40F2F0()
{
  return 0;
}

char *sub_40F300()
{
  return aEsyncstreamfil;
}

BOOL __stdcall sub_40F310(_BYTE *a1)
{
  return !sub_405520(a1, aEsyncstreamfil) || sub_40E580(a1);
}

int __thiscall sub_40F350(void *this, _BYTE *a2)
{
  if ( sub_405520(a2, aEsyncstreamfil) )
    return sub_40E5C0(this, a2);
  else
    return (int)this;
}

void __thiscall sub_40F3E0(int this)
{
  unsigned int v2;
  _DWORD *v3;
  int *v4;
  int v5;
  *(_DWORD *)this = &off_423884;
  v2 = 0;
  CloseHandle(((esl_handle)(unsigned long)(*(unsigned int *)(this + 52))));
  CloseHandle(((esl_handle)(unsigned long)(*(unsigned int *)(this + 56))));
  v3 = (_DWORD *)(this + 32);
  *(_DWORD *)(this + 32) = &off_4238B0;
  if ( *(_DWORD *)(this + 40) )
  {
    do
    {
      v4 = ((int *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(this + 36) + 4 * v2)));
      if ( v4 )
      {
        eslHeapFree(0, *v4);
        sub_418160((int)v4);
      }
      ++v2;
    }
    while ( v2 < *(_DWORD *)(this + 40) );
  }
  sub_409A30((int *)(this + 32));
  v5 = *(_DWORD *)(this + 36);
  *v3 = &off_423224;
  if ( v5 )
    eslHeapFree(0, v5);
  *v3 = &off_4231FC;
  sub_40E710((char *)this);
}

void __thiscall sub_40F520(int this)
{
  int v2;
  sub_40E730(this);
  SetEvent(((esl_handle)(unsigned long)(*(unsigned int *)(this + 52))));
  v2 = *(_DWORD *)(this + 68);
  *(_DWORD *)(this + 28) = 2;
  *(_DWORD *)(this + 60) = v2;
  sub_40E740(this);
}

_DWORD *__thiscall sub_40F550(_DWORD *this)
{
  unsigned char *v2;
  _DWORD *v3;
  unsigned int i;
  _DWORD *v5;
  v2 = sub_4089E0(48);
  if ( v2 )
    v3 = (_DWORD *)sub_40ED90((int)v2);
  else
    v3 = 0;
  sub_40EE00(v3, this[17]);
  for ( i = 0; i < this[10]; ++i )
  {
    v5 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this[9] + 4 * i)));
    (((void (__thiscall *)(_DWORD *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*v3 + 24))))(v3, *v5, v5[1]);
  }
  (((void (__thiscall *)(_DWORD *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*v3 + 32))))(v3, this[16], 0);
  return v3;
}

int __thiscall sub_40F5C0(int this, _BYTE *a2, unsigned int a3)
{
  void *v4;
  unsigned int v5;
  unsigned int i;
  DWORD v7;
  unsigned int v8;
  int v9;
  _DWORD *v10;
  unsigned int v11;
  int v12;
  _BYTE *v13;
  unsigned int v14;
  int v15;
  esl_bool v16;
  int v18;
  esl_handle Handles[2];
  v18 = 0;
  v4 = ((void *)(unsigned long)(*(unsigned int *)(this + 56)));
  Handles[1] = ((esl_handle)(unsigned long)(*(unsigned int *)(this + 52)));
  Handles[0] = v4;
  sub_40E730(this);
  v5 = a3;
  if ( a3 )
  {
    do
    {
      for ( i = *(_DWORD *)(this + 68) - *(_DWORD *)(this + 64); !i; i = *(_DWORD *)(this + 68) - *(_DWORD *)(this + 64) )
      {
        sub_40E740(this);
        v7 = WaitForMultipleObjects(2u, Handles, 0, 0xFFFFFFFF);
        sub_40E730(this);
        if ( v7 == 1 )
          break;
        ResetEvent(((esl_handle)(unsigned long)(*(unsigned int *)(this + 56))));
      }
      if ( !i )
        break;
      if ( i > v5 )
        i = v5;
      v8 = *(_DWORD *)(this + 64);
      v9 = v8 & 0x3FFF;
      if ( v8 >> 14 >= *(_DWORD *)(this + 40) )
        v10 = 0;
      else
        v10 = ((_DWORD *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(this + 36) + 4 * (v8 >> 14))));
      v11 = v10[1];
      if ( v9 + i > v11 )
        i = v11 - v9;
      v12 = v9 + *v10;
      if ( i )
      {
        v13 = a2;
        v14 = i;
        v15 = v12 - (_DWORD)a2;
        do
        {
          *v13 = v13[v15];
          ++v13;
          --v14;
        }
        while ( v14 );
      }
      v5 = a3 - i;
      v16 = a3 == i;
      a2 += i;
      v18 += i;
      a3 -= i;
      *(_DWORD *)(this + 64) = v8 + i;
    }
    while ( !v16 );
  }
  sub_40E740(this);
  return v18;
}

int __thiscall sub_40F6D0(_DWORD *this, int a2, unsigned int a3)
{
  int v3;
  unsigned int i;
  int v5;
  unsigned int v6;
  unsigned char *v7;
  unsigned char *v8;
  int *v9;
  int v10;
  unsigned int v11;
  _BYTE *v12;
  unsigned int v13;
  int v14;
  int v17;
  int v18;
  v3 = (int)this;
  v17 = 0;
  sub_40E730((int)this);
  for ( i = a3; i; *(_DWORD *)(v3 + 68) += v11 )
  {
    v5 = v3 + 32;
    v18 = *(_DWORD *)(v3 + 68) & 0x3FFF;
    v6 = *(_DWORD *)(v3 + 68) >> 14;
    if ( v6 >= *(_DWORD *)(v3 + 40) )
      v7 = 0;
    else
      v7 = ((unsigned char *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(v3 + 36) + 4 * v6)));
    if ( !v7 )
    {
      v8 = sub_418140(8);
      if ( v8 )
      {
        *(_DWORD *)v8 = eslHeapAllocate(0, 0x4000, 0);
        *((_DWORD *)v8 + 1) = 0;
      }
      else
      {
        v8 = 0;
      }
      v7 = v8;
      if ( v6 < *(_DWORD *)(v5 + 8) )
      {
        v9 = ((int *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(v5 + 4) + 4 * v6)));
        if ( v9 )
        {
          eslHeapFree(0, *v9);
          sub_418160((int)v9);
        }
      }
      if ( v6 >= this[10] )
        sub_409870(this + 8, v6 + 1, 0);
      i = a3;
      *(_DWORD *)(this[9] + 4 * v6) = v8;
      v3 = (int)this;
    }
    v10 = *((_DWORD *)v7 + 1);
    v11 = i;
    if ( i > 0x4000 - v10 )
      v11 = 0x4000 - v10;
    v12 = (_BYTE *)(v18 + *(_DWORD *)v7);
    if ( v11 )
    {
      v13 = v11;
      v14 = a2 - (_DWORD)v12;
      do
      {
        *v12 = v12[v14];
        ++v12;
        --v13;
      }
      while ( v13 );
      v3 = (int)this;
    }
    i -= v11;
    a2 += v11;
    *((_DWORD *)v7 + 1) += v11;
    v17 += v11;
    a3 = i;
  }
  SetEvent(((esl_handle)(unsigned long)(*(unsigned int *)(v3 + 56))));
  sub_40E740(v3);
  return v17;
}

int __thiscall sub_40F830(_DWORD *this)
{
  return this[15];
}

int __thiscall sub_40F840(int this, unsigned int a2, int a3)
{
  unsigned int v4;
  int v5;
  void *v6;
  unsigned int v7;
  DWORD v8;
  esl_handle Handles[2];
  sub_40E730(this);
  v4 = a2;
  if ( a3 == 1 )
  {
    v5 = *(_DWORD *)(this + 64);
  }
  else
  {
    if ( a3 != 2 )
      goto LABEL_7;
    v5 = *(_DWORD *)(this + 60);
    if ( v5 == -1 )
      v5 = *(_DWORD *)(this + 68);
  }
  v4 = v5 + a2;
LABEL_7:
  v6 = ((void *)(unsigned long)(*(unsigned int *)(this + 52)));
  Handles[0] = ((esl_handle)(unsigned long)(*(unsigned int *)(this + 56)));
  v7 = *(_DWORD *)(this + 68);
  Handles[1] = v6;
  if ( v4 <= v7 )
  {
LABEL_10:
    *(_DWORD *)(this + 64) = v4;
  }
  else
  {
    while ( 1 )
    {
      sub_40E740(this);
      v8 = WaitForMultipleObjects(2u, Handles, 0, 0xFFFFFFFF);
      sub_40E730(this);
      if ( v8 == 1 )
        break;
      ResetEvent(((esl_handle)(unsigned long)(*(unsigned int *)(this + 56))));
      if ( v4 <= *(_DWORD *)(this + 68) )
        goto LABEL_10;
    }
  }
  sub_40E740(this);
  return *(_DWORD *)(this + 64);
}

int __thiscall sub_40F8E0(_DWORD *this)
{
  return this[16];
}

int __thiscall sub_40F8F0(void *this)
{
  sub_40F520((int)this);
  return 0;
}

char *__thiscall sub_40F900(char *this, char a2)
{
  sub_40E710(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

void *__thiscall sub_40F920(void *this, char a2)
{
  sub_40E790((int)this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

char *__thiscall sub_40F940(char *this, char a2)
{
  sub_40EDB0(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

char *__thiscall sub_40F960(char *this, char a2)
{
  sub_40F1C0(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

void *__thiscall sub_40F980(void *this, char a2)
{
  sub_40F3E0((int)this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

char *__thiscall sub_40F9A0(char *this, char a2)
{
  return sub_40F960(this - 32, a2);
}

char *sub_40F9B0()
{
  return sub_40F0A0();
}

BOOL __stdcall sub_40F9C0(_BYTE *a1)
{
  return sub_40F0B0(a1);
}

int __thiscall sub_40F9D0(char *this, _BYTE *a2)
{
  return sub_40F100(this - 32, a2);
}

void *__cdecl sub_40F9F0(void *this, char a2)
{
  sub_40FA10(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

int __cdecl sub_40FB80(float a1)
{
  return (int)a1;
}

float *__cdecl sub_40FCD0(float *a1, int a2, float *a3, int a4, int a5)
{
  float *v5;
  int v6;
  float *result;
  unsigned int v8;
  float *v9;
  int v10;
  unsigned int v11;
  double v12;
  int v13;
  float *v14;
  float *v15;
  int v16;
  unsigned int v17;
  double v18;
  float *v19;
  unsigned int v20;
  unsigned int v21;
  float v22;
  float v23;
  float v24;
  float v25;
  float v26;
  float v27;
  float v28;
  float v29;
  float v30;
  float *v31;
  int v32;
  v5 = a3;
  v6 = a5;
  if ( a5 == 2 )
  {
    v22 = *a3 + a3[3];
    v27 = *a3 - a3[3];
    v24 = a3[1] + a3[2];
    result = a1;
    v29 = a3[1] - a3[2];
    *a1 = (v24 + v22) * 0.5;
    a1[2 * a2] = (v22 - v24) * flt_42D9D0;
    v28 = flt_42E9AC * v27;
    v30 = flt_42E9B0 * v29;
    v23 = v30 + v28;
    a1[a2] = v23;
    v25 = (v28 - v30) * flt_42E998;
    v26 = v25 - v23;
    a1[3 * a2] = v26;
  }
  else
  {
    v8 = (unsigned int)(1 << a5) >> 1;
    if ( v8 )
    {
      v9 = &a3[(1 << a5) - 1];
      v10 = a4 + 4 * v8;
      v11 = (unsigned int)(1 << a5) >> 1;
      do
      {
        v12 = *v5++ + *v9;
        v10 += 4;
        --v9;
        --v11;
        *(float *)((char *)v5 + a4 - (_DWORD)a3 - 4) = v12;
        *(float *)(v10 - 4) = *(v5 - 1) - v9[1];
      }
      while ( v11 );
      v5 = a3;
      v6 = a5;
    }
    v32 = v6 - 1;
    sub_40FCD0(a1, 2 * a2, a4, v5, v6 - 1);
    v13 = dword_42836C[v6];
    v14 = &a1[a2];
    v31 = v14;
    if ( v8 )
    {
      v15 = (float *)(a4 + 4 * v8);
      v16 = v13 - (_DWORD)v15;
      v17 = (unsigned int)(1 << a5) >> 1;
      do
      {
        v18 = *(float *)((char *)v15 + v16) * *v15;
        ++v15;
        --v17;
        *(v15 - 1) = v18;
      }
      while ( v17 );
      v14 = v31;
    }
    sub_40FCD0(v14, 2 * a2, a4 + 4 * v8, a4, v32);
    v19 = v14;
    if ( v8 )
    {
      v20 = (unsigned int)(1 << a5) >> 1;
      do
      {
        *v19 = *v19 + *v19;
        v19 += 2 * a2;
        --v20;
      }
      while ( v20 );
    }
    result = v14;
    if ( v8 > 1 )
    {
      v21 = v8 - 1;
      do
      {
        --v21;
        result[2 * a2] = result[2 * a2] - *result;
        result += 2 * a2;
      }
      while ( v21 );
    }
  }
  return result;
}

float *__cdecl sub_40FE80(float *a1, float *a2, int a3, float *a4, int a5)
{
  float *result;
  int v8;
  unsigned int v9;
  int v10;
  float *v11;
  float *v12;
  float *v13;
  int v14;
  double v15;
  esl_bool v16;
  unsigned int j;
  double v18;
  unsigned int k;
  double v20;
  unsigned int v21;
  float *v22;
  int v23;
  float *v24;
  double v25;
  double v26;
  float v27;
  int v28;
  float v29;
  float v30;
  float v31;
  float v32;
  float v33;
  float v34;
  float v35;
  float v36;
  float v37;
  float v38;
  float v39;
  int i;
  unsigned int v41;
  float *v42;
  int v43;
  int v44;
  if ( a5 == 2 )
  {
    v29 = flt_42D9D0 * a2[2 * a3];
    v31 = v29 + *a2;
    v33 = *a2 - v29;
    v27 = flt_42E9AC * a2[a3];
    result = a1;
    v30 = flt_42E9B0 * a2[3 * a3];
    v35 = v30 + v27;
    v37 = (v27 - v30) * flt_42E998;
    v38 = v37 - v35;
    *a1 = v35 + v31;
    a1[3] = v31 - v35;
    a1[1] = v38 + v33;
    a1[2] = v33 - v38;
  }
  else
  {
    v8 = 1 << a5;
    v43 = 2 * a3;
    v28 = a5 - 1;
    v9 = (unsigned int)(1 << a5) >> 1;
    sub_40FE80(a1, a2, 2 * a3, a4, a5 - 1);
    v10 = dword_42836C[a5];
    v11 = &a1[v9];
    v42 = &a2[a3];
    if ( v9 )
    {
      v41 = v9;
      v12 = v42;
      v44 = 4 * v43;
      v13 = a4;
      v14 = v10 - (_DWORD)a4;
      for ( i = v14; ; v14 = i )
      {
        v15 = *(float *)((char *)v13++ + v14) * *v12;
        v12 = (float *)((char *)v12 + v44);
        v16 = v41 == 1;
        *(v13 - 1) = v15;
        --v41;
        if ( v16 )
          break;
      }
    }
    sub_40FCD0(&a1[v9], 1, a4, (int)&a4[v9], v28);
    for ( j = 0; j < v9; v11[j - 1] = v18 )
    {
      v18 = v11[j] + v11[j];
      ++j;
    }
    for ( k = 1; k < v9; v11[k - 1] = v20 )
    {
      v20 = v11[k] - v11[k - 1];
      ++k;
    }
    v21 = v9 >> 1;
    result = 0;
    if ( v21 )
    {
      v22 = v11;
      v23 = (int)&a1[v8 - 1];
      v24 = v11 - 1;
      do
      {
        v25 = *v22 + a1[(_DWORD)result];
        result = (float *)((char *)result + 1);
        ++v22;
        --v24;
        v23 -= 4;
        v32 = v25;
        v39 = a1[(_DWORD)result - 1] - *(v22 - 1);
        v34 = *(float *)(v23 + 4) + v24[1];
        v26 = v24[1] - *(float *)(v23 + 4);
        a1[(_DWORD)result - 1] = v32;
        v24[1] = v34;
        v36 = v26;
        *(v22 - 1) = v36;
        *(float *)(v23 + 4) = v39;
      }
      while ( (unsigned int)result < v21 );
    }
  }
  return result;
}

char *sub_4106C0()
{
  return aErisadecodecon;
}

BOOL __stdcall sub_4106D0(_BYTE *a1)
{
  return !sub_405520(a1, aErisadecodecon) || sub_408970(a1);
}

int __thiscall sub_410710(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aErisadecodecon) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

_DWORD *__thiscall sub_410740(_DWORD *this, int a2)
{
  *this = &off_423AE4;
  this[1] = 0;
  this[3] = (a2 + 3) & 0xFFFFFFFC;
  this[4] = 0;
  this[5] = eslHeapAllocate(0, a2, 0);
  this[7] = 0;
  this[8] = 0;
  this[9] = 0;
  this[13] = 0;
  this[19] = 0;
  this[22] = 0;
  this[24] = 0;
  this[25] = 0;
  this[26] = 0;
  this[27] = 0;
  this[29] = 0;
  this[30] = 0;
  return this;
}

int __thiscall sub_410890(_DWORD *this, int a2)
{
  int result;
  result = a2;
  this[8] = 0;
  this[7] = a2;
  return result;
}

int __thiscall sub_4108B0(_DWORD *this, int a2)
{
  int result;
  result = a2;
  this[7] = 0;
  this[8] = a2;
  return result;
}

int __thiscall sub_4108D0(_DWORD *this, int a2, int a3)
{
  int v4;
  int v6;
  v4 = this[7];
  if ( v4 )
    return (((int (__thiscall *)(int, int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v4 + 20))))(v4, a2, a3);
  v6 = this[8];
  if ( v6 )
    return (((int (__thiscall *)(int, int, int))(unsigned long)(*(unsigned int *)(v6 + 36))))(v6, a2, a3);
  nullsub_1(&unk_4283B4);
  return 0;
}

int __thiscall sub_410900(int *this)
{
  int v2;
  unsigned int v3;
  unsigned int v5;
  _BYTE *v6;
  unsigned short v7;
  int v8;
  int v9;
  int v10;
  int v11;
  int v12;
  int v13;
  if ( !this[1] )
  {
    if ( !this[4] )
    {
      v2 = *this;
      v13 = this[3];
      v12 = this[5];
      this[6] = v12;
      v3 = (((int (__thiscall *)(int *, int, int))(unsigned long)(*(unsigned int *)(v2 + 16))))(this, v12, v13);
      this[4] = v3;
      if ( !v3 )
        return 1;
      if ( (v3 & 3) != 0 )
      {
        v5 = v3 - (v3 & 3) + 4;
        this[4] = v5;
        if ( v3 < v5 )
          memset((void *)(v3 + this[5]), 0, 4 - (v3 & 3));
      }
    }
    v6 = (_BYTE *)this[6];
    this[1] = 32;
    HIBYTE(v7) = *v6;
    v8 = (unsigned char)v6[2];
    LOBYTE(v7) = v6[1];
    v6 += 4;
    v9 = v8 | (v7 << 8);
    v10 = (unsigned char)*(v6 - 1);
    this[6] = (int)v6;
    v11 = this[4];
    this[2] = v10 | (v9 << 8);
    this[4] = v11 - 4;
  }
  return 0;
}

int __thiscall sub_4109A0(int *this)
{
  int result;
  int v3;
  int v4;
  int v5;
  if ( sub_410900(this) )
    return 1;
  v3 = this[2];
  v4 = 2 * v3;
  result = v3 >> 31;
  v5 = this[1] - 1;
  this[2] = v4;
  this[1] = v5;
  return result;
}

int __thiscall sub_4109D0(int *this, int a2)
{
  int v2;
  int i;
  int v5;
  int v6;
  unsigned int v7;
  int v8;
  v2 = a2;
  for ( i = 0; v2; a2 = v2 )
  {
    if ( sub_410900(this) )
      break;
    v5 = this[1];
    v6 = v2;
    if ( v2 > v5 )
      v6 = this[1];
    v7 = (unsigned int)this[2] >> (32 - v6);
    v8 = this[2] << v6;
    this[1] = v5 - v6;
    i = v7 | (i << v6);
    v2 = a2 - v6;
    this[2] = v8;
  }
  return i;
}

int __thiscall sub_410A70(int this)
{
  int result;
  int v3;
  int v4;
  int v5;
  int v6;
  int v7;
  int v8;
  int v9;
  int v10;
  int i;
  int v12;
  unsigned int v13;
  unsigned int v14;
  int v15;
  if ( sub_410900((int *)this) )
    return 0;
  v3 = *(_DWORD *)(this + 8);
  --*(_DWORD *)(this + 4);
  *(_DWORD *)(this + 8) = 2 * v3;
  if ( v3 >= 0 )
    return 1;
  if ( sub_410900((int *)this) )
    return 0;
  if ( (~*(_DWORD *)(this + 8) & 0x55000000) != 0 && (v4 = *(_DWORD *)(this + 4), v4 >= 8) )
  {
    v5 = 2 * *(unsigned char *)(this + 11);
    v6 = (unsigned char)byte_4238E1[v5];
    v7 = *(_DWORD *)(this + 8) << v6;
    v8 = v4 - v6;
    v9 = (unsigned char)byte_4238E0[v5];
    *(_DWORD *)(this + 4) = v8;
    result = v9;
    *(_DWORD *)(this + 8) = v7;
  }
  else
  {
    v10 = 0;
    for ( i = 2; ; i *= 2 )
    {
      while ( 1 )
      {
        v12 = *(_DWORD *)(this + 4);
        if ( v12 < 2 )
          break;
        v13 = *(_DWORD *)(this + 8);
        *(_DWORD *)(this + 4) = v12 - 2;
        *(_DWORD *)(this + 8) = 4 * v13;
        v10 = (v13 >> 31) | (2 * v10);
        if ( (v13 & 0x40000000) == 0 )
          return i + v10;
        i *= 2;
      }
      if ( sub_410900((int *)this) )
        return 0;
      v14 = *(_DWORD *)(this + 8);
      v10 = (2 * v10) | (v14 >> 31);
      --*(_DWORD *)(this + 4);
      *(_DWORD *)(this + 8) = 2 * v14;
      if ( sub_410900((int *)this) )
        return 0;
      v15 = *(_DWORD *)(this + 8);
      --*(_DWORD *)(this + 4);
      *(_DWORD *)(this + 8) = 2 * v15;
      if ( v15 >= 0 )
        break;
    }
    return i + v10;
  }
  return result;
}

int __thiscall sub_410B80(int *this, _BYTE *a2, unsigned int a3)
{
  int result;
  unsigned int v6;
  unsigned int v7;
  char v8;
  char v9;
  int v10;
  int v11;
  v11 = 0;
  if ( this[11] || (result = sub_410A70((int)this), (this[11] = result) != 0) )
  {
    while ( 1 )
    {
      v6 = this[11];
      if ( v6 > a3 )
        v6 = a3;
      v7 = a3 - v6;
      this[11] -= v6;
      a3 -= v6;
      if ( this[10] )
        break;
      v11 += v6;
      do
      {
        *a2++ = 0;
        --v6;
      }
      while ( v6 );
LABEL_12:
      if ( !v7 )
      {
        if ( !this[11] )
          this[10] = ~this[10];
        return v11;
      }
      this[10] = ~this[10];
      v10 = sub_410A70((int)this);
      this[11] = v10;
      if ( !v10 )
        return v11;
    }
    while ( 1 )
    {
      v8 = sub_4109A0(this);
      v9 = sub_410A70((int)this);
      if ( !v9 )
        return v11;
      *a2++ = (v8 ^ v9) - v8;
      --v6;
      ++v11;
      if ( !v6 )
      {
        v7 = a3;
        goto LABEL_12;
      }
    }
  }
  return result;
}

int __thiscall sub_410CC0(int *this, int a2)
{
  int v3;
  unsigned int v4;
  int v5;
  int v6;
  int result;
  int v8;
  if ( *(_DWORD *)(a2 + 5128) != 0x8000 )
  {
    v3 = *(_DWORD *)(a2 + 4100);
    do
    {
      if ( sub_410900(this) )
        return 0x7FFFFFFF;
      v4 = this[2];
      v5 = 2 * v4;
      v6 = v3 + (v4 >> 31);
      --this[1];
      this[2] = v5;
      v3 = *(_DWORD *)(a2 + 8 * v6 + 4);
    }
    while ( v3 >= 0 );
    sub_404520(a2, v6);
    result = v3 & 0x7FFFFFFF;
    if ( (v3 & 0x7FFFFFFF) != 0x7FFFFFFF )
      return result;
  }
  v8 = sub_4109D0(this, 8);
  sub_4046A0(a2, v8);
  return v8;
}

int __thiscall sub_410D50(int *this, int a2)
{
  int v3;
  unsigned int v4;
  int v5;
  int v6;
  int result;
  int v8;
  int v9;
  if ( *(_DWORD *)(a2 + 5128) != 0x8000 )
  {
    v3 = *(_DWORD *)(a2 + 4100);
    while ( !sub_410900(this) )
    {
      v4 = this[2];
      v5 = 2 * v4;
      v6 = v3 + (v4 >> 31);
      --this[1];
      this[2] = v5;
      v3 = *(_DWORD *)(a2 + 8 * v6 + 4);
      if ( v3 < 0 )
      {
        sub_404520(a2, v6);
        result = v3 & 0x7FFFFFFF;
        if ( (v3 & 0x7FFFFFFF) != 0x7FFFFFFF )
          return result;
        goto LABEL_6;
      }
    }
    return 0x7FFFFFFF;
  }
LABEL_6:
  v8 = sub_410A70((int)this);
  v9 = v8;
  if ( v8 == -1 )
    return 0x7FFFFFFF;
  sub_4046A0(a2, v8);
  return v9;
}

unsigned int __thiscall sub_410DE0(int *this, int a2, unsigned int a3)
{
  unsigned int v4;
  signed int v5;
  int v6;
  unsigned int v7;
  int v8;
  unsigned char v9;
  int v10;
  int v11;
  unsigned int v12;
  v4 = 0;
  v5 = this[11];
  v6 = this[12];
  if ( v5 )
  {
    v7 = this[11];
    if ( v5 > (int)a3 )
      v7 = a3;
    this[11] = v5 - v7;
    do
    {
      ++v4;
      --v7;
      *(_BYTE *)(v4 + a2 - 1) = 0;
    }
    while ( v7 );
  }
  if ( v4 < a3 )
  {
    do
    {
      v8 = sub_410CC0(this, v6);
      v9 = v8;
      if ( v8 == 0x7FFFFFFF )
        break;
      *(_BYTE *)(++v4 + a2 - 1) = v8;
      if ( v8 )
        goto LABEL_16;
      v10 = sub_410D50(this, *(_DWORD *)(this[13] + 1024));
      if ( v10 == 0x7FFFFFFF )
        break;
      v11 = v10 - 1;
      if ( !v11 )
      {
LABEL_16:
        v12 = a3;
      }
      else
      {
        v12 = a3;
        this[11] = v11;
        if ( v11 + v4 > a3 )
          v11 = a3 - v4;
        this[11] -= v11;
        if ( v11 > 0 )
        {
          do
          {
            ++v4;
            --v11;
            *(_BYTE *)(v4 + a2 - 1) = 0;
          }
          while ( v11 );
        }
      }
      v6 = *(_DWORD *)(this[13] + 4 * v9);
    }
    while ( v4 < v12 );
  }
  this[12] = v6;
  return v4;
}

_WORD *__thiscall sub_410F40(int this)
{
  int v2;
  int v3;
  _DWORD *v4;
  int v5;
  _DWORD *v6;
  int v7;
  int v8;
  int v9;
  _WORD *result;
  if ( !*(_DWORD *)(this + 76) )
    *(_DWORD *)(this + 76) = eslHeapAllocate(0, 3221040, 0);
  v2 = *(_DWORD *)(this + 76);
  *(_DWORD *)(this + 72) = 0;
  *(_DWORD *)(this + 68) = 0;
  v3 = *(_DWORD *)(this + 76);
  *(_DWORD *)v3 = v2 + 9776;
  *(_DWORD *)(v3 + 4) = 0;
  sub_404970((char *)(v3 + 16));
  v4 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this + 76)));
  v5 = 0;
  v6 = v4 + 396;
  do
  {
    ++v6;
    v7 = v5 + *v4;
    v5 += 1568;
    *(v6 - 1) = v7;
  }
  while ( v5 < 3211264 );
  *(_DWORD *)(this + 56) = sub_4109D0((int *)this, 32);
  v8 = *(_DWORD *)(this + 88);
  *(_DWORD *)(this + 60) = 0xFFFF;
  *(_DWORD *)(this + 64) = 0;
  if ( !v8 )
    *(_DWORD *)(this + 88) = eslHeapAllocate(0, 0x10000, 0);
  if ( !*(_DWORD *)(this + 96) )
    *(_DWORD *)(this + 96) = eslHeapAllocate(0, 263168, 0);
  sub_422210(((unsigned char *)(unsigned long)(*(unsigned int *)(this + 88))), 0, 0x10000u);
  sub_422210(((unsigned char *)(unsigned long)(*(unsigned int *)(this + 96))), 0, 0x40400u);
  v9 = *(_DWORD *)(this + 100);
  *(_DWORD *)(this + 92) = 0;
  if ( !v9 )
    *(_DWORD *)(this + 100) = eslHeapAllocate(0, 1568, 0);
  if ( !*(_DWORD *)(this + 104) )
    *(_DWORD *)(this + 104) = eslHeapAllocate(0, 1568, 0);
  if ( !*(_DWORD *)(this + 108) )
    *(_DWORD *)(this + 108) = eslHeapAllocate(0, 1568, 0);
  sub_404970(((char *)(unsigned long)(*(unsigned int *)(this + 100))));
  sub_404970(((char *)(unsigned long)(*(unsigned int *)(this + 104))));
  result = sub_404970(((char *)(unsigned long)(*(unsigned int *)(this + 108))));
  *(_DWORD *)(this + 80) = 0;
  *(_DWORD *)(this + 36) = sub_411260;
  return result;
}

int __thiscall sub_411080(void *this, int *a2)
{
  int v2;
  int v3;
  v2 = sub_4110B0((int)this, a2);
  if ( v2 < 0 )
    return -1;
  v3 = SHIWORD(a2[v2 + 4]);
  sub_404A50(a2, v2);
  return v3;
}

int __thiscall sub_4110B0(int this, int *a2)
{
  unsigned int v3;
  int v4;
  unsigned int v5;
  unsigned short v6;
  unsigned short *v7;
  unsigned short v8;
  int v9;
  unsigned int v10;
  int v11;
  int v12;
  int v13;
  int result;
  int v15;
  v4 = *(_DWORD *)(this + 56);
  v3 = *a2;
  v5 = (unsigned int)(v4 * *a2) / *(_DWORD *)(this + 60);
  if ( v5 >= 0x2000 )
    return -1;
  v6 = *((_WORD *)a2 + 8);
  v7 = (unsigned short *)(a2 + 4);
  v8 = 0;
  v15 = 0;
  if ( (unsigned short)v5 >= v6 )
  {
    while ( 1 )
    {
      LOWORD(v5) = v5 - v6;
      v8 += v6;
      v7 += 2;
      if ( ++v15 >= (unsigned int)a2[1] )
        return -1;
      v6 = *v7;
      if ( (unsigned short)v5 < *v7 )
      {
        v3 = *a2;
        break;
      }
    }
  }
  v9 = *(_DWORD *)(this + 60);
  *(_DWORD *)(this + 56) = v4 - (v9 * v8 + v3 - 1) / v3;
  v10 = v9 * (unsigned int)v6 / v3;
  *(_DWORD *)(this + 60) = v10;
  if ( (v10 & 0x8000) == 0 )
  {
    do
    {
      v11 = sub_4109A0((int *)this);
      if ( v11 == 1 )
      {
        v12 = *(_DWORD *)(this + 64) + 1;
        *(_DWORD *)(this + 64) = v12;
        if ( v12 >= 256 )
          return -1;
        LOBYTE(v11) = 0;
      }
      v13 = 2 * *(_DWORD *)(this + 60);
      *(_DWORD *)(this + 56) = (2 * *(_DWORD *)(this + 56)) | v11 & 1;
      *(_DWORD *)(this + 60) = v13;
    }
    while ( (v13 & 0x8000) == 0 );
  }
  result = v15;
  *(_WORD *)(this + 58) = 0;
  return result;
}

unsigned int __thiscall sub_4111A0(int this, int a2, unsigned int a3)
{
  unsigned int v3;
  unsigned int v5;
  int *v6;
  unsigned int v7;
  unsigned int v8;
  void *v9;
  int v10;
  int v11;
  int v12;
  int *v13;
  int *i;
  v3 = a3;
  v5 = 0;
  v6 = ((int *)(unsigned long)(*(unsigned int *)(this + 112)));
  for ( i = v6; v5 < a3; v3 = a3 )
  {
    v7 = *(_DWORD *)(this + 44);
    if ( v7 )
    {
      v8 = v3 - v5;
      if ( v8 > v7 )
        v8 = *(_DWORD *)(this + 44);
      *(_DWORD *)(this + 44) = v7 - v8;
      if ( v8 )
      {
        memset((void *)(a2 + v5), 0, 4 * (v8 >> 2));
        v9 = (void *)(a2 + v5 + 4 * (v8 >> 2));
        v5 += v8;
        memset(v9, 0, v8 & 3);
        v6 = i;
      }
    }
    else
    {
      v10 = sub_4110B0(this, v6);
      if ( v10 < 0 )
        break;
      v11 = SHIWORD(v6[v10 + 4]);
      sub_404A50(v6, v10);
      ++v5;
      *(_BYTE *)(a2 + v5 - 1) = v11;
      if ( !v11 )
      {
        v12 = sub_4110B0(this, ((int *)(unsigned long)(*(unsigned int *)(this + 108))));
        if ( v12 < 0 )
          break;
        v13 = ((int *)(unsigned long)(*(unsigned int *)(this + 108)));
        *(_DWORD *)(this + 44) = SHIWORD(v13[v12 + 4]);
        sub_404A50(v13, v12);
      }
      v6 = ((int *)(unsigned long)(*(unsigned int *)(*(_DWORD *)(this + 116) + 4 * v11)));
      i = v6;
    }
  }
  *(_DWORD *)(this + 112) = v6;
  return v5;
}

int __thiscall sub_411260(int this, unsigned char *a2, unsigned int a3)
{
  unsigned int v4;
  unsigned int v5;
  _DWORD *v6;
  int result;
  int v8;
  int v9;
  unsigned char v10;
  int v11;
  int v12;
  int v13;
  int v14;
  _DWORD *v15;
  int v16;
  int v17;
  int *v18;
  int v19;
  short v20;
  int v21;
  int v22;
  int *v23;
  int v24;
  int v25;
  int v26;
  _DWORD *v27;
  int v28;
  int v29;
  int v30;
  int v31;
  int v32;
  int v33;
  char v34;
  int v35;
  short v36;
  int v37;
  int v38;
  int v39;
  int v40;
  int v41;
  int v42;
  int v43;
  _DWORD *v44;
  int *v45;
  _WORD *v46;
  _WORD *v47;
  unsigned short v48;
  int v49;
  _WORD *v50;
  int v51;
  unsigned int v52;
  int v53;
  int v54;
  _DWORD *v55;
  unsigned char v56;
  int *v57;
  int v58;
  v4 = a3;
  v5 = 0;
  v6 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this + 76)));
  v52 = 0;
  v55 = v6;
  if ( !a3 )
    return 0;
  while ( 1 )
  {
    if ( *(int *)(this + 80) > 0 )
    {
      v8 = *(_DWORD *)(this + 80);
      if ( v8 > v4 - v5 )
        v8 = v4 - v5;
      v9 = *(_DWORD *)(this + 88);
      v10 = *(_BYTE *)((unsigned short)(*(_DWORD *)(this + 92) - 1) + v9);
      if ( v8 > 0 )
      {
        v11 = v8;
        do
        {
          v12 = *(_DWORD *)(this + 84);
          v56 = v10;
          if ( v12 >= 0 )
          {
            v10 = *(_BYTE *)(v12 + v9);
            *(_DWORD *)(this + 84) = v12 + 1;
            v56 = v10;
            *(_WORD *)(this + 86) = 0;
          }
          *(_BYTE *)(this + *(_DWORD *)(this + 72) + 68) = v10;
          *(_DWORD *)(this + 72) = ((unsigned char)*(_DWORD *)(this + 72) + 1) & 3;
          v13 = *(_DWORD *)(this + 96);
          v14 = *(_DWORD *)(v13 + 1028 * v56);
          v15 = (_DWORD *)(v13 + 1028 * v56);
          v16 = *(_DWORD *)(this + 92);
          v15[v14 + 1] = v16++;
          *v15 = (unsigned char)(*v15 + 1);
          v9 = *(_DWORD *)(this + 88);
          *(_DWORD *)(this + 92) = v16;
          *(_WORD *)(this + 94) = 0;
          *(_BYTE *)(v9 + v16 - 1) = v10;
          *a2 = v10;
          --v11;
          ++a2;
        }
        while ( v11 );
      }
      *(_DWORD *)(this + 80) -= v8;
      v52 += v8;
      goto LABEL_48;
    }
    v17 = 0;
    v18 = v6 + 4;
    v19 = *(_DWORD *)(this + 72) - 1;
    do
    {
      v20 = HIWORD(v18[(*(unsigned char *)((v19 & 3) + this + 68) >> byte_423270[4 * v17]) + 264]);
      if ( v20 < 0 )
        break;
      v18 = (int *)(*v6 + 1568 * v20);
      ++v17;
      LOBYTE(v19) = v19 - 1;
    }
    while ( v17 < 4 );
    v53 = v17;
    v21 = sub_4110B0(this, v18);
    if ( v21 < 0 )
      return v52;
    v22 = SHIWORD(v18[v21 + 4]);
    sub_404A50(v18, v21);
    if ( v22 != -1 )
      goto LABEL_22;
    v23 = v6 + 4;
    if ( v18 != v23 )
    {
      v24 = sub_4110B0(this, v23);
      if ( v24 < 0 )
        return v52;
      v22 = SHIWORD(v55[v24 + 8]);
      sub_404A50(v23, v24);
      if ( v22 != -1 )
      {
        sub_404AE0(v18, v22);
LABEL_22:
        *(_BYTE *)(this + *(_DWORD *)(this + 72) + 68) = v22;
        v25 = *(_DWORD *)(this + 96);
        v58 = ((unsigned char)*(_DWORD *)(this + 72) + 1) & 3;
        *(_DWORD *)(this + 72) = v58;
        v26 = *(_DWORD *)(v25 + 1028 * (unsigned char)v22);
        v27 = (_DWORD *)(v25 + 1028 * (unsigned char)v22);
        v28 = *(_DWORD *)(this + 92);
        v27[v26 + 1] = v28++;
        *v27 = (unsigned char)(*v27 + 1);
        v29 = *(_DWORD *)(this + 88);
        *(_DWORD *)(this + 92) = v28;
        *(_WORD *)(this + 94) = 0;
        *(_BYTE *)(v28 + v29 - 1) = v22;
        *a2++ = v22;
        ++v52;
        if ( v55[1] < 0x800u && v53 < 4 )
        {
          v30 = (unsigned char)v22 >> byte_423270[4 * v53];
          v31 = dword_423280[v53];
          if ( (unsigned short)++LOWORD(v18[v30 + 264]) >= v31 )
          {
            v57 = v18;
            v32 = (int)(v55 + 4);
            v33 = 0;
            if ( v53 >= 0 )
            {
              v34 = v58 - 1;
              while ( 1 )
              {
                v35 = *(unsigned char *)((v34 & 3) + this + 68) >> byte_423270[4 * v33];
                v36 = *(_WORD *)(v32 + 4 * v35 + 1058);
                if ( v36 < 0 )
                  break;
                v32 = *v55 + 1568 * v36;
                ++v33;
                --v34;
                if ( v33 > v53 )
                  goto LABEL_48;
              }
              if ( v33 <= v53 && *(short *)(v32 + 4 * v35 + 1058) < 0 )
              {
                v41 = v55[1];
                v42 = *v55;
                *(_WORD *)(v32 + 4 * v35 + 1058) = v41;
                v43 = 0;
                v54 = 0;
                v44 = (_DWORD *)(v42 + 1568 * v41);
                v45 = v57;
                ++v55[1];
                *v44 = 0;
                if ( v57[1] > 0 )
                {
                  v46 = (_WORD *)v44 + 9;
                  v47 = (_WORD *)v57 + 9;
                  do
                  {
                    v48 = *(v47 - 1) >> 4;
                    if ( v48 && *v47 != 0xFFFF )
                    {
                      *v44 += v48;
                      v45 = v57;
                      *(v46 - 1) = v48;
                      *v46 = *v47;
                      ++v43;
                      v46 += 2;
                    }
                    v47 += 2;
                    ++v54;
                  }
                  while ( v54 < v45[1] );
                }
                v49 = v43 + 1;
                ++*v44;
                LOWORD(v44[v49 + 3]) = 1;
                HIWORD(v44[v49 + 3]) = -1;
                v44[1] = v49;
                v50 = (_WORD *)v44 + 529;
                v51 = 128;
                do
                {
                  *(v50 - 1) = 0;
                  *v50 = -1;
                  v50 += 2;
                  --v51;
                }
                while ( v51 );
              }
            }
          }
        }
        goto LABEL_48;
      }
    }
    v37 = sub_411080((void *)this, ((int *)(unsigned long)(*(unsigned int *)(this + 104))));
    v38 = v37;
    if ( v37 == -1 )
      return v52;
    v39 = v37 ? sub_411080((void *)this, ((int *)(unsigned long)(*(unsigned int *)(this + 100)))) : sub_411080((void *)this, ((int *)(unsigned long)(*(unsigned int *)(this + 108))));
    if ( v39 == -1 )
      return v52;
    v40 = *(unsigned char *)((unsigned short)(*(_DWORD *)(this + 92) - 1) + *(_DWORD *)(this + 88));
    *(_DWORD *)(this + 80) = v39;
    if ( v38 )
      *(_DWORD *)(this + 84) = (unsigned short)(*(_DWORD *)(*(_DWORD *)(this + 96)
                                                            + 1028 * v40
                                                            + 4
                                                            * (unsigned char)(*(_DWORD *)(*(_DWORD *)(this + 96)
                                                                                          + 1028 * v40)
                                                                              - v38)
                                                            + 4)
                                                + 1);
    else
      *(_DWORD *)(this + 84) = -1;
LABEL_48:
    v4 = a3;
    result = v52;
    v5 = v52;
    if ( v52 >= a3 )
      return result;
    v6 = v55;
  }
}

_DWORD *__thiscall sub_411680(_DWORD *this, _BYTE *a2)
{
  unsigned char *v3;
  _DWORD *v4;
  _DWORD *result;
  _DWORD *v6;
  int v7;
  unsigned int v8;
  _DWORD *v9;
  int v10;
  int v11;
  int v12;
  int v13;
  _DWORD *v14;
  char v15;
  char v16;
  unsigned int v17;
  char v18;
  unsigned int v19;
  int v20;
  int v21;
  if ( !this[30] )
  {
    v3 = sub_4089E0(120);
    if ( v3 )
      v4 = sub_404B90(v3);
    else
      v4 = 0;
    this[30] = v4;
  }
  if ( a2 && *a2 )
    result = sub_403AD0((_DWORD *)(this[30] + 4), a2);
  else
    result = sub_403AD0((_DWORD *)(this[30] + 4), byte_4283EE);
  v6 = (_DWORD *)this[30];
  if ( (int)v6[3] < 32 )
  {
    v7 = v6[3];
    v8 = v6[4];
    v9 = v6 + 1;
    v9[2] = v7 + 1;
    if ( v7 + 1 >= v8 )
      (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*v9 + 16))))(v9, ((unsigned int)(v7 + 1) >> 1) + v7 + 1 + 1);
    *(_BYTE *)(v9[2] + v9[1] - 1) = 27;
    result = (_DWORD *)v9[2];
    v10 = *(_DWORD *)(this[30] + 12);
    *((_BYTE *)result + v9[1]) = 0;
    v21 = v10;
    v11 = v10;
    if ( v10 < 32 )
    {
      while ( 1 )
      {
        v12 = this[30];
        v13 = *(_DWORD *)(v12 + 8);
        v14 = (_DWORD *)(v12 + 4);
        v15 = *(_BYTE *)(v13 + v11 - 1);
        v16 = *(_BYTE *)(v11 % v10 + v13);
        v17 = v14[3];
        v18 = v15 + v16;
        v19 = v14[2] + 1;
        v14[2] = v19;
        if ( v19 >= v17 )
          (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*v14 + 16))))(v14, (v19 >> 1) + v19 + 1);
        ++v11;
        *(_BYTE *)(v14[2] + v14[1] - 1) = v18;
        result = (_DWORD *)v14[2];
        *((_BYTE *)result + v14[1]) = 0;
        if ( v11 >= 32 )
          break;
        v10 = v21;
      }
    }
  }
  v20 = this[30];
  this[31] = 32;
  bshf_perm_reset();
  this[9] = sub_4117D0;
  *(_DWORD *)(v20 + 20) = 0;
  return result;
}

unsigned int __thiscall sub_4117D0(int *this, int a2, unsigned int a3)
{
  unsigned int v3;
  int v5;
  int v6;
  int v7;
  _BYTE *v8;
  int v9;
  int v10;
  int v12;
  int v13;
  v3 = 0;
  if ( a3 )
  {
    while ( (unsigned int)this[31] < 0x20 )
    {
LABEL_8:
      v10 = this[31];
      *(_BYTE *)(++v3 + a2 - 1) = *(_BYTE *)(this[30] + v10 + 24);
      this[31] = v10 + 1;
      if ( v3 >= a3 )
        return v3;
    }
    v5 = 0;
    while ( 1 )
    {
      if ( !this[4] )
      {
        v6 = *this;
        v13 = this[3];
        v12 = this[5];
        this[6] = v12;
        v7 = (((int (__thiscall *)(int *, int, int))(unsigned long)(*(unsigned int *)(v6 + 16))))(this, v12, v13);
        this[4] = v7;
        if ( !v7 )
          break;
      }
      v8 = (_BYTE *)this[6];
      *(_BYTE *)(this[30] + v5 + 56) = *v8;
      v9 = this[4] - 1;
      ++v5;
      this[6] = (int)(v8 + 1);
      this[4] = v9;
      if ( v5 >= 32 )
      {
        sub_404CF0((_DWORD *)this[30]);
        this[31] = 0;
        goto LABEL_8;
      }
    }
  }
  return v3;
}

char *sub_411880()
{
  return aErisaencodecon;
}

BOOL __stdcall sub_411890(_BYTE *a1)
{
  return !sub_405520(a1, aErisaencodecon) || sub_408970(a1);
}

int __thiscall sub_4118D0(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aErisaencodecon) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

_DWORD *__thiscall sub_411900(_DWORD *this, int a2)
{
  *this = &off_423AFC;
  this[1] = 0;
  this[3] = (a2 + 3) & 0xFFFFFFFC;
  this[4] = 0;
  this[5] = eslHeapAllocate(0, a2, 0);
  this[6] = 0;
  this[7] = 0;
  this[8] = 0;
  this[9] = 0;
  this[11] = 0;
  this[18] = 0;
  this[20] = 0;
  this[22] = 0;
  this[23] = 0;
  this[24] = 0;
  this[25] = 0;
  this[27] = 0;
  this[28] = 0;
  return this;
}

int __thiscall sub_411A50(_DWORD *this, int a2)
{
  int result;
  result = a2;
  this[7] = 0;
  this[6] = a2;
  return result;
}

int __thiscall sub_411A70(_DWORD *this, int a2)
{
  int result;
  result = a2;
  this[6] = 0;
  this[7] = a2;
  return result;
}

int __thiscall sub_411A90(_DWORD *this, int a2, int a3)
{
  int v4;
  int v6;
  v4 = this[6];
  if ( v4 )
    return (((int (__thiscall *)(int, int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v4 + 24))))(v4, a2, a3);
  v6 = this[7];
  if ( v6 )
    return (((int (__thiscall *)(int, int, int))(unsigned long)(*(unsigned int *)(v6 + 32))))(v6, a2, a3);
  nullsub_1(&unk_428404);
  return 0;
}

int __thiscall sub_411AC0(_DWORD *this, unsigned int a2, int a3)
{
  int v3;
  int v6;
  int v7;
  unsigned int v8;
  char v9;
  _BYTE *v10;
  char v11;
  unsigned int v12;
  unsigned int v13;
  int v15;
  v3 = a3;
  if ( a3 > 0 )
  {
    while ( 1 )
    {
      v6 = this[1];
      if ( v6 + v3 < 32 )
        break;
      v7 = 32 - v6;
      if ( v6 )
      {
        v8 = a2 >> v6;
        a2 <<= v7;
        this[2] = (this[2] << v7) | v8;
      }
      else
      {
        this[2] = a2;
      }
      v9 = *((_BYTE *)this + 11);
      v3 -= v7;
      v10 = (_BYTE *)(this[5] + this[4]);
      v11 = *((_BYTE *)this + 10);
      this[1] = 0;
      *v10 = v9;
      v10[1] = v11;
      *(_BYTE *)(this[4] + this[5] + 2) = BYTE1(this[2]);
      *(_BYTE *)(this[4] + this[5] + 3) = *((_BYTE *)this + 8);
      v12 = this[3];
      v13 = this[4] + 4;
      this[4] = v13;
      if ( v13 >= v12 )
      {
        if ( (unsigned int)(((int (__thiscall *)(_DWORD *, _DWORD, unsigned int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, this[5], v13) < this[4] )
          return 1;
        this[4] = 0;
      }
      if ( v3 <= 0 )
        return 0;
    }
    v15 = this[1];
    this[2] = (this[2] << v3) | (a2 >> (32 - v3));
    this[1] = v3 + v15;
  }
  return 0;
}

int __thiscall sub_411BB0(_DWORD *this)
{
  int v2;
  char v3;
  int v4;
  int v5;
  int v6;
  _BYTE *v7;
  v2 = this[1];
  if ( v2 > 0 )
  {
    v3 = 32 - v2;
    v4 = this[4];
    v5 = this[2] << v3;
    v6 = this[5];
    this[1] = 0;
    v7 = (_BYTE *)(v6 + v4);
    this[2] = v5;
    LOBYTE(v6) = *((_BYTE *)this + 10);
    *v7 = *((_BYTE *)this + 11);
    v7[1] = v6;
    *(_BYTE *)(this[4] + this[5] + 2) = BYTE1(this[2]);
    *(_BYTE *)(this[4] + this[5] + 3) = *((_BYTE *)this + 8);
    this[4] += 4;
  }
  if ( (unsigned int)(((int (__thiscall *)(_DWORD *, _DWORD, _DWORD))(unsigned long)(*(unsigned int *)(*this + 16))))(this, this[5], this[4]) < this[4] )
    return 1;
  this[4] = 0;
  return 0;
}

int __cdecl sub_411C40(int a1)
{
  int v1;
  int i;
  v1 = 1;
  for ( i = 0; v1 < a1; ++i )
    v1 = 2 * v1 + 1;
  return 2 * i + 1;
}

int __thiscall sub_411CF0(_DWORD *this, int a2)
{
  int v3;
  int v4;
  int i;
  int v6;
  unsigned int v7;
  unsigned int v8;
  int v9;
  v3 = 0;
  v4 = 1;
  for ( i = a2 - 1; i >= v4; ++v3 )
  {
    i -= v4;
    v4 *= 2;
  }
  v6 = -1431655766;
  v7 = i << (31 - v3);
  v8 = 0x40000000;
  if ( v3 > 0 )
  {
    v9 = v3;
    do
    {
      v6 |= v7 & v8;
      v7 >>= 1;
      v8 >>= 2;
      --v9;
    }
    while ( v9 );
  }
  return sub_411AC0(this, v6 & ~(4 * v8 - 1), 2 * v3 + 1);
}

unsigned int __thiscall sub_411D60(_DWORD *this, _BYTE *a2, unsigned int a3)
{
  _BYTE *v3;
  unsigned int v4;
  unsigned int v6;
  unsigned int v7;
  unsigned int v8;
  int v9;
  v3 = a2;
  v4 = 0;
  if ( *a2 )
    sub_411AC0(this, 0x80000000, 1);
  else
    sub_411AC0(this, 0, 1);
  v6 = a3;
  if ( !a3 )
    return v4;
  while ( 1 )
  {
    if ( !v3[v4] )
    {
      v7 = v4;
      do
        ++v4;
      while ( v4 < v6 && !v3[v4] );
      if ( sub_411CF0(this, v4 - v7) )
        return v4;
      goto LABEL_24;
    }
    v8 = v4;
    do
      ++v8;
    while ( v8 < v6 && v3[v8] );
    if ( sub_411CF0(this, v8 - v4) )
      return v4;
    if ( v4 < v8 )
      break;
LABEL_24:
    if ( v4 >= a3 )
      return v4;
    v6 = a3;
  }
  while ( 1 )
  {
    v9 = (char)v3[v4++];
    if ( v9 >= 0 )
    {
      if ( sub_411AC0(this, 0, 1) )
        return v4;
    }
    else
    {
      if ( sub_411AC0(this, 0x80000000, 1) )
        return v4;
      v9 = -v9;
    }
    if ( sub_411CF0(this, v9) )
      return v4;
    v3 = a2;
    if ( v4 >= v8 )
      goto LABEL_24;
  }
}

int __thiscall sub_411EA0(_DWORD *this, int a2, int a3)
{
  int v3;
  int v4;
  unsigned int v5;
  int v6;
  int v7;
  unsigned int v9;
  int v10;
  int v11;
  int v12;
  v3 = *(_DWORD *)(a2 + 4 * (unsigned char)a3 + 4104);
  if ( v3 == 0x8000 )
  {
    v4 = *(_DWORD *)(a2 + 5128);
    if ( v4 != 0x8000 )
    {
      v5 = 0;
      v6 = 0;
      do
      {
        ++v6;
        v7 = *(unsigned short *)(a2 + 8 * v4 + 2);
        v5 >>= 1;
        if ( *(_DWORD *)(a2 + 8 * (unsigned short)v7 + 4) != v4 )
          v5 |= 0x80000000;
        v4 = *(unsigned short *)(a2 + 8 * v4 + 2);
      }
      while ( v7 < 512 );
      if ( sub_411AC0(this, v5, v6) )
        return 1;
      sub_404520(a2, *(_DWORD *)(a2 + 5128));
    }
    if ( sub_411AC0(this, a3 << 24, 8) )
    {
      return 1;
    }
    else
    {
      sub_4046A0(a2, a3);
      return 0;
    }
  }
  else
  {
    v9 = 0;
    v10 = 0;
    v11 = *(_DWORD *)(a2 + 4 * (unsigned char)a3 + 4104);
    do
    {
      ++v10;
      v12 = *(unsigned short *)(a2 + 8 * v11 + 2);
      v9 >>= 1;
      if ( *(_DWORD *)(a2 + 8 * (unsigned short)v12 + 4) != v11 )
        v9 |= 0x80000000;
      v11 = *(unsigned short *)(a2 + 8 * v11 + 2);
    }
    while ( v12 < 512 );
    if ( sub_411AC0(this, v9, v10) )
    {
      return 1;
    }
    else
    {
      sub_404520(a2, v3);
      return 0;
    }
  }
}

int __thiscall sub_411FB0(_DWORD *this, int a2, int a3)
{
  int v3;
  int v4;
  int *v5;
  int v6;
  int v7;
  unsigned int v8;
  int v9;
  unsigned int v11;
  int v12;
  int v13;
  int v14;
  v3 = *(_DWORD *)(a2 + 4 * (unsigned char)a3 + 4104);
  if ( v3 != 0x8000 && *(_DWORD *)(a2 + 8 * v3 + 4) == (a3 | 0x80000000) )
    goto LABEL_21;
  v4 = *(_DWORD *)(a2 + 5132);
  v3 = 511;
  if ( v4 > 511 )
    goto LABEL_10;
  v5 = (int *)(a2 + 4092);
  while ( *v5 >= 0 || *v5 != (a3 | 0x80000000) )
  {
    --v3;
    v5 -= 2;
    if ( v3 < v4 )
      goto LABEL_10;
  }
  if ( v3 >= v4 )
  {
LABEL_21:
    v11 = 0;
    v12 = v3;
    v13 = 0;
    do
    {
      ++v13;
      v14 = *(unsigned short *)(a2 + 8 * v12 + 2);
      v11 >>= 1;
      if ( *(_DWORD *)(a2 + 8 * (unsigned short)v14 + 4) != v12 )
        v11 |= 0x80000000;
      v12 = *(unsigned short *)(a2 + 8 * v12 + 2);
    }
    while ( v14 < 512 );
    if ( sub_411AC0(this, v11, v13) )
    {
      return 1;
    }
    else
    {
      sub_404520(a2, v3);
      return 0;
    }
  }
  else
  {
LABEL_10:
    v6 = *(_DWORD *)(a2 + 5128);
    if ( v6 != 0x8000 )
    {
      v7 = 0;
      v8 = 0;
      do
      {
        ++v7;
        v9 = *(unsigned short *)(a2 + 8 * v6 + 2);
        v8 >>= 1;
        if ( *(_DWORD *)(a2 + 8 * (unsigned short)v9 + 4) != v6 )
          v8 |= 0x80000000;
        v6 = *(unsigned short *)(a2 + 8 * v6 + 2);
      }
      while ( v9 < 512 );
      if ( sub_411AC0(this, v8, v7) )
        return 1;
      sub_404520(a2, *(_DWORD *)(a2 + 5128));
    }
    if ( sub_411CF0(this, a3) )
    {
      return 1;
    }
    else
    {
      sub_4046A0(a2, a3);
      return 0;
    }
  }
}

_WORD *__thiscall sub_412220(int this, int a2)
{
  int v3;
  int v4;
  _DWORD *v5;
  int v6;
  _DWORD *v7;
  int v8;
  int v9;
  int v10;
  _WORD *result;
  if ( !*(_DWORD *)(this + 72) )
    *(_DWORD *)(this + 72) = eslHeapAllocate(0, 3223552, 0);
  v3 = *(_DWORD *)(this + 72);
  *(_DWORD *)(this + 68) = 0;
  *(_DWORD *)(this + 64) = 0;
  v4 = *(_DWORD *)(this + 72);
  *(_DWORD *)v4 = v3 + 9776;
  *(_DWORD *)(v4 + 4) = 0;
  sub_404970((char *)(v4 + 16));
  v5 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this + 72)));
  v6 = 0;
  v7 = v5 + 396;
  do
  {
    ++v7;
    v8 = v6 + *v5;
    v6 += 1568;
    *(v7 - 1) = v8;
  }
  while ( v6 < 3211264 );
  v9 = *(_DWORD *)(this + 80);
  *(_DWORD *)(this + 48) = 0;
  *(_DWORD *)(this + 52) = 0xFFFF;
  *(_DWORD *)(this + 56) = 0;
  *(_DWORD *)(this + 60) = -1;
  if ( !v9 )
    *(_DWORD *)(this + 80) = eslHeapAllocate(0, 0x10000, 0);
  if ( !*(_DWORD *)(this + 88) )
    *(_DWORD *)(this + 88) = eslHeapAllocate(0, 263168, 0);
  sub_422210(((unsigned char *)(unsigned long)(*(unsigned int *)(this + 80))), 0, 0x10000u);
  sub_422210(((unsigned char *)(unsigned long)(*(unsigned int *)(this + 88))), 0, 0x40400u);
  v10 = *(_DWORD *)(this + 92);
  *(_DWORD *)(this + 84) = 0;
  erisa_pair_reset();
  if ( !v10 )
    *(_DWORD *)(this + 92) = eslHeapAllocate(0, 1568, 0);
  if ( !*(_DWORD *)(this + 96) )
    *(_DWORD *)(this + 96) = eslHeapAllocate(0, 1568, 0);
  if ( !*(_DWORD *)(this + 100) )
    *(_DWORD *)(this + 100) = eslHeapAllocate(0, 1568, 0);
  sub_404970(((char *)(unsigned long)(*(unsigned int *)(this + 92))));
  sub_404970(((char *)(unsigned long)(*(unsigned int *)(this + 96))));
  result = sub_404970(((char *)(unsigned long)(*(unsigned int *)(this + 100))));
  *(_DWORD *)(this + 32) = sub_412570;
  *(_DWORD *)(this + 76) = a2;
  *(_DWORD *)(this + 36) = sub_412C40;
  return result;
}

int __thiscall sub_412360(void *this, int a2, short a3)
{
  _WORD *v3;
  int v4;
  unsigned short v5;
  unsigned short v7;
  v3 = (_WORD *)(a2 + 18);
  v4 = 0;
  v7 = 0;
  if ( (short)*(_WORD *)(a2 + 18) != a3 )
  {
    v5 = 0;
    do
    {
      v5 += *(v3 - 1);
      v3 += 2;
      ++v4;
    }
    while ( (short)*v3 != a3 );
    v7 = v5;
  }
  return sub_4123B0((int)this, (int *)a2, v4, v7);
}

int __thiscall sub_4123B0(int this, int *a2, int a3, unsigned short a4)
{
  int v5;
  unsigned int v6;
  unsigned int v7;
  int v8;
  int v9;
  int v10;
  unsigned int v11;
  int v12;
  int i;
  int v14;
  int v15;
  esl_bool v16;
  int v17;
  unsigned int v18;
  int v19;
  v5 = *(_DWORD *)(this + 52);
  v6 = *a2;
  *(_DWORD *)(this + 48) += (v5 * (unsigned int)a4 + *a2 - 1) / *a2;
  v7 = v5 * (unsigned int)LOWORD(a2[a3 + 4]) / v6;
  v8 = *(_DWORD *)(this + 48);
  *(_DWORD *)(this + 52) = v7;
  if ( (v8 & 0x10000) != 0 )
  {
    v9 = *(_DWORD *)(this + 56) + 1;
    *(_DWORD *)(this + 56) = v9;
    if ( (v9 & 0x10000) != 0 )
    {
      sub_411AC0((_DWORD *)this, 0x80000000, 1);
      v10 = *(_DWORD *)(this + 60) - 1;
      *(_DWORD *)(this + 60) = v10;
      if ( v10 > 0 )
      {
        do
        {
          v11 = *(_DWORD *)(this + 60);
          if ( v11 > 0x10 )
            v11 = 16;
          sub_411AC0((_DWORD *)this, 0, v11);
          v12 = *(_DWORD *)(this + 60) - v11;
          *(_DWORD *)(this + 60) = v12;
        }
        while ( v12 > 0 );
      }
      *(_WORD *)(this + 58) = 0;
    }
    *(_WORD *)(this + 50) = 0;
  }
  for ( i = *(_DWORD *)(this + 52); (i & 0x8000) == 0; i = *(_DWORD *)(this + 52) )
  {
    v14 = *(_DWORD *)(this + 56);
    *(_DWORD *)(this + 48) *= 2;
    *(_DWORD *)(this + 52) = 2 * i;
    v15 = (2 * v14) | *(_BYTE *)(this + 50) & 1;
    *(_DWORD *)(this + 56) = v15;
    v16 = (v15 & 0x10000) == 0;
    v17 = *(_DWORD *)(this + 60);
    if ( v16 )
    {
      if ( v17 >= 0 )
      {
        sub_411AC0((_DWORD *)this, 0, 1);
        if ( *(int *)(this + 60) > 0 )
        {
          do
          {
            v18 = *(_DWORD *)(this + 60);
            if ( v18 > 0x10 )
              v18 = 16;
            sub_411AC0((_DWORD *)this, 0xFFFFFFFF, v18);
            v19 = *(_DWORD *)(this + 60) - v18;
            *(_DWORD *)(this + 60) = v19;
          }
          while ( v19 > 0 );
        }
      }
      *(_DWORD *)(this + 60) = 0;
    }
    else
    {
      *(_DWORD *)(this + 60) = v17 + 1;
    }
  }
  *(_WORD *)(this + 50) = 0;
  *(_WORD *)(this + 58) = 0;
  return sub_404A50(a2, a3);
}

unsigned int __thiscall sub_4124F0(int *this, int a2, unsigned int a3)
{
  unsigned int v4;
  int i;
  short v6;
  char v7;
  int v8;
  v4 = 0;
  for ( i = this[26]; v4 < a3; i = *(_DWORD *)(this[27] + 4 * v6) )
  {
    v6 = *(unsigned char *)(++v4 + a2 - 1);
    sub_412360(this, i, v6);
    if ( !v6 )
    {
      v7 = v4;
      if ( v4 < a3 )
      {
        v8 = 0;
        do
        {
          if ( *(_BYTE *)(v4 + a2) )
            break;
          ++v4;
          if ( ++v8 >= 255 )
            break;
        }
        while ( v4 < a3 );
      }
      sub_412360(this, this[25], (unsigned char)(v4 - v7));
    }
  }
  this[26] = i;
  return v4;
}

unsigned int __thiscall sub_412570(int this, unsigned char *a2, unsigned int a3)
{
  unsigned int result;
  int v5;
  int v6;
  unsigned int *v7;
  short v8;
  int v9;
  int v10;
  unsigned char v11;
  int v12;
  unsigned int v13;
  unsigned int j;
  int v15;
  int v16;
  int v17;
  int v18;
  int k;
  esl_bool v20;
  int v21;
  int v22;
  int v23;
  int v24;
  int v25;
  char v26;
  char v27;
  int v28;
  char *v29;
  char v30;
  unsigned int *v31;
  short v32;
  int v33;
  unsigned char v34;
  short v35;
  int v36;
  int v37;
  int v38;
  int v39;
  int v40;
  int v41;
  int v42;
  unsigned char v43;
  int v44;
  int v45;
  int v46;
  int v47;
  _DWORD *v48;
  int v49;
  int v50;
  int v51;
  unsigned char v52;
  unsigned int v53;
  int v54;
  int v55;
  unsigned int v56;
  int v57;
  _DWORD *v58;
  int v59;
  int v60;
  unsigned int v61;
  int v62;
  short *v63;
  short v64;
  unsigned int v65;
  int v66;
  int v67;
  int v68;
  short v69;
  int v70;
  _DWORD *v71;
  int v72;
  int v73;
  _WORD *v74;
  _WORD *v75;
  unsigned short v76;
  int v77;
  _WORD *v78;
  int v79;
  int v80;
  _DWORD *i;
  unsigned int v82;
  int v83;
  int v84;
  int v85;
  char v86[4];
  int v87;
  int v88;
  int m;
  int v90;
  int v91;
  int v92;
  int v93;
  result = 0;
  v82 = 0;
  for ( i = ((_DWORD *)(unsigned long)(*(unsigned int *)(this + 72))); v82 < a3; result = v82 )
  {
    v5 = 0;
    v6 = *(_DWORD *)(this + 68) - 1;
    v7 = i + 4;
    do
    {
      v8 = HIWORD(v7[(*(unsigned char *)((v6 & 3) + this + 64) >> byte_423270[4 * v5]) + 264]);
      if ( v8 < 0 )
        break;
      v7 = (unsigned int *)(*i + 1568 * v8);
      ++v5;
      LOBYTE(v6) = v6 - 1;
    }
    while ( v5 < 4 );
    v9 = *(_DWORD *)(this + 80);
    v80 = 0;
    v85 = 0;
    v10 = *(_DWORD *)(this + 84);
    v83 = v5;
    v84 = (int)v7;
    v88 = -1;
    v11 = *(_BYTE *)((unsigned short)(v10 - 1) + v9);
    LOBYTE(v91) = v11;
    v90 = *(_DWORD *)(this + 88) + 1028 * v11;
    v12 = *(_DWORD *)(this + 76);
    if ( (v12 & 2) != 0 )
    {
      v13 = a3 - v82;
      if ( a3 - v82 >= 0x100 )
        v13 = 255;
      for ( j = 0; j < v13; ++j )
      {
        if ( a2[j] != v11 )
          break;
      }
      v85 = j;
    }
    if ( (v12 & 1) != 0 )
    {
      unsigned char *pair_window;
      int pair_pos;
      int pair_rank;
      int pair_key;
      int pair_prev_cnt;
      int pair_cur;
      int pair_limit;
      int pair_dist;
      int pair_idx;
      int pair_k;
      int pair_max;
      pair_window = (unsigned char *)(unsigned long)(*(unsigned int *)(this + 80));
      pair_cur = *(_DWORD *)(this + 84) & 0xFFFF;
      if ( a3 - v82 >= 2 )
      {
        pair_prev_cnt = (int)erisa_pair_byte_count[v11];
        pair_key = ((int)v11 << 8) | (int)a2[0];
        pair_pos = erisa_pair_head[pair_key];
        pair_max = (a3 - v82 >= 0x100) ? 0xFF : (int)(a3 - v82);
        while ( pair_pos >= 0 )
        {
          pair_rank = pair_prev_cnt - (int)erisa_pair_pos_occ[pair_pos] + 1;
          if ( pair_rank < 1 || pair_rank > 255 )
            break;
          pair_limit = (a3 - v82 >= 0x100) ? 0xFF : (int)(a3 - v82);
          pair_dist = (unsigned short)(pair_cur - pair_pos - 1);
          if ( pair_limit >= 2 && pair_dist >= 1 )
          {
            pair_idx = (pair_pos + 1) & 0xFFFF;
            pair_k = 1;
            while ( pair_k < pair_limit && pair_k < pair_dist )
            {
              pair_idx = (pair_idx + 1) & 0xFFFF;
              if ( a2[pair_k] != pair_window[pair_idx] )
                break;
              ++pair_k;
            }
            if ( pair_k >= pair_dist &&
                 pair_limit - pair_dist >= ERISA_OVERLAP_MIN_EXT )
            {
              while ( pair_k < pair_limit )
              {
                if ( a2[pair_k] != a2[pair_k - pair_dist] )
                  break;
                ++pair_k;
              }
              if ( pair_k - pair_dist < ERISA_OVERLAP_MIN_EXT )
                pair_k = pair_dist;
            }
            if ( v80 < pair_k )
            {
              v80 = pair_k;
              v88 = pair_rank;
              if ( v80 >= pair_max )
                break;
            }
          }
          pair_pos = erisa_pair_next[pair_pos];
        }
      }
    }
    if ( v80 < 2 )
    {
LABEL_27:
      if ( v85 < ERISA_RUN_MIN_LEN )
        goto LABEL_56;
    }
    v87 = 0;
    v21 = erisa_cost_q8_model(v7, -1);
    if ( v7 != i + 4 )
      v21 += erisa_cost_q8_model(i + 4, -1);
    if ( v80 < 2 )
    {
      v23 = 0x7FFFFFFF;
    }
    else
    {
      v22 = erisa_cost_q8_model(((unsigned int *)(unsigned long)(*(unsigned int *)(this + 96))), (unsigned char)v88);
      v23 = v21 + erisa_cost_q8_model(((unsigned int *)(unsigned long)(*(unsigned int *)(this + 92))), (unsigned char)v80) + v22;
    }
    v90 = v23;
    if ( v85 < ERISA_RUN_MIN_LEN )
    {
      v25 = 0x7FFFFFFF;
    }
    else
    {
      v24 = erisa_cost_q8_model(((unsigned int *)(unsigned long)(*(unsigned int *)(this + 96))), 0);
      v25 = v21 + erisa_cost_q8_model(((unsigned int *)(unsigned long)(*(unsigned int *)(this + 100))), (unsigned char)v85) + v24;
    }
    if ( v25 <= v23 )
    {
      v88 = 0;
      v80 = v85;
      v90 = v25;
    }
    v26 = *(_BYTE *)(this + 65);
    v27 = *(_BYTE *)(this + 66);
    v28 = *(_DWORD *)(this + 68);
    v86[0] = *(_BYTE *)(this + 64);
    v86[3] = *(_BYTE *)(this + 67);
    v86[1] = v26;
    v86[2] = v27;
    for ( m = 0; m < v80; ++m )
    {
      v29 = byte_423270;
      v30 = v28 - 1;
      v31 = i + 4;
      do
      {
        v32 = HIWORD(v31[((unsigned char)v86[v30 & 3] >> *v29) + 264]);
        if ( v32 < 0 )
          break;
        v29 += 4;
        v31 = (unsigned int *)(*i + 1568 * v32);
        --v30;
      }
      while ( (int)v29 < (int)dword_423280 );
      v33 = v28 + 1;
      v34 = a2[m];
      v35 = v34;
      v86[v33 - 1] = v34;
      v28 = v33 & 3;
      v36 = sub_404AB0((int)v31, v34);
      if ( v36 < 0 )
      {
        v37 = erisa_cost_q8_model(v31, -1);
        v38 = v37 + v87;
        v87 = erisa_cost_q8_model(i + 4, v35) + v38;
      }
      else
      {
        v87 += erisa_cost_q8_weight(*v31, LOWORD(v31[v36 + 4]));
      }
    }
    if ( v87 >= v90 )
    {
      sub_412360((void *)this, v84, -1);
      if ( (_DWORD *)v84 != i + 4 )
        sub_412360((void *)this, (int)(i + 4), -1);
      v39 = v88;
      sub_412360((void *)this, *(_DWORD *)(this + 96), (unsigned char)v88);
      if ( v39 )
      {
        sub_412360((void *)this, *(_DWORD *)(this + 92), (unsigned char)v80);
        v40 = v80;
      }
      else
      {
        v40 = v80;
        sub_412360((void *)this, *(_DWORD *)(this + 100), (unsigned char)v80);
      }
      v41 = 0;
      if ( v40 > 0 )
      {
        do
        {
          v42 = *(_DWORD *)(this + 68);
          v43 = a2[v41];
          LOBYTE(v92) = v43;
          erisa_pair_before_overwrite(this, *(_DWORD *)(this + 84) & 0xFFFF);
          *(_BYTE *)(v42 + this + 64) = v43;
          v44 = (unsigned char)v92;
          *(_DWORD *)(this + 68) = ((unsigned char)*(_DWORD *)(this + 68) + 1) & 3;
          v45 = 257 * v44;
          v46 = *(_DWORD *)(this + 88);
          v47 = *(_DWORD *)(v46 + 4 * v45);
          v48 = (_DWORD *)(v46 + 4 * v45);
          v49 = *(_DWORD *)(this + 84);
          v48[v47 + 1] = v49++;
          *v48 = (unsigned char)(*v48 + 1);
          v50 = *(_DWORD *)(this + 80);
          ++v41;
          *(_DWORD *)(this + 84) = v49;
          *(_BYTE *)(v49 + v50 - 1) = v43;
          *(_WORD *)(this + 86) = 0;
          erisa_pair_after_write(this, (v49 - 1) & 0xFFFF, v43);
        }
        while ( v41 < v80 );
        v40 = v80;
      }
      a2 += v40;
      v82 += v40;
    }
    else
    {
LABEL_56:
      v51 = *(_DWORD *)(this + 68);
      v52 = *a2;
      LOBYTE(v93) = v52;
      erisa_pair_before_overwrite(this, *(_DWORD *)(this + 84) & 0xFFFF);
      *(_BYTE *)(v51 + this + 64) = v52;
      v53 = (unsigned char)v93;
      v54 = (unsigned char)v93 << 8;
      *(_DWORD *)(this + 68) = ((unsigned char)*(_DWORD *)(this + 68) + 1) & 3;
      v55 = *(_DWORD *)(this + 88);
      v56 = v53 + v54;
      v57 = *(_DWORD *)(v55 + 4 * v56);
      v58 = (_DWORD *)(v55 + 4 * v56);
      v59 = *(_DWORD *)(this + 84);
      v58[v57 + 1] = v59++;
      *v58 = (unsigned char)(*v58 + 1);
      v60 = *(_DWORD *)(this + 80);
      *(_DWORD *)(this + 84) = v59;
      *(_BYTE *)(v59 + v60 - 1) = v52;
      v61 = 0;
      ++a2;
      v62 = *(short *)(v84 + 18);
      ++v82;
      v63 = (short *)(v84 + 18);
      *(_WORD *)(this + 86) = 0;
      erisa_pair_after_write(this, (v59 - 1) & 0xFFFF, v52);
      v90 = 0;
      if ( v62 != v53 )
      {
        do
        {
          v64 = *(v63 - 1);
          v63 += 2;
          LOWORD(v90) = v64 + v90;
          ++v61;
        }
        while ( v61 < *(_DWORD *)(v84 + 4) && *v63 != v53 );
      }
      if ( v61 >= *(_DWORD *)(v84 + 4) )
      {
        sub_412360((void *)this, v84, -1);
        sub_412360((void *)this, (int)(i + 4), v52);
        sub_404AE0((_DWORD *)v84, v52);
      }
      else
      {
        sub_4123B0(this, (int *)v84, v61, v90);
      }
      if ( i[1] < 0x800u && v83 < 4 )
      {
        v65 = v53 >> byte_423270[4 * v83];
        if ( (unsigned short)++*(_WORD *)(v84 + 4 * v65 + 1056) >= dword_423280[v83] )
        {
          v66 = 0;
          m = v84;
          v67 = (int)(i + 4);
          if ( v83 >= 0 )
          {
            v90 = *(_DWORD *)(this + 68) - 1;
            while ( 1 )
            {
              v68 = *(unsigned char *)((v90 & 3) + this + 64) >> byte_423270[4 * v66];
              v69 = *(_WORD *)(v67 + 4 * v68 + 1058);
              if ( v69 < 0 )
                break;
              v67 = *i + 1568 * v69;
              ++v66;
              --v90;
              if ( v66 > v83 )
                goto LABEL_80;
            }
            if ( v66 <= v83 && *(short *)(v67 + 4 * v68 + 1058) < 0 )
            {
              v70 = i[1];
              v90 = 0;
              v71 = (_DWORD *)(*i + 1568 * v70);
              *(_WORD *)(v67 + 4 * v68 + 1058) = *((_WORD *)i + 2);
              v72 = m;
              ++i[1];
              *v71 = 0;
              v73 = 0;
              if ( *(int *)(v72 + 4) > 0 )
              {
                v74 = (_WORD *)v71 + 9;
                v75 = (_WORD *)(v72 + 18);
                do
                {
                  v76 = *(v75 - 1) >> 4;
                  if ( v76 && *v75 != 0xFFFF )
                  {
                    *v71 += v76;
                    *(v74 - 1) = v76;
                    ++v73;
                    *v74 = *v75;
                    v74 += 2;
                  }
                  v75 += 2;
                  v20 = ++v90 < *(_DWORD *)(m + 4);
                }
                while ( v20 );
              }
              v77 = v73 + 1;
              ++*v71;
              LOWORD(v71[v77 + 3]) = 1;
              HIWORD(v71[v77 + 3]) = -1;
              v71[1] = v77;
              v78 = (_WORD *)v71 + 529;
              v79 = 128;
              do
              {
                *(v78 - 1) = 0;
                *v78 = -1;
                v78 += 2;
                --v79;
              }
              while ( v79 );
            }
          }
        }
      }
    }
LABEL_80:
    ;
  }
  return result;
}

int __thiscall sub_412C40(_DWORD *this)
{
  unsigned int v2;
  int v3;
  if ( (int)this[15] >= 0 )
  {
    sub_411AC0(this, 0, 1);
    if ( (int)this[15] > 0 )
    {
      do
      {
        v2 = this[15];
        if ( v2 > 0x10 )
          v2 = 16;
        sub_411AC0(this, 0xFFFFFFFF, v2);
        v3 = this[15] - v2;
        this[15] = v3;
      }
      while ( v3 > 0 );
    }
  }
  sub_411AC0(this, this[14] << 16, 16);
  sub_411AC0(this, this[12] << 16, 16);
  return sub_411BB0(this);
}

int __thiscall sub_412CB0(_DWORD *this, _BYTE *a2)
{
  unsigned char *v3;
  _DWORD *v4;
  _DWORD *v5;
  int v6;
  unsigned int v7;
  _DWORD *v8;
  int v9;
  int v10;
  int v11;
  int v12;
  _DWORD *v13;
  char v14;
  char v15;
  unsigned int v16;
  char v17;
  unsigned int v18;
  int v19;
  int result;
  int v21;
  if ( !this[28] )
  {
    v3 = sub_4089E0(120);
    if ( v3 )
      v4 = sub_404B90(v3);
    else
      v4 = 0;
    this[28] = v4;
  }
  if ( a2 && *a2 )
    sub_403AD0((_DWORD *)(this[28] + 4), a2);
  else
    sub_403AD0((_DWORD *)(this[28] + 4), byte_42843E);
  v5 = (_DWORD *)this[28];
  if ( (int)v5[3] < 32 )
  {
    v6 = v5[3];
    v7 = v5[4];
    v8 = v5 + 1;
    v8[2] = v6 + 1;
    if ( v6 + 1 >= v7 )
      (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*v8 + 16))))(v8, ((unsigned int)(v6 + 1) >> 1) + v6 + 1 + 1);
    *(_BYTE *)(v8[2] + v8[1] - 1) = 27;
    v9 = *(_DWORD *)(this[28] + 12);
    *(_BYTE *)(v8[2] + v8[1]) = 0;
    v21 = v9;
    v10 = v9;
    if ( v9 < 32 )
    {
      while ( 1 )
      {
        v11 = this[28];
        v12 = *(_DWORD *)(v11 + 8);
        v13 = (_DWORD *)(v11 + 4);
        v14 = *(_BYTE *)(v12 + v10 - 1);
        v15 = *(_BYTE *)(v10 % v9 + v12);
        v16 = v13[3];
        v17 = v14 + v15;
        v18 = v13[2] + 1;
        v13[2] = v18;
        if ( v18 >= v16 )
          (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*v13 + 16))))(v13, (v18 >> 1) + v18 + 1);
        ++v10;
        *(_BYTE *)(v13[2] + v13[1] - 1) = v17;
        *(_BYTE *)(v13[2] + v13[1]) = 0;
        if ( v10 >= 32 )
          break;
        v9 = v21;
      }
    }
  }
  v19 = this[28];
  result = 0;
  bshf_perm_reset();
  this[29] = 0;
  this[8] = sub_412E00;
  this[9] = sub_412E80;
  *(_DWORD *)(v19 + 20) = 0;
  return result;
}

unsigned int __thiscall sub_412E00(_DWORD *this, int a2, unsigned int a3)
{
  unsigned int v3;
  unsigned int v5;
  _DWORD *v6;
  int i;
  int v8;
  int v9;
  unsigned int v10;
  unsigned int v11;
  v3 = 0;
  while ( v3 < a3 )
  {
    v5 = this[29];
    v6 = (_DWORD *)this[28];
    *((_BYTE *)v6 + v5++ + 56) = *(_BYTE *)(a2 + v3++);
    this[29] = v5;
    if ( v5 >= 0x20 )
    {
      sub_404BF0(v6);
      for ( i = 0; i < 32; ++i )
      {
        v8 = this[5];
        v9 = this[4];
        *(_BYTE *)(v9 + v8) = *(_BYTE *)(this[28] + i + 24);
        v10 = this[3];
        v11 = v9 + 1;
        this[4] = v11;
        if ( v11 >= v10 )
        {
          if ( (unsigned int)(((int (__thiscall *)(_DWORD *, int, unsigned int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, v8, v11) < this[4] )
            return v3;
          this[4] = 0;
        }
      }
      this[29] = 0;
    }
  }
  return v3;
}

int __thiscall sub_412E80(_DWORD *this)
{
  int v2;
  char v4[32];
  memset(v4, 0, sizeof(v4));
  v2 = this[29];
  if ( v2 )
    sub_412E00(this, (int)v4, 32 - v2);
  return sub_411BB0(this);
}

void *__cdecl sub_412EB0(void *this, char a2)
{
  sub_411960(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

char *sub_412ED0()
{
  return aEdescription;
}

BOOL __stdcall sub_412EE0(_BYTE *a1)
{
  return !sub_405520(a1, aEdescription) || sub_408970(a1);
}

int __thiscall sub_412F20(void *this, _BYTE *a2)
{
  int v3;
  if ( sub_405520(a2, aEdescription) )
    return sub_408990((int)this, 0, a2);
  else
    return (int)this;
}

_DWORD *__thiscall sub_412F50(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[3] = 0;
  this[4] = 0;
  this[5] = 0;
  this[2] = &off_4232E8;
  this[7] = 0;
  this[8] = 0;
  this[9] = 0;
  this[6] = &off_4232E8;
  this[11] = 0;
  this[12] = 0;
  this[13] = 0;
  this[14] = 0;
  this[10] = &off_423BE4;
  this[16] = 0;
  this[17] = 0;
  this[18] = 0;
  this[19] = 0;
  this[15] = &off_423BD4;
  *this = &off_423BC4;
  this[1] = 0;
  return result;
}

int *__thiscall sub_412FB0(int *this, int *a2)
{
  this[3] = 0;
  this[4] = 0;
  this[5] = 0;
  this[2] = (int)&off_4232E8;
  this[7] = 0;
  this[8] = 0;
  this[9] = 0;
  this[6] = (int)&off_4232E8;
  this[11] = 0;
  this[12] = 0;
  this[13] = 0;
  this[14] = 0;
  this[10] = (int)&off_423BE4;
  this[16] = 0;
  this[17] = 0;
  this[18] = 0;
  this[19] = 0;
  this[15] = (int)&off_423BD4;
  this[1] = 0;
  *this = (int)&off_423BC4;
  sub_414710(this, a2);
  return this;
}

void __thiscall sub_413050(int *this)
{
  int *v2;
  unsigned int v3;
  void (__thiscall ***v4)(_DWORD, int);
  int v5;
  unsigned int i;
  _DWORD *v7;
  int v8;
  int v9;
  *this = (int)&off_423BC4;
  v2 = this + 15;
  this[15] = (int)&off_423BD4;
  v3 = 0;
  if ( this[17] )
  {
    do
    {
      v4 = (void (__thiscall ***)(_DWORD, int))sub_403540(v2, v3);
      if ( v4 )
        esl_vcall_dtor(v4, 1);
      ++v3;
    }
    while ( v3 < v2[2] );
  }
  sub_409A30(v2);
  v5 = v2[1];
  *v2 = (int)&off_423224;
  if ( v5 )
    eslHeapFree(0, v5);
  *v2 = (int)&off_4231FC;
  this[10] = (int)&off_423BF4;
  for ( i = 0; i < this[12]; ++i )
  {
    v7 = (_DWORD *)sub_403540(this + 10, i);
    if ( v7 )
      sub_418010(v7, 1);
  }
  sub_409A30(this + 10);
  sub_403FB0(this + 10);
  v8 = this[7];
  this[6] = (int)&off_423300;
  if ( v8 )
  {
    eslHeapFree(0, v8);
    this[7] = 0;
  }
  this[6] = (int)&off_4231FC;
  v9 = this[3];
  this[2] = (int)&off_423300;
  if ( v9 )
  {
    eslHeapFree(0, v9);
    this[3] = 0;
  }
  this[2] = (int)&off_4231FC;
  *this = (int)&off_4231FC;
}

unsigned int __thiscall sub_413190(_DWORD *this, short a2, int a3)
{
  unsigned int result;
  unsigned int v4;
  int v5;
  short v6;
  if ( a2 != 34 && a2 != 39 )
    return sub_406D00(this, a2, a3);
  v4 = this[2];
  result = this[4];
  if ( result < v4 )
  {
    v5 = this[1];
    do
    {
      result = this[4];
      v6 = *(_WORD *)(v5 + 2 * result);
      if ( v6 == 92 )
      {
        this[4] = ++result;
        if ( result >= v4 )
          return result;
      }
      else if ( v6 == a2 )
      {
        return result;
      }
      result = this[4] + 1;
      this[4] = result;
    }
    while ( result < v4 );
  }
  return result;
}

short __thiscall sub_4131F0(_DWORD *this, _DWORD *a2)
{
  int v3;
  int v4;
  unsigned int v5;
  unsigned int v6;
  unsigned int v7;
  char v8;
  unsigned short v9;
  v3 = this[4];
  v4 = this[1];
  v5 = v3 + 1;
  v6 = *(unsigned short *)(v4 + 2 * v3);
  this[4] = v3 + 1;
  if ( (v6 & 0xFFFFFF80) != 0 || (this[(v6 >> 5) + 9] & (1 << (v6 & 0x1F))) == 0 )
  {
    if ( (v6 & 0xFFFFFF80) != 0 || (this[(v6 >> 5) + 5] & (1 << (v6 & 0x1F))) == 0 )
    {
      LOWORD(v7) = (_WORD)a2;
      if ( a2 )
        *a2 = 0;
      if ( v5 < this[2] )
      {
        do
        {
          v9 = *(_WORD *)(v4 + 2 * v5);
          if ( (v9 & 0xFF80) == 0 )
          {
            v7 = v9 >> 5;
            if ( (this[v7 + 5] & (1 << (v9 & 0x1F))) != 0 && v9 != 46 && v9 != 45 && v9 != 58 )
              break;
          }
          v7 = this[2];
          this[4] = ++v5;
        }
        while ( v5 < v7 );
      }
    }
    else
    {
      LOWORD(v7) = (_WORD)a2;
      if ( a2 )
        *a2 = 1;
      if ( v5 < this[2] )
      {
        do
        {
          LOWORD(v7) = *(_WORD *)(v4 + 2 * v5);
          if ( (unsigned short)v7 <= 0x20u )
            break;
          v7 = *(unsigned short *)(v4 + 2 * v5);
          if ( (v7 & 0xFFFFFF80) == 0 && (this[(v7 >> 5) + 9] & (1 << (v7 & 0x1F))) != 0 )
            break;
          if ( (v7 & 0xFFFFFF80) != 0 )
            break;
          v8 = v7 & 0x1F;
          v7 >>= 5;
          if ( (this[v7 + 5] & (1 << v8)) == 0 )
            break;
          v7 = this[2];
          this[4] = ++v5;
        }
        while ( v5 < v7 );
      }
    }
  }
  else
  {
    LOWORD(v7) = (_WORD)a2;
    if ( a2 )
      *a2 = 2;
  }
  return v7;
}

void *__thiscall sub_413360(int *this, _DWORD *a2, int a3, int a4)
{
  unsigned int v5;
  unsigned int v6;
  int v7;
  int v8;
  void *v9;
  _DWORD v11_obj[2];
  _DWORD v13_obj[4];
  int v17[13];
  int v18;
  sub_4036B0(v13_obj);
  v13_obj[0] = &off_4231E4;
  v18 = 0;
  sub_4064B0(v17);
  v17[0] = (int)&off_423C08;
  LOBYTE(v18) = 1;
  sub_407AA0(a2, v11_obj, 0);
  LOBYTE(v18) = 2;
  v5 = v11_obj[1];
  if ( v11_obj[1] >= v13_obj[3] )
    ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v13_obj[0], 4))(v13_obj, v11_obj[1] + 1);
  sub_4222D6(((float *)(unsigned long)v13_obj[1]), ((void *)(unsigned long)v11_obj[0]), v5);
  v6 = v11_obj[1];
  v7 = v11_obj[1];
  if ( (v11_obj[1] & 0x80000000) == 0 )
  {
    *((_BYTE *)((float *)(unsigned long)v13_obj[1]) + v11_obj[1]) = 0;
    v6 = v11_obj[1];
    v13_obj[2] = v7;
  }
  else
  {
    v8 = 0;
    v13_obj[2] = 0;
    if ( *(_BYTE *)((float *)(unsigned long)v13_obj[1]) )
    {
      do
        v13_obj[2] = ++v8;
      while ( *((_BYTE *)((float *)(unsigned long)v13_obj[1]) + v8) );
    }
  }
  sub_407B60((int)a2, v6);
  v9 = sub_415E40(v17, (int)v13_obj, a4);
  if ( !v9 )
  {
    sub_4157C0(this);
    sub_415DA0(this);
    v9 = (void *)sub_4134B0(this, v17, a3);
  }
  LOBYTE(v18) = 0;
  sub_4068D0(v17);
  v13_obj[0] = &off_42320C;
  if ( ((float *)(unsigned long)v13_obj[1]) )
    eslHeapFree(0, (int)((float *)(unsigned long)v13_obj[1]));
  return v9;
}

int __thiscall sub_4134B0(_DWORD *this, _DWORD *a2, int a3)
{
  int (__stdcall **v3)(char);
  unsigned int v4;
  unsigned char *v5;
  int *v6;
  unsigned int v7;
  unsigned short v8;
  unsigned char *v9;
  _DWORD *v10;
  short *v11;
  int v12;
  short v13;
  unsigned char *v14;
  _DWORD *v15;
  int v16;
  int *v17;
  short v18;
  short v19;
  int v20;
  int *v21;
  int *v22;
  unsigned char *v23;
  int v24;
  int v25;
  int v26;
  int v27;
  unsigned char *v28;
  _DWORD *v29;
  void (__thiscall ***v30)(_DWORD, int);
  int v31;
  int v32;
  short *v33;
  int v34;
  unsigned int v35;
  int v36;
  short v37;
  short v38;
  unsigned int v39;
  unsigned int v40;
  int v41;
  short v42;
  unsigned int v43;
  unsigned int v44;
  int v45;
  int i;
  unsigned int v47;
  unsigned int v48;
  int v49;
  int v50;
  short v51;
  short v52;
  unsigned int v53;
  int v54;
  unsigned short **v55;
  wchar_t **v56;
  wchar_t *v57;
  short v58;
  unsigned int v59;
  unsigned int v60;
  unsigned int v61;
  unsigned int j;
  unsigned int v63;
  short v64;
  unsigned int v65;
  unsigned int v66;
  short *v67;
  int v69;
  unsigned int v70;
  unsigned int v71;
  int v72;
  int v73;
  _DWORD *v74;
  int v75[4];
  short *v76;
  int v77;
  _DWORD v78_obj[4];
  _DWORD *v82;
  _DWORD *v83;
  short *v84;
  signed int v85;
  _DWORD v86_obj[4];
  _DWORD v90_obj[4];
  _DWORD v92_obj[4];
  _DWORD v94_obj[4];
  _DWORD v97_obj[4];
  _DWORD v99[4];
  int v100[4];
  _DWORD v101_obj[4];
  _DWORD v103_obj[4];
  int v105[5];
  int v106;
  v83 = this;
  HIBYTE(v77) = 0;
  sub_417830(v78_obj);
  v3 = &off_4232E8;
  v78_obj[0] = &off_4232E8;
  v106 = 0;
  v4 = a2[4];
  if ( v4 >= a2[2] )
  {
LABEL_2:
    if ( v78_obj[2] )
    {
      v5 = sub_4089E0(80);
      if ( v5 )
        v6 = sub_412F50(v5);
      else
        v6 = 0;
      if ( v6 + 6 != (int *)v78_obj )
      {
        v69 = v6[6];
        v6[8] = v78_obj[2];
        (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(v69 + 16))))(v6 + 6, v78_obj[3]);
        v70 = v6[8];
        v71 = 0;
        if ( v70 )
        {
          v72 = v6[7];
          do
          {
            ++v71;
            *(_WORD *)(v72 + 2 * v71 - 2) = *(_WORD *)(v78_obj[1] + 2 * v71 - 2);
          }
          while ( v71 < v70 );
        }
        *(_WORD *)(v6[7] + 2 * v71) = 0;
      }
      v76 = 0;
      v73 = v83[17];
      v74 = v83 + 15;
      sub_409870(v83 + 15, v73 + 1, 0);
      *(_DWORD *)(v74[1] + 4 * v73) = v6;
    }
    v78_obj[0] = &off_423300;
    if ( v78_obj[1] )
      eslHeapFree(0, v78_obj[1]);
    return 0;
  }
  while ( 1 )
  {
    v7 = v4 + 1;
    v8 = *(_WORD *)(a2[1] + 2 * v7 - 2);
    a2[4] = v7;
    if ( v8 == 60 )
      break;
    if ( v8 == 38 )
    {
      if ( sub_407630(a2, word_428564) == 35 )
      {
        v45 = (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*a2 + 72))))(a2);
        if ( v45 < 0 )
        {
          nullsub_1(&unk_428568);
          for ( i = 0; word_4285A4[i]; ++i )
            ;
          v47 = v78_obj[2];
          v48 = i + v78_obj[2];
          v78_obj[2] += i;
          if ( v78_obj[2] >= v78_obj[3] )
          {
            ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v78_obj[0], 4))(v78_obj, (v48 >> 1) + v48 + 1);
            v48 = v78_obj[2];
          }
          v49 = 0;
          if ( i > 0 )
          {
            v50 = 2 * v47;
            do
            {
              v51 = word_4285A4[v49++];
              *(_WORD *)(v50 + v78_obj[1]) = v51;
              v50 += 2;
            }
            while ( v49 < i );
            v48 = v78_obj[2];
          }
          HIBYTE(v77) = 1;
          *(_WORD *)(v78_obj[1] + 2 * v48) = 0;
          goto LABEL_67;
        }
        v52 = (((int (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*a2 + 84))))(a2, v45);
        v53 = ++v78_obj[2];
        if ( v78_obj[2] >= v78_obj[3] )
        {
          ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v78_obj[0], 4))(v78_obj, (v53 >> 1) + v53 + 1);
          v53 = v78_obj[2];
        }
        v76 = (short *)&unk_4285AC;
        *(_WORD *)(v78_obj[1] + 2 * v53 - 2) = v52;
        *(_WORD *)(v78_obj[1] + 2 * v78_obj[2]) = 0;
        if ( sub_407630(a2, v76) != 59 )
        {
          nullsub_1(&unk_4285B0);
          HIBYTE(v77) = 1;
          goto LABEL_67;
        }
      }
      else
      {
        (((void (__thiscall *)(_DWORD *, int (__stdcall ***)(char), _DWORD))(unsigned long)(*(unsigned int *)(*a2 + 68))))(a2, v94_obj, 0);
        v54 = 0;
        LOBYTE(v106) = 21;
        if ( off_428480[0] )
        {
          v55 = off_428480;
          v56 = off_428480;
          do
          {
            if ( !sub_40E4F0(v94_obj, *v55) )
              break;
            v57 = v56[1];
            ++v56;
            ++v54;
            v55 = v56;
          }
          while ( v57 );
        }
        if ( off_428480[v54] )
        {
          if ( sub_407630(a2, word_4285F0) != 59 )
            nullsub_1(&unk_4285F8);
          v58 = word_423B14[v54];
          v59 = ++v78_obj[2];
          if ( v78_obj[2] >= v78_obj[3] )
          {
            ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v78_obj[0], 4))(v78_obj, (v59 >> 1) + v59 + 1);
            v59 = v78_obj[2];
          }
          *(_WORD *)(v78_obj[1] + 2 * v59 - 2) = v58;
          *(_WORD *)(v78_obj[1] + 2 * v78_obj[2]) = 0;
        }
        else
        {
          nullsub_1(&unk_428644);
          v60 = ++v78_obj[2];
          if ( v78_obj[2] >= v78_obj[3] )
          {
            ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v78_obj[0], 4))(v78_obj, (v60 >> 1) + v60 + 1);
            v60 = v78_obj[2];
          }
          *(_WORD *)(v78_obj[1] + 2 * v60 - 2) = 38;
          *(_WORD *)(v78_obj[1] + 2 * v78_obj[2]) = 0;
          v61 = v78_obj[2] + v94_obj[2];
          if ( v78_obj[2] + v94_obj[2] >= v78_obj[3] )
            ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v78_obj[0], 4))(v78_obj, (v61 >> 1) + v61 + 1);
          for ( j = 0; j < v94_obj[2]; *(_WORD *)(v78_obj[1] + 2 * v63) = v64 )
          {
            v63 = j + v78_obj[2];
            v64 = *(_WORD *)(v94_obj[1] + 2 * j++);
          }
          v78_obj[2] = v61;
          *(_WORD *)(v78_obj[1] + 2 * v61) = 0;
        }
        LOBYTE(v106) = 0;
        v94_obj[0] = &off_423300;
        if ( v94_obj[1] )
        {
          eslHeapFree(0, v94_obj[1]);
          v94_obj[1] = 0;
        }
        v94_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      }
      HIBYTE(v77) = 1;
      goto LABEL_67;
    }
    if ( v8 > 0x20u )
    {
      v66 = ++v78_obj[2];
      if ( v78_obj[2] >= v78_obj[3] )
      {
        ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot(v3, 4))(v78_obj, (v66 >> 1) + v66 + 1);
        v66 = v78_obj[2];
      }
      HIBYTE(v77) = 1;
      *(_WORD *)(v78_obj[1] + 2 * v66 - 2) = v8;
      *(_WORD *)(v78_obj[1] + 2 * v78_obj[2]) = 0;
    }
    else if ( v8 == 32 || v8 == 9 )
    {
      if ( HIBYTE(v77) )
      {
        v65 = ++v78_obj[2];
        if ( v78_obj[2] >= v78_obj[3] )
        {
          ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot(v3, 4))(v78_obj, (v65 >> 1) + v65 + 1);
          v65 = v78_obj[2];
        }
        *(_WORD *)(v78_obj[1] + 2 * v65 - 2) = v8;
        *(_WORD *)(v78_obj[1] + 2 * v78_obj[2]) = 0;
      }
    }
    else
    {
      HIBYTE(v77) = 0;
    }
LABEL_67:
    v4 = a2[4];
    if ( v4 >= a2[2] )
      goto LABEL_2;
    v3 = ((void *)(unsigned long)v78_obj[0]);
  }
  if ( v78_obj[2] )
  {
    v9 = sub_4089E0(80);
    if ( v9 )
      v10 = sub_412F50(v9);
    else
      v10 = 0;
    sub_417950(v10 + 6, (int *)v78_obj);
    sub_417730(v83 + 15, v83[17], (int)v10);
  }
  if ( sub_407630(a2, word_428498) == 47 )
  {
    (((void (__thiscall *)(_DWORD *, int (__stdcall ***)(char), _DWORD))(unsigned long)(*(unsigned int *)(*a2 + 68))))(a2, v90_obj, 0);
    LOBYTE(v106) = 1;
    if ( !sub_405EE0(v83 + 2, (unsigned short *)((wchar_t *)(unsigned long)v90_obj[1])) )
    {
      if ( sub_407630(a2, word_428684) != 62 )
      {
        v67 = (short *)sub_404F20(v97_obj, ((wchar_t *)(unsigned long)v90_obj[1]), -1)[1];
        LOBYTE(v106) = 5;
        v76 = v67;
        nullsub_1(&unk_428688);
        v97_obj[0] = &off_42320C;
        LOBYTE(v106) = 6;
        if ( v97_obj[1] )
          sub_407F30((int *)v97_obj);
      }
      v90_obj[0] = &off_423300;
      LOBYTE(v106) = 7;
      if ( ((wchar_t *)(unsigned long)v90_obj[1]) )
        sub_407F30((int *)v90_obj);
      v90_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      v78_obj[0] = &off_423300;
      v106 = 8;
      if ( v78_obj[1] )
        sub_407F30((int *)v78_obj);
      return 0;
    }
    v11 = (short *)sub_404F20(v100, ((wchar_t *)(unsigned long)v90_obj[1]), -1)[1];
    LOBYTE(v106) = 2;
    v76 = v11;
    nullsub_1(&unk_42849C);
    v100[0] = (int)&off_42320C;
    LOBYTE(v106) = 3;
    if ( v100[1] )
      sub_407F30(v100);
    v12 = *a2;
    LOBYTE(v106) = 1;
    v100[0] = (int)&off_4231FC;
    (((void (__thiscall *)(_DWORD *, int, _DWORD))(unsigned long)(*(unsigned int *)(v12 + 52))))(a2, 62, 0);
    v90_obj[0] = &off_423300;
    LOBYTE(v106) = 4;
    if ( ((wchar_t *)(unsigned long)v90_obj[1]) )
      sub_407F30((int *)v90_obj);
    LOBYTE(v106) = 0;
    v90_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    goto LABEL_67;
  }
  v13 = sub_407630(a2, (short *)asc_4284D4);
  if ( v13 == 63 )
    goto LABEL_87;
  if ( v13 == 33 )
  {
    v35 = a2[4];
    v36 = a2[1];
    v37 = *(_WORD *)(v36 + 2 * v35);
    a2[4] = v35 + 1;
    if ( v37 == 45 )
    {
      v38 = *(_WORD *)(v36 + 2 * (v35 + 1));
      a2[4] = v35 + 2;
      if ( v38 == 45 )
      {
        v39 = a2[2];
        v40 = 0;
        if ( v35 + 2 >= v39 )
          goto LABEL_67;
        while ( 1 )
        {
          v41 = a2[4];
          v42 = *(_WORD *)(v36 + 2 * v41);
          v43 = v41 + 1;
          a2[4] = v43;
          if ( v42 == 45 )
          {
            ++v40;
          }
          else
          {
            if ( v42 == 62 && v40 >= 2 )
              goto LABEL_67;
            v40 = 0;
          }
          if ( v43 >= v39 )
            goto LABEL_67;
        }
      }
    }
    v44 = a2[2];
    if ( v35 <= v44 )
      a2[4] = v35;
    else
      a2[4] = v44;
LABEL_87:
    (((void (__thiscall *)(_DWORD *, int, _DWORD))(unsigned long)(*(unsigned int *)(*a2 + 52))))(a2, 62, 0);
    sub_407630(a2, word_428560);
    goto LABEL_67;
  }
  v14 = sub_4089E0(80);
  if ( v14 )
    v15 = sub_412F50(v14);
  else
    v15 = 0;
  v16 = *a2;
  v15[1] = v83;
  v82 = v15;
  v17 = (int *)(((int (__thiscall *)(_DWORD *, int *, _DWORD))(unsigned long)(*(unsigned int *)(v16 + 68))))(a2, v105, 0);
  LOBYTE(v106) = 9;
  sub_417950(v15 + 2, v17);
  v105[0] = (int)&off_423300;
  LOBYTE(v106) = 10;
  if ( v105[1] )
    sub_407F30(v105);
  LOBYTE(v106) = 0;
  v105[0] = (int)&off_4231FC;
  if ( !sub_40E4F0(v15 + 2, asc_4284DC) )
  {
    esl_vcall_dtor(v15, 1);
    goto LABEL_67;
  }
  sub_417730(v83 + 15, v83[17], (int)v15);
  if ( (((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(*a2 + 40))))(a2) )
    goto LABEL_63;
  while ( 2 )
  {
    v18 = sub_407630(a2, (short *)asc_4284E0);
    if ( v18 == 62 )
      break;
    if ( v18 == 47 )
    {
      if ( sub_407630(a2, (short *)asc_4284F0) != 62 )
        nullsub_1(&unk_4284F4);
      goto LABEL_67;
    }
    (((void (__thiscall *)(_DWORD *, int (__stdcall ***)(char), _DWORD))(unsigned long)(*(unsigned int *)(*a2 + 68))))(a2, v92_obj, 0);
    LOBYTE(v106) = 11;
    if ( sub_407630(a2, (short *)asc_4284E8) != 61 )
    {
      v33 = (short *)sub_404F20(v97_obj, (wchar_t *)v82[3], -1)[1];
      LOBYTE(v106) = 12;
      v76 = v33;
      nullsub_1(&unk_42852C);
      v97_obj[0] = &off_42320C;
      LOBYTE(v106) = 13;
      if ( v97_obj[1] )
        sub_407F30((int *)v97_obj);
      v34 = *a2;
      LOBYTE(v106) = 11;
      v97_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      (((void (__thiscall *)(_DWORD *, int, _DWORD))(unsigned long)(*(unsigned int *)(v34 + 52))))(a2, 62, 0);
      v92_obj[0] = &off_423300;
      LOBYTE(v106) = 14;
      if ( v92_obj[1] )
        sub_407F30((int *)v92_obj);
      LOBYTE(v106) = 0;
      v92_obj[0] = (int (__stdcall **)(char))&off_4231FC;
      break;
    }
    v86_obj[1] = 0;
    v86_obj[2] = 0;
    v86_obj[3] = 0;
    v86_obj[0] = &off_4232E8;
    LOBYTE(v106) = 15;
    v19 = sub_407630(a2, (short *)asc_4284EC);
    v20 = *a2;
    if ( v19 == 34 )
    {
      v21 = (int *)(((int (__thiscall *)(_DWORD *, int (__stdcall ***)(char), int, _DWORD))(unsigned long)(*(unsigned int *)(v20 + 64))))(
                     a2,
                     v101_obj,
                     34,
                     0);
      LOBYTE(v106) = 16;
      sub_417950((int *)v86_obj, v21);
      LOBYTE(v106) = 15;
      v101_obj[0] = &off_423300;
      if ( v101_obj[1] )
      {
        eslHeapFree(0, v101_obj[1]);
        v101_obj[1] = 0;
      }
      v101_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    }
    else
    {
      v22 = (int *)(((int (__thiscall *)(_DWORD *, int (__stdcall ***)(char)))(unsigned long)(*(unsigned int *)(v20 + 60))))(a2, v103_obj);
      LOBYTE(v106) = 17;
      sub_417950((int *)v86_obj, v22);
      LOBYTE(v106) = 15;
      v103_obj[0] = &off_423300;
      if ( v103_obj[1] )
      {
        eslHeapFree(0, v103_obj[1]);
        v103_obj[1] = 0;
      }
      v103_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    }
    if ( a3 )
      sub_4166A0((int *)v86_obj);
    else
      sub_416D60((int *)v86_obj);
    v23 = sub_4089E0(16);
    v84 = (short *)v23;
    LOBYTE(v106) = 18;
    if ( v23 )
    {
      sub_417850(v23, v86_obj);
      *(_DWORD *)v23 = &off_4232E8;
      v84 = (short *)v23;
    }
    else
    {
      v84 = 0;
    }
    LOBYTE(v106) = 15;
    sub_4176C0(v99, v92_obj);
    v24 = v82[12];
    LOBYTE(v106) = 19;
    v25 = v24 - 1;
    v85 = 0;
    if ( v25 < 0 )
    {
LABEL_51:
      v28 = sub_418140(20);
      v105[4] = (int)v28;
      LOBYTE(v106) = 20;
      if ( v28 )
      {
        v76 = v84;
        v84 = (short *)v75;
        sub_4176C0(v75, v99);
        v29 = sub_418050(v28, v75[0], v75[1], v75[2], v75[3], (int)v76);
      }
      else
      {
        v29 = 0;
      }
      LOBYTE(v106) = 19;
      sub_409970(v82 + 10, v85, (int)v29);
      goto LABEL_58;
    }
    while ( 2 )
    {
      v26 = (v25 + v85) >> 1;
      v27 = sub_403540(v82 + 10, v26);
      if ( sub_40E4F0(v99, ((unsigned short *)(unsigned long)(*(unsigned int *)(v27 + 4)))) < 0 )
      {
        v25 = v26 - 1;
        goto LABEL_50;
      }
      if ( sub_40E4F0(v99, ((unsigned short *)(unsigned long)(*(unsigned int *)(v27 + 4)))) > 0 )
      {
        v85 = v26 + 1;
LABEL_50:
        if ( v85 > v25 )
          goto LABEL_51;
        continue;
      }
      break;
    }
    v30 = ((void (__thiscall ***)(_DWORD, int))(unsigned long)(*(unsigned int *)(v27 + 16)));
    if ( v30 )
      esl_vcall_dtor(v30, 1);
    *(_DWORD *)(v27 + 16) = v84;
LABEL_58:
    LOBYTE(v106) = 15;
    sub_407E60(v99);
    v86_obj[0] = &off_423300;
    if ( v86_obj[1] )
    {
      eslHeapFree(0, v86_obj[1]);
      v86_obj[1] = 0;
    }
    v86_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    LOBYTE(v106) = 0;
    v92_obj[0] = &off_423300;
    if ( v92_obj[1] )
    {
      eslHeapFree(0, v92_obj[1]);
      v92_obj[1] = 0;
    }
    v31 = *a2;
    v92_obj[0] = (int (__stdcall **)(char))&off_4231FC;
    if ( !(((int (__thiscall *)(_DWORD *))(unsigned long)(*(unsigned int *)(v31 + 40))))(a2) )
      continue;
    break;
  }
LABEL_63:
  v32 = sub_4134B0(v15, a2, a3);
  if ( !v32 )
    goto LABEL_67;
  v78_obj[0] = &off_423300;
  if ( v78_obj[1] )
    eslHeapFree(0, v78_obj[1]);
  return v32;
}

int __thiscall sub_4140A0(_DWORD *this, int a2, int a3, int a4, int a5)
{
  _DWORD *v5;
  int v6;
  unsigned int v7;
  int v8;
  _DWORD *v9;
  _DWORD *v10;
  int *v11;
  signed int i;
  int v13;
  _DWORD *v14;
  _DWORD *v15;
  _DWORD *v16;
  _DWORD *v17;
  unsigned int v18;
  unsigned int v19;
  unsigned int v20;
  short v21;
  int v22;
  unsigned int v23;
  unsigned int v24;
  int v25;
  int v26;
  short v27;
  unsigned int v28;
  int v29;
  int v30;
  short v31;
  int v32;
  signed int j;
  _DWORD *v34;
  _DWORD *v35;
  int *v36;
  _DWORD v38_obj[4];
  _DWORD v42_obj[4];
  _DWORD v46_obj[4];
  int v49[4];
  int v50;
  _DWORD *v51;
  _DWORD v52[4];
  _DWORD v53[4];
  _DWORD v54[4];
  _DWORD v55[4];
  int v56;
  v5 = this;
  v51 = this;
  sub_417830(v42_obj);
  v42_obj[0] = &off_4232E8;
  v56 = 0;
  sub_4036B0(v46_obj);
  v46_obj[0] = &off_4231E4;
  LOBYTE(v56) = 1;
  sub_417830(v38_obj);
  v38_obj[0] = &off_4232E8;
  LOBYTE(v56) = 2;
  if ( a3 > 0 )
  {
    v6 = a3;
    do
    {
      v7 = ++v42_obj[2];
      if ( v42_obj[2] >= v42_obj[3] )
      {
        ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v42_obj[0], 4))(v42_obj, (v7 >> 1) + v7 + 1);
        v7 = v42_obj[2];
      }
      --v6;
      *(_WORD *)(v42_obj[1] + 2 * v7 - 2) = 9;
      *(_WORD *)(v42_obj[1] + 2 * v42_obj[2]) = 0;
    }
    while ( v6 );
  }
  v8 = v5[4];
  if ( !v8 && !v5[17] )
  {
    sub_417830(v49);
    v49[0] = (int)&off_4232E8;
    LOBYTE(v56) = 3;
    sub_417010((int)(v5 + 6), v49, (int)(v5 + 6), a3);
    v9 = sub_4179F0(v42_obj, v52, (int)v49);
    LOBYTE(v56) = 4;
    sub_416220((int *)v46_obj, (int)v9, a5);
    LOBYTE(v56) = 3;
    sub_407E60(v52);
    (((void (__thiscall *)(int, int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 24))))(a2, v46_obj[1], v46_obj[2]);
    (((void (__thiscall *)(int, char *, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 24))))(a2, asc_4286EC, 2);
    LOBYTE(v56) = 2;
    sub_407E60(v49);
    LOBYTE(v56) = 1;
    sub_407E60(v38_obj);
    LOBYTE(v56) = 0;
    sub_4020E0(v46_obj);
    v56 = -1;
    sub_407E60(v42_obj);
    return 0;
  }
  v50 = a3;
  if ( !v8 )
  {
    v32 = a2;
    goto LABEL_39;
  }
  v50 = a3 + 1;
  v10 = sub_417B60(v42_obj, v49, asc_4286F0);
  LOBYTE(v56) = 5;
  v11 = sub_4179F0(v10, v52, (int)(v5 + 2));
  LOBYTE(v56) = 6;
  sub_417950((int *)v38_obj, v11);
  LOBYTE(v56) = 5;
  sub_407E60(v52);
  LOBYTE(v56) = 2;
  sub_407E60(v49);
  for ( i = 0; i < v5[12]; ++i )
  {
    v13 = sub_403540(v5 + 10, i);
    sub_417830(v49);
    v49[0] = (int)&off_4232E8;
    LOBYTE(v56) = 7;
    if ( a4 )
    {
      sub_417950(v49, ((int *)(unsigned long)(*(unsigned int *)(v13 + 16))));
      sub_4169A0(v49);
    }
    else
    {
      sub_417010((int)v5, v49, *(_DWORD *)(v13 + 16), -1);
    }
    v14 = sub_417CE0(v55, asc_4286F4, v13);
    LOBYTE(v56) = 8;
    v15 = sub_417B60(v14, v53, asc_4286F8);
    LOBYTE(v56) = 9;
    v16 = sub_4179F0(v15, v54, (int)v49);
    LOBYTE(v56) = 10;
    v17 = sub_417B60(v16, v52, asc_428700);
    v18 = v38_obj[2] + v17[2];
    LOBYTE(v56) = 11;
    if ( v18 >= v38_obj[3] )
      ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v38_obj[0], 4))(v38_obj, (v18 >> 1) + v18 + 1);
    v19 = 0;
    if ( v17[2] )
    {
      do
      {
        v20 = v19 + v38_obj[2];
        v21 = *(_WORD *)(v17[1] + 2 * v19++);
        *(_WORD *)(v38_obj[1] + 2 * v20) = v21;
      }
      while ( v19 < v17[2] );
      v5 = v51;
    }
    v38_obj[2] = v18;
    LOBYTE(v56) = 10;
    *(_WORD *)(v38_obj[1] + 2 * v18) = 0;
    sub_407E60(v52);
    LOBYTE(v56) = 9;
    sub_407E60(v54);
    LOBYTE(v56) = 8;
    sub_407E60(v53);
    LOBYTE(v56) = 7;
    sub_407E60(v55);
    LOBYTE(v56) = 2;
    sub_407E60(v49);
  }
  v22 = 0;
  if ( v5[17] )
  {
    if ( word_428710[0] )
    {
      do
        ++v22;
      while ( word_428710[v22] );
    }
    v28 = v38_obj[2];
    v24 = v22 + v38_obj[2];
    v38_obj[2] += v22;
    if ( v38_obj[2] >= v38_obj[3] )
    {
      ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v38_obj[0], 4))(v38_obj, (v24 >> 1) + v24 + 1);
      v24 = v38_obj[2];
    }
    v29 = 0;
    if ( v22 <= 0 )
      goto LABEL_37;
    v30 = 2 * v28;
    do
    {
      v31 = word_428710[v29++];
      *(_WORD *)(v38_obj[1] + v30) = v31;
      v30 += 2;
    }
    while ( v29 < v22 );
  }
  else
  {
    if ( word_428704[0] )
    {
      do
        ++v22;
      while ( word_428704[v22] );
    }
    v23 = v38_obj[2];
    v24 = v22 + v38_obj[2];
    v38_obj[2] += v22;
    if ( v38_obj[2] >= v38_obj[3] )
    {
      ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v38_obj[0], 4))(v38_obj, (v24 >> 1) + v24 + 1);
      v24 = v38_obj[2];
    }
    v25 = 0;
    if ( v22 <= 0 )
      goto LABEL_37;
    v26 = 2 * v23;
    do
    {
      v27 = word_428704[v25++];
      *(_WORD *)(v38_obj[1] + v26) = v27;
      v26 += 2;
    }
    while ( v25 < v22 );
  }
  v24 = v38_obj[2];
LABEL_37:
  *(_WORD *)(v38_obj[1] + 2 * v24) = 0;
  sub_416220((int *)v46_obj, (int)v38_obj, a5);
  v32 = a2;
  (((void (__thiscall *)(int, int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)a2 + 24))))(a2, v46_obj[1], v46_obj[2]);
LABEL_39:
  for ( j = 0; j < v5[17]; ++j )
  {
    sub_4140A0((_DWORD *)(unsigned long)sub_403540(v5 + 15, j), v32, v50, a4, a5);
  }
  if ( v5[4] && v5[17] )
  {
    v34 = sub_417B60(v42_obj, v54, asc_428718);
    LOBYTE(v56) = 12;
    v35 = sub_4179F0(v34, v53, (int)(v5 + 2));
    LOBYTE(v56) = 13;
    v36 = sub_417B60(v35, v55, asc_428720);
    LOBYTE(v56) = 14;
    sub_417950((int *)v38_obj, v36);
    LOBYTE(v56) = 13;
    sub_407E60(v55);
    LOBYTE(v56) = 12;
    sub_407E60(v53);
    LOBYTE(v56) = 2;
    sub_407E60(v54);
    sub_416220((int *)v46_obj, (int)v38_obj, a5);
    (((void (__thiscall *)(int, int, int))(unsigned long)(*(unsigned int *)(*(_DWORD *)v32 + 24))))(v32, v46_obj[1], v46_obj[2]);
  }
  v38_obj[0] = &off_423300;
  LOBYTE(v56) = 15;
  if ( v38_obj[1] )
    sub_407F30((int *)v38_obj);
  v46_obj[0] = &off_42320C;
  v38_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  LOBYTE(v56) = 16;
  if ( v46_obj[1] )
    sub_407F30((int *)v46_obj);
  v46_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  v42_obj[0] = &off_423300;
  if ( v42_obj[1] )
    eslHeapFree(0, v42_obj[1]);
  return 0;
}

int *__thiscall sub_414710(int *this, int *a2)
{
  int *v2;
  int *v3;
  unsigned int v4;
  _DWORD **v5;
  unsigned char *v6;
  _DWORD *v7;
  signed int v8;
  int v9;
  int v10;
  int v11;
  unsigned char *v12;
  void (__thiscall ***v13)(_DWORD, int);
  int v14;
  int v15;
  esl_bool v16;
  int v17;
  int v18;
  int v19;
  unsigned char *v22;
  unsigned int v23;
  _DWORD v24[4];
  _DWORD v25[4];
  int v26;
  unsigned char *v27;
  v2 = a2;
  v3 = this;
  sub_417950(this + 2, a2 + 2);
  sub_417950(v3 + 6, a2 + 6);
  v4 = 0;
  v23 = 0;
  if ( a2[12] <= 0 )
    goto LABEL_25;
  while ( 2 )
  {
    if ( v4 >= v2[12] )
      v5 = 0;
    else
      v5 = ((_DWORD **)(unsigned long)(*(unsigned int *)(v2[11] + 4 * v4)));
    v6 = sub_4089E0(16);
    v26 = 0;
    if ( v6 )
    {
      sub_417850(v6, v5[4]);
      *(_DWORD *)v6 = &off_4232E8;
      v22 = v6;
    }
    else
    {
      v22 = 0;
    }
    v26 = -1;
    v7 = sub_417EF0(v5);
    sub_4176C0(v24, v7);
    v8 = 0;
    v9 = v3[12] - 1;
    v26 = 1;
    if ( v9 < 0 )
    {
LABEL_17:
      v12 = sub_418140(20);
      LOBYTE(v26) = 2;
      if ( v12 )
      {
        sub_4176C0(v25, v24);
        sub_4176C0(v12, v25);
        *((_DWORD *)v12 + 4) = v22;
        sub_407E60(v25);
      }
      else
      {
        v12 = 0;
      }
      LOBYTE(v26) = 1;
      sub_409970(v3 + 10, v8, (int)v12);
      v26 = -1;
      sub_407E60(v24);
      goto LABEL_24;
    }
    while ( 1 )
    {
      v10 = (v8 + v9) >> 1;
      v11 = sub_403540(v3 + 10, v10);
      if ( sub_40E4F0(v24, ((unsigned short *)(unsigned long)(*(unsigned int *)(v11 + 4)))) >= 0 )
        break;
      v9 = v10 - 1;
LABEL_15:
      v3 = this;
      if ( v8 > v9 )
      {
        v2 = a2;
        goto LABEL_17;
      }
    }
    if ( sub_40E4F0(v24, ((unsigned short *)(unsigned long)(*(unsigned int *)(v11 + 4)))) > 0 )
    {
      v8 = v10 + 1;
      goto LABEL_15;
    }
    v13 = ((void (__thiscall ***)(_DWORD, int))(unsigned long)(*(unsigned int *)(v11 + 16)));
    if ( v13 )
      esl_vcall_dtor(v13, 1);
    *(_DWORD *)(v11 + 16) = v22;
    v26 = -1;
    sub_407E60(v24);
    v2 = a2;
    v3 = this;
LABEL_24:
    if ( (int)++v23 < v2[12] )
    {
      v4 = v23;
      continue;
    }
    break;
  }
LABEL_25:
  v14 = v2[17];
  v15 = 0;
  if ( v14 > 0 )
  {
    v16 = v14 != 0;
    do
    {
      if ( v16 )
        v17 = *(_DWORD *)(v2[16] + 4 * v15);
      else
        v17 = 0;
      v27 = sub_4089E0(80);
      v26 = 3;
      if ( v27 )
        v18 = sub_412FB0((int *)v27, v17);
      else
        v18 = 0;
      v26 = -1;
      sub_415A60(v3, v18);
      v19 = v2[17];
      v16 = ++v15 < (unsigned int)v19;
    }
    while ( v15 < v19 );
  }
  return v3;
}

unsigned int __thiscall sub_414950(_DWORD *this, _WORD *a2)
{
  unsigned int result;
  _DWORD *v3;
  int v4;
  unsigned int v5;
  char *v6;
  char *v7;
  _WORD *v8;
  int i;
  result = this[3];
  v3 = this + 2;
  if ( a2 != (_WORD *)result )
  {
    this[4] = 0;
    if ( a2 && *a2 )
    {
      v4 = 0;
      do
        ++v4;
      while ( a2[v4] );
      this[4] = v4;
    }
    (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(this[2] + 16))))(this + 2, (this[4] >> 1) + this[4] + 1);
    result = v3[2];
    v5 = 0;
    if ( result )
    {
      v6 = (char *)v3[1];
      memcpy(v6, a2, 4 * (result >> 1));
      v8 = &a2[2 * (result >> 1)];
      v7 = &v6[4 * (result >> 1)];
      for ( i = result & 1; i; --i )
      {
        *(_WORD *)v7 = *v8++;
        v7 += 2;
      }
      v5 = result;
    }
    *(_WORD *)(v3[1] + 2 * v5) = 0;
  }
  return result;
}

char *__thiscall sub_4149C0(char *this)
{
  return this + 24;
}

unsigned int __thiscall sub_4149D0(_DWORD *this, _WORD *a2)
{
  unsigned int result;
  _DWORD *v3;
  int v4;
  unsigned int v5;
  char *v6;
  char *v7;
  _WORD *v8;
  int i;
  result = this[7];
  v3 = this + 6;
  if ( a2 != (_WORD *)result )
  {
    this[8] = 0;
    if ( a2 && *a2 )
    {
      v4 = 0;
      do
        ++v4;
      while ( a2[v4] );
      this[8] = v4;
    }
    (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(this[6] + 16))))(this + 6, (this[8] >> 1) + this[8] + 1);
    result = v3[2];
    v5 = 0;
    if ( result )
    {
      v6 = (char *)v3[1];
      memcpy(v6, a2, 4 * (result >> 1));
      v8 = &a2[2 * (result >> 1)];
      v7 = &v6[4 * (result >> 1)];
      for ( i = result & 1; i; --i )
      {
        *(_WORD *)v7 = *v8++;
        v7 += 2;
      }
      v5 = result;
    }
    *(_WORD *)(v3[1] + 2 * v5) = 0;
  }
  return result;
}

int __thiscall sub_414A40(_DWORD *this, _WORD *a2, int a3)
{
  _DWORD *v3;
  signed int v4;
  int v5;
  unsigned int v6;
  int v7;
  char *v8;
  int v9;
  int v10;
  unsigned int v11;
  unsigned short *v12;
  _DWORD *v13;
  int v15;
  int v16;
  signed int v17;
  _DWORD v19_obj[4];
  _DWORD v22[13];
  int v23;
  v3 = this;
  sub_417770(v19_obj, a2);
  v4 = 0;
  v5 = v3[12] - 1;
  v23 = 0;
  v17 = v5;
  if ( v5 >= 0 )
  {
    while ( 1 )
    {
      v6 = (v4 + v5) >> 1;
      if ( v6 >= v3[12] )
        v7 = 0;
      else
        v7 = *(_DWORD *)(v3[11] + 4 * v6);
      if ( sub_40E4F0(v19_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v7 + 4)))) >= 0 )
      {
        v8 = ((char *)(unsigned long)(*(unsigned int *)(v7 + 4)));
        if ( v19_obj[2] )
        {
          if ( v8 )
          {
            v11 = 0;
            v12 = ((unsigned short *)(unsigned long)(*(unsigned int *)(v7 + 4)));
            while ( 1 )
            {
              v10 = *(unsigned short *)((char *)v12 + (((char *)(unsigned long)v19_obj[1]) - (char *)v8)) - *v12;
              if ( v10 )
                break;
              ++v11;
              ++v12;
              if ( v11 >= v19_obj[2] )
              {
                v9 = *(unsigned short *)&v8[2 * v11];
                goto LABEL_16;
              }
            }
          }
          else
          {
            v10 = *(unsigned short *)((char *)(unsigned long)v19_obj[1]);
          }
        }
        else
        {
          if ( !v8 )
            goto LABEL_22;
          v9 = *(unsigned short *)v8;
LABEL_16:
          v10 = -v9;
        }
        if ( v10 <= 0 )
        {
LABEL_22:
          v13 = ((_DWORD *)(unsigned long)(*(unsigned int *)(v7 + 16)));
          v19_obj[0] = &off_423300;
          v23 = -1;
          if ( ((char *)(unsigned long)v19_obj[1]) )
          {
            eslHeapFree(0, (int)((char *)(unsigned long)v19_obj[1]));
            v19_obj[1] = (unsigned int)(unsigned long)(0);
          }
          v19_obj[0] = (int (__stdcall **)(char))&off_4231FC;
          if ( !v13 )
            return a3;
          sub_4065E0(v22, v13);
          v23 = 1;
          v15 = sub_4070D0(v22);
          if ( v15 >= 0 )
          {
            v16 = sub_407620(v22, v15);
            v23 = -1;
            sub_4068D0(v22);
            return v16;
          }
          else
          {
            v23 = -1;
            sub_4068D0(v22);
            return a3;
          }
        }
        v3 = this;
        v4 = v6 + 1;
      }
      else
      {
        v17 = v6 - 1;
      }
      if ( v4 > v17 )
        break;
      v5 = v17;
    }
  }
  v19_obj[0] = &off_423300;
  if ( !((char *)(unsigned long)v19_obj[1]) )
    return a3;
  eslHeapFree(0, (int)((char *)(unsigned long)v19_obj[1]));
  return a3;
}

double __thiscall sub_414C00(_DWORD *this, int a2, double a3)
{
  _DWORD *v3;
  int v4;
  unsigned int v5;
  int v6;
  int v7;
  char *v8;
  int v9;
  unsigned int v10;
  unsigned short *v11;
  int i;
  _DWORD *v13;
  int v15;
  signed int v16;
  signed int v17;
  int v18;
  double v20;
  _DWORD v21_obj[4];
  _DWORD v24[14];
  int v25;
  v3 = this;
  sub_417770(v21_obj, (_WORD *)a2);
  v4 = v3[12] - 1;
  v25 = 0;
  v16 = 0;
  v17 = v4;
  if ( v4 < 0 )
  {
LABEL_27:
    v21_obj[0] = &off_423300;
    if ( ((char *)(unsigned long)v21_obj[1]) )
      eslHeapFree(0, (int)((char *)(unsigned long)v21_obj[1]));
    return a3;
  }
  while ( 1 )
  {
    v5 = (v16 + v4) >> 1;
    if ( v5 >= v3[12] )
    {
      v18 = 0;
      v6 = 0;
    }
    else
    {
      v6 = *(_DWORD *)(v3[11] + 4 * v5);
      v18 = v6;
    }
    if ( sub_40E4F0(v21_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v6 + 4)))) < 0 )
    {
      v17 = v5 - 1;
      goto LABEL_20;
    }
    HIWORD(v7) = HIWORD(v21_obj[2]);
    v8 = ((char *)(unsigned long)(*(unsigned int *)(v6 + 4)));
    if ( v21_obj[2] )
    {
      if ( v8 )
      {
        v10 = 0;
        v11 = (unsigned short *)v8;
        for ( i = ((char *)(unsigned long)v21_obj[1]) - v8; ; i = ((char *)(unsigned long)v21_obj[1]) - v8 )
        {
          v9 = *(unsigned short *)((char *)v11 + i) - *v11;
          if ( v9 )
            break;
          ++v10;
          ++v11;
          if ( v10 >= v21_obj[2] )
          {
            v7 = *(unsigned short *)&v8[2 * v10];
            goto LABEL_17;
          }
        }
      }
      else
      {
        v9 = *(unsigned short *)((char *)(unsigned long)v21_obj[1]);
      }
    }
    else
    {
      if ( !v8 )
        break;
      LOWORD(v7) = *(_WORD *)v8;
LABEL_17:
      v9 = -v7;
    }
    if ( v9 <= 0 )
      break;
    v16 = v5 + 1;
LABEL_20:
    if ( v16 > v17 )
      goto LABEL_27;
    v3 = this;
    v4 = v17;
  }
  v25 = -1;
  v13 = ((_DWORD *)(unsigned long)(*(unsigned int *)(v18 + 16)));
  v21_obj[0] = &off_423300;
  if ( ((char *)(unsigned long)v21_obj[1]) )
  {
    eslHeapFree(0, (int)((char *)(unsigned long)v21_obj[1]));
    v21_obj[1] = (unsigned int)(unsigned long)(0);
  }
  v21_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  if ( !v13 )
    return a3;
  sub_4065E0(v24, v13);
  v25 = 1;
  v15 = sub_4070D0(v24);
  if ( v15 >= 0 )
  {
    v20 = sub_4072A0(v24, v15);
    v25 = -1;
    sub_4068D0(v24);
    return v20;
  }
  else
  {
    v25 = -1;
    sub_4068D0(v24);
    return a3;
  }
}

_DWORD *__thiscall sub_414E00(_DWORD *this, _DWORD *a2, _WORD *a3, char *a4)
{
  int v5;
  _DWORD *v6;
  int v7;
  int v8;
  int v9;
  int v10;
  _DWORD *v11;
  _DWORD *v12;
  char *v13;
  int v14;
  unsigned int v15;
  unsigned int v16;
  int v17;
  int v18;
  char *v19;
  char *v20;
  char *v21;
  int i;
  int v23;
  _DWORD v25_obj[4];
  int v27;
  _DWORD *v28;
  v5 = 0;
  sub_417770(v25_obj, a3);
  v6 = this + 10;
  v28 = this + 10;
  v7 = this[12];
  v27 = 0;
  v8 = v7 - 1;
  if ( v8 < 0 )
  {
LABEL_2:
    v25_obj[0] = &off_423300;
    if ( v25_obj[1] )
      eslHeapFree(0, v25_obj[1]);
    goto LABEL_14;
  }
  while ( 1 )
  {
    v9 = (v8 + v5) >> 1;
    v10 = sub_403540(v6, v9);
    if ( sub_40E4F0(v25_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v10 + 4)))) < 0 )
    {
      v8 = v9 - 1;
      goto LABEL_9;
    }
    if ( sub_40E4F0(v25_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v10 + 4)))) <= 0 )
      break;
    v5 = v9 + 1;
LABEL_9:
    if ( v5 > v8 )
      goto LABEL_2;
    v6 = v28;
  }
  v11 = ((_DWORD *)(unsigned long)(*(unsigned int *)(v10 + 16)));
  v25_obj[0] = &off_423300;
  if ( v25_obj[1] )
  {
    eslHeapFree(0, v25_obj[1]);
    v25_obj[1] = 0;
  }
  v25_obj[0] = (int (__stdcall **)(char))&off_4231FC;
  if ( v11 )
  {
    v12 = a2;
    v17 = v11[2];
    v18 = v11[3];
    v27 = 2;
    a2[2] = v17;
    a2[1] = 0;
    *a2 = &off_423300;
    sub_407EE0(a2, v18);
    v15 = a2[2];
    v16 = 0;
    if ( v15 )
    {
      v13 = (char *)v11[1];
      goto LABEL_23;
    }
  }
  else
  {
LABEL_14:
    v12 = a2;
    v13 = a4;
    v27 = 1;
    a2[1] = 0;
    *a2 = &off_423300;
    a2[2] = 0;
    if ( a4 && *(_WORD *)a4 )
    {
      v14 = 0;
      do
        ++v14;
      while ( *(_WORD *)&a4[2 * v14] );
      a2[2] = v14;
    }
    sub_407EE0(a2, (a2[2] >> 1) + a2[2] + 1);
    v15 = a2[2];
    v16 = 0;
    if ( v15 )
    {
LABEL_23:
      v19 = (char *)v12[1];
      memcpy(v19, v13, 4 * (v15 >> 1));
      v21 = &v13[4 * (v15 >> 1)];
      v20 = &v19[4 * (v15 >> 1)];
      for ( i = v15 & 1; i; --i )
      {
        *(_WORD *)v20 = *(_WORD *)v21;
        v21 += 2;
        v20 += 2;
      }
      v16 = v15;
    }
  }
  v23 = v12[1];
  *v12 = &off_4232E8;
  *(_WORD *)(v23 + 2 * v16) = 0;
  return v12;
}

void __thiscall sub_414FA0(_DWORD *this, _WORD *a2, int a3)
{
  int *v4;
  _DWORD *v5;
  int v6;
  int v7;
  unsigned int v8;
  int v9;
  unsigned char *v10;
  void (__thiscall ***v11)(_DWORD, int);
  int *v12;
  _DWORD v13_obj[4];
  int v15[4];
  int v16;
  signed int v17;
  v4 = (int *)sub_4089E0(16);
  v16 = 0;
  if ( v4 )
    v12 = sub_405D30(v4, a3, 0);
  else
    v12 = 0;
  sub_417770(v13_obj, a2);
  v5 = this + 10;
  v6 = v5[2];
  v16 = 1;
  v7 = v6 - 1;
  v17 = 0;
  if ( v7 < 0 )
  {
LABEL_13:
    v10 = sub_418140(20);
    if ( v10 )
    {
      sub_4176C0(v15, v13_obj);
      LOBYTE(v16) = 4;
      sub_417850(v10, v15);
      *(_DWORD *)v10 = &off_4232E8;
      *((_DWORD *)v10 + 4) = v12;
      v15[0] = (int)&off_423300;
      LOBYTE(v16) = 5;
      if ( v15[1] )
        sub_407F30(v15);
    }
    else
    {
      v10 = 0;
    }
    LOBYTE(v16) = 1;
    sub_409970(v5, v17, (int)v10);
    v13_obj[0] = &off_423300;
    if ( v13_obj[1] )
      eslHeapFree(0, v13_obj[1]);
    return;
  }
  while ( 1 )
  {
    v8 = (v17 + v7) >> 1;
    v9 = v8 >= v5[2] ? 0 : *(_DWORD *)(v5[1] + 4 * v8);
    if ( sub_40E4F0(v13_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v9 + 4)))) >= 0 )
      break;
    v7 = v8 - 1;
LABEL_12:
    if ( v17 > v7 )
      goto LABEL_13;
  }
  if ( sub_40E4F0(v13_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v9 + 4)))) > 0 )
  {
    v17 = v8 + 1;
    goto LABEL_12;
  }
  v11 = ((void (__thiscall ***)(_DWORD, int))(unsigned long)(*(unsigned int *)(v9 + 16)));
  if ( v11 )
    esl_vcall_dtor(v11, 1);
  *(_DWORD *)(v9 + 16) = v12;
  v13_obj[0] = &off_423300;
  v16 = 2;
  if ( v13_obj[1] )
    sub_407F30((int *)v13_obj);
}

void __thiscall sub_415140(_DWORD *this, int a2, double a3)
{
  int *v4;
  _DWORD *v5;
  int v6;
  int v7;
  unsigned int v8;
  int v9;
  unsigned char *v10;
  void (__thiscall ***v11)(_DWORD, int);
  _DWORD v12_obj[4];
  int v14[4];
  int v15;
  int v16;
  int *v17;
  v4 = (int *)sub_4089E0(16);
  v15 = 0;
  if ( v4 )
    v17 = sub_405E50(v4, a3, 0);
  else
    v17 = 0;
  sub_417770(v12_obj, (_WORD *)a2);
  v5 = this + 10;
  v6 = v5[2];
  v15 = 1;
  v7 = v6 - 1;
  v16 = 0;
  if ( v7 < 0 )
  {
LABEL_13:
    v10 = sub_418140(20);
    if ( v10 )
    {
      sub_4176C0(v14, v12_obj);
      LOBYTE(v15) = 4;
      sub_417850(v10, v14);
      *(_DWORD *)v10 = &off_4232E8;
      *((_DWORD *)v10 + 4) = v17;
      v14[0] = (int)&off_423300;
      LOBYTE(v15) = 5;
      if ( v14[1] )
        sub_407F30(v14);
    }
    else
    {
      v10 = 0;
    }
    LOBYTE(v15) = 1;
    sub_409970(v5, v16, (int)v10);
    v12_obj[0] = &off_423300;
    if ( v12_obj[1] )
      eslHeapFree(0, v12_obj[1]);
    return;
  }
  while ( 1 )
  {
    v8 = (v16 + v7) >> 1;
    v9 = v8 >= v5[2] ? 0 : *(_DWORD *)(v5[1] + 4 * v8);
    if ( sub_40E4F0(v12_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v9 + 4)))) >= 0 )
      break;
    v7 = v8 - 1;
LABEL_12:
    if ( v16 > v7 )
      goto LABEL_13;
  }
  if ( sub_40E4F0(v12_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v9 + 4)))) > 0 )
  {
    v16 = v8 + 1;
    goto LABEL_12;
  }
  v11 = ((void (__thiscall ***)(_DWORD, int))(unsigned long)(*(unsigned int *)(v9 + 16)));
  if ( v11 )
    esl_vcall_dtor(v11, 1);
  *(_DWORD *)(v9 + 16) = v17;
  v12_obj[0] = &off_423300;
  v15 = 2;
  if ( v12_obj[1] )
    sub_407F30((int *)v12_obj);
}

void __thiscall sub_4152E0(_DWORD *this, _WORD *a2, _WORD *a3)
{
  unsigned char *v3;
  unsigned char *v4;
  signed int v5;
  int v6;
  int v7;
  unsigned char *v8;
  unsigned int v9;
  unsigned int v10;
  unsigned char *v11;
  _WORD *v12;
  int v13;
  _DWORD *v14;
  int v15;
  int v16;
  int v17;
  int v18;
  unsigned char *v19;
  void (__thiscall ***v20)(_DWORD, int);
  _DWORD v22_obj[4];
  _DWORD v24[4];
  int v25;
  unsigned char *v26;
  v3 = sub_4089E0(16);
  v4 = v3;
  v5 = 0;
  if ( v3 )
  {
    *((_DWORD *)v3 + 1) = 0;
    *(_DWORD *)v3 = &off_423300;
    *((_DWORD *)v3 + 2) = 0;
    if ( a3 && *a3 )
    {
      v6 = 0;
      do
        ++v6;
      while ( a3[v6] );
      *((_DWORD *)v4 + 2) = v6;
    }
    v7 = (*((_DWORD *)v4 + 2) >> 1) + *((_DWORD *)v4 + 2) + 1;
    v8 = eslHeapAllocate(0, 2 * v7, 0);
    *((_DWORD *)v4 + 1) = v8;
    *(_WORD *)v8 = 0;
    v9 = *((_DWORD *)v4 + 2);
    v10 = 0;
    *((_DWORD *)v4 + 3) = v7;
    if ( v9 )
    {
      memcpy(v8, a3, 4 * (v9 >> 1));
      v12 = &a3[2 * (v9 >> 1)];
      v11 = &v8[4 * (v9 >> 1)];
      v13 = v9 & 1;
      v5 = 0;
      while ( v13 )
      {
        *(_WORD *)v11 = *v12++;
        v11 += 2;
        --v13;
      }
      v10 = v9;
    }
    *(_WORD *)&v8[2 * v10] = 0;
    *(_DWORD *)v4 = &off_4232E8;
    v26 = v4;
  }
  else
  {
    v26 = 0;
  }
  sub_417770(v22_obj, a2);
  v14 = this + 10;
  v15 = this[12];
  v25 = 0;
  v16 = v15 - 1;
  if ( v16 < 0 )
  {
LABEL_20:
    v19 = sub_418140(20);
    if ( v19 )
    {
      sub_4176C0(v24, v22_obj);
      LOBYTE(v25) = 2;
      sub_417850(v19, v24);
      *(_DWORD *)v19 = &off_4232E8;
      *((_DWORD *)v19 + 4) = v26;
      LOBYTE(v25) = 1;
      sub_407E60(v24);
    }
    else
    {
      v19 = 0;
    }
    LOBYTE(v25) = 0;
    sub_409970(v14, v5, (int)v19);
    v22_obj[0] = &off_423300;
    if ( v22_obj[1] )
      eslHeapFree(0, v22_obj[1]);
    return;
  }
  while ( 1 )
  {
    v17 = (v5 + v16) >> 1;
    v18 = sub_403540(v14, v17);
    if ( sub_40E4F0(v22_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v18 + 4)))) >= 0 )
      break;
    v16 = v17 - 1;
LABEL_19:
    v14 = this + 10;
    if ( v5 > v16 )
      goto LABEL_20;
  }
  if ( sub_40E4F0(v22_obj, ((unsigned short *)(unsigned long)(*(unsigned int *)(v18 + 4)))) > 0 )
  {
    v5 = v17 + 1;
    goto LABEL_19;
  }
  v20 = ((void (__thiscall ***)(_DWORD, int))(unsigned long)(*(unsigned int *)(v18 + 16)));
  if ( v20 )
    esl_vcall_dtor(v20, 1);
  *(_DWORD *)(v18 + 16) = v26;
  v25 = -1;
  sub_407E60(v22_obj);
}

void __thiscall sub_415640(_DWORD *this, _WORD *a2)
{
  unsigned int v2;
  unsigned char *v4;
  unsigned int v5;
  unsigned char *v6;
  _WORD *v7;
  int i;
  _DWORD *v9;
  int v10;
  int v11;
  int v12;
  int v13;
  int v14;
  _DWORD *v15;
  int v16[4];
  _DWORD v17_obj[4];
  int v21;
  _DWORD *v22;
  v2 = 0;
  v17_obj[2] = 0;
  if ( a2 && *a2 )
  {
    do
      ++v2;
    while ( a2[v2] );
    v17_obj[2] = v2;
  }
  v4 = eslHeapAllocate(0, 2 * ((v2 >> 1) + v2 + 1), 0);
  v5 = 0;
  v17_obj[1] = (unsigned int)(unsigned long)(v4);
  *(_WORD *)v4 = 0;
  v17_obj[3] = (v2 >> 1) + v2 + 1;
  if ( v2 )
  {
    memcpy(v4, a2, 4 * (v2 >> 1));
    v7 = &a2[2 * (v2 >> 1)];
    v6 = &v4[4 * (v2 >> 1)];
    for ( i = v2 & 1; i; --i )
    {
      *(_WORD *)v6 = *v7++;
      v6 += 2;
    }
    v5 = v2;
  }
  v9 = this + 10;
  *(_WORD *)&v4[2 * v5] = 0;
  v17_obj[0] = &off_4232E8;
  v22 = this + 10;
  v21 = 0;
  sub_4176C0(v16, v17_obj);
  v10 = 0;
  v11 = v9[2] - 1;
  LOBYTE(v21) = 1;
  if ( v11 < 0 )
  {
LABEL_11:
    v16[0] = (int)&off_423300;
    LOBYTE(v21) = 2;
    if ( v16[1] )
      sub_407F30(v16);
    goto LABEL_24;
  }
  while ( 1 )
  {
    v12 = (v11 + v10) >> 1;
    v13 = sub_403540(v9, v12);
    if ( sub_40E4F0(v16, ((unsigned short *)(unsigned long)(*(unsigned int *)(v13 + 4)))) < 0 )
    {
      v11 = v12 - 1;
      goto LABEL_18;
    }
    if ( sub_40E4F0(v16, ((unsigned short *)(unsigned long)(*(unsigned int *)(v13 + 4)))) <= 0 )
      break;
    v10 = v12 + 1;
LABEL_18:
    if ( v10 > v11 )
      goto LABEL_11;
    v9 = v22;
  }
  v14 = *(_DWORD *)(v13 + 16);
  LOBYTE(v21) = 0;
  sub_407E60(v16);
  if ( v14 )
  {
    v15 = (_DWORD *)sub_403540(v22, v12);
    if ( v15 )
      sub_418010(v15, 1);
    sub_4099D0(v22, v12, 1u);
  }
LABEL_24:
  eslHeapFree(0, (int)((unsigned char *)(unsigned long)v17_obj[1]));
}

void __thiscall sub_4157C0(int *this)
{
  int *v1;
  unsigned int v2;
  int v3;
  int v4;
  v1 = this + 10;
  v2 = 0;
  if ( this[12] )
  {
    do
    {
      v3 = v1[1];
      v4 = *(_DWORD *)(v3 + 4 * v2);
      if ( v4 )
      {
        sub_4180D0(((_DWORD *)(unsigned long)(*(unsigned int *)(v3 + 4 * v2))));
        sub_418160(v4);
      }
      ++v2;
    }
    while ( v2 < v1[2] );
  }
  sub_409A30(v1);
}

int __thiscall sub_415800(_DWORD *this)
{
  return this[17];
}

int __thiscall sub_415810(_DWORD *this, unsigned int a2)
{
  if ( a2 >= this[17] )
    return 0;
  else
    return *(_DWORD *)(this[16] + 4 * a2);
}

int __thiscall sub_415960(_DWORD *this, unsigned int a2, unsigned short *a3, _DWORD *a4)
{
  int v5;
  v5 = sub_415A00(this, a2, a3);
  if ( v5 >= 0 )
  {
    if ( a4 )
      *a4 = v5 + 1;
    return sub_415810(this, v5);
  }
  else
  {
    if ( a4 )
      *a4 = -1;
    return 0;
  }
}

int __thiscall sub_415A00(_DWORD *this, unsigned int a2, unsigned short *a3)
{
  int v3;
  unsigned int v5;
  esl_bool v6;
  int v7;
  unsigned int v9;
  v3 = a2;
  v5 = this[17];
  if ( (int)a2 >= (int)v5 )
    return -1;
  v6 = a2 < v5;
  while ( 1 )
  {
    v7 = v6 ? *(_DWORD *)(this[16] + 4 * v3) : 0;
    if ( a3 ? sub_405EE0((_DWORD *)(v7 + 8), a3) == 0 : *(_DWORD *)(v7 + 16) == 0 )
      break;
    v9 = this[17];
    v6 = ++v3 < v9;
    if ( v3 >= (int)v9 )
      return -1;
  }
  return v3;
}

void __thiscall sub_415A60(_DWORD *this, int a2)
{
  _DWORD *v2;
  int v3;
  v2 = this + 15;
  *(_DWORD *)(a2 + 4) = this;
  v3 = this[17];
  sub_409870(this + 15, v3 + 1, 0);
  *(_DWORD *)(v2[1] + 4 * v3) = a2;
}

_DWORD *__thiscall sub_415AD0(_DWORD *this, _DWORD *a2, unsigned short *a3, _WORD *a4)
{
  _DWORD *v5;
  int v6;
  type_info *v8;
  _DWORD *v9;
  int v10;
  unsigned int v11;
  unsigned int v12;
  char *v13;
  char *v14;
  _WORD *v15;
  int i;
  unsigned char *v17;
  _DWORD *v18;
  char *v19;
  char *v20;
  int v21;
  int v22;
  unsigned int v23;
  char *v24;
  int v25;
  int v26;
  unsigned char *v27;
  char *v28;
  int j;
  v5 = this;
  if ( a3 )
  {
    v6 = sub_415A00(this, 0, a3);
    v5 = (_DWORD *)sub_415810(this, v6);
  }
  if ( !v5 )
  {
    sub_4178C0(a2, a4);
    *a2 = &off_4232E8;
    return a2;
  }
  v8 = (type_info *)sub_415810(v5, 0);
  if ( !v8 )
  {
    v9 = a2;
    a2[1] = 0;
    *a2 = &off_423300;
    a2[2] = 0;
    if ( a4 && *a4 )
    {
      v10 = 0;
      do
        ++v10;
      while ( a4[v10] );
      a2[2] = v10;
    }
    sub_407EE0(a2, (a2[2] >> 1) + a2[2] + 1);
    v11 = a2[2];
    v12 = 0;
    if ( v11 )
    {
      v13 = (char *)a2[1];
      memcpy(v13, a4, 4 * (v11 >> 1));
      v15 = &a4[2 * (v11 >> 1)];
      v14 = &v13[4 * (v11 >> 1)];
      for ( i = v11 & 1; i; --i )
      {
        *(_WORD *)v14 = *v15++;
        v14 += 2;
      }
      v12 = v11;
    }
    v17 = (unsigned char *)a2[1];
    goto LABEL_31;
  }
  if ( *((_DWORD *)type_info_raw_name(v8) + 2) || sub_415800(v18) > 0 )
  {
    v9 = a2;
    v24 = (char *)a4;
    a2[1] = 0;
    *a2 = &off_423300;
    a2[2] = 0;
    if ( a4 && *a4 )
    {
      v25 = 0;
      do
        ++v25;
      while ( a4[v25] );
      a2[2] = v25;
    }
    v26 = (a2[2] >> 1) + a2[2] + 1;
    v17 = eslHeapAllocate(0, 2 * v26, 0);
    v23 = a2[2];
    v12 = 0;
    a2[1] = v17;
    *(_WORD *)v17 = 0;
    a2[3] = v26;
    if ( !v23 )
      goto LABEL_31;
    goto LABEL_27;
  }
  v9 = a2;
  v20 = sub_4149C0(v19);
  v21 = *((_DWORD *)v20 + 3);
  v22 = *((_DWORD *)v20 + 2);
  a2[1] = 0;
  a2[2] = v22;
  *a2 = &off_423300;
  v17 = eslHeapAllocate(0, 2 * v21, 0);
  v23 = a2[2];
  v12 = 0;
  a2[1] = v17;
  *(_WORD *)v17 = 0;
  a2[3] = v21;
  if ( v23 )
  {
    v24 = (char *)*((_DWORD *)v20 + 1);
LABEL_27:
    memcpy(v17, v24, 4 * (v23 >> 1));
    v28 = &v24[4 * (v23 >> 1)];
    v27 = &v17[4 * (v23 >> 1)];
    for ( j = v23 & 1; j; --j )
    {
      *(_WORD *)v27 = *(_WORD *)v28;
      v28 += 2;
      v27 += 2;
    }
    v12 = v23;
  }
LABEL_31:
  *(_WORD *)&v17[2 * v12] = 0;
  *v9 = &off_4232E8;
  return v9;
}

void __thiscall sub_415DA0(int *this)
{
  int *v1;
  unsigned int v2;
  void (__thiscall ***v3)(_DWORD, int);
  v1 = this + 15;
  v2 = 0;
  if ( this[17] )
  {
    do
    {
      v3 = ((void (__thiscall ***)(_DWORD, int))(unsigned long)(*(unsigned int *)(v1[1] + 4 * v2)));
      if ( v3 )
        esl_vcall_dtor(v3, 1);
      ++v2;
    }
    while ( v2 < v1[2] );
  }
  sub_409A30(v1);
}

void *__cdecl sub_415E40(_DWORD *a1, int a2, int a3)
{
  int v3;
  int v5;
  _DWORD *v6;
  int v7;
  int v8;
  unsigned int v9;
  unsigned char v10;
  int v11;
  int v12;
  int v13;
  unsigned int v14;
  char v15;
  unsigned int v16;
  unsigned int v17;
  int v19;
  int v20;
  unsigned int v21;
  unsigned int v22;
  unsigned int v23;
  unsigned char v24;
  unsigned int v25;
  char v26;
  CHAR v27;
  CHAR v28;
  unsigned int v29;
  unsigned int v30;
  unsigned int v31;
  CHAR v32;
  unsigned int v33;
  int v34;
  _DWORD v35_obj[4];
  int v39;
  CHAR v40;
  int v41;
  char v42;
  v3 = 0;
  if ( a3 )
  {
    if ( a3 == 1 )
    {
      v5 = a2;
      v6 = a1;
      v7 = *(_DWORD *)(a2 + 8);
      v41 = v7;
      sub_40E1C0(a1, &word_42F9D8);
      if ( v7 > 0 )
      {
        while ( 1 )
        {
          v8 = *(_DWORD *)(v5 + 4);
          v9 = v3++;
          if ( v8 && v9 < *(_DWORD *)(v5 + 8) )
            LOBYTE(v9) = *(_BYTE *)(v8 + v9);
          else
            LOBYTE(v9) = 0;
          if ( (v9 & 0x80u) == 0 )
          {
            LOWORD(v13) = (unsigned char)v9;
          }
          else
          {
            v10 = 32;
            v11 = 1;
            if ( (v9 & 0x20) != 0 )
            {
              do
              {
                ++v11;
                v10 >>= 1;
              }
              while ( v10 && ((unsigned char)v9 & v10) != 0 );
            }
            LOWORD(v9) = (unsigned char)v9;
            v12 = 0;
            v13 = v9 & ((1 << (6 - v11)) - 1);
            if ( v11 > 0 )
            {
              do
              {
                if ( v12 + v3 >= v41 )
                  break;
                v14 = v3++;
                if ( v8 && v14 < *(_DWORD *)(a2 + 8) )
                  v15 = *(_BYTE *)(v8 + v14);
                else
                  v15 = 0;
                LOWORD(v13) = v15 & 0x3F | ((_WORD)v13 << 6);
                ++v12;
              }
              while ( v12 < v11 );
              v6 = a1;
            }
          }
          v16 = v6[3];
          v17 = v6[2] + 1;
          v6[2] = v17;
          if ( v17 >= v16 )
            (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*v6 + 16))))(v6, (v17 >> 1) + v17 + 1);
          *(_WORD *)(v6[1] + 2 * v6[2] - 2) = v13;
          *(_WORD *)(v6[1] + 2 * v6[2]) = 0;
          if ( v3 >= v41 )
            break;
          v5 = a2;
        }
      }
      return 0;
    }
    else if ( a3 == 2 )
    {
      v42 = 0;
      v19 = *(_DWORD *)(a2 + 8);
      v34 = v19;
      sub_4036B0(v35_obj);
      v35_obj[0] = &off_4231E4;
      v39 = 0;
      if ( v19 > 0 )
      {
        do
        {
          v20 = *(_DWORD *)(a2 + 4);
          v21 = v3 + 2;
          v22 = v3 + 1;
          while ( v20 )
          {
            v23 = *(_DWORD *)(a2 + 8);
            if ( v3 >= v23 || *(_BYTE *)(v20 + v3) != 27 || (int)v21 >= v34 || v22 >= v23 )
              break;
            if ( *(_BYTE *)(v22 + v20) == 36 && v21 < v23 && *(_BYTE *)(v21 + v20) == 66 )
              goto LABEL_47;
            if ( v22 >= v23 )
              break;
            if ( *(_BYTE *)(v22 + v20) == 36 && v21 < v23 && *(_BYTE *)(v21 + v20) == 64 )
              goto LABEL_47;
            if ( v22 >= v23 )
              break;
            if ( *(_BYTE *)(v22 + v20) == 40 && v21 < v23 && *(_BYTE *)(v21 + v20) == 74 )
            {
LABEL_47:
              v3 += 3;
              v22 += 3;
              v42 = 1;
              v21 += 3;
            }
            else
            {
              if ( v22 >= v23 || *(_BYTE *)(v22 + v20) != 40 || v21 >= v23 || *(_BYTE *)(v21 + v20) != 66 )
                break;
              v3 += 3;
              v22 += 3;
              v42 = 0;
              v21 += 3;
            }
          }
          if ( v3 >= v34 )
            break;
          if ( v42 )
          {
            if ( v20 && (unsigned int)v3 < *(_DWORD *)(a2 + 8) )
              v24 = *(_BYTE *)(v20 + v3);
            else
              v24 = 0;
            v25 = v3 + 1;
            if ( v20 && v25 < *(_DWORD *)(a2 + 8) )
              v26 = *(_BYTE *)(v20 + v25);
            else
              v26 = 0;
            v3 += 2;
            if ( (v24 & 1) != 0 )
              v27 = v26 + 31;
            else
              v27 = v26 + 125;
            v40 = v27;
            if ( (unsigned char)v27 >= 0x7Fu )
              v40 = v27 + 1;
            v28 = ((v24 - 33) >> 1) - 127;
            if ( (unsigned char)v28 > 0x9Fu )
              v28 += 64;
            v29 = ++v35_obj[2];
            if ( v35_obj[2] >= v35_obj[3] )
            {
              ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v35_obj[0], 4))(v35_obj, (v29 >> 1) + v29 + 1);
              v29 = v35_obj[2];
            }
            ((char *)(unsigned long)v35_obj[1])[v29 - 1] = v28;
            ((char *)(unsigned long)v35_obj[1])[v35_obj[2]] = 0;
            v30 = ++v35_obj[2];
            if ( v35_obj[2] >= v35_obj[3] )
            {
              ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v35_obj[0], 4))(v35_obj, (v30 >> 1) + v30 + 1);
              v30 = v35_obj[2];
            }
            ((char *)(unsigned long)v35_obj[1])[v30 - 1] = v40;
            ((char *)(unsigned long)v35_obj[1])[v35_obj[2]] = 0;
          }
          else
          {
            v31 = v3++;
            if ( v20 && v31 < *(_DWORD *)(a2 + 8) )
              v32 = *(_BYTE *)(v20 + v31);
            else
              v32 = 0;
            v33 = ++v35_obj[2];
            if ( v35_obj[2] >= v35_obj[3] )
            {
              ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v35_obj[0], 4))(v35_obj, (v33 >> 1) + v33 + 1);
              v33 = v35_obj[2];
            }
            ((char *)(unsigned long)v35_obj[1])[v33 - 1] = v32;
            ((char *)(unsigned long)v35_obj[1])[v35_obj[2]] = 0;
          }
        }
        while ( v3 < v34 );
      }
      sub_405F80(a1, ((char *)(unsigned long)v35_obj[1]));
      v35_obj[0] = &off_42320C;
      if ( ((char *)(unsigned long)v35_obj[1]) )
        eslHeapFree(0, (int)((char *)(unsigned long)v35_obj[1]));
      return 0;
    }
    else
    {
      return &unk_428728;
    }
  }
  else
  {
    sub_405F80(a1, ((char *)(unsigned long)(*(unsigned int *)(a2 + 4))));
    return 0;
  }
}

void *__cdecl sub_416220(int *a1, int a2, int a3)
{
  int v3;
  int v5;
  int v7;
  int v8;
  int v9;
  unsigned int v10;
  int v11;
  unsigned short v12;
  unsigned int v13;
  unsigned int v14;
  unsigned int v15;
  char v16;
  int v17;
  char v18;
  unsigned int v19;
  unsigned int v20;
  unsigned int v21;
  int v22;
  unsigned int v23;
  unsigned int v24;
  unsigned int v25;
  int v27;
  unsigned char v28;
  unsigned int v29;
  unsigned int v30;
  signed int v31;
  unsigned int v33;
  int v34;
  int v35;
  unsigned char v36;
  unsigned char v37;
  char v38;
  char v39;
  unsigned int v40;
  int v41;
  unsigned int v42;
  signed int v43;
  unsigned int v45;
  int v46;
  int v47;
  _DWORD v48_obj[4];
  int v51;
  char v52;
  int v53;
  char v54;
  int v55;
  unsigned char v56;
  int v57;
  int v58;
  v3 = 0;
  if ( a3 )
  {
    if ( a3 == 1 )
    {
      v5 = a2;
      v7 = *(_DWORD *)(a2 + 8);
      v8 = 0;
      v46 = v7;
      sub_403AD0(a1, &unk_42F9DA);
      if ( v7 > 0 )
      {
        while ( 1 )
        {
          v9 = *(_DWORD *)(v5 + 4);
          v10 = v8;
          v11 = 2 * v8;
          v57 = ++v8;
          if ( v9 && v10 < *(_DWORD *)(v5 + 8) )
            v12 = *(_WORD *)(v11 + v9);
          else
            v12 = 0;
          if ( v12 >= 0x80u )
          {
            v15 = 2048;
            v16 = -64;
            v17 = 1;
            v52 = -64;
            if ( v12 >= 0x800u )
            {
              do
              {
                v15 *= 32;
                ++v17;
                v16 >>= 1;
              }
              while ( v12 >= v15 );
              v52 = v16;
            }
            v18 = 6 - v17;
            v19 = v12 << (32 - 6 * v17 - (6 - v17));
            v20 = a1[3];
            v21 = a1[2] + 1;
            a1[2] = v21;
            if ( v21 >= v20 )
            {
              (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(*a1 + 16))))(a1, (v21 >> 1) + v21 + 1);
              v16 = v52;
            }
            *(_BYTE *)(a1[2] + a1[1] - 1) = v16 | (v19 >> (32 - v18));
            v22 = a1[2];
            *(_BYTE *)(v22 + a1[1]) = 0;
            v23 = v19 << v18;
            if ( v17 > 0 )
            {
              do
              {
                v24 = a1[3];
                v25 = v22 + 1;
                a1[2] = v25;
                if ( v25 >= v24 )
                  (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(*a1 + 16))))(a1, (v25 >> 1) + v25 + 1);
                *(_BYTE *)(a1[2] + a1[1] - 1) = (v23 >> 26) | 0x80;
                v22 = a1[2];
                v23 <<= 6;
                --v17;
                *(_BYTE *)(v22 + a1[1]) = 0;
              }
              while ( v17 );
            }
            v8 = v57;
          }
          else
          {
            v13 = a1[3];
            v14 = a1[2] + 1;
            a1[2] = v14;
            if ( v14 >= v13 )
              (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(*a1 + 16))))(a1, (v14 >> 1) + v14 + 1);
            *(_BYTE *)(a1[2] + a1[1] - 1) = v12;
            *(_BYTE *)(a1[2] + a1[1]) = 0;
          }
          if ( v8 >= v46 )
            break;
          v5 = a2;
        }
      }
      return 0;
    }
    else if ( a3 == 2 )
    {
      sub_404F20(v48_obj, ((wchar_t *)(unsigned long)(*(unsigned int *)(a2 + 4))), -1);
      v27 = v48_obj[2];
      v51 = 0;
      v58 = 0;
      v47 = v48_obj[2];
      sub_403AD0(a1, &unk_42F9DB);
      if ( v27 > 0 )
      {
        do
        {
          v28 = *(_BYTE *)(v48_obj[1] + v3);
          v56 = v28;
          if ( v28 >= 0xF0u || v28 >= 0x80u && v28 < 0xA0u )
          {
            v31 = 0;
            if ( byte_428758 )
            {
              while ( byte_428759[v31++] )
                ;
            }
            v33 = a1[3];
            v53 = a1[2];
            a1[2] = v31 + v53;
            if ( v31 + v53 >= v33 )
            {
              (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(*a1 + 16))))(
                a1,
                ((unsigned int)(v31 + v53) >> 1) + v31 + v53 + 1);
              v28 = v56;
            }
            if ( v31 > 0 )
              memcpy((void *)(v53 + a1[1]), &byte_428758, v31);
            v34 = a1[2];
            *(_BYTE *)(v34 + a1[1]) = 0;
            if ( v3 + 1 < v47 )
            {
              v35 = v3 + 1;
              while ( v28 >= 0xF0u || v28 >= 0x80u && v28 < 0xA0u )
              {
                v35 += 2;
                v36 = *(_BYTE *)(v48_obj[1] + v3);
                v37 = *(_BYTE *)(v48_obj[1] + v3 + 1);
                v58 += 2;
                if ( v36 > 0x9Fu )
                  v38 = v36 + 79;
                else
                  v38 = v36 - 113;
                v54 = 2 * v38 + 1;
                if ( v37 > 0x7Fu )
                  --v37;
                if ( v37 < 0x9Eu )
                {
                  v39 = v37 - 31;
                }
                else
                {
                  v39 = v37 - 125;
                  v54 = 2 * v38 + 2;
                }
                v40 = a1[3];
                a1[2] = v34 + 1;
                if ( v34 + 1 >= v40 )
                  (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(*a1 + 16))))(
                    a1,
                    ((unsigned int)(v34 + 1) >> 1) + v34 + 1 + 1);
                *(_BYTE *)(a1[2] + a1[1] - 1) = v54;
                v41 = a1[1];
                v42 = a1[2] + 1;
                a1[2] = v42;
                *(_BYTE *)(v42 + v41 - 1) = 0;
                if ( v42 >= a1[3] )
                  (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(*a1 + 16))))(a1, (v42 >> 1) + v42 + 1);
                *(_BYTE *)(a1[2] + a1[1] - 1) = v39;
                v34 = a1[2];
                v3 = v58;
                *(_BYTE *)(v34 + a1[1]) = 0;
                if ( v35 >= v47 )
                  break;
                v28 = v56;
              }
            }
            v43 = 0;
            if ( byte_42875C )
            {
              while ( byte_42875D[v43++] )
                ;
            }
            v45 = a1[3];
            v55 = a1[2];
            a1[2] = v43 + v55;
            if ( v43 + v55 >= v45 )
              (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(*a1 + 16))))(
                a1,
                ((unsigned int)(v43 + v55) >> 1) + v43 + v55 + 1);
            if ( v43 > 0 )
              memcpy((void *)(v55 + a1[1]), &byte_42875C, v43);
            v27 = v47;
            *(_BYTE *)(a1[2] + a1[1]) = 0;
          }
          else
          {
            v29 = a1[3];
            ++v3;
            v30 = a1[2] + 1;
            v58 = v3;
            a1[2] = v30;
            if ( v30 >= v29 )
            {
              (((void (__thiscall *)(int *, unsigned int))(unsigned long)(*(unsigned int *)(*a1 + 16))))(a1, (v30 >> 1) + v30 + 1);
              v28 = v56;
            }
            *(_BYTE *)(a1[2] + a1[1] - 1) = v28;
            *(_BYTE *)(a1[2] + a1[1]) = 0;
          }
        }
        while ( v3 < v27 );
      }
      v48_obj[0] = &off_42320C;
      if ( v48_obj[1] )
        eslHeapFree(0, v48_obj[1]);
      return 0;
    }
    else
    {
      return &unk_428760;
    }
  }
  else
  {
    sub_4054A0(a1, ((wchar_t *)(unsigned long)(*(unsigned int *)(a2 + 4))));
    return 0;
  }
}

int __cdecl sub_4166A0(int *a1)
{
  int *v1;
  unsigned int v2;
  int v3;
  _DWORD *v4;
  unsigned int v5;
  unsigned int v6;
  unsigned int v7;
  short v8;
  int v9;
  unsigned int v10;
  unsigned int v11;
  unsigned short v12;
  int v13;
  short v14;
  short v15;
  unsigned int v16;
  int v17;
  short v18;
  unsigned short v19;
  unsigned int v20;
  int v21;
  unsigned short v22;
  unsigned short v23;
  unsigned int v24;
  _DWORD *v25;
  int *v26;
  unsigned int v28;
  int v29;
  _DWORD v30_obj[4];
  _DWORD v34[4];
  _DWORD v35[4];
  int v36;
  v1 = a1;
  v2 = 0;
  v3 = sub_4062D0(a1, 92, 0);
  if ( v3 < 0 )
    return 0;
  v30_obj[1] = 0;
  v30_obj[2] = 0;
  v30_obj[3] = 0;
  v30_obj[0] = &off_4232E8;
  v36 = 0;
  do
  {
    v4 = sub_40E010(v1, v34, v2, v3 - v2);
    v5 = v30_obj[2] + v4[2];
    LOBYTE(v36) = 1;
    if ( v5 >= v30_obj[3] )
      ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v30_obj[0], 4))(v30_obj, (v5 >> 1) + v5 + 1);
    v6 = 0;
    if ( v4[2] )
    {
      do
      {
        v7 = v6 + v30_obj[2];
        v8 = *(_WORD *)(v4[1] + 2 * v6++);
        *(_WORD *)(v30_obj[1] + 2 * v7) = v8;
      }
      while ( v6 < v4[2] );
      v1 = a1;
    }
    v30_obj[2] = v5;
    LOBYTE(v36) = 0;
    *(_WORD *)(v30_obj[1] + 2 * v5) = 0;
    sub_407E60(v34);
    v9 = v1[1];
    v10 = v3 + 1;
    v29 = v9;
    if ( !v9 || (v11 = v1[2], v28 = v11, v10 >= v11) )
    {
      v12 = 0;
LABEL_13:
      v13 = 0;
      v14 = 110;
      do
      {
        if ( v12 == v14 )
          break;
        v14 = word_423B22[v13++];
      }
      while ( v14 );
      if ( word_423B20[v13] )
      {
        v15 = word_423B38[v13];
        v16 = ++v30_obj[2];
        if ( v30_obj[2] >= v30_obj[3] )
        {
          ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v30_obj[0], 4))(v30_obj, (v16 >> 1) + v16 + 1);
          v16 = v30_obj[2];
        }
        ++v3;
        *(_WORD *)(v30_obj[1] + 2 * v16 - 2) = v15;
        *(_WORD *)(v30_obj[1] + 2 * v30_obj[2]) = 0;
      }
      v2 = v3 + 1;
      v17 = sub_4062D0(v1, 92, v3 + 1);
      goto LABEL_44;
    }
    v12 = *(_WORD *)(v9 + 2 * v10);
    if ( v12 != 120 && (v12 < 0x30u || v12 >= 0x38u) )
      goto LABEL_13;
    v18 = 0;
    v19 = 8;
    if ( v12 == 120 )
    {
      v20 = v3 + 2;
      v19 = 16;
    }
    else
    {
      v20 = v3 + 1;
    }
    v21 = 0;
    while ( 1 )
    {
      v22 = v20 >= v11 ? 0 : *(_WORD *)(v9 + 2 * v20);
      v23 = 16;
      if ( v22 < 0x30u || v22 > 0x39u )
      {
        if ( v22 < 0x41u || v22 > 0x46u )
        {
          if ( v22 >= 0x61u && v22 <= 0x66u )
            v23 = v22 - 87;
        }
        else
        {
          v23 = v22 - 55;
        }
      }
      else
      {
        v23 = v22 - 48;
      }
      if ( v23 >= v19 )
        break;
      ++v20;
      ++v21;
      v18 = v23 + v18 * v19;
      if ( v21 >= 3 )
        break;
      v11 = v28;
      v9 = v29;
    }
    v24 = ++v30_obj[2];
    if ( v30_obj[2] >= v30_obj[3] )
    {
      ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v30_obj[0], 4))(v30_obj, (v24 >> 1) + v24 + 1);
      v24 = v30_obj[2];
    }
    *(_WORD *)(v30_obj[1] + 2 * v24 - 2) = v18;
    v2 = v20;
    *(_WORD *)(v30_obj[1] + 2 * v30_obj[2]) = 0;
    v17 = sub_4062D0(a1, 92, v20);
    v1 = a1;
LABEL_44:
    v3 = v17;
  }
  while ( v17 >= 0 );
  v25 = sub_40E010(v1, v35, v2, -1);
  LOBYTE(v36) = 2;
  v26 = sub_4179F0(v30_obj, v34, (int)v25);
  LOBYTE(v36) = 3;
  sub_417950(v1, v26);
  LOBYTE(v36) = 2;
  sub_407E60(v34);
  LOBYTE(v36) = 0;
  sub_407E60(v35);
  v30_obj[0] = &off_423300;
  v36 = 4;
  if ( v30_obj[1] )
    sub_407F30((int *)v30_obj);
  return 0;
}

int __cdecl sub_4169A0(int *a1)
{
  int *v1;
  int v2;
  int v3;
  unsigned int v4;
  unsigned short v5;
  _DWORD *v6;
  unsigned int v7;
  unsigned int v8;
  unsigned int v9;
  short v10;
  int v11;
  short v12;
  unsigned int v13;
  short v14;
  unsigned int v15;
  int i;
  unsigned int v17;
  unsigned int v18;
  int v19;
  int v20;
  short v21;
  int v22;
  unsigned short v23;
  unsigned int v24;
  unsigned char v25;
  unsigned short v26;
  unsigned short v27;
  unsigned short v28;
  unsigned int v29;
  short v30;
  _DWORD *v31;
  int *v32;
  unsigned int v34;
  int v35;
  int v36;
  _DWORD v37_obj[4];
  _DWORD v41[4];
  _DWORD v42[4];
  int v43;
  v1 = a1;
  v2 = 0;
  v3 = a1[2];
  v4 = 0;
  v35 = 0;
  v34 = 0;
  v36 = v3;
  sub_417830(v37_obj);
  v37_obj[0] = &off_4232E8;
  v43 = 0;
  if ( v3 > 0 )
  {
    do
    {
      v5 = *(_WORD *)(v1[1] + 2 * v2);
      if ( v5 < 0x20u || v5 == 92 || v5 == 34 || v5 == 39 )
      {
        v6 = sub_40E010(v1, v41, v4, v2 - v4);
        v7 = v37_obj[2] + v6[2];
        LOBYTE(v43) = 1;
        if ( v7 >= v37_obj[3] )
          ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v37_obj[0], 4))(v37_obj, (v7 >> 1) + v7 + 1);
        v8 = 0;
        if ( v6[2] )
        {
          do
          {
            v9 = v8 + v37_obj[2];
            v10 = *(_WORD *)(v6[1] + 2 * v8++);
            *(_WORD *)(v37_obj[1] + 2 * v9) = v10;
          }
          while ( v8 < v6[2] );
          v2 = v35;
        }
        v37_obj[2] = v7;
        LOBYTE(v43) = 0;
        *(_WORD *)(v37_obj[1] + 2 * v7) = 0;
        sub_407E60(v41);
        v11 = 0;
        v34 = v2 + 1;
        v12 = 10;
        do
        {
          if ( v12 == v5 )
            break;
          v12 = word_423B5E[v11++];
        }
        while ( v12 );
        if ( word_423B50[v11] )
        {
          v13 = ++v37_obj[2];
          if ( v37_obj[2] >= v37_obj[3] )
          {
            ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v37_obj[0], 4))(v37_obj, (v13 >> 1) + v13 + 1);
            v13 = v37_obj[2];
          }
          v14 = word_423B50[v11];
          *(_WORD *)(v37_obj[1] + 2 * v13 - 2) = 92;
          *(_WORD *)(v37_obj[1] + 2 * v37_obj[2]) = 0;
          v15 = ++v37_obj[2];
          if ( v37_obj[2] >= v37_obj[3] )
          {
            ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v37_obj[0], 4))(v37_obj, (v15 >> 1) + v15 + 1);
            v15 = v37_obj[2];
          }
          *(_WORD *)(v37_obj[1] + 2 * v15 - 2) = v14;
          *(_WORD *)(v37_obj[1] + 2 * v37_obj[2]) = 0;
        }
        else
        {
          for ( i = 0; word_428790[i]; ++i )
            ;
          v17 = v37_obj[2];
          v18 = i + v37_obj[2];
          v37_obj[2] += i;
          if ( v37_obj[2] >= v37_obj[3] )
          {
            ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v37_obj[0], 4))(v37_obj, (v18 >> 1) + v18 + 1);
            v18 = v37_obj[2];
          }
          v19 = 0;
          if ( i > 0 )
          {
            v20 = 2 * v17;
            do
            {
              v21 = word_428790[v19++];
              *(_WORD *)(v20 + v37_obj[1]) = v21;
              v20 += 2;
            }
            while ( v19 < i );
            v18 = v37_obj[2];
          }
          *(_WORD *)(v37_obj[1] + 2 * v18) = 0;
          v22 = a1[1];
          if ( v22 && v34 < a1[2] )
          {
            if ( (v23 = *(_WORD *)(v22 + 2 * v2 + 2), v23 >= 0x30u) && v23 <= 0x39u
              || v23 >= 0x41u && v23 <= 0x46u
              || v23 >= 0x61u && v23 <= 0x66u )
            {
              v24 = ++v37_obj[2];
              if ( v37_obj[2] >= v37_obj[3] )
              {
                ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v37_obj[0], 4))(v37_obj, (v24 >> 1) + v24 + 1);
                v24 = v37_obj[2];
              }
              *(_WORD *)(v37_obj[1] + 2 * v24 - 2) = 48;
              *(_WORD *)(v37_obj[1] + 2 * v37_obj[2]) = 0;
            }
          }
          v25 = v5;
          v26 = v5 & 0xF;
          v27 = v25 >> 4;
          v28 = v27;
          if ( v27 >= 0xAu )
          {
            sub_4179A0(v37_obj, v27 + 55);
          }
          else
          {
            v29 = ++v37_obj[2];
            if ( v37_obj[2] >= v37_obj[3] )
            {
              ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v37_obj[0], 4))(v37_obj, (v29 >> 1) + v29 + 1);
              v29 = v37_obj[2];
            }
            *(_WORD *)(v37_obj[1] + 2 * v29 - 2) = v28 + 48;
            *(_WORD *)(v37_obj[1] + 2 * v37_obj[2]) = 0;
          }
          if ( v26 >= 0xAu )
            v30 = v26 + 55;
          else
            v30 = v26 + 48;
          sub_4179A0(v37_obj, v30);
        }
      }
      v4 = v34;
      v1 = a1;
      v35 = ++v2;
    }
    while ( v2 < v36 );
  }
  v31 = sub_40E010(v1, v42, v4, -1);
  LOBYTE(v43) = 2;
  v32 = sub_4179F0(v37_obj, v41, (int)v31);
  LOBYTE(v43) = 3;
  sub_417950(v1, v32);
  LOBYTE(v43) = 2;
  sub_407E60(v41);
  LOBYTE(v43) = 0;
  sub_407E60(v42);
  v43 = -1;
  sub_407E60(v37_obj);
  return 0;
}

int __cdecl sub_416D60(int *a1)
{
  int *v1;
  unsigned int v2;
  int v3;
  _DWORD *v4;
  unsigned int v5;
  unsigned int v6;
  unsigned int v7;
  short v8;
  unsigned int v9;
  unsigned int v10;
  int v11;
  int v12;
  int *v13;
  signed int v14;
  short v15;
  esl_bool v16;
  unsigned short v17;
  int v18;
  unsigned short **v19;
  wchar_t **v20;
  wchar_t *v21;
  unsigned int v22;
  int v23;
  unsigned int v24;
  _DWORD *v25;
  int *v26;
  int v28;
  _DWORD v29_obj[4];
  _DWORD v33_obj[4];
  _DWORD v36[4];
  _DWORD v37[4];
  int v38;
  v1 = a1;
  v2 = 0;
  v3 = sub_4062D0(a1, 38, 0);
  if ( v3 >= 0 )
  {
    sub_417830(v29_obj);
    v29_obj[0] = &off_4232E8;
    v38 = 0;
    sub_417830(v33_obj);
    v33_obj[0] = &off_4232E8;
    LOBYTE(v38) = 1;
    while ( 1 )
    {
      v4 = sub_40E010(v1, v36, v2, v3 - v2);
      v5 = v29_obj[2] + v4[2];
      LOBYTE(v38) = 2;
      if ( v5 >= v29_obj[3] )
        ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v29_obj[0], 4))(v29_obj, (v5 >> 1) + v5 + 1);
      v6 = 0;
      if ( v4[2] )
      {
        do
        {
          v7 = v6 + v29_obj[2];
          v8 = *(_WORD *)(v4[1] + 2 * v6++);
          *(_WORD *)(v29_obj[1] + 2 * v7) = v8;
        }
        while ( v6 < v4[2] );
        v1 = a1;
      }
      v29_obj[2] = v5;
      LOBYTE(v38) = 1;
      *(_WORD *)(v29_obj[1] + 2 * v5) = 0;
      sub_407E60(v36);
      v9 = v3 + 1;
      v10 = v9;
      v11 = sub_4062D0(v1, 59, v9);
      v12 = v11;
      if ( v11 >= 0 )
      {
        v13 = sub_40E010(v1, v37, v9, v11 - v9);
        LOBYTE(v38) = 3;
        sub_417950((int *)v33_obj, v13);
        LOBYTE(v38) = 1;
        sub_407E60(v37);
        sub_4063E0(v33_obj);
        sub_406360(v33_obj);
        if ( ((_WORD *)(unsigned long)v33_obj[1]) && v33_obj[2] && *((_WORD *)(unsigned long)v33_obj[1]) == 35 )
        {
          v14 = 1;
          v15 = 0;
          if ( (int)v33_obj[2] > 1 )
          {
            v16 = v33_obj[2] > 1;
            do
            {
              if ( !v16 )
                break;
              v17 = ((_WORD *)(unsigned long)v33_obj[1])[v14];
              if ( v17 < 0x30u )
                break;
              if ( v17 > 0x39u )
                break;
              v16 = ++v14 < v33_obj[2];
              v15 = v17 + 10 * v15 - 48;
            }
            while ( v14 < (int)v33_obj[2] );
          }
          goto LABEL_26;
        }
        v18 = 0;
        v28 = 0;
        if ( off_428798[0] )
        {
          v19 = off_428798;
          v20 = off_428798;
          do
          {
            if ( !sub_40E4F0(v33_obj, *v19) )
              break;
            v21 = v20[1];
            ++v20;
            ++v28;
            v19 = v20;
          }
          while ( v21 );
          v18 = v28;
        }
        if ( off_428798[v18] )
        {
          v15 = word_423B68[v18];
LABEL_26:
          v22 = ++v29_obj[2];
          if ( v29_obj[2] >= v29_obj[3] )
          {
            ((void (__thiscall *)(int (__stdcall ***)(char), unsigned int))esl_vslot((void *)(unsigned long)v29_obj[0], 4))(v29_obj, (v22 >> 1) + v22 + 1);
            v22 = v29_obj[2];
          }
          *(_WORD *)(v29_obj[1] + 2 * v22 - 2) = v15;
          v2 = v12 + 1;
          *(_WORD *)(v29_obj[1] + 2 * v29_obj[2]) = 0;
          v23 = sub_4062D0(v1, 38, v12 + 1);
          goto LABEL_30;
        }
      }
      v24 = v10;
      v2 = v10 - 1;
      v23 = sub_4062D0(v1, 38, v24);
LABEL_30:
      v3 = v23;
      if ( v23 < 0 )
      {
        v25 = sub_40E010(v1, v36, v2, -1);
        LOBYTE(v38) = 4;
        v26 = sub_4179F0(v29_obj, v37, (int)v25);
        LOBYTE(v38) = 5;
        sub_417950(v1, v26);
        LOBYTE(v38) = 4;
        sub_407E60(v37);
        LOBYTE(v38) = 1;
        sub_407E60(v36);
        LOBYTE(v38) = 0;
        sub_407E60(v33_obj);
        v38 = -1;
        sub_407E60(v29_obj);
        return 0;
      }
    }
  }
  return 0;
}

int __cdecl sub_417010(int a1, _DWORD *a2, int a3, int a4)
{
  int v5;
  unsigned int v6;
  unsigned int v7;
  int v8;
  int *v9;
  _DWORD *v10;
  _DWORD *v11;
  unsigned int v12;
  unsigned int v13;
  unsigned int v14;
  unsigned int v15;
  short v16;
  int v17;
  unsigned int j;
  int v19;
  unsigned int v20;
  short *v21;
  char v22;
  unsigned int v23;
  short *v24;
  short *v25;
  int k;
  int v27;
  unsigned int v28;
  unsigned int v29;
  int v30;
  short v31;
  unsigned int v32;
  unsigned int v33;
  int v35;
  int v36[4];
  int v37[4];
  int v38[4];
  int v39;
  int i;
  sub_40E1C0(a2, word_42F9DC);
  v5 = a3;
  (((void (__thiscall *)(_DWORD *, int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, *(_DWORD *)(a3 + 8) + 16);
  v6 = *(_DWORD *)(a3 + 8);
  v7 = 0;
  for ( i = 0; v7 < v6; i = ++v7 )
  {
    v8 = *(_DWORD *)(v5 + 4);
    if ( v8 && v7 < v6 )
    {
      LOWORD(a1) = *(_WORD *)(v8 + 2 * v7);
      v35 = a1;
      if ( (unsigned short)a1 >= 0x20u )
      {
        v30 = 0;
        v31 = 60;
        do
        {
          if ( (_WORD)a1 == v31 )
            break;
          v31 = word_423B76[v30++];
        }
        while ( v31 );
        if ( word_423B74[v30] )
        {
          sub_40E2A0(a2, off_4287E0[v30]);
        }
        else
        {
          v32 = a2[3];
          v33 = a2[2] + 1;
          a2[2] = v33;
          if ( v33 >= v32 )
            (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, (v33 >> 1) + v33 + 1);
          *(_WORD *)(a2[1] + 2 * a2[2] - 2) = a1;
          *(_WORD *)(a2[1] + 2 * a2[2]) = 0;
        }
        goto LABEL_43;
      }
    }
    else
    {
      a1 = 0;
      v35 = 0;
    }
    v9 = sub_405D30(v38, (unsigned short)a1, 0);
    v39 = 0;
    v10 = sub_417CE0(v37, asc_4287F8, (int)v9);
    LOBYTE(v39) = 1;
    v11 = sub_417B60(v10, v36, asc_428800);
    v12 = a2[3];
    v13 = v11[2] + a2[2];
    LOBYTE(v39) = 2;
    if ( v13 >= v12 )
      (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, (v13 >> 1) + v13 + 1);
    v14 = 0;
    if ( v11[2] )
    {
      do
      {
        v15 = v14 + a2[2];
        v16 = *(_WORD *)(v11[1] + 2 * v14++);
        *(_WORD *)(a2[1] + 2 * v15) = v16;
      }
      while ( v14 < v11[2] );
      a1 = v35;
    }
    v17 = a2[1];
    a2[2] = v13;
    *(_WORD *)(v17 + 2 * v13) = 0;
    v36[0] = (int)&off_423300;
    LOBYTE(v39) = 3;
    if ( v36[1] )
      sub_407F30(v36);
    v37[0] = (int)&off_423300;
    v36[0] = (int)&off_4231FC;
    LOBYTE(v39) = 4;
    if ( v37[1] )
      sub_407F30(v37);
    v37[0] = (int)&off_4231FC;
    v38[0] = (int)&off_423300;
    v39 = 5;
    if ( v38[1] )
      sub_407F30(v38);
    v39 = -1;
    v38[0] = (int)&off_4231FC;
    if ( (_WORD)a1 == 10 && (unsigned int)(i + 1) < *(_DWORD *)(a3 + 8) )
    {
      HIWORD(a1) = HIWORD(a4);
      if ( a4 >= 0 )
      {
        for ( j = 0; word_428804[j]; ++j )
          ;
        v19 = a2[2];
        v20 = a2[3];
        a2[2] = v19 + j;
        if ( v19 + j >= v20 )
          (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, ((v19 + j) >> 1) + v19 + j + 1);
        if ( (int)j > 0 )
        {
          v21 = (short *)(a2[1] + 2 * v19);
          v22 = j & 1;
          v23 = j >> 1;
          memcpy(v21, word_428804, 4 * (j >> 1));
          v25 = &word_428804[2 * (j >> 1)];
          v24 = &v21[2 * v23];
          for ( k = v22; k; --k )
            *v24++ = *v25++;
        }
        *(_WORD *)(a2[1] + 2 * a2[2]) = 0;
        if ( a4 > 0 )
        {
          v27 = a4;
          do
          {
            v28 = a2[3];
            v29 = a2[2] + 1;
            a2[2] = v29;
            if ( v29 >= v28 )
              (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*a2 + 16))))(a2, (v29 >> 1) + v29 + 1);
            --v27;
            *(_WORD *)(a2[1] + 2 * a2[2] - 2) = 9;
            *(_WORD *)(a2[1] + 2 * a2[2]) = 0;
          }
          while ( v27 );
        }
      }
    }
    v5 = a3;
    v7 = i;
LABEL_43:
    v6 = *(_DWORD *)(v5 + 8);
  }
  return 0;
}

int *__thiscall sub_4175D0(int *this, char a2)
{
  sub_413050(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

void __thiscall sub_4175F0(int *this)
{
  unsigned int i;
  _DWORD *v3;
  void (__thiscall ***v4)(_DWORD, int);
  int v5;
  int v6;
  *this = (int)&off_423BF4;
  for ( i = 0; i < this[2]; ++i )
  {
    v3 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this[1] + 4 * i)));
    if ( v3 )
    {
      v4 = (void (__thiscall ***)(_DWORD, int))v3[4];
      if ( v4 )
        esl_vcall_dtor(v4, 1);
      v5 = v3[1];
      *v3 = &off_423300;
      if ( v5 )
      {
        eslHeapFree(0, v5);
        v3[1] = 0;
      }
      *v3 = &off_4231FC;
      sub_418160((int)v3);
    }
  }
  sub_409A30(this);
  v6 = this[1];
  *this = (int)&off_423224;
  if ( v6 )
    eslHeapFree(0, v6);
  *this = (int)&off_4231FC;
}

_DWORD *__thiscall sub_4176C0(_DWORD *this, _DWORD *a2)
{
  int v3;
  int v4;
  unsigned char *v5;
  unsigned int v6;
  unsigned int v7;
  char *v8;
  unsigned char *v9;
  char *v10;
  int i;
  v3 = a2[3];
  v4 = a2[2];
  this[1] = 0;
  this[2] = v4;
  *this = &off_423300;
  v5 = eslHeapAllocate(0, 2 * v3, 0);
  v6 = this[2];
  v7 = 0;
  this[1] = v5;
  *(_WORD *)v5 = 0;
  this[3] = v3;
  if ( v6 )
  {
    v8 = (char *)a2[1];
    memcpy(v5, v8, 4 * (v6 >> 1));
    v10 = &v8[4 * (v6 >> 1)];
    v9 = &v5[4 * (v6 >> 1)];
    for ( i = v6 & 1; i; --i )
    {
      *(_WORD *)v9 = *(_WORD *)v10;
      v10 += 2;
      v9 += 2;
    }
    v7 = v6;
  }
  *(_WORD *)&v5[2 * v7] = 0;
  *this = &off_4232E8;
  return this;
}

void __thiscall sub_417730(_DWORD *this, unsigned int a2, int a3)
{
  if ( a2 < this[2] )
  {
    *(_DWORD *)(this[1] + 4 * a2) = a3;
  }
  else
  {
    sub_409870(this, a2 + 1, 0);
    *(_DWORD *)(this[1] + 4 * a2) = a3;
  }
}

_DWORD *__thiscall sub_417770(_DWORD *this, _WORD *a2)
{
  int v3;
  int v4;
  unsigned char *v5;
  unsigned int v6;
  unsigned int v7;
  unsigned char *v8;
  _WORD *v9;
  int i;
  this[1] = 0;
  *this = &off_423300;
  this[2] = 0;
  if ( a2 && *a2 )
  {
    v3 = 0;
    do
      ++v3;
    while ( a2[v3] );
    this[2] = v3;
  }
  v4 = (this[2] >> 1) + this[2] + 1;
  v5 = eslHeapAllocate(0, 2 * v4, 0);
  v6 = this[2];
  v7 = 0;
  this[1] = v5;
  *(_WORD *)v5 = 0;
  this[3] = v4;
  if ( v6 )
  {
    memcpy(v5, a2, 4 * (v6 >> 1));
    v9 = &a2[2 * (v6 >> 1)];
    v8 = &v5[4 * (v6 >> 1)];
    for ( i = v6 & 1; i; --i )
    {
      *(_WORD *)v8 = *v9++;
      v8 += 2;
    }
    v7 = v6;
  }
  *(_WORD *)&v5[2 * v7] = 0;
  *this = &off_4232E8;
  return this;
}

_DWORD *__thiscall sub_417800(_DWORD *this, char a2)
{
  sub_417820(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

_DWORD *__thiscall sub_417830(_DWORD *this)
{
  _DWORD *result;
  result = this;
  this[1] = 0;
  this[2] = 0;
  this[3] = 0;
  *this = &off_423300;
  return result;
}

_DWORD *__thiscall sub_417850(_DWORD *this, _DWORD *a2)
{
  int v3;
  int v4;
  unsigned char *v5;
  unsigned int v6;
  char *v7;
  unsigned char *v8;
  char *v9;
  int i;
  v3 = a2[3];
  v4 = a2[2];
  this[1] = 0;
  this[2] = v4;
  *this = &off_423300;
  v5 = eslHeapAllocate(0, 2 * v3, 0);
  v6 = this[2];
  this[1] = v5;
  *(_WORD *)v5 = 0;
  this[3] = v3;
  if ( v6 )
  {
    v7 = (char *)a2[1];
    memcpy(v5, v7, 4 * (v6 >> 1));
    v9 = &v7[4 * (v6 >> 1)];
    v8 = &v5[4 * (v6 >> 1)];
    for ( i = v6 & 1; i; --i )
    {
      *(_WORD *)v8 = *(_WORD *)v9;
      v9 += 2;
      v8 += 2;
    }
    *(_WORD *)&v5[2 * v6] = 0;
    return this;
  }
  else
  {
    *(_WORD *)v5 = 0;
    return this;
  }
}

_DWORD *__thiscall sub_4178C0(_DWORD *this, _WORD *a2)
{
  int v3;
  int v4;
  unsigned char *v5;
  unsigned int v6;
  unsigned char *v7;
  _WORD *v8;
  int i;
  this[1] = 0;
  *this = &off_423300;
  this[2] = 0;
  if ( a2 && *a2 )
  {
    v3 = 0;
    do
      ++v3;
    while ( a2[v3] );
    this[2] = v3;
  }
  v4 = (this[2] >> 1) + this[2] + 1;
  v5 = eslHeapAllocate(0, 2 * v4, 0);
  v6 = this[2];
  this[1] = v5;
  *(_WORD *)v5 = 0;
  this[3] = v4;
  if ( v6 )
  {
    memcpy(v5, a2, 4 * (v6 >> 1));
    v8 = &a2[2 * (v6 >> 1)];
    v7 = &v5[4 * (v6 >> 1)];
    for ( i = v6 & 1; i; --i )
    {
      *(_WORD *)v7 = *v8++;
      v7 += 2;
    }
    *(_WORD *)&v5[2 * v6] = 0;
    return this;
  }
  else
  {
    *(_WORD *)v5 = 0;
    return this;
  }
}

int *__thiscall sub_417950(int *this, int *a2)
{
  int v3;
  unsigned int v4;
  unsigned int v5;
  char *v6;
  char *v7;
  char *v8;
  char *v9;
  int i;
  if ( this != a2 )
  {
    v3 = *this;
    this[2] = a2[2];
    ((void (__stdcall *)(void *, int))(unsigned long)(*(unsigned int *)(v3 + 16)))(this, a2[3]);
    v4 = this[2];
    v5 = 0;
    if ( v4 )
    {
      v6 = (char *)a2[1];
      v7 = (char *)this[1];
      memcpy(v7, v6, 4 * (v4 >> 1));
      v9 = &v6[4 * (v4 >> 1)];
      v8 = &v7[4 * (v4 >> 1)];
      for ( i = v4 & 1; i; --i )
      {
        *(_WORD *)v8 = *(_WORD *)v9;
        v9 += 2;
        v8 += 2;
      }
      v5 = v4;
    }
    *(_WORD *)(this[1] + 2 * v5) = 0;
  }
  return this;
}

_DWORD *__thiscall sub_4179A0(_DWORD *this, short a2)
{
  int v3;
  unsigned int v4;
  _DWORD *result;
  v3 = this[2];
  v4 = this[3];
  this[2] = v3 + 1;
  if ( v3 + 1 >= v4 )
    (((void (__thiscall *)(_DWORD *, unsigned int))(unsigned long)(*(unsigned int *)(*this + 16))))(this, ((unsigned int)(v3 + 1) >> 1) + v3 + 1 + 1);
  *(_WORD *)(this[1] + 2 * this[2] - 2) = a2;
  result = this;
  *(_WORD *)(this[1] + 2 * this[2]) = 0;
  return result;
}

_DWORD *__thiscall sub_4179F0(_DWORD *this, _DWORD *a2, int a3)
{
  unsigned int v4;
  int v5;
  unsigned int v6;
  unsigned int i;
  unsigned int v8;
  short v9;
  unsigned int v10;
  unsigned int v11;
  unsigned char *v12;
  int v13;
  int v14;
  unsigned char *v15;
  int v16;
  int v17;
  esl_bool v18;
  int v20;
  int v21;
  _DWORD v22_obj[4];
  int v26;
  v22_obj[1] = 0;
  v21 = this[3];
  v22_obj[2] = this[2];
  v22_obj[0] = &off_423300;
  sub_407EE0(v22_obj, v21);
  v4 = 0;
  if ( v22_obj[2] )
  {
    v5 = this[1];
    do
    {
      *(_WORD *)(v22_obj[1] + 2 * v4) = *(_WORD *)(v5 + 2 * v4);
      ++v4;
    }
    while ( v4 < v22_obj[2] );
  }
  *(_WORD *)(v22_obj[1] + 2 * v4) = 0;
  v22_obj[0] = &off_4232E8;
  v26 = 0;
  v6 = v22_obj[2] + *(_DWORD *)(a3 + 8);
  if ( v6 >= v22_obj[3] )
    sub_407EE0(v22_obj, (v6 >> 1) + v6 + 1);
  for ( i = 0; i < *(_DWORD *)(a3 + 8); *(_WORD *)(v22_obj[1] + 2 * v8) = v9 )
  {
    v8 = i + v22_obj[2];
    v9 = *(_WORD *)(*(_DWORD *)(a3 + 4) + 2 * i++);
  }
  v22_obj[2] = v6;
  *(_WORD *)(v22_obj[1] + 2 * v6) = 0;
  v10 = v22_obj[2];
  v11 = v22_obj[3];
  v20 = 2 * v22_obj[3];
  a2[1] = 0;
  a2[2] = v10;
  *a2 = &off_423300;
  v12 = eslHeapAllocate(0, v20, 0);
  v13 = a2[2];
  v14 = 0;
  a2[1] = v12;
  *(_WORD *)v12 = 0;
  a2[3] = v11;
  if ( v13 )
  {
    v15 = v12;
    v16 = v22_obj[1] - (_DWORD)v12;
    v14 = v13;
    do
    {
      *(_WORD *)v15 = *(_WORD *)&v15[v16];
      v15 += 2;
      --v13;
    }
    while ( v13 );
  }
  *(_WORD *)&v12[2 * v14] = 0;
  v17 = v22_obj[1];
  v18 = v22_obj[1] == 0;
  *a2 = &off_4232E8;
  v22_obj[0] = &off_423300;
  if ( !v18 )
    eslHeapFree(0, v17);
  return a2;
}

_DWORD *__thiscall sub_417B60(_DWORD *this, _DWORD *a2, _WORD *a3)
{
  unsigned int v4;
  int v5;
  int v6;
  unsigned int v7;
  unsigned int v8;
  int v9;
  int v10;
  short v11;
  unsigned int v12;
  unsigned int v13;
  unsigned int v14;
  unsigned char *v15;
  int v16;
  int v17;
  unsigned char *v18;
  int v19;
  int v20;
  esl_bool v21;
  int v23;
  _DWORD v24_obj[4];
  int v28;
  v24_obj[1] = 0;
  v23 = this[3];
  v24_obj[2] = this[2];
  v24_obj[0] = &off_423300;
  sub_407EE0(v24_obj, v23);
  v4 = 0;
  if ( v24_obj[2] )
  {
    v5 = this[1];
    do
    {
      *(_WORD *)(v24_obj[1] + 2 * v4) = *(_WORD *)(v5 + 2 * v4);
      ++v4;
    }
    while ( v4 < v24_obj[2] );
  }
  *(_WORD *)(v24_obj[1] + 2 * v4) = 0;
  v24_obj[0] = &off_4232E8;
  v6 = 0;
  v28 = 0;
  if ( a3 && *a3 )
  {
    do
      ++v6;
    while ( a3[v6] );
  }
  v7 = v24_obj[2];
  v8 = v6 + v24_obj[2];
  v24_obj[2] += v6;
  if ( v24_obj[2] >= v24_obj[3] )
  {
    sub_407EE0(v24_obj, (v8 >> 1) + v8 + 1);
    v8 = v24_obj[2];
  }
  v9 = 0;
  if ( v6 > 0 )
  {
    v10 = 2 * v7;
    do
    {
      v11 = a3[v9++];
      *(_WORD *)(v10 + v24_obj[1]) = v11;
      v10 += 2;
    }
    while ( v9 < v6 );
    v8 = v24_obj[2];
  }
  *(_WORD *)(v24_obj[1] + 2 * v8) = 0;
  v12 = v24_obj[3];
  v13 = v24_obj[2];
  a2[1] = 0;
  a2[2] = v13;
  *a2 = &off_423300;
  v14 = v12;
  v15 = eslHeapAllocate(0, 2 * v12, 0);
  v16 = a2[2];
  v17 = 0;
  a2[1] = v15;
  *(_WORD *)v15 = 0;
  a2[3] = v14;
  if ( v16 )
  {
    v18 = v15;
    v19 = v24_obj[1] - (_DWORD)v15;
    v17 = v16;
    do
    {
      *(_WORD *)v18 = *(_WORD *)&v18[v19];
      v18 += 2;
      --v16;
    }
    while ( v16 );
  }
  *(_WORD *)&v15[2 * v17] = 0;
  v20 = v24_obj[1];
  v21 = v24_obj[1] == 0;
  *a2 = &off_4232E8;
  v24_obj[0] = &off_423300;
  if ( !v21 )
    eslHeapFree(0, v20);
  return a2;
}

_DWORD *__cdecl sub_417CE0(_DWORD *a1, _WORD *a2, int a3)
{
  unsigned int v3;
  unsigned int i;
  unsigned int v5;
  unsigned int j;
  unsigned int v7;
  short v8;
  unsigned int v9;
  unsigned int v10;
  unsigned char *v11;
  int v12;
  int v13;
  unsigned char *v14;
  int v15;
  int v16;
  esl_bool v17;
  _DWORD v19_obj[4];
  int v23;
  v3 = 0;
  v19_obj[1] = 0;
  v19_obj[0] = &off_423300;
  v19_obj[2] = 0;
  if ( a2 && *a2 )
  {
    do
      ++v3;
    while ( a2[v3] );
    v19_obj[2] = v3;
  }
  sub_407EE0(v19_obj, (v3 >> 1) + v3 + 1);
  for ( i = 0; i < v19_obj[2]; ++i )
    *(_WORD *)(v19_obj[1] + 2 * i) = a2[i];
  *(_WORD *)(v19_obj[1] + 2 * i) = 0;
  v19_obj[0] = &off_4232E8;
  v23 = 0;
  v5 = v19_obj[2] + *(_DWORD *)(a3 + 8);
  if ( v5 >= v19_obj[3] )
    sub_407EE0(v19_obj, (v5 >> 1) + v5 + 1);
  for ( j = 0; j < *(_DWORD *)(a3 + 8); *(_WORD *)(v19_obj[1] + 2 * v7) = v8 )
  {
    v7 = j + v19_obj[2];
    v8 = *(_WORD *)(*(_DWORD *)(a3 + 4) + 2 * j++);
  }
  v19_obj[2] = v5;
  *(_WORD *)(v19_obj[1] + 2 * v5) = 0;
  a1[2] = v19_obj[2];
  v9 = v19_obj[3];
  a1[1] = 0;
  *a1 = &off_423300;
  v10 = v9;
  v11 = eslHeapAllocate(0, 2 * v9, 0);
  v12 = a1[2];
  v13 = 0;
  a1[1] = v11;
  *(_WORD *)v11 = 0;
  a1[3] = v10;
  if ( v12 )
  {
    v14 = v11;
    v15 = v19_obj[1] - (_DWORD)v11;
    v13 = v12;
    do
    {
      *(_WORD *)v14 = *(_WORD *)&v14[v15];
      v14 += 2;
      --v12;
    }
    while ( v12 );
  }
  *(_WORD *)&v11[2 * v13] = 0;
  v16 = v19_obj[1];
  v17 = v19_obj[1] == 0;
  *a1 = &off_4232E8;
  v19_obj[0] = &off_423300;
  if ( !v17 )
    eslHeapFree(0, v16);
  return a1;
}

void *__thiscall sub_417EF0(void *this)
{
  return this;
}

int *__thiscall sub_417F20(int *this, char a2)
{
  sub_417F40(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

void __thiscall sub_417F40(int *this)
{
  unsigned int i;
  _DWORD *v3;
  void (__thiscall ***v4)(_DWORD, int);
  int v5;
  int v6;
  *this = (int)&off_423BF4;
  for ( i = 0; i < this[2]; ++i )
  {
    v3 = ((_DWORD *)(unsigned long)(*(unsigned int *)(this[1] + 4 * i)));
    if ( v3 )
    {
      v4 = (void (__thiscall ***)(_DWORD, int))v3[4];
      if ( v4 )
        esl_vcall_dtor(v4, 1);
      v5 = v3[1];
      *v3 = &off_423300;
      if ( v5 )
      {
        eslHeapFree(0, v5);
        v3[1] = 0;
      }
      *v3 = &off_4231FC;
      sub_418160((int)v3);
    }
  }
  sub_409A30(this);
  v6 = this[1];
  *this = (int)&off_423224;
  if ( v6 )
    eslHeapFree(0, v6);
  *this = (int)&off_4231FC;
}

_DWORD *__thiscall sub_418010(_DWORD *this, char a2)
{
  sub_4180D0(this);
  if ( (a2 & 1) != 0 )
    sub_418160((int)this);
  return this;
}

void *__cdecl sub_418030(void *this, char a2)
{
  sub_417E60(this);
  if ( (a2 & 1) != 0 )
    sub_408A30((int)this);
  return this;
}

_DWORD *__thiscall sub_418050(_DWORD *this, int a2, int a3, int a4, int a5, int a6)
{
  int v7;
  unsigned char *v8;
  int v9;
  int v10;
  unsigned char *v11;
  v7 = 0;
  this[1] = 0;
  this[2] = a4;
  *this = &off_423300;
  v8 = eslHeapAllocate(0, 2 * a5, 0);
  v9 = this[2];
  this[3] = a5;
  v10 = a3;
  this[1] = v8;
  *(_WORD *)v8 = 0;
  if ( v9 )
  {
    v11 = v8;
    v7 = v9;
    do
    {
      *(_WORD *)v11 = *(_WORD *)&v11[(int)(a3 - (_DWORD)v8)];
      v11 += 2;
      --v9;
    }
    while ( v9 );
    v10 = a3;
  }
  *(_WORD *)&v8[2 * v7] = 0;
  *this = &off_4232E8;
  this[4] = a6;
  if ( v10 )
    eslHeapFree(0, v10);
  return this;
}

void __thiscall sub_4180D0(_DWORD *this)
{
  void (__thiscall ***v2)(_DWORD, int);
  int v3;
  v2 = (void (__thiscall ***)(_DWORD, int))this[4];
  if ( v2 )
    esl_vcall_dtor(v2, 1);
  v3 = this[1];
  *this = &off_423300;
  if ( v3 )
  {
    eslHeapFree(0, v3);
    this[1] = 0;
  }
  *this = &off_4231FC;
}

unsigned char *__cdecl sub_418140(int a1)
{
  return eslHeapAllocate(0, a1, 0);
}

void __cdecl sub_418160(int a1)
{
  eslHeapFree(0, a1);
}
