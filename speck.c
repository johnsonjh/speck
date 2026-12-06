/*****************************************************************************/

/*
 * Speck utility - PBKDF2-HMAC-SHA256 + Speck-128/256-OCB3
 * Copyright (c) 2026 Jeffrey H. Johnson <johnsonjh.dev@gmail.com>
 * Copyright (c) 2026 The DPS8M Development Team
 * SPDX-License-Identifier: MIT
 * scspell-id: a068ddfa-f07b-11f1-94bf-80ee73e9b8e7
 */

/*****************************************************************************/

#undef SPECNAME
#define SPECNAME "Speck utility"

/*****************************************************************************/

#undef SPECVER
#define SPECVER "v0.0.1-dev (2026-12-06)"

/*****************************************************************************/

#undef SPECCMD
#define SPECCMD "speck"

/*****************************************************************************/

static const char * const specku_license[] = /* REUSE-IgnoreStart */
{
  "MIT License\n"
  "\n",
  "Copyright (c) 2026 Jeffrey H. Johnson <johnsonjh.dev@gmail.com>\n",
  "Copyright (c) 2026 The DPS8M Development Team\n",
  "\n",
  "Permission is hereby granted, free of charge, to any person obtaining\n",
  "a copy of this software and associated documentation files (the\n",
  "\"Software\"), to deal in the Software without restriction, including\n",
  "without limitation the rights to use, copy, modify, merge, publish,\n",
  "distribute, sublicense, and/or sell copies of the Software, and to\n",
  "permit persons to whom the Software is furnished to do so, subject\n",
  "to the following conditions:\n",
  "\n",
  "The above copyright notice and this permission notice shall be\n",
  "included in all copies or substantial portions of the Software.\n",
  "\n",
  "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND,\n",
  "EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF\n",
  "MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.\n",
  "IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY\n",
  "CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,\n",
  "TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE\n",
  "SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.\n",
  (const char *)0 /* REUSE-IgnoreEnd */
};

/*****************************************************************************/

#if !defined(_ALL_SOURCE)
# define _ALL_SOURCE /**/
#endif /* if !defined(_ALL_SOURCE) */

/*****************************************************************************/

#if !defined(_GNU_SOURCE)
# define _GNU_SOURCE /**/
#endif /* if !defined(_GNU_SOURCE) */

/*****************************************************************************/

#if !defined(__EXTENSIONS__)
# define __EXTENSIONS__ /**/
#endif /* if !defined(__EXTENSIONS__) */

/*****************************************************************************/

#if defined(__IMPORTC__)
# if defined(__SIZEOF_INT128__)
#  undef __SIZEOF_INT128__
# endif /* if defined(__SIZEOF_INT128__) */
#endif /* if defined(__IMPORTC__) */

/*****************************************************************************/

#if defined(__DJGPP__) || defined(__MSDOS__) || defined(MSDOS)
# undef __unix__
# undef __unix
# undef unix
#endif /* if defined(__DJGPP__) || defined(__MSDOS__) || defined(MSDOS) */

/*****************************************************************************/

#if defined(__unix)
# if !defined(__unix__)
#  define __unix__ __unix
# endif /* if !defined(__unix__) */
#endif /* if defined(__unix) */

/*****************************************************************************/

#if defined(unix)
# if !defined(__unix__)
#  define __unix__ unix
# endif /* if !defined(__unix__) */
#endif /* if defined(unix) */

/*****************************************************************************/

#if !defined(_WIN32) && !defined(_WIN64) \
    && (defined(__unix__) || defined(__APPLE__) || defined(__linux__)) \
    && !defined(_FILE_OFFSET_BITS)
# define _FILE_OFFSET_BITS 64
#endif /* if !defined(_WIN32) && !defined(_WIN64) \
          && (defined(__unix__) || defined(__APPLE__) || defined(__linux__)) \
          && !defined(_FILE_OFFSET_BITS) */

/*****************************************************************************/

#if defined(_WIN32) || defined(_WIN64)
# if !defined(_CRT_SECURE_NO_WARNINGS)
#  define _CRT_SECURE_NO_WARNINGS 1
# endif /* if !defined(_CRT_SECURE_NO_WARNINGS) */
#endif /* if defined(_WIN32) || defined(_WIN64) */

/*****************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

/*****************************************************************************/

#if defined(_WIN32) || defined(_WIN64)
# if !defined(WIN32_LEAN_AND_MEAN)
#  define WIN32_LEAN_AND_MEAN 1
# endif /* if !defined(WIN32_LEAN_AND_MEAN) */
# include <windows.h>
# include <io.h>
# include <wincrypt.h>
# pragma comment(lib, "advapi32.lib")
#else
# include <errno.h>
# include <fcntl.h>
# include <sys/stat.h>
# include <termios.h>
# include <unistd.h>
#endif /* if defined(_WIN32) || defined(_WIN64) */

/*****************************************************************************/

typedef unsigned char u8;
typedef unsigned int u32;

/*****************************************************************************/

typedef struct
{
  u32 lo;
  u32 hi;
} u64_c89;

/*****************************************************************************/

static void
secure_zero (void *ptr, size_t len)
{
  volatile u8 *vp = (volatile u8 *)ptr;

  if (ptr == NULL)
    {
      return;
    }

  while (len > 0)
    {
      *vp++ = 0;
      len--;
    }
}

/*****************************************************************************/

static u64_c89
u64_make (u32 hi, u32 lo)
{
  u64_c89 r;

  r.hi = hi & 0xFFFFFFFFUL;
  r.lo = lo & 0xFFFFFFFFUL;

  return r;
}

/*****************************************************************************/

static u64_c89
u64_add (u64_c89 a, u64_c89 b)
{
  u64_c89 r;

  r.lo = (a.lo + b.lo) & 0xFFFFFFFFUL;
  r.hi = (a.hi + b.hi + (r.lo < (a.lo & 0xFFFFFFFFUL) ? 1UL : 0UL))
         & 0xFFFFFFFFUL;

  return r;
}

/*****************************************************************************/

static u64_c89
u64_sub (u64_c89 a, u64_c89 b)
{
  u64_c89 r;

  r.lo = (a.lo - b.lo) & 0xFFFFFFFFUL;
  r.hi = (a.hi - b.hi
          - ((a.lo & 0xFFFFFFFFUL) < (b.lo & 0xFFFFFFFFUL) ? 1UL : 0UL))
         & 0xFFFFFFFFUL;

  return r;
}

/*****************************************************************************/

static u64_c89
u64_xor (u64_c89 a, u64_c89 b)
{
  u64_c89 r;

  r.lo = (a.lo ^ b.lo) & 0xFFFFFFFFUL;
  r.hi = (a.hi ^ b.hi) & 0xFFFFFFFFUL;

  return r;
}

/*****************************************************************************/

static u64_c89
u64_rol (u64_c89 x, int n)
{
  u64_c89 r;

  x.lo &= 0xFFFFFFFFUL;
  x.hi &= 0xFFFFFFFFUL;
  n &= 63;

  if (n == 0)
    {
      return x;
    }

  if (n == 32)
    {
      r.hi = x.lo;
      r.lo = x.hi;
    }
  else if (n < 32)
    {
      r.hi = ((x.hi << n) | (x.lo >> (32 - n))) & 0xFFFFFFFFUL;
      r.lo = ((x.lo << n) | (x.hi >> (32 - n))) & 0xFFFFFFFFUL;
    }
  else
    {
      n -= 32;
      r.hi = ((x.lo << n) | (x.hi >> (32 - n))) & 0xFFFFFFFFUL;
      r.lo = ((x.hi << n) | (x.lo >> (32 - n))) & 0xFFFFFFFFUL;
    }

  return r;
}

/*****************************************************************************/

static u64_c89
u64_ror (u64_c89 x, int n)
{
  return u64_rol (x, 64 - (n & 63));
}

/*****************************************************************************/

static u64_c89
load_le64 (const u8 b[8])
{
  u64_c89 r;

  r.lo
      = ((u32)b[0]) | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
  r.hi
      = ((u32)b[4]) | ((u32)b[5] << 8) | ((u32)b[6] << 16) | ((u32)b[7] << 24);

  return r;
}

/*****************************************************************************/

static void
store_le64 (u8 b[8], u64_c89 x)
{
  b[0] = (u8)(x.lo);
  b[1] = (u8)(x.lo >> 8);
  b[2] = (u8)(x.lo >> 16);
  b[3] = (u8)(x.lo >> 24);
  b[4] = (u8)(x.hi);
  b[5] = (u8)(x.hi >> 8);
  b[6] = (u8)(x.hi >> 16);
  b[7] = (u8)(x.hi >> 24);
}

/*****************************************************************************/

static u32
load_be32 (const u8 b[4])
{
  return ((u32)b[0] << 24) | ((u32)b[1] << 16) | ((u32)b[2] << 8)
         | ((u32)b[3]);
}

/*****************************************************************************/

static void
store_be32 (u8 b[4], u32 x)
{
  b[0] = (u8)(x >> 24);
  b[1] = (u8)(x >> 16);
  b[2] = (u8)(x >> 8);
  b[3] = (u8)(x);
}

/*****************************************************************************/

static u64_c89
load_be64 (const u8 b[8])
{
  u64_c89 r;

  r.hi = load_be32 (b);
  r.lo = load_be32 (b + 4);

  return r;
}

/*****************************************************************************/

static void
store_be64 (u8 b[8], u64_c89 x)
{
  store_be32 (b, x.hi);
  store_be32 (b + 4, x.lo);
}

/*****************************************************************************/

static int
u64_is_zero (u64_c89 a)
{
  return a.hi == 0 && a.lo == 0;
}

/*****************************************************************************/

static size_t
u64_min_size (u64_c89 rem, size_t cap)
{
  if (rem.hi != 0 || rem.lo > (u32)cap)
    {
      return cap;
    }

  return (size_t)rem.lo;
}

/*****************************************************************************/

static void
format_u64 (u64_c89 x, char out[24])
{
  char tmp[24];
  int pos = 0;
  int i;

  if (u64_is_zero (x))
    {
      out[0] = '0';
      out[1] = '\0';

      return;
    }

  while (!u64_is_zero (x))
    {
      u32 rem = 0;
      u32 new_hi = 0;
      u32 new_lo = 0;
      int bit;

      for (bit = 31; bit >= 0; bit--)
        {
          rem = (rem << 1) | ((x.hi >> bit) & 1U);
          new_hi <<= 1;

          if (rem >= 10U)
            {
              rem -= 10U;
              new_hi |= 1U;
            }
        }

      for (bit = 31; bit >= 0; bit--)
        {
          rem = (rem << 1) | ((x.lo >> bit) & 1U);
          new_lo <<= 1;

          if (rem >= 10U)
            {
              rem -= 10U;
              new_lo |= 1U;
            }
        }

      tmp[pos++] = (char)('0' + (int)rem);
      x.hi = new_hi;
      x.lo = new_lo;
    }

  for (i = 0; i < pos; i++)
    {
      out[i] = tmp[pos - 1 - i];
    }

  out[pos] = '\0';
}

/*****************************************************************************/

static void
xor_block128 (u8 out[16], const u8 a[16], const u8 b[16])
{
  int i;

  for (i = 0; i < 16; i++)
    {
      out[i] = (u8)(a[i] ^ b[i]);
    }
}

/*****************************************************************************/

static int
ct_memcmp16 (const u8 a[16], const u8 b[16])
{
  u8 diff = 0;
  int i;

  for (i = 0; i < 16; i++)
    {
      diff |= (u8)(a[i] ^ b[i]);
    }

  return diff == 0 ? 0 : -1;
}

/*****************************************************************************/

static int
get_random_bytes (u8 *buf, size_t len)
{
#if defined(_WIN32) || defined(_WIN64)
  HCRYPTPROV hProv = 0;

  if (!CryptAcquireContext (&hProv, NULL, NULL, PROV_RSA_FULL,
                            CRYPT_VERIFYCONTEXT))
    {
      return -1;
    }

  if (!CryptGenRandom (hProv, (DWORD)len, buf))
    {
      CryptReleaseContext (hProv, 0);

      return -1;
    }

  CryptReleaseContext (hProv, 0);

  return 0;

#else
  int fd = open ("/dev/urandom", O_RDONLY);
  size_t total = 0;

  if (fd < 0)
    {
      return -1;
    }

  while (total < len)
    {
      ssize_t n = read (fd, buf + total, len - total);

      if (n < 0)
        {
          if (errno == EINTR)
            {
              continue;
            }

          (void)close (fd);

          return -1;
        }

      if (n == 0)
        {
          (void)close (fd);

          return -1;
        }

      total += (size_t)n;
    }

  (void)close (fd);

  return 0;
#endif /* if defined(_WIN32) || defined(_WIN64) */
}

/*****************************************************************************/

#define SPECK_ROUNDS 34

/*****************************************************************************/

static void
speck128_256_expand_key (const u8 key[32], u64_c89 rk[SPECK_ROUNDS])
{
  u64_c89 k0 = load_le64 (key);
  u64_c89 l[3];
  u64_c89 round_idx;
  int i;

  l[0] = load_le64 (key + 8);
  l[1] = load_le64 (key + 16);
  l[2] = load_le64 (key + 24);

  rk[0] = k0;

  for (i = 0; i < SPECK_ROUNDS - 1; i++)
    {
      round_idx.lo = (u32)i;
      round_idx.hi = 0;

      l[i % 3] = u64_xor (u64_add (u64_ror (l[i % 3], 8), rk[i]), round_idx);
      rk[i + 1] = u64_xor (u64_rol (rk[i], 3), l[i % 3]);
    }
}

/*****************************************************************************/

static void
speck128_256_encrypt (const u64_c89 rk[SPECK_ROUNDS], const u8 in[16],
                      u8 out[16])
{
  u64_c89 y = load_le64 (in);
  u64_c89 x = load_le64 (in + 8);
  int i;

  for (i = 0; i < SPECK_ROUNDS; i++)
    {
      x = u64_xor (u64_add (u64_ror (x, 8), y), rk[i]);
      y = u64_xor (u64_rol (y, 3), x);
    }

  store_le64 (out, y);
  store_le64 (out + 8, x);
}

/*****************************************************************************/

static void
speck128_256_decrypt (const u64_c89 rk[SPECK_ROUNDS], const u8 in[16],
                      u8 out[16])
{
  u64_c89 y = load_le64 (in);
  u64_c89 x = load_le64 (in + 8);
  int i;

  for (i = SPECK_ROUNDS - 1; i >= 0; i--)
    {
      y = u64_ror (u64_xor (y, x), 3);
      x = u64_rol (u64_sub (u64_xor (x, rk[i]), y), 8);
    }

  store_le64 (out, y);
  store_le64 (out + 8, x);
}

/*****************************************************************************/

typedef struct
{
  u64_c89 rk[SPECK_ROUNDS];
  u8 L_star[16];
  u8 L_dollar[16];
  u8 L[32][16];
} ocb_ctx;

/*****************************************************************************/

typedef struct
{
  u8 offset[16];
  u8 sum[16];
  u8 buf[16];
  size_t buf_len;
  u32 block_idx;
} ocb_aad_ctx;

/*****************************************************************************/

static void
ocb_double (u8 out[16], const u8 in[16])
{
  u8 carry = (u8)((in[0] >> 7) & 1);
  int i;

  for (i = 0; i < 15; i++)
    {
      out[i] = (u8)((in[i] << 1) | (in[i + 1] >> 7));
    }

  out[15] = (u8)((in[15] << 1) ^ (carry ? 0x87 : 0x00));
}

/*****************************************************************************/

static int
ntz (u32 x)
{
  int n = 0;

  x &= 0xFFFFFFFFUL;

  if (x == 0)
    {
      return 0;
    }

  while ((x & 1UL) == 0)
    {
      n++;
      x >>= 1;
    }

  return n;
}

/*****************************************************************************/

static void
ocb_init (ocb_ctx *ctx, const u8 key[32])
{
  u8 zero[16];
  int i;

  (void)memset (zero, 0, 16);

  speck128_256_expand_key (key, ctx->rk);
  speck128_256_encrypt (ctx->rk, zero, ctx->L_star);
  ocb_double (ctx->L_dollar, ctx->L_star);
  ocb_double (ctx->L[0], ctx->L_dollar);

  for (i = 1; i < 32; i++)
    {
      ocb_double (ctx->L[i], ctx->L[i - 1]);
    }
}

/*****************************************************************************/

static void
ocb_init_offset (const ocb_ctx *ctx, const u8 nonce[12], u8 delta[16])
{
  u8 nonce_block[16];
  u8 ktop[16];
  u8 stretch[24];
  int bottom, byte_shift, bit_shift, i;

  (void)memset (nonce_block, 0, 16);
  nonce_block[3] = 0x01;
  (void)memcpy (nonce_block + 4, nonce, 12);

  bottom = nonce_block[15] & 0x3F;
  nonce_block[15] &= 0xC0;

  speck128_256_encrypt (ctx->rk, nonce_block, ktop);

  (void)memcpy (stretch, ktop, 16);

  for (i = 0; i < 8; i++)
    {
      stretch[16 + i] = (u8)(ktop[i] ^ ktop[i + 1]);
    }

  byte_shift = bottom / 8;
  bit_shift = bottom % 8;

  for (i = 0; i < 16; i++)
    {
      if (bit_shift == 0)
        {
          delta[i] = stretch[byte_shift + i];
        }
      else
        {
          delta[i] = (u8)((stretch[byte_shift + i] << bit_shift)
                          | (stretch[byte_shift + i + 1] >> (8 - bit_shift)));
        }
    }
}

/*****************************************************************************/

static void
ocb_aad_init (ocb_aad_ctx *aad)
{
  (void)memset (aad, 0, sizeof (*aad));
}

/*****************************************************************************/

static int
ocb_aad_process_block (const ocb_ctx *ctx, ocb_aad_ctx *aad, const u8 blk[16])
{
  u8 tmp[16];

  if (aad->block_idx == 0xFFFFFFFFUL)
    {
      return -1;
    }

  aad->block_idx = (aad->block_idx + 1UL) & 0xFFFFFFFFUL;
  xor_block128 (aad->offset, aad->offset, ctx->L[ntz (aad->block_idx)]);
  xor_block128 (tmp, blk, aad->offset);
  speck128_256_encrypt (ctx->rk, tmp, tmp);
  xor_block128 (aad->sum, aad->sum, tmp);

  return 0;
}

/*****************************************************************************/

static int
ocb_aad_update (const ocb_ctx *ctx, ocb_aad_ctx *aad, const u8 *data,
                size_t len)
{
  if (len == 0)
    {
      return 0;
    }

  if (data == NULL)
    {
      return -1;
    }

  if (aad->buf_len > 0)
    {
      size_t take = 16 - aad->buf_len;

      if (take > len)
        {
          take = len;
        }

      (void)memcpy (aad->buf + aad->buf_len, data, take);
      aad->buf_len += take;
      data += take;
      len -= take;

      if (aad->buf_len == 16)
        {
          if (ocb_aad_process_block (ctx, aad, aad->buf) != 0)
            {
              return -1;
            }

          aad->buf_len = 0;
        }
    }

  while (len >= 16)
    {
      if (ocb_aad_process_block (ctx, aad, data) != 0)
        {
          return -1;
        }

      data += 16;
      len -= 16;
    }

  if (len > 0)
    {
      (void)memcpy (aad->buf, data, len);
      aad->buf_len = len;
    }

  return 0;
}

/*****************************************************************************/

static void
ocb_aad_final (const ocb_ctx *ctx, const ocb_aad_ctx *aad, u8 sum[16])
{
  u8 offset[16];
  u8 tmp[16];

  (void)memcpy (sum, aad->sum, 16);

  if (aad->buf_len > 0)
    {
      xor_block128 (offset, aad->offset, ctx->L_star);
      (void)memset (tmp, 0, 16);
      (void)memcpy (tmp, aad->buf, aad->buf_len);
      tmp[aad->buf_len] = 0x80;
      xor_block128 (tmp, tmp, offset);
      speck128_256_encrypt (ctx->rk, tmp, tmp);
      xor_block128 (sum, sum, tmp);
    }
}

/*****************************************************************************/

static int
ocb_hash_aad (const ocb_ctx *ctx, const u8 *aad, size_t aad_len, u8 sum[16])
{
  ocb_aad_ctx aad_ctx;

  ocb_aad_init (&aad_ctx);

  if (ocb_aad_update (ctx, &aad_ctx, aad, aad_len) != 0)
    {
      secure_zero (&aad_ctx, sizeof (aad_ctx));

      return -1;
    }

  ocb_aad_final (ctx, &aad_ctx, sum);
  secure_zero (&aad_ctx, sizeof (aad_ctx));

  return 0;
}

/*****************************************************************************/

static int
ocb_encrypt_with_aad_hash (const ocb_ctx *ctx, const u8 nonce[12],
                           const u8 *pt, size_t pt_len, const u8 *aad_hash,
                           u8 *ct, u8 tag[16])
{
  u8 delta[16];
  u8 checksum[16];
  u8 tmp[16], pad[16];
  size_t full_blocks = pt_len / 16;
  size_t rem = pt_len % 16;
  size_t i;

  if (pt_len > 0 && (pt == NULL || ct == NULL))
    {
      return -1;
    }

  if (full_blocks > (size_t)0xFFFFFFFFUL)
    {
      return -1;
    }

  (void)memset (checksum, 0, 16);
  ocb_init_offset (ctx, nonce, delta);

  for (i = 1; i <= full_blocks; i++)
    {
      const u8 *p_blk = pt + (i - 1) * 16;
      u8 *c_blk = ct + (i - 1) * 16;

      xor_block128 (delta, delta, ctx->L[ntz ((u32)i)]);
      xor_block128 (tmp, p_blk, delta);
      speck128_256_encrypt (ctx->rk, tmp, tmp);
      xor_block128 (c_blk, tmp, delta);
      xor_block128 (checksum, checksum, p_blk);
    }

  if (rem > 0)
    {
      size_t j;

      xor_block128 (delta, delta, ctx->L_star);
      speck128_256_encrypt (ctx->rk, delta, pad);

      for (j = 0; j < rem; j++)
        {
          ct[full_blocks * 16 + j] = (u8)(pt[full_blocks * 16 + j] ^ pad[j]);
        }

      (void)memset (tmp, 0, 16);
      (void)memcpy (tmp, pt + full_blocks * 16, rem);
      tmp[rem] = 0x80;
      xor_block128 (checksum, checksum, tmp);
    }

  xor_block128 (delta, delta, ctx->L_dollar);
  xor_block128 (tmp, checksum, delta);
  speck128_256_encrypt (ctx->rk, tmp, tag);

  if (aad_hash != NULL)
    {
      xor_block128 (tag, tag, aad_hash);
    }

  return 0;
}

/*****************************************************************************/

static int
ocb_decrypt_with_aad_hash (const ocb_ctx *ctx, const u8 nonce[12],
                           const u8 *ct, size_t ct_len, const u8 *aad_hash,
                           const u8 tag[16], u8 *pt)
{
  u8 delta[16];
  u8 checksum[16];
  u8 tmp[16], pad[16], calc_tag[16];
  size_t full_blocks = ct_len / 16;
  size_t rem = ct_len % 16;
  size_t i;

  if (ct_len > 0 && (ct == NULL || pt == NULL))
    {
      return -1;
    }

  if (full_blocks > (size_t)0xFFFFFFFFUL)
    {
      return -1;
    }

  (void)memset (checksum, 0, 16);
  ocb_init_offset (ctx, nonce, delta);

  for (i = 1; i <= full_blocks; i++)
    {
      const u8 *c_blk = ct + (i - 1) * 16;
      u8 *p_blk = pt + (i - 1) * 16;

      xor_block128 (delta, delta, ctx->L[ntz ((u32)i)]);
      xor_block128 (tmp, c_blk, delta);
      speck128_256_decrypt (ctx->rk, tmp, tmp);
      xor_block128 (p_blk, tmp, delta);
      xor_block128 (checksum, checksum, p_blk);
    }

  if (rem > 0)
    {
      size_t j;

      xor_block128 (delta, delta, ctx->L_star);
      speck128_256_encrypt (ctx->rk, delta, pad);

      for (j = 0; j < rem; j++)
        {
          pt[full_blocks * 16 + j] = (u8)(ct[full_blocks * 16 + j] ^ pad[j]);
        }

      (void)memset (tmp, 0, 16);
      (void)memcpy (tmp, pt + full_blocks * 16, rem);
      tmp[rem] = 0x80;
      xor_block128 (checksum, checksum, tmp);
    }

  xor_block128 (delta, delta, ctx->L_dollar);
  xor_block128 (tmp, checksum, delta);
  speck128_256_encrypt (ctx->rk, tmp, calc_tag);

  if (aad_hash != NULL)
    {
      xor_block128 (calc_tag, calc_tag, aad_hash);
    }

  if (ct_memcmp16 (calc_tag, tag) != 0)
    {
      if (ct_len > 0 && pt != NULL)
        {
          secure_zero (pt, ct_len);
        }

      return -1;
    }

  return 0;
}

/*****************************************************************************/

static int
ocb_encrypt (const ocb_ctx *ctx, const u8 nonce[12], const u8 *aad,
             size_t aad_len, const u8 *pt, size_t pt_len, u8 *ct, u8 tag[16])
{
  u8 aad_hash[16];
  const u8 *aad_ptr = NULL;

  if (aad_len > 0)
    {
      if (ocb_hash_aad (ctx, aad, aad_len, aad_hash) != 0)
        {
          return -1;
        }

      aad_ptr = aad_hash;
    }

  return ocb_encrypt_with_aad_hash (ctx, nonce, pt, pt_len, aad_ptr, ct, tag);
}

/*****************************************************************************/

static int
ocb_decrypt (const ocb_ctx *ctx, const u8 nonce[12], const u8 *aad,
             size_t aad_len, const u8 *ct, size_t ct_len, const u8 tag[16],
             u8 *pt)
{
  u8 aad_hash[16];
  const u8 *aad_ptr = NULL;

  if (aad_len > 0)
    {
      if (ocb_hash_aad (ctx, aad, aad_len, aad_hash) != 0)
        {
          return -1;
        }

      aad_ptr = aad_hash;
    }

  return ocb_decrypt_with_aad_hash (ctx, nonce, ct, ct_len, aad_ptr, tag, pt);
}

/*****************************************************************************/

static const u32 sha256_k[64]
    = { 0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL, 0x3956c25bUL,
        0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL, 0xd807aa98UL, 0x12835b01UL,
        0x243185beUL, 0x550c7dc3UL, 0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL,
        0xc19bf174UL, 0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
        0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL, 0x983e5152UL,
        0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL, 0xc6e00bf3UL, 0xd5a79147UL,
        0x06ca6351UL, 0x14292967UL, 0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL,
        0x53380d13UL, 0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
        0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL, 0xd192e819UL,
        0xd6990624UL, 0xf40e3585UL, 0x106aa070UL, 0x19a4c116UL, 0x1e376c08UL,
        0x2748774cUL, 0x34b0bcb5UL, 0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL,
        0x682e6ff3UL, 0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
        0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL };

/*****************************************************************************/

#define ROR32(x, n) \
  ((((x) & 0xFFFFFFFFUL) >> (n)) | (((x) << (32 - (n))) & 0xFFFFFFFFUL))

/*****************************************************************************/

typedef struct
{
  u32 state[8];
  u32 count[2];
  u8 buf[64];
} sha256_ctx;

/*****************************************************************************/

static void
sha256_transform (u32 state[8], const u8 block[64])
{
  u32 w[64], a, b, c, d, e, f, g, h, t1, t2, s0, s1, ch, maj;
  int i;

  for (i = 0; i < 16; i++)
    {
      w[i] = ((u32)block[i * 4] << 24) | ((u32)block[i * 4 + 1] << 16)
             | ((u32)block[i * 4 + 2] << 8) | ((u32)block[i * 4 + 3]);
    }

  for (i = 16; i < 64; i++)
    {
      s0 = ROR32 (w[i - 15], 7) ^ ROR32 (w[i - 15], 18) ^ (w[i - 15] >> 3);
      s1 = ROR32 (w[i - 2], 17) ^ ROR32 (w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFFUL;
    }

  a = state[0];
  b = state[1];
  c = state[2];
  d = state[3];
  e = state[4];
  f = state[5];
  g = state[6];
  h = state[7];

  for (i = 0; i < 64; i++)
    {
      s1 = ROR32 (e, 6) ^ ROR32 (e, 11) ^ ROR32 (e, 25);
      ch = (e & f) ^ ((~e) & g);
      t1 = (h + s1 + ch + sha256_k[i] + w[i]) & 0xFFFFFFFFUL;
      s0 = ROR32 (a, 2) ^ ROR32 (a, 13) ^ ROR32 (a, 22);
      maj = (a & b) ^ (a & c) ^ (b & c);
      t2 = (s0 + maj) & 0xFFFFFFFFUL;
      h = g;
      g = f;
      f = e;
      e = (d + t1) & 0xFFFFFFFFUL;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) & 0xFFFFFFFFUL;
    }

  state[0] = (state[0] + a) & 0xFFFFFFFFUL;
  state[1] = (state[1] + b) & 0xFFFFFFFFUL;
  state[2] = (state[2] + c) & 0xFFFFFFFFUL;
  state[3] = (state[3] + d) & 0xFFFFFFFFUL;
  state[4] = (state[4] + e) & 0xFFFFFFFFUL;
  state[5] = (state[5] + f) & 0xFFFFFFFFUL;
  state[6] = (state[6] + g) & 0xFFFFFFFFUL;
  state[7] = (state[7] + h) & 0xFFFFFFFFUL;
}

/*****************************************************************************/

static void
sha256_init (sha256_ctx *ctx)
{
  ctx->state[0] = 0x6a09e667UL;
  ctx->state[1] = 0xbb67ae85UL;
  ctx->state[2] = 0x3c6ef372UL;
  ctx->state[3] = 0xa54ff53aUL;
  ctx->state[4] = 0x510e527fUL;
  ctx->state[5] = 0x9b05688cUL;
  ctx->state[6] = 0x1f83d9abUL;
  ctx->state[7] = 0x5be0cd19UL;
  ctx->count[0] = ctx->count[1] = 0;
}

/*****************************************************************************/

static void
sha256_update (sha256_ctx *ctx, const u8 *data, size_t len)
{
  size_t idx = (size_t)((ctx->count[0] >> 3) & 63);
  u32 bits = (u32)(len << 3) & 0xFFFFFFFFUL;

  ctx->count[0] = (ctx->count[0] + bits) & 0xFFFFFFFFUL;

  if (ctx->count[0] < bits)
    {
      ctx->count[1] = (ctx->count[1] + 1UL) & 0xFFFFFFFFUL;
    }

  ctx->count[1] = (ctx->count[1] + (u32)(len >> 29)) & 0xFFFFFFFFUL;

  while (len > 0)
    {
      size_t take = 64 - idx;

      if (take > len)
        {
          take = len;
        }

      (void)memcpy (ctx->buf + idx, data, take);
      idx += take;
      data += take;
      len -= take;

      if (idx == 64)
        {
          sha256_transform (ctx->state, ctx->buf);
          idx = 0;
        }
    }
}

/*****************************************************************************/

static void
sha256_final (sha256_ctx *ctx, u8 out[32])
{
  u8 pad = 0x80, zero = 0x00, len_bytes[8];
  int i;

  for (i = 0; i < 4; i++)
    {
      len_bytes[i] = (u8)(ctx->count[1] >> (24 - i * 8));
      len_bytes[4 + i] = (u8)(ctx->count[0] >> (24 - i * 8));
    }

  sha256_update (ctx, &pad, 1);

  while (((ctx->count[0] >> 3) & 63) != 56)
    {
      sha256_update (ctx, &zero, 1);
    }

  sha256_update (ctx, len_bytes, 8);

  for (i = 0; i < 8; i++)
    {
      out[i * 4] = (u8)(ctx->state[i] >> 24);
      out[i * 4 + 1] = (u8)(ctx->state[i] >> 16);
      out[i * 4 + 2] = (u8)(ctx->state[i] >> 8);
      out[i * 4 + 3] = (u8)(ctx->state[i]);
    }
}

/*****************************************************************************/

static void
hmac_sha256 (const u8 *key, size_t klen, const u8 *msg, size_t mlen,
             u8 out[32])
{
  u8 k_pad[64], ipad[64], opad[64], inner[32];
  sha256_ctx ctx;
  int i;

  (void)memset (k_pad, 0, 64);

  if (klen > 64)
    {
      sha256_init (&ctx);
      sha256_update (&ctx, key, klen);
      sha256_final (&ctx, k_pad);
    }
  else
    {
      (void)memcpy (k_pad, key, klen);
    }

  for (i = 0; i < 64; i++)
    {
      ipad[i] = (u8)(k_pad[i] ^ 0x36);
      opad[i] = (u8)(k_pad[i] ^ 0x5c);
    }

  sha256_init (&ctx);
  sha256_update (&ctx, ipad, 64);
  sha256_update (&ctx, msg, mlen);
  sha256_final (&ctx, inner);

  sha256_init (&ctx);
  sha256_update (&ctx, opad, 64);
  sha256_update (&ctx, inner, 32);
  sha256_final (&ctx, out);

  secure_zero (k_pad, sizeof (k_pad));
  secure_zero (ipad, sizeof (ipad));
  secure_zero (opad, sizeof (opad));
  secure_zero (inner, sizeof (inner));
  secure_zero (&ctx, sizeof (ctx));
}

/*****************************************************************************/

static void
pbkdf2_sha256_32 (const char *pass, const u8 salt[16], u32 iterations,
                  u8 dk[32])
{
  u8 salt_block[20], u[32];
  size_t plen = strlen (pass);
  u32 i;
  int j;

  (void)memcpy (salt_block, salt, 16);
  salt_block[16] = 0;
  salt_block[17] = 0;
  salt_block[18] = 0;
  salt_block[19] = 1;

  hmac_sha256 ((const u8 *)pass, plen, salt_block, 20, u);
  (void)memcpy (dk, u, 32);

  for (i = 1; i < iterations; i++)
    {
      hmac_sha256 ((const u8 *)pass, plen, u, 32, u);

      for (j = 0; j < 32; j++)
        {
          dk[j] ^= u[j];
        }
    }

  secure_zero (u, sizeof (u));
  secure_zero (salt_block, sizeof (salt_block));
}

/*****************************************************************************/

#define SALT_LEN 16
#define NONCE_LEN 12
#define TAG_LEN 16
#define OVERHEAD (SALT_LEN + NONCE_LEN + TAG_LEN)
#define KDF_ITERS 200000UL

/*****************************************************************************/

static int
compute_packet_aad_hash (const ocb_ctx *ctx, const u8 salt[SALT_LEN],
                         const u8 nonce[NONCE_LEN], const u8 *aad,
                         size_t aad_len, u8 aad_hash[16])
{
  ocb_aad_ctx aad_ctx;

  ocb_aad_init (&aad_ctx);

  if (ocb_aad_update (ctx, &aad_ctx, salt, SALT_LEN) != 0
      || ocb_aad_update (ctx, &aad_ctx, nonce, NONCE_LEN) != 0
      || ocb_aad_update (ctx, &aad_ctx, aad, aad_len) != 0)
    {
      secure_zero (&aad_ctx, sizeof (aad_ctx));

      return -1;
    }

  ocb_aad_final (ctx, &aad_ctx, aad_hash);
  secure_zero (&aad_ctx, sizeof (aad_ctx));

  return 0;
}

/*****************************************************************************/

static int
encrypt_packet_aad (const char *password, const u8 *aad, size_t aad_len,
                    const u8 *pt, size_t pt_len, u8 *out)
{
  u8 salt[SALT_LEN];
  u8 nonce[NONCE_LEN];
  u8 key[32];
  u8 aad_hash[16];
  ocb_ctx ctx;
  int rc = -1;

  if (password == NULL || out == NULL || (pt_len > 0 && pt == NULL)
      || (aad_len > 0 && aad == NULL))
    {
      return -1;
    }

  if (get_random_bytes (salt, SALT_LEN) != 0
      || get_random_bytes (nonce, NONCE_LEN) != 0)
    {
      goto cleanup;
    }

  pbkdf2_sha256_32 (password, salt, KDF_ITERS, key);
  ocb_init (&ctx, key);

  if (compute_packet_aad_hash (&ctx, salt, nonce, aad, aad_len, aad_hash) != 0)
    {
      goto cleanup;
    }

  (void)memcpy (out, salt, SALT_LEN);
  (void)memcpy (out + SALT_LEN, nonce, NONCE_LEN);
  rc = ocb_encrypt_with_aad_hash (&ctx, nonce, pt, pt_len, aad_hash,
                                  out + SALT_LEN + NONCE_LEN,
                                  out + SALT_LEN + NONCE_LEN + pt_len);

cleanup:
  secure_zero (key, sizeof (key));
  secure_zero (&ctx, sizeof (ctx));
  secure_zero (aad_hash, sizeof (aad_hash));

  return rc;
}

/*****************************************************************************/

static int
decrypt_packet_aad (const char *password, const u8 *aad, size_t aad_len,
                    const u8 *in, size_t in_len, u8 *pt_out)
{
  const u8 *salt;
  const u8 *nonce;
  const u8 *ct;
  const u8 *tag;
  size_t ct_len;
  u8 key[32];
  u8 aad_hash[16];
  ocb_ctx ctx;
  int rc = -1;

  if (password == NULL || in == NULL || in_len < OVERHEAD
      || (aad_len > 0 && aad == NULL))
    {
      return -1;
    }

  ct_len = in_len - OVERHEAD;

  if (ct_len > 0 && pt_out == NULL)
    {
      return -1;
    }

  salt = in;
  nonce = in + SALT_LEN;
  ct = in + SALT_LEN + NONCE_LEN;
  tag = in + SALT_LEN + NONCE_LEN + ct_len;

  pbkdf2_sha256_32 (password, salt, KDF_ITERS, key);
  ocb_init (&ctx, key);

  if (compute_packet_aad_hash (&ctx, salt, nonce, aad, aad_len, aad_hash) != 0)
    {
      goto cleanup;
    }

  rc = ocb_decrypt_with_aad_hash (&ctx, nonce, ct, ct_len, aad_hash, tag,
                                  pt_out);

cleanup:
  secure_zero (key, sizeof (key));
  secure_zero (&ctx, sizeof (ctx));
  secure_zero (aad_hash, sizeof (aad_hash));

  return rc;
}

/*****************************************************************************/

#define FILE_MAGIC "SPK1"
#define FILE_HDR_LEN 56U
#define HDR_FLAG_HAS_AAD_STR 0x00000001UL
#define HDR_FLAG_HAS_AAD_FILE 0x00000002UL
#define HDR_FLAGS_KNOWN (HDR_FLAG_HAS_AAD_STR | HDR_FLAG_HAS_AAD_FILE)
#define MAX_AAD_STR_LEN (16UL * 1024UL * 1024UL)
#define CHUNK_HDR_LEN 5U
#define CHUNK_FLAG_MORE 0x00U
#define CHUNK_FLAG_FINAL 0x01U
#define DEFAULT_CHUNK_SIZE 65536UL
#define MIN_CHUNK_SIZE 16UL
#define MAX_CHUNK_SIZE (16UL * 1024UL * 1024UL)
#define MAX_KDF_ITERS 10000000UL

/*****************************************************************************/

typedef struct
{
  u32 flags;
  u32 kdf_iters;
  u32 chunk_size;
  u8 salt[SALT_LEN];
  u8 base_nonce[NONCE_LEN];
  int has_aad_str;
  int has_aad_file;
  u32 aad_str_len;
  u64_c89 aad_file_len;
} spk1_header;

/*****************************************************************************/

static int
is_directory_path (const char *path)
{
#if defined(_WIN32) || defined(_WIN64)
  DWORD attr = GetFileAttributesA (path);

  if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY))
    {
      return 1;
    }

  return 0;
#else
  struct stat st;

  if (stat (path, &st) == 0 && S_ISDIR (st.st_mode))
    {
      return 1;
    }

  return 0;
#endif /* if defined(_WIN32) || defined(_WIN64) */
}

/*****************************************************************************/

static int
paths_refer_to_same_file (const char *a, const char *b)
{
#if defined(_WIN32) || defined(_WIN64)
  return strcmp (a, b) == 0;
#else
  struct stat sa, sb;

  if (strcmp (a, b) == 0)
    {
      return 1;
    }

  if (stat (a, &sa) == 0 && stat (b, &sb) == 0)
    {
      if (sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino)
        {
          return 1;
        }
    }

  return 0;
#endif /* if defined(_WIN32) || defined(_WIN64) */
}

/*****************************************************************************/

static void
make_chunk_nonce (const u8 base_nonce[NONCE_LEN], u64_c89 chunk_idx,
                  int is_final, u8 out_nonce[NONCE_LEN])
{
  u8 tweak[NONCE_LEN];
  int i;

  (void)memset (tweak, 0, sizeof (tweak));
  tweak[3] = (u8)(is_final ? 1 : 0);
  store_be64 (tweak + 4, chunk_idx);

  for (i = 0; i < NONCE_LEN; i++)
    {
      out_nonce[i] = (u8)(base_nonce[i] ^ tweak[i]);
    }
}

/*****************************************************************************/

static int
is_plaintext_7bit_byte (u8 b)
{
  return (b >= 0x20U && b <= 0x7EU) || b == '\n' || b == '\r' || b == '\t';
}

/*****************************************************************************/

static int
is_plaintext_7bit_buf (const u8 *buf, size_t len)
{
  size_t i;

  for (i = 0; i < len; i++)
    {
      if (!is_plaintext_7bit_byte (buf[i]))
        {
          return 0;
        }
    }

  return 1;
}

/*****************************************************************************/

static void
print_aad_buf (const char *label, const u8 *buf, size_t len,
               int unauthenticated)
{
  const char *note = unauthenticated ? " [unauthenticated]" : "";

  if (is_plaintext_7bit_buf (buf, len))
    {
      (void)printf ("%s (%lu bytes)%s: ",
                    label, (unsigned long)len, note);

      if (len > 0)
        {
          (void)fwrite (buf, 1, len, stdout);
        }

      (void)putchar ('\n');
    }
  else
    {
      size_t i;

      (void)printf ("%s (hex, %lu bytes)%s: ",
                    label, (unsigned long)len, note);

      for (i = 0; i < len; i++)
        {
          (void)printf ("%02x", (unsigned int)buf[i]);
        }

      (void)putchar ('\n');
    }
}

/*****************************************************************************/

static int
parse_spk1_header (const u8 hdr[FILE_HDR_LEN], spk1_header *info)
{
  if (memcmp (hdr, FILE_MAGIC, 4) != 0)
    {
      (void)fprintf (stderr,
                     "Error: invalid file format (expected SPK1 magic).\n");

      return -1;
    }

  info->flags = load_be32 (hdr + 4);
  info->kdf_iters = load_be32 (hdr + 8);
  info->chunk_size = load_be32 (hdr + 12);
  (void)memcpy (info->salt, hdr + 16, SALT_LEN);
  (void)memcpy (info->base_nonce, hdr + 32, NONCE_LEN);
  info->aad_str_len = load_be32 (hdr + 44);
  info->aad_file_len = load_be64 (hdr + 48);

  if ((info->flags & ~HDR_FLAGS_KNOWN) != 0)
    {
      (void)fprintf (stderr, "Error: unsupported SPK1 header flags.\n");

      return -1;
    }

  if (info->kdf_iters == 0 || info->kdf_iters > MAX_KDF_ITERS
      || info->chunk_size < MIN_CHUNK_SIZE
      || info->chunk_size > MAX_CHUNK_SIZE)
    {
      (void)fprintf (stderr, "Error: invalid header parameters.\n");

      return -1;
    }

  info->has_aad_str = ((info->flags & HDR_FLAG_HAS_AAD_STR) != 0) ? 1 : 0;
  info->has_aad_file = ((info->flags & HDR_FLAG_HAS_AAD_FILE) != 0) ? 1 : 0;

  if ((!info->has_aad_str && info->aad_str_len != 0)
      || info->aad_str_len > MAX_AAD_STR_LEN)
    {
      (void)fprintf (stderr, "Error: invalid embedded AAD string length.\n");

      return -1;
    }

  if (!info->has_aad_file && !u64_is_zero (info->aad_file_len))
    {
      (void)fprintf (stderr, "Error: invalid embedded AAD file length.\n");

      return -1;
    }

  return 0;
}

/*****************************************************************************/

static int
measure_seekable_file_len (FILE *fp, u64_c89 *out_len)
{
  fpos_t start_pos;
  u8 buf[4096];
  u64_c89 total = u64_make (0, 0);

  if (fgetpos (fp, &start_pos) != 0)
    {
      (void)fprintf (stderr, "Error: AAD input file must be seekable.\n");

      return -1;
    }

  for (;;)
    {
      size_t got = fread (buf, 1, sizeof (buf), fp);

      if (got > 0)
        {
          total = u64_add (total, u64_make (0, (u32)got));
        }

      if (got < sizeof (buf))
        {
          if (ferror (fp))
            {
              secure_zero (buf, sizeof (buf));

              return -1;
            }

          break;
        }
    }

  secure_zero (buf, sizeof (buf));

  if (fsetpos (fp, &start_pos) != 0)
    {
      return -1;
    }

  *out_len = total;

  return 0;
}

/*****************************************************************************/

/*
 * Reads exactly `expected_len` bytes from `src`, optionally writing them to
 * `dst` and/or hashing them into `aad_ctx`.
 */
static int
stream_copy_bytes (FILE *src, FILE *dst, const ocb_ctx *ctx,
                   ocb_aad_ctx *aad_ctx, u64_c89 expected_len)
{
  u8 buf[4096];
  u64_c89 rem = expected_len;

  while (!u64_is_zero (rem))
    {
      size_t want = u64_min_size (rem, sizeof (buf));
      size_t got = fread (buf, 1, want, src);

      if (got != want || ferror (src))
        {
          secure_zero (buf, sizeof (buf));

          return -1;
        }

      if (ctx != NULL && aad_ctx != NULL)
        {
          if (ocb_aad_update (ctx, aad_ctx, buf, got) != 0)
            {
              secure_zero (buf, sizeof (buf));

              return -1;
            }
        }

      if (dst != NULL && fwrite (buf, 1, got, dst) != got)
        {
          secure_zero (buf, sizeof (buf));

          return -1;
        }

      rem = u64_sub (rem, u64_make (0, (u32)got));
    }

  secure_zero (buf, sizeof (buf));

  return 0;
}

/*****************************************************************************/

static int
print_stream_aad_file (FILE *fin, u64_c89 aad_file_len)
{
  char len_str[24];
  fpos_t start_pos;
  u8 buf[4096];
  u64_c89 rem;
  int all_7bit = 1;
  int seekable = (fgetpos (fin, &start_pos) == 0);

  format_u64 (aad_file_len, len_str);

  if (!seekable)
    {
      if (aad_file_len.hi != 0 || aad_file_len.lo > 65536UL)
        {
          (void)fprintf (stderr,
                   "Error: non-seekable input with large AAD file; pass -A "
                   "<output_aad_file>.\n");

          return -1;
        }

      {
        size_t sz = (size_t)aad_file_len.lo;
        u8 *mem = (sz > 0) ? (u8 *)malloc (sz) : NULL;

        if (sz > 0 && mem == NULL)
          {
            return -1;
          }

        if (sz > 0 && (fread (mem, 1, sz, fin) != sz || ferror (fin)))
          {
            free (mem);

            return -1;
          }

        print_aad_buf ("AAD file", mem, sz, 0);

        if (mem != NULL)
          {
            free (mem);
          }

        return 0;
      }
    }

  rem = aad_file_len;

  while (!u64_is_zero (rem))
    {
      size_t want = u64_min_size (rem, sizeof (buf));
      size_t got = fread (buf, 1, want, fin);

      if (got != want || ferror (fin))
        {
          return -1;
        }

      if (!is_plaintext_7bit_buf (buf, got))
        {
          all_7bit = 0;
        }

      rem = u64_sub (rem, u64_make (0, (u32)got));
    }

  if (fsetpos (fin, &start_pos) != 0)
    {
      return -1;
    }

  if (all_7bit)
    {
      (void)printf ("AAD file (%s bytes): ", len_str);
    }
  else
    {
      (void)printf ("AAD file (hex, %s bytes): ", len_str);
    }

  rem = aad_file_len;

  while (!u64_is_zero (rem))
    {
      size_t want = u64_min_size (rem, sizeof (buf));
      size_t got = fread (buf, 1, want, fin);

      if (got != want || ferror (fin))
        {
          return -1;
        }

      if (all_7bit)
        {
          (void)fwrite (buf, 1, got, stdout);
        }
      else
        {
          size_t i;

          for (i = 0; i < got; i++)
            {
              (void)printf ("%02x", (unsigned int)buf[i]);
            }
        }

      rem = u64_sub (rem, u64_make (0, (u32)got));
    }

  (void)putchar ('\n');

  return 0;
}

/*****************************************************************************/

static int
compute_chunk_aad_hash (const ocb_ctx *ctx, const ocb_aad_ctx *aad_base,
                        u64_c89 chunk_idx, int is_final, u32 chunk_pt_len,
                        u8 out_hash[16])
{
  ocb_aad_ctx chunk_aad;
  u8 meta[13];

  chunk_aad = *aad_base;
  store_be64 (meta, chunk_idx);
  meta[8] = (u8)(is_final ? CHUNK_FLAG_FINAL : CHUNK_FLAG_MORE);
  store_be32 (meta + 9, chunk_pt_len);

  if (ocb_aad_update (ctx, &chunk_aad, meta, sizeof (meta)) != 0)
    {
      secure_zero (&chunk_aad, sizeof (chunk_aad));

      return -1;
    }

  ocb_aad_final (ctx, &chunk_aad, out_hash);
  secure_zero (&chunk_aad, sizeof (chunk_aad));

  return 0;
}

/*****************************************************************************/

/*
 * Encrypts an arbitrarily large file in constant O(chunk_size) RAM.
 * If `aad != NULL`, embeds `aad` (length `aad_len`) unencrypted in the SPK1
 * header and authenticates it. If `aad_path != NULL`, embeds the contents of
 * `aad_path` unencrypted in the SPK1 header and authenticates it.
 * Set kdf_iters = 0 for default (200,000), chunk_size = 0 for default (64
 * KiB).
 */

static int
encrypt_file (const char *password, const u8 *aad, size_t aad_len,
              const char *aad_path, u32 kdf_iters, u32 chunk_size,
              const char *in_path, const char *out_path)
{
  FILE *fin = NULL;
  FILE *faad = NULL;
  FILE *fout = NULL;
  int created_output = 0;
  u8 *pt_buf = NULL;
  u8 *ct_buf = NULL;
  u8 hdr[FILE_HDR_LEN];
  u8 salt[SALT_LEN];
  u8 base_nonce[NONCE_LEN];
  u8 key[32];
  u32 hdr_flags = 0;
  u32 aad_str_len = 0;
  u64_c89 aad_file_len = u64_make (0, 0);
  ocb_ctx ctx;
  ocb_aad_ctx aad_base;
  u64_c89 chunk_idx;
  int next_ch;
  int rc = -1;

  if (kdf_iters == 0)
    {
      kdf_iters = KDF_ITERS;
    }

  if (chunk_size == 0)
    {
      chunk_size = DEFAULT_CHUNK_SIZE;
    }

  if (password == NULL || in_path == NULL || out_path == NULL
      || (aad == NULL && aad_len > 0) || aad_len > MAX_AAD_STR_LEN
      || kdf_iters > MAX_KDF_ITERS || chunk_size < MIN_CHUNK_SIZE
      || chunk_size > MAX_CHUNK_SIZE)
    {
      return -1;
    }

  if (paths_refer_to_same_file (in_path, out_path)
      || (aad_path != NULL && paths_refer_to_same_file (aad_path, out_path)))
    {
      (void)fprintf (stderr,
               "Error: output path refers to the same file as an input.\n");

      return -1;
    }

  if (is_directory_path (in_path) || is_directory_path (out_path)
      || (aad_path != NULL && is_directory_path (aad_path)))
    {
      (void)fprintf (stderr,
               "Error: input, output, or AAD path is a directory.\n");

      return -1;
    }

  fin = fopen (in_path, "rb");

  if (fin == NULL)
    {
      (void)fprintf (stderr, "Error: cannot open input file '%s'.\n", in_path);

      return -1;
    }

  if (aad != NULL)
    {
      hdr_flags |= HDR_FLAG_HAS_AAD_STR;
      aad_str_len = (u32)aad_len;
    }

  if (aad_path != NULL)
    {
      hdr_flags |= HDR_FLAG_HAS_AAD_FILE;
      faad = fopen (aad_path, "rb");

      if (faad == NULL)
        {
          (void)fprintf (stderr, "Error: cannot open AAD file '%s'.\n",
                         aad_path);

          goto cleanup;
        }

      if (measure_seekable_file_len (faad, &aad_file_len) != 0)
        {
          (void)fprintf (stderr, "Error: failed reading AAD file '%s'.\n",
                         aad_path);

          goto cleanup;
        }
    }

  pt_buf = (u8 *)malloc ((size_t)chunk_size);
  ct_buf = (u8 *)malloc ((size_t)chunk_size);

  if (pt_buf == NULL || ct_buf == NULL)
    {
      (void)fprintf (stderr,
                     "Error: out of memory allocating chunk buffers.\n");

      goto cleanup;
    }

  if (get_random_bytes (salt, SALT_LEN) != 0
      || get_random_bytes (base_nonce, NONCE_LEN) != 0)
    {
      (void)fprintf (stderr, "Error: CSPRNG failure.\n");

      goto cleanup;
    }

  pbkdf2_sha256_32 (password, salt, kdf_iters, key);
  ocb_init (&ctx, key);

  (void)memcpy (hdr, FILE_MAGIC, 4);
  store_be32 (hdr + 4, hdr_flags);
  store_be32 (hdr + 8, kdf_iters);
  store_be32 (hdr + 12, chunk_size);
  (void)memcpy (hdr + 16, salt, SALT_LEN);
  (void)memcpy (hdr + 32, base_nonce, NONCE_LEN);
  store_be32 (hdr + 44, aad_str_len);
  store_be64 (hdr + 48, aad_file_len);

  ocb_aad_init (&aad_base);

  if (ocb_aad_update (&ctx, &aad_base, hdr, FILE_HDR_LEN) != 0
      || (aad_str_len > 0
          && ocb_aad_update (&ctx, &aad_base, aad, (size_t)aad_str_len) != 0))
    {
      goto cleanup;
    }

  fout = fopen (out_path, "wb");

  if (fout == NULL)
    {
      (void)fprintf (stderr,
                     "Error: cannot open output file '%s' for writing.\n",
                     out_path);

      goto cleanup;
    }

  created_output = 1;

  if (fwrite (hdr, 1, FILE_HDR_LEN, fout) != FILE_HDR_LEN
      || (aad_str_len > 0
          && fwrite (aad, 1, (size_t)aad_str_len, fout) != aad_str_len))
    {
      (void)fprintf (stderr, "Error: failed writing file header.\n");

      goto cleanup;
    }

  if (faad != NULL)
    {
      if (stream_copy_bytes (faad, fout, &ctx, &aad_base, aad_file_len) != 0)
        {
          (void)fprintf (stderr, "Error: failed embedding AAD file '%s'.\n",
                         aad_path);

          goto cleanup;
        }

      (void)fclose (faad);
      faad = NULL;
    }

  next_ch = fgetc (fin);

  if (next_ch == EOF && ferror (fin))
    {
      (void)fprintf (stderr, "Error: failed reading input file.\n");

      goto cleanup;
    }

  chunk_idx = u64_make (0, 0);

  for (;;)
    {
      u32 pt_len = 0;
      int is_final = 0;
      u8 chunk_nonce[NONCE_LEN];
      u8 chunk_aad_hash[16];
      u8 chunk_hdr[CHUNK_HDR_LEN];
      u8 tag[TAG_LEN];

      if (next_ch != EOF)
        {
          size_t got = 0;
          pt_buf[0] = (u8)next_ch;

          if (chunk_size > 1UL)
            {
              got = fread (pt_buf + 1, 1, (size_t)(chunk_size - 1UL), fin);

              if (ferror (fin))
                {
                  (void)fprintf (stderr,
                                 "Error: failed reading input file.\n");

                  goto cleanup;
                }
            }

          pt_len = (u32)(1UL + got);

          if (pt_len == chunk_size)
            {
              next_ch = fgetc (fin);

              if (next_ch == EOF && ferror (fin))
                {
                  (void)fprintf (stderr,
                                 "Error: failed reading input file.\n");

                  goto cleanup;
                }

              is_final = (next_ch == EOF) ? 1 : 0;
            }
          else
            {
              is_final = 1;
            }
        }
      else
        {
          pt_len = 0;
          is_final = 1;
        }

      make_chunk_nonce (base_nonce, chunk_idx, is_final, chunk_nonce);

      if (compute_chunk_aad_hash (&ctx, &aad_base, chunk_idx, is_final, pt_len,
                                  chunk_aad_hash) != 0)
        {
          goto cleanup;
        }

      if (ocb_encrypt_with_aad_hash (&ctx, chunk_nonce, pt_buf, (size_t)pt_len,
                                     chunk_aad_hash, ct_buf, tag) != 0)
        {
          goto cleanup;
        }

      store_be32 (chunk_hdr, pt_len);
      chunk_hdr[4] = (u8)(is_final ? CHUNK_FLAG_FINAL : CHUNK_FLAG_MORE);

      if (fwrite (chunk_hdr, 1, CHUNK_HDR_LEN, fout) != CHUNK_HDR_LEN
          || (pt_len > 0 && fwrite (ct_buf, 1, (size_t)pt_len, fout) != pt_len)
          || fwrite (tag, 1, TAG_LEN, fout) != TAG_LEN)
        {
          (void)fprintf (stderr, "Error: failed writing encrypted chunk.\n");

          goto cleanup;
        }

      secure_zero (chunk_nonce, sizeof (chunk_nonce));
      secure_zero (chunk_aad_hash, sizeof (chunk_aad_hash));

      if (is_final)
        {
          break;
        }

      if (chunk_idx.lo == 0xFFFFFFFFUL && chunk_idx.hi == 0xFFFFFFFFUL)
        {
          (void)fprintf (stderr, "Error: maximum chunk count exceeded.\n");

          goto cleanup;
        }

      chunk_idx = u64_add (chunk_idx, u64_make (0, 1));
    }

  if (fflush (fout) != 0 || ferror (fout))
    {
      (void)fprintf (stderr, "Error: failed flushing output file.\n");

      goto cleanup;
    }

  if (fclose (fout) != 0)
    {
      fout = NULL;
      (void)fprintf (stderr, "Error: failed closing output file.\n");

      goto cleanup;
    }

  fout = NULL;
  rc = 0;

cleanup:
  if (fout != NULL)
    {
      (void)fclose (fout);
      fout = NULL;
    }

  if (rc != 0 && created_output)
    {
      (void)remove (out_path);
    }

  if (faad != NULL)
    {
      (void)fclose (faad);
    }

  if (fin != NULL)
    {
      (void)fclose (fin);
    }

  if (pt_buf != NULL)
    {
      secure_zero (pt_buf, (size_t)chunk_size);
      free (pt_buf);
    }

  if (ct_buf != NULL)
    {
      free (ct_buf);
    }

  secure_zero (key, sizeof (key));
  secure_zero (&ctx, sizeof (ctx));
  secure_zero (&aad_base, sizeof (aad_base));

  return rc;
}

/*****************************************************************************/

static int
open_and_read_spk1_header_and_aad (const char *in_path, int require_aad_file,
                                   int has_aad_out_arg, FILE **out_fp,
                                   u8 out_hdr[FILE_HDR_LEN], spk1_header *info,
                                   u8 **out_aad_str)
{
  FILE *fin;
  u8 hdr_local[FILE_HDR_LEN];
  u8 *aad_str_buf = NULL;

  *out_fp = NULL;
  *out_aad_str = NULL;

  if (is_directory_path (in_path))
    {
      (void)fprintf (stderr, "Error: input path '%s' is a directory.\n",
                     in_path);

      return -1;
    }

  fin = fopen (in_path, "rb");

  if (fin == NULL)
    {
      (void)fprintf (stderr, "Error: cannot open input file '%s'.\n", in_path);

      return -1;
    }

  if (fread (hdr_local, 1, FILE_HDR_LEN, fin) != FILE_HDR_LEN)
    {
      (void)fprintf (stderr,
                     "Error: input file is too short to contain header.\n");
      (void)fclose (fin);

      return -1;
    }

  if (parse_spk1_header (hdr_local, info) != 0)
    {
      (void)fclose (fin);

      return -1;
    }

  if (require_aad_file && info->has_aad_file && !has_aad_out_arg)
    {
      (void)fprintf (stderr, "Error: encrypted file includes an AAD file (-A);"
                             " specify -A <output_aad_file> when decoding.\n");
      (void)fclose (fin);

      return -1;
    }

  if (!info->has_aad_file && has_aad_out_arg)
    {
      (void)fprintf (stderr,
                     "Error: input file does not contain an embedded AAD file "
                     "(-A).\n");
      (void)fclose (fin);

      return -1;
    }

  if (info->aad_str_len > 0)
    {
      aad_str_buf = (u8 *)malloc ((size_t)info->aad_str_len);

      if (aad_str_buf == NULL)
        {
          (void)fprintf (stderr,
                         "Error: out of memory allocating AAD buffer.\n");
          (void)fclose (fin);

          return -1;
        }

      if (fread (aad_str_buf, 1, (size_t)info->aad_str_len, fin)
              != info->aad_str_len || ferror (fin))
        {
          (void)fprintf (stderr, "Error: truncated embedded AAD string.\n");
          free (aad_str_buf);
          (void)fclose (fin);

          return -1;
        }
    }

  if (out_hdr != NULL)
    {
      (void)memcpy (out_hdr, hdr_local, FILE_HDR_LEN);
    }

  *out_fp = fin;
  *out_aad_str = aad_str_buf;

  return 0;
}

/*****************************************************************************/

static int
validate_dec_paths (const char *in_path, const char *out_path,
                    const char *aad_out_path)
{
  if (paths_refer_to_same_file (in_path, out_path)
      || (aad_out_path != NULL
          && (paths_refer_to_same_file (in_path, aad_out_path)
              || paths_refer_to_same_file (out_path, aad_out_path))))
    {
      (void)fprintf (stderr,
               "Error: input, output, and AAD paths must be distinct.\n");

      return -1;
    }

  if (is_directory_path (in_path) || is_directory_path (out_path)
      || (aad_out_path != NULL && is_directory_path (aad_out_path)))
    {
      (void)fprintf (stderr,
                "Error: input, output, or AAD path is a directory.\n");

      return -1;
    }

  return 0;
}

/*****************************************************************************/

static int
preview_dec_aad_before_password (const char *in_path, const char *out_path,
                                 const char *aad_out_path)
{
  FILE *fin = NULL;
  spk1_header info;
  u8 *aad_str_buf = NULL;

  if (validate_dec_paths (in_path, out_path, aad_out_path) != 0)
    {
      return -1;
    }

  if (open_and_read_spk1_header_and_aad (in_path, 1, aad_out_path != NULL,
                                         &fin, NULL, &info, &aad_str_buf) != 0)
    {
      return -1;
    }

  if (info.has_aad_str)
    {
      print_aad_buf ("AAD string", aad_str_buf, (size_t)info.aad_str_len, 1);
      (void)fflush (stdout);
    }

  if (aad_str_buf != NULL)
    {
      free (aad_str_buf);
    }

  (void)fclose (fin);

  return 0;
}

/*****************************************************************************/

/*
 * Decrypts and authenticates an SPK1 file in constant O(chunk_size) RAM.
 * If the file contains an embedded AAD file (-A), `aad_out_path` is required
 * and receives the extracted unencrypted AAD file once authentication passes.
 * Embedded AAD string (-a) is printed on stdout when `show_aad != 0`.
 */

static int
decrypt_file_ex (const char *password, const char *aad_out_path,
                 const char *in_path, const char *out_path, int show_aad)
{
  FILE *fin = NULL;
  FILE *fout = NULL;
  FILE *faad_out = NULL;
  int created_output = 0;
  int created_aad_out = 0;
  u8 *ct_buf = NULL;
  u8 *pt_buf = NULL;
  u8 *aad_str_buf = NULL;
  u8 hdr[FILE_HDR_LEN];
  spk1_header info;
  u8 key[32];
  ocb_ctx ctx;
  ocb_aad_ctx aad_base;
  u64_c89 chunk_idx;
  fpos_t aad_file_pos;
  int aad_file_seekable = 0;
  int aad_file_written = 0;
  int saw_final = 0;
  int rc = -1;

  if (password == NULL || in_path == NULL || out_path == NULL)
    {
      return -1;
    }

  if (validate_dec_paths (in_path, out_path, aad_out_path) != 0)
    {
      return -1;
    }

  if (open_and_read_spk1_header_and_aad (in_path, 1, aad_out_path != NULL,
                                         &fin, hdr, &info, &aad_str_buf) != 0)
    {
      return -1;
    }

  pbkdf2_sha256_32 (password, info.salt, info.kdf_iters, key);
  ocb_init (&ctx, key);

  ocb_aad_init (&aad_base);

  if (ocb_aad_update (&ctx, &aad_base, hdr, FILE_HDR_LEN) != 0
      || (info.aad_str_len > 0
          && ocb_aad_update (&ctx, &aad_base, aad_str_buf,
                             (size_t)info.aad_str_len) != 0))
    {
      goto cleanup;
    }

  if (info.has_aad_file)
    {
      aad_file_seekable = (fgetpos (fin, &aad_file_pos) == 0);

      if (aad_file_seekable)
        {
          if (stream_copy_bytes (fin, NULL, &ctx, &aad_base, info.aad_file_len)
              != 0)
            {
              (void)fprintf (stderr, "Error: truncated embedded AAD file.\n");

              goto cleanup;
            }
        }
      else
        {
          faad_out = fopen (aad_out_path, "wb");

          if (faad_out == NULL)
            {
              (void)fprintf (stderr,
                      "Error: cannot open AAD output file '%s' for writing.\n",
                      aad_out_path);

              goto cleanup;
            }

          created_aad_out = 1;

          if (stream_copy_bytes (fin, faad_out, &ctx, &aad_base,
                                 info.aad_file_len) != 0
              || fflush (faad_out) != 0 || fclose (faad_out) != 0)
            {
              faad_out = NULL;
              (void)fprintf (stderr,
                      "Error: failed reading or writing embedded AAD file.\n");

              goto cleanup;
            }

          faad_out = NULL;
          aad_file_written = 1;
        }
    }

  ct_buf = (u8 *)malloc ((size_t)info.chunk_size);
  pt_buf = (u8 *)malloc ((size_t)info.chunk_size);

  if (ct_buf == NULL || pt_buf == NULL)
    {
      (void)fprintf (stderr,
                     "Error: out of memory allocating chunk buffers.\n");

      goto cleanup;
    }

  chunk_idx = u64_make (0, 0);

  for (;;)
    {
      u8 chunk_hdr[CHUNK_HDR_LEN];
      u32 pt_len;
      u8 flags;
      int is_final;
      u8 tag[TAG_LEN];
      u8 chunk_nonce[NONCE_LEN];
      u8 chunk_aad_hash[16];
      size_t got;

      got = fread (chunk_hdr, 1, CHUNK_HDR_LEN, fin);

      if (got != CHUNK_HDR_LEN)
        {
          (void)fprintf (stderr,
                         "Error: truncated stream or missing final chunk.\n");

          goto cleanup;
        }

      pt_len = load_be32 (chunk_hdr);
      flags = chunk_hdr[4];

      if (flags != CHUNK_FLAG_MORE && flags != CHUNK_FLAG_FINAL)
        {
          (void)fprintf (stderr, "Error: invalid chunk flags.\n");

          goto cleanup;
        }

      is_final = (flags == CHUNK_FLAG_FINAL) ? 1 : 0;

      if ((!is_final && pt_len != info.chunk_size)
          || (is_final && pt_len > info.chunk_size))
        {
          (void)fprintf (stderr, "Error: invalid chunk length.\n");

          goto cleanup;
        }

      if (pt_len > 0 && fread (ct_buf, 1, (size_t)pt_len, fin) != pt_len)
        {
          (void)fprintf (stderr, "Error: truncated chunk ciphertext.\n");

          goto cleanup;
        }

      if (fread (tag, 1, TAG_LEN, fin) != TAG_LEN)
        {
          (void)fprintf (stderr,
                         "Error: truncated chunk authentication tag.\n");

          goto cleanup;
        }

      make_chunk_nonce (info.base_nonce, chunk_idx, is_final, chunk_nonce);

      if (compute_chunk_aad_hash (&ctx, &aad_base, chunk_idx, is_final, pt_len,
                                  chunk_aad_hash) != 0)
        {
          goto cleanup;
        }

      if (ocb_decrypt_with_aad_hash (&ctx, chunk_nonce, ct_buf, (size_t)pt_len,
                                     chunk_aad_hash, tag, pt_buf) != 0)
        {
          secure_zero (chunk_nonce, sizeof (chunk_nonce));
          secure_zero (chunk_aad_hash, sizeof (chunk_aad_hash));
          (void)fprintf (stderr,
                   "Error: authentication failed (wrong password or corrupted "
                   "data).\n");

          goto cleanup;
        }

      secure_zero (chunk_nonce, sizeof (chunk_nonce));
      secure_zero (chunk_aad_hash, sizeof (chunk_aad_hash));

      if (is_final)
        {
          int extra = fgetc (fin);

          if (extra != EOF || ferror (fin))
            {
              (void)fprintf (stderr,
                       "Error: unexpected trailing data after final chunk.\n");

              goto cleanup;
            }

          saw_final = 1;
        }

      if (info.has_aad_file && !aad_file_written)
        {
          fpos_t resume_pos;

          if (!saw_final && fgetpos (fin, &resume_pos) != 0)
            {
              (void)fprintf (stderr,
                             "Error: failed saving stream position.\n");

              goto cleanup;
            }

          if (fsetpos (fin, &aad_file_pos) != 0)
            {
              (void)fprintf (stderr,
                             "Error: failed seeking to AAD file payload.\n");

              goto cleanup;
            }

          faad_out = fopen (aad_out_path, "wb");

          if (faad_out == NULL)
            {
              (void)fprintf (stderr,
                      "Error: cannot open AAD output file '%s' for writing.\n",
                      aad_out_path);

              goto cleanup;
            }

          created_aad_out = 1;

          if (stream_copy_bytes (fin, faad_out, NULL, NULL, info.aad_file_len)
                  != 0
              || fflush (faad_out) != 0 || fclose (faad_out) != 0)
            {
              faad_out = NULL;
              (void)fprintf (stderr,
                             "Error: failed writing AAD output file.\n");

              goto cleanup;
            }

          faad_out = NULL;
          aad_file_written = 1;

          if (!saw_final && fsetpos (fin, &resume_pos) != 0)
            {
              (void)fprintf (stderr,
                             "Error: failed restoring stream position.\n");

              goto cleanup;
            }
        }

      if (fout == NULL)
        {
          fout = fopen (out_path, "wb");

          if (fout == NULL)
            {
              (void)fprintf (stderr,
                        "Error: cannot open output file '%s' for writing.\n",
                        out_path);

              goto cleanup;
            }

          created_output = 1;
        }

      if (pt_len > 0 && fwrite (pt_buf, 1, (size_t)pt_len, fout) != pt_len)
        {
          (void)fprintf (stderr,
                    "Error: failed writing decrypted plaintext.\n");

          goto cleanup;
        }

      if (saw_final)
        {
          break;
        }

      if (chunk_idx.lo == 0xFFFFFFFFUL && chunk_idx.hi == 0xFFFFFFFFUL)
        {
          (void)fprintf (stderr, "Error: maximum chunk count exceeded.\n");

          goto cleanup;
        }

      chunk_idx = u64_add (chunk_idx, u64_make (0, 1));
    }

  if (!saw_final || fout == NULL || fflush (fout) != 0 || ferror (fout))
    {
      (void)fprintf (stderr, "Error: failed finalizing decrypted output.\n");

      goto cleanup;
    }

  if (fclose (fout) != 0)
    {
      fout = NULL;
      (void)fprintf (stderr, "Error: failed closing decrypted output.\n");

      goto cleanup;
    }

  fout = NULL;

  if (show_aad && info.has_aad_str)
    {
      print_aad_buf ("AAD string", aad_str_buf, (size_t)info.aad_str_len, 0);
    }

  rc = 0;

cleanup:
  if (fout != NULL)
    {
      (void)fclose (fout);
      fout = NULL;
    }

  if (faad_out != NULL)
    {
      (void)fclose (faad_out);
      faad_out = NULL;
    }

  if (rc != 0)
    {
      if (created_output)
        {
          (void)remove (out_path);
        }

      if (created_aad_out)
        {
          (void)remove (aad_out_path);
        }
    }

  if (fin != NULL)
    {
      (void)fclose (fin);
    }

  if (aad_str_buf != NULL)
    {
      free (aad_str_buf);
    }

  if (pt_buf != NULL)
    {
      secure_zero (pt_buf, (size_t)info.chunk_size);
      free (pt_buf);
    }

  if (ct_buf != NULL)
    {
      free (ct_buf);
    }

  secure_zero (key, sizeof (key));
  secure_zero (&ctx, sizeof (ctx));
  secure_zero (&aad_base, sizeof (aad_base));

  return rc;
}

/*****************************************************************************/

static int
decrypt_file (const char *password, const char *aad_out_path,
              const char *in_path, const char *out_path)
{
  return decrypt_file_ex (password, aad_out_path, in_path, out_path, 1);
}

/*****************************************************************************/

/*
 * Lists header metadata and outputs unencrypted AAD (-a / -A) without
 * requiring a password or decrypting/outputting the encrypted payload.
 */

static int
list_file (const char *in_path, const char *aad_out_path)
{
  FILE *fin = NULL;
  FILE *faad_out = NULL;
  int created_aad_out = 0;
  u8 *aad_str_buf = NULL;
  spk1_header info;
  char len_str[24];
  int rc = -1;

  if (in_path == NULL)
    {
      return -1;
    }

  if (aad_out_path != NULL && paths_refer_to_same_file (in_path, aad_out_path))
    {
      (void)fprintf (stderr,
                     "Error: input and AAD output paths must be distinct.\n");
      return -1;
    }

  if (aad_out_path != NULL && is_directory_path (aad_out_path))
    {
      (void)fprintf (stderr, "Error: AAD path '%s' is a directory.\n",
                     aad_out_path);

      return -1;
    }

  if (open_and_read_spk1_header_and_aad (in_path, 0, aad_out_path != NULL,
                                         &fin, NULL, &info, &aad_str_buf) != 0)
    {
      return -1;
    }

  (void)printf ("Format: SPK1 (unauthenticated listing)\n");
  (void)printf ("KDF iterations: %lu\n", (unsigned long)info.kdf_iters);
  (void)printf ("Chunk size: %lu\n", (unsigned long)info.chunk_size);

  if (info.has_aad_str)
    {
      print_aad_buf ("AAD string", aad_str_buf, (size_t)info.aad_str_len, 0);
    }
  else
    {
      (void)printf ("AAD string: (none)\n");
    }

  if (info.has_aad_file)
    {
      format_u64 (info.aad_file_len, len_str);

      if (aad_out_path != NULL)
        {
          faad_out = fopen (aad_out_path, "wb");

          if (faad_out == NULL)
            {
              (void)fprintf (stderr,
                      "Error: cannot open AAD output file '%s' for writing.\n",
                      aad_out_path);

              goto cleanup;
            }

          created_aad_out = 1;

          if (stream_copy_bytes (fin, faad_out, NULL, NULL, info.aad_file_len)
                  != 0
              || fflush (faad_out) != 0 || fclose (faad_out) != 0)
            {
              faad_out = NULL;
              (void)fprintf (stderr,
                      "Error: failed reading or writing embedded AAD file.\n");

              goto cleanup;
            }

          faad_out = NULL;
          (void)printf ("AAD file (%s bytes): written to '%s'\n", len_str,
                        aad_out_path);
        }
      else
        {
          if (print_stream_aad_file (fin, info.aad_file_len) != 0)
            {
              (void)fprintf (stderr, "Error: truncated embedded AAD file.\n");

              goto cleanup;
            }
        }
    }
  else
    {
      (void)printf ("AAD file: (none)\n");
    }

  rc = 0;

cleanup:
  if (faad_out != NULL)
    {
      (void)fclose (faad_out);
      faad_out = NULL;
    }

  if (rc != 0 && created_aad_out)
    {
      (void)remove (aad_out_path);
    }

  if (fin != NULL)
    {
      (void)fclose (fin);
    }

  if (aad_str_buf != NULL)
    {
      free (aad_str_buf);
    }

  return rc;
}

/*****************************************************************************/

static int
make_test_path (char *out, size_t out_cap, const char *tag)
{
  int written;

  if (out == NULL || out_cap == 0)
    {
      return -1;
    }

  if (tag == NULL || tag[0] == '\0')
    {
      tag = "default";
    }

#if defined(_WIN32) || defined(_WIN64)
  written = snprintf (out, out_cap, "speck_test_%lu_%s.tmp",
      (unsigned long)GetCurrentProcessId (), tag);
#else
  written = snprintf (out, out_cap, "/tmp/speck_test_%lu_%s.tmp",
      (unsigned long)getpid (), tag);
#endif /* if defined(_WIN32) || defined(_WIN64) */

  if (written < 0 || (size_t)written >= out_cap)
    {
      out[out_cap - 1] = '\0';

      return -1;
    }

  return 0;
}

/*****************************************************************************/

static int
write_pattern_file (const char *path, size_t len)
{
  FILE *fp = fopen (path, "wb");
  u8 buf[1024];
  size_t off = 0;

  if (fp == NULL)
    {
      return -1;
    }

  while (off < len)
    {
      size_t n = len - off;
      size_t i;

      if (n > sizeof (buf))
        {
          n = sizeof (buf);
        }

      for (i = 0; i < n; i++)
        {
          buf[i] = (u8)(((off + i) * 131UL + 17UL) & 0xFFU);
        }

      if (fwrite (buf, 1, n, fp) != n)
        {
          (void)fclose (fp);

          return -1;
        }

      off += n;
    }

  if (fclose (fp) != 0)
    {
      return -1;
    }

  return 0;
}

/*****************************************************************************/

static int
files_equal (const char *a, const char *b)
{
  FILE *fa = fopen (a, "rb");
  FILE *fb = fopen (b, "rb");
  u8 ba[1024], bb[1024];
  int equal = 0;

  if (fa == NULL || fb == NULL)
    {
      goto done;
    }

  for (;;)
    {
      size_t ga = fread (ba, 1, sizeof (ba), fa);
      size_t gb = fread (bb, 1, sizeof (bb), fb);

      if (ga != gb || ferror (fa) || ferror (fb))
        {
          goto done;
        }

      if (ga > 0 && memcmp (ba, bb, ga) != 0)
        {
          goto done;
        }

      if (ga < sizeof (ba))
        {
          equal = 1;

          break;
        }
    }

done:
  if (fa != NULL)
    {
      (void)fclose (fa);
    }

  if (fb != NULL)
    {
      (void)fclose (fb);
    }

  return equal;
}

/*****************************************************************************/

static int
file_exists (const char *path)
{
  FILE *fp = fopen (path, "rb");

  if (fp != NULL)
    {
      (void)fclose (fp);

      return 1;
    }

  return 0;
}

/*****************************************************************************/

static int
flip_byte_in_file (const char *src, const char *dst, size_t offset, u8 mask)
{
  FILE *fi = fopen (src, "rb");
  FILE *fo = fopen (dst, "wb");
  int ch;
  size_t pos = 0;

  if (fi == NULL || fo == NULL)
    {
      if (fi != NULL)
        {
          (void)fclose (fi);
        }

      if (fo != NULL)
        {
          (void)fclose (fo);
        }

      return -1;
    }

  while ((ch = fgetc (fi)) != EOF)
    {
      u8 b = (u8)ch;

      if (pos == offset)
        {
          b ^= mask;
        }

      if (fputc (b, fo) == EOF)
        {
          (void)fclose (fi);
          (void)fclose (fo);

          return -1;
        }

      pos++;
    }

  (void)fclose (fi);

  if (fclose (fo) != 0)
    {
      return -1;
    }

  return (pos > offset) ? 0 : -1;
}

/*****************************************************************************/

static int
copy_prefix_of_file (const char *src, const char *dst, size_t max_bytes)
{
  FILE *fi = fopen (src, "rb");
  FILE *fo = fopen (dst, "wb");
  int ch;
  size_t pos = 0;

  if (fi == NULL || fo == NULL)
    {
      if (fi != NULL)
        {
          (void)fclose (fi);
        }

      if (fo != NULL)
        {
          (void)fclose (fo);
        }

      return -1;
    }

  while (pos < max_bytes && (ch = fgetc (fi)) != EOF)
    {
      if (fputc (ch, fo) == EOF)
        {
          (void)fclose (fi);
          (void)fclose (fo);

          return -1;
        }

      pos++;
    }

  (void)fclose (fi);

  if (fclose (fo) != 0)
    {
      return -1;
    }

  return 0;
}

/*****************************************************************************/

static int
append_byte_to_file (const char *src, const char *dst, u8 extra_byte)
{
  FILE *fi = fopen (src, "rb");
  FILE *fo = fopen (dst, "wb");
  int ch;

  if (fi == NULL || fo == NULL)
    {
      if (fi != NULL)
        {
          (void)fclose (fi);
        }

      if (fo != NULL)
        {
          (void)fclose (fo);
        }

      return -1;
    }

  while ((ch = fgetc (fi)) != EOF)
    {
      if (fputc (ch, fo) == EOF)
        {
          (void)fclose (fi);
          (void)fclose (fo);

          return -1;
        }
    }

  if (fputc (extra_byte, fo) == EOF)
    {
      (void)fclose (fi);
      (void)fclose (fo);

      return -1;
    }

  (void)fclose (fi);

  return fclose (fo) == 0 ? 0 : -1;
}

/*****************************************************************************/

static int
swap_first_two_chunks (const char *src, const char *dst, size_t prefix_len,
                       u32 chunk_size)
{
  size_t c0_len = CHUNK_HDR_LEN + (size_t)chunk_size + TAG_LEN;
  FILE *fi = fopen (src, "rb");
  FILE *fo = fopen (dst, "wb");
  u8 *prefix = NULL;
  u8 *c0 = NULL;
  u8 *c1 = NULL;
  u8 c1_hdr[CHUNK_HDR_LEN];
  u32 c1_pt_len;
  size_t c1_len;
  int ch;
  int ok = -1;

  if (fi == NULL || fo == NULL)
    {
      goto done;
    }

  prefix = (u8 *)malloc (prefix_len);
  c0 = (u8 *)malloc (c0_len);

  if (prefix == NULL || c0 == NULL)
    {
      goto done;
    }

  if (fread (prefix, 1, prefix_len, fi) != prefix_len
      || fread (c0, 1, c0_len, fi) != c0_len
      || fread (c1_hdr, 1, CHUNK_HDR_LEN, fi) != CHUNK_HDR_LEN)
    {
      goto done;
    }

  c1_pt_len = load_be32 (c1_hdr);
  c1_len = CHUNK_HDR_LEN + (size_t)c1_pt_len + TAG_LEN;
  c1 = (u8 *)malloc (c1_len);

  if (c1 == NULL)
    {
      goto done;
    }

  (void)memcpy (c1, c1_hdr, CHUNK_HDR_LEN);

  if (fread (c1 + CHUNK_HDR_LEN, 1, (size_t)c1_pt_len + TAG_LEN, fi)
      != (size_t)c1_pt_len + TAG_LEN)
    {
      goto done;
    }

  if (fwrite (prefix, 1, prefix_len, fo) != prefix_len
      || fwrite (c1, 1, c1_len, fo) != c1_len
      || fwrite (c0, 1, c0_len, fo) != c0_len)
    {
      goto done;
    }

  while ((ch = fgetc (fi)) != EOF)
    {
      if (fputc (ch, fo) == EOF)
        {
          goto done;
        }
    }

  ok = 0;

done:
  if (prefix != NULL)
    {
      free (prefix);
    }

  if (c0 != NULL)
    {
      free (c0);
    }

  if (c1 != NULL)
    {
      free (c1);
    }

  if (fi != NULL)
    {
      (void)fclose (fi);
    }

  if (fo != NULL && fclose (fo) != 0)
    {
      ok = -1;
    }

  return ok;
}

/*****************************************************************************/

static int
test_crypto_vectors (void)
{
  static const u8 speck_key[32]
      = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
          0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
          0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
  static const u8 speck_pt[16]
      = { 0x70, 0x6f, 0x6f, 0x6e, 0x65, 0x72, 0x2e, 0x20,
          0x49, 0x6e, 0x20, 0x74, 0x68, 0x6f, 0x73, 0x65 };
  static const u8 speck_expected_ct[16]
      = { 0x43, 0x8f, 0x18, 0x9c, 0x8d, 0xb4, 0xee, 0x4e,
          0x3e, 0xf5, 0xc0, 0x05, 0x04, 0x01, 0x09, 0x41 };
  static const u8 sha_expected[32]
      = { 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
          0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
          0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad };
  static const u8 pbkdf2_c1_expected[32]
      = { 0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22,
          0x52, 0x56, 0xc4, 0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc,
          0x35, 0x48, 0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b };
  static const u8 pbkdf2_c4096_expected[32]
      = { 0xc5, 0xe4, 0x78, 0xd5, 0x92, 0x88, 0xc8, 0x41, 0xaa, 0x53, 0x0d,
          0xb6, 0x84, 0x5c, 0x4c, 0x8d, 0x96, 0x28, 0x93, 0xa0, 0x01, 0xce,
          0x4e, 0x11, 0xa4, 0x96, 0x38, 0x73, 0xaa, 0x98, 0x13, 0x4a };
  u64_c89 rk[SPECK_ROUNDS];
  u8 out[16], dec[16], digest[32], dk[32], salt4[16];
  sha256_ctx sctx;

  speck128_256_expand_key (speck_key, rk);
  speck128_256_encrypt (rk, speck_pt, out);

  if (memcmp (out, speck_expected_ct, 16) != 0)
    {
      (void)fprintf (stderr, "FAIL: Speck-128/256 encrypt vector mismatch.\n");

      return -1;
    }

  speck128_256_decrypt (rk, out, dec);

  if (memcmp (dec, speck_pt, 16) != 0)
    {
      (void)fprintf (stderr, "FAIL: Speck-128/256 decrypt vector mismatch.\n");

      return -1;
    }

  sha256_init (&sctx);
  sha256_update (&sctx, (const u8 *)"abc", 3);
  sha256_final (&sctx, digest);

  if (memcmp (digest, sha_expected, 32) != 0)
    {
      (void)fprintf (stderr, "FAIL: SHA-256('abc') vector mismatch.\n");

      return -1;
    }

  (void)memset (salt4, 0, sizeof (salt4));

  {
    u8 sb[8], u[32];
    u32 i;
    int j;
    (void)memcpy (sb, "salt", 4);
    sb[4] = 0;
    sb[5] = 0;
    sb[6] = 0;
    sb[7] = 1;
    hmac_sha256 ((const u8 *)"password", 8, sb, 8, u);
    (void)memcpy (dk, u, 32);

    if (memcmp (dk, pbkdf2_c1_expected, 32) != 0)
      {
        (void)fprintf (stderr, "FAIL: PBKDF2-HMAC-SHA256 c=1 mismatch.\n");

        return -1;
      }

    for (i = 1; i < 4096UL; i++)
      {
        hmac_sha256 ((const u8 *)"password", 8, u, 32, u);

        for (j = 0; j < 32; j++)
          {
            dk[j] ^= u[j];
          }
      }

    if (memcmp (dk, pbkdf2_c4096_expected, 32) != 0)
      {
        (void)fprintf (stderr, "FAIL: PBKDF2-HMAC-SHA256 c=4096 mismatch.\n");

        return -1;
      }
  }

  return 0;
}

/*****************************************************************************/

static int
test_ocb_aad_and_packets (void)
{
  static const size_t pt_lens[] = { 0, 1, 15, 16, 17, 32, 55 };
  static const size_t aad_lens[] = { 0, 1, 5, 16, 17, 32, 63 };
  u8 key[32], nonce[12], pt[64], ct[64], ct_no_aad[64], dec[64], aad[64];
  u8 tag[16], tag_no_aad[16], h_one[16], h_stream[16];
  ocb_ctx ctx;
  ocb_aad_ctx s_aad;
  size_t pi, ai, k;

  for (k = 0; k < 32; k++)
    {
      key[k] = (u8)(0xA0U + k);
    }

  for (k = 0; k < 12; k++)
    {
      nonce[k] = (u8)(0x10U + k * 3U);
    }

  for (k = 0; k < sizeof (pt); k++)
    {
      pt[k] = (u8)(k ^ 0x5AU);
      aad[k] = (u8)(k * 7U + 3U);
    }

  ocb_init (&ctx, key);

  for (ai = 0; ai < sizeof (aad_lens) / sizeof (aad_lens[0]); ai++)
    {
      size_t al = aad_lens[ai];
      size_t off = 0;

      if (ocb_hash_aad (&ctx, aad, al, h_one) != 0)
        {
          return -1;
        }

      ocb_aad_init (&s_aad);

      while (off < al)
        {
          size_t step = ((off % 2) == 0) ? 1 : 7;

          if (off + step > al)
            {
              step = al - off;
            }

          if (ocb_aad_update (&ctx, &s_aad, aad + off, step) != 0)
            {
              return -1;
            }

          off += step;
        }

      ocb_aad_final (&ctx, &s_aad, h_stream);

      if (memcmp (h_one, h_stream, 16) != 0)
        {
          (void)fprintf (stderr,
                         "FAIL: streaming AAD hash mismatch (len=%lu).\n",
                         (unsigned long)al);

          return -1;
        }
    }

  for (pi = 0; pi < sizeof (pt_lens) / sizeof (pt_lens[0]); pi++)
    {
      size_t pl = pt_lens[pi];

      if (ocb_encrypt (&ctx, nonce, NULL, 0, pt, pl, ct_no_aad, tag_no_aad)
          != 0)
        {
          return -1;
        }

      for (ai = 0; ai < sizeof (aad_lens) / sizeof (aad_lens[0]); ai++)
        {
          size_t al = aad_lens[ai];
          u8 bad_aad[64];

          if (ocb_encrypt (&ctx, nonce, aad, al, pt, pl, ct, tag) != 0)
            {
              return -1;
            }

          if (pl > 0 && memcmp (ct, ct_no_aad, pl) != 0)
            {
              (void)fprintf (stderr, "FAIL: AAD altered ciphertext!\n");

              return -1;
            }

          (void)memset (dec, 0xCC, sizeof (dec));

          if (ocb_decrypt (&ctx, nonce, aad, al, ct, pl, tag, dec) != 0)
            {
              (void)fprintf (stderr,
                             "FAIL: OCB3 decrypt failed (pl=%lu, al=%lu).\n",
                             (unsigned long)pl, (unsigned long)al);

              return -1;
            }

          if (pl > 0 && memcmp (dec, pt, pl) != 0)
            {
              (void)fprintf (stderr, "FAIL: OCB3 plaintext mismatch.\n");

              return -1;
            }

          tag[0] ^= 0x01;

          if (ocb_decrypt (&ctx, nonce, aad, al, ct, pl, tag, dec) == 0)
            {
              (void)fprintf (stderr, "FAIL: tampered tag accepted.\n");

              return -1;
            }

          tag[0] ^= 0x01;

          if (al > 0)
            {
              (void)memcpy (bad_aad, aad, al);
              bad_aad[al - 1] ^= 0x80;

              if (ocb_decrypt (&ctx, nonce, bad_aad, al, ct, pl, tag, dec)
                  == 0)
                {
                  (void)fprintf (stderr, "FAIL: tampered AAD accepted.\n");

                  return -1;
                }
            }
        }
    }

  {
    const char *pw = "correct horse battery staple";
    const char *msg = "Top secret payload encrypted with Speck-128/256-OCB3!";
    const char *hdr_aad = "route:userA->userB;v=1";
    size_t ml = strlen (msg);
    size_t al = strlen (hdr_aad);
    u8 pkt[256], rec[256];

    if (encrypt_packet_aad (pw, (const u8 *)hdr_aad, al, (const u8 *)msg, ml,
                            pkt) != 0)
      {
        return -1;
      }

    if (decrypt_packet_aad (pw, (const u8 *)hdr_aad, al, pkt, ml + OVERHEAD,
                            rec) != 0 || memcmp (rec, msg, ml) != 0)
      {
        (void)fprintf (stderr, "FAIL: packet AAD roundtrip failed.\n");

        return -1;
      }

    if (decrypt_packet_aad (pw, (const u8 *)"route:userA->userC;v=1", al, pkt,
                            ml + OVERHEAD, rec) == 0)
      {
        (void)fprintf (stderr, "FAIL: packet accepted wrong AAD.\n");

        return -1;
      }

    pkt[0] ^= 0x01;

    if (decrypt_packet_aad (pw, (const u8 *)hdr_aad, al, pkt, ml + OVERHEAD,
                            rec) == 0)
      {
        return -1;
      }

    pkt[0] ^= 0x01;
    pkt[SALT_LEN] ^= 0x01;

    if (decrypt_packet_aad (pw, (const u8 *)hdr_aad, al, pkt, ml + OVERHEAD,
                            rec) == 0)
      {
        return -1;
      }

    pkt[SALT_LEN] ^= 0x01;
    pkt[SALT_LEN + NONCE_LEN + 2] ^= 0x01;

    if (decrypt_packet_aad (pw, (const u8 *)hdr_aad, al, pkt, ml + OVERHEAD,
                            rec) == 0)
      {
        return -1;
      }
  }

  return 0;
}

/*****************************************************************************/

static int
test_streaming_files (void)
{
  static const size_t sizes[] = { 0, 1, 63, 64, 65, 192, 200000 };
  static const u32 c_sizes[] = { 64, 64, 64, 64, 64, 64, 65536 };
  char p_in[256], p_enc[256], p_dec[256], p_bad[256], p_aad[256],
      p_aad_out[256];
  const char *pw = "streaming-test-pass";
  const char *aad = "spk1-metadata-context";
  const size_t aad_len = strlen (aad);
  const size_t aad_file_sz = 150;
  size_t prefix_len = FILE_HDR_LEN + aad_len + aad_file_sz;
  size_t si;
  int rc = -1;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 199901L)
  const char *xfunc = __func__;
#else
# if !defined(__func__)
  const char *xfunc = "test_streaming_files";
# endif
#endif /* if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 199901L) */

  if (0 != make_test_path (p_in, sizeof (p_in), "in"))
    {
      (void)fprintf (stderr, "Error: Failed to build test path at %s[%s:%d]\n",
                     xfunc, __FILE__, __LINE__);

      goto cleanup;
    }

  if (0 != make_test_path (p_enc, sizeof (p_enc), "enc"))
    {
      (void)fprintf (stderr, "Error: Failed to build test path at %s[%s:%d]\n",
                     xfunc, __FILE__, __LINE__);

      goto cleanup;
    }

  if (0 != make_test_path (p_dec, sizeof (p_dec), "dec"))
    {
      (void)fprintf (stderr, "Error: Failed to build test path at %s[%s:%d]\n",
                     xfunc, __FILE__, __LINE__);

      goto cleanup;
    }

  if (0 != make_test_path (p_bad, sizeof (p_bad), "bad"))
    {
      (void)fprintf (stderr, "Error: Failed to build test path at %s[%s:%d]\n",
                     xfunc, __FILE__, __LINE__);

      goto cleanup;
    }

  if (0 != make_test_path (p_aad, sizeof (p_aad), "aad"))
    {
      (void)fprintf (stderr, "Error: Failed to build test path at %s[%s:%d]\n",
                     xfunc, __FILE__, __LINE__);

      goto cleanup;
    }

  if (0 != make_test_path (p_aad_out, sizeof (p_aad_out), "aad_out"))
    {
      (void)fprintf (stderr, "Error: Failed to build test path at %s[%s:%d]\n",
                     xfunc, __FILE__, __LINE__);

      goto cleanup;
    }

  if (write_pattern_file (p_aad, aad_file_sz) != 0)
    {
      goto cleanup;
    }

  for (si = 0; si < sizeof (sizes) / sizeof (sizes[0]); si++)
    {
      (void)remove (p_dec);
      (void)remove (p_aad_out);

      if (write_pattern_file (p_in, sizes[si]) != 0)
        {
          goto cleanup;
        }

      if (encrypt_file (pw, (const u8 *)aad, aad_len, p_aad, 100UL,
                        c_sizes[si], p_in, p_enc) != 0)
        {
          (void)fprintf (stderr, "FAIL: "
                         "encrypt_file failed for size=%lu.\n",
                         (unsigned long)sizes[si]);

          goto cleanup;
        }

      if (decrypt_file_ex (pw, p_aad_out, p_enc, p_dec, 0) != 0)
        {
          (void)fprintf (stderr, "FAIL: "
                         "decrypt_file failed for size=%lu.\n",
                         (unsigned long)sizes[si]);

          goto cleanup;
        }

      if (!files_equal (p_in, p_dec) || !files_equal (p_aad, p_aad_out))
        {
          (void)fprintf (stderr, "FAIL: "
                         "decrypted file or AAD mismatch for size=%lu.\n",
                         (unsigned long)sizes[si]);

          goto cleanup;
        }
    }

  {
    static const u8 bin_aad[4] = { 0x00, 0x7f, 0x80, 0xff };

    (void)remove (p_dec);
    (void)remove (p_aad_out);

    if (write_pattern_file (p_in, 70) != 0)
      {
        goto cleanup;
      }

    if (encrypt_file (pw, bin_aad, sizeof (bin_aad), NULL, 100UL, 64UL, p_in,
                      p_enc) != 0)
      {
        goto cleanup;
      }

    if (decrypt_file_ex (pw, p_aad_out, p_enc, p_dec, 0) == 0
        || file_exists (p_dec) || file_exists (p_aad_out))
      {
        (void)fprintf (stderr,
                       "FAIL: -A accepted on file without embedded -A.\n");

        goto cleanup;
      }

    if (decrypt_file_ex (pw, NULL, p_enc, p_dec, 0) != 0
        || !files_equal (p_in, p_dec))
      {
        (void)fprintf (stderr, "FAIL: decrypt without -A failed.\n");

        goto cleanup;
      }
  }

  {
    (void)remove (p_dec);
    (void)remove (p_aad_out);

    if (write_pattern_file (p_bad, 0) != 0
        || write_pattern_file (p_in, 32) != 0)
      {
        goto cleanup;
      }

    if (encrypt_file (pw, NULL, 0, p_bad, 100UL, 64UL, p_in, p_enc) != 0)
      {
        goto cleanup;
      }

    if (decrypt_file_ex (pw, NULL, p_enc, p_dec, 0) == 0
        || file_exists (p_dec))
      {
        (void)fprintf (stderr,
                       "FAIL: omitted -A accepted for empty -A file.\n");

        goto cleanup;
      }

    if (decrypt_file_ex (pw, p_aad_out, p_enc, p_dec, 0) != 0
        || !files_equal (p_in, p_dec) || !files_equal (p_bad, p_aad_out))
      {
        (void)fprintf (stderr, "FAIL: empty -A extraction failed.\n");

        goto cleanup;
      }
  }

  if (write_pattern_file (p_in, 200) != 0)
    {
      goto cleanup;
    }

  if (encrypt_file (pw, (const u8 *)aad, aad_len, p_aad, 100UL, 64UL, p_in,
                    p_enc) != 0)
    {
      goto cleanup;
    }

  (void)remove (p_dec);
  (void)remove (p_aad_out);

  if (decrypt_file_ex (pw, NULL, p_enc, p_dec, 0) == 0 || file_exists (p_dec))
    {
      (void)fprintf (stderr, "FAIL: missing required -A succeeded.\n");

      goto cleanup;
    }

  if (list_file (p_enc, p_aad_out) != 0 || !files_equal (p_aad, p_aad_out)
      || file_exists (p_dec))
    {
      (void)fprintf (stderr, "FAIL: list_file -A extraction failed.\n");

      goto cleanup;
    }

  (void)remove (p_aad_out);

  if (decrypt_file_ex ("wrong-pass", p_aad_out, p_enc, p_dec, 0) == 0
      || file_exists (p_dec) || file_exists (p_aad_out))
    {
      (void)fprintf (stderr,
                     "FAIL: wrong password succeeded or left output.\n");

      goto cleanup;
    }

  {
    size_t hdr_offsets[8];
    size_t hi;
    hdr_offsets[0] = 0;
    hdr_offsets[1] = 4;
    hdr_offsets[2] = 11;
    hdr_offsets[3] = 16;
    hdr_offsets[4] = 32;
    hdr_offsets[5] = 47;
    hdr_offsets[6] = FILE_HDR_LEN + 2;
    hdr_offsets[7] = FILE_HDR_LEN + aad_len + 10;

    for (hi = 0; hi < sizeof (hdr_offsets) / sizeof (hdr_offsets[0]); hi++)
      {
        (void)remove (p_dec);
        (void)remove (p_aad_out);

        if (flip_byte_in_file (p_enc, p_bad, hdr_offsets[hi], 0x01) != 0)
          {
            goto cleanup;
          }

        if (decrypt_file_ex (pw, p_aad_out, p_bad, p_dec, 0) == 0
            || file_exists (p_dec) || file_exists (p_aad_out))
          {
            (void)fprintf (stderr,
                           "FAIL: header/AAD tamper at %lu accepted.\n",
                           (unsigned long)hdr_offsets[hi]);

            goto cleanup;
          }
      }
  }

  if (copy_prefix_of_file (p_enc, p_bad,
                           prefix_len + CHUNK_HDR_LEN + 64 + TAG_LEN) != 0)
    {
      goto cleanup;
    }

  if (decrypt_file_ex (pw, p_aad_out, p_bad, p_dec, 0) == 0
      || file_exists (p_dec) || file_exists (p_aad_out))
    {
      (void)fprintf (stderr,
                     "FAIL: truncated file accepted or left partial file.\n");

      goto cleanup;
    }

  if (flip_byte_in_file (p_enc, p_bad, prefix_len + 4, 0x01) != 0)
    {
      goto cleanup;
    }

  if (copy_prefix_of_file (p_bad, p_in,
                           prefix_len + CHUNK_HDR_LEN + 64 + TAG_LEN) != 0)
    {
      goto cleanup;
    }

  if (decrypt_file_ex (pw, p_aad_out, p_in, p_dec, 0) == 0
      || file_exists (p_dec) || file_exists (p_aad_out))
    {
      (void)fprintf (stderr, "FAIL: forged FINAL flag accepted.\n");

      goto cleanup;
    }

  if (swap_first_two_chunks (p_enc, p_bad, prefix_len, 64UL) != 0)
    {
      goto cleanup;
    }

  if (decrypt_file_ex (pw, p_aad_out, p_bad, p_dec, 0) == 0
      || file_exists (p_dec) || file_exists (p_aad_out))
    {
      (void)fprintf (stderr, "FAIL: reordered chunks accepted.\n");

      goto cleanup;
    }

  if (append_byte_to_file (p_enc, p_bad, 0x42) != 0)
    {
      goto cleanup;
    }

  if (decrypt_file_ex (pw, p_aad_out, p_bad, p_dec, 0) == 0
      || file_exists (p_dec) || file_exists (p_aad_out))
    {
      (void)fprintf (stderr,
                     "FAIL: trailing byte accepted or left partial file.\n");

      goto cleanup;
    }

  if (flip_byte_in_file (p_enc, p_bad,
                         prefix_len + (CHUNK_HDR_LEN + 64 + TAG_LEN)
                             + CHUNK_HDR_LEN + 5,
                         0x01) != 0)
    {
      goto cleanup;
    }

  if (decrypt_file_ex (pw, p_aad_out, p_bad, p_dec, 0) == 0
      || file_exists (p_dec) || file_exists (p_aad_out))
    {
      (void)fprintf (stderr,
               "FAIL: chunk 1 ciphertext tamper accepted or left output.\n");

      goto cleanup;
    }

  if (encrypt_file (pw, NULL, 0, NULL, 100UL, 64UL, p_enc, p_enc) == 0
      || decrypt_file_ex (pw, p_dec, p_enc, p_dec, 0) == 0)
    {
      (void)fprintf (stderr, "FAIL: colliding paths allowed.\n");

      goto cleanup;
    }

  rc = 0;

cleanup:
  (void)remove (p_in);
  (void)remove (p_enc);
  (void)remove (p_dec);
  (void)remove (p_bad);
  (void)remove (p_aad);
  (void)remove (p_aad_out);

  return rc;
}

/*****************************************************************************/

static int
run_self_tests (void)
{
  if (test_crypto_vectors () != 0)
    {
      return 1;
    }

  (void)printf (
      "[PASS] Crypto test vectors (Speck-128/256, SHA-256, PBKDF2)\n");

  if (test_ocb_aad_and_packets () != 0)
    {
      return 1;
    }

  (void)printf (
      "[PASS] OCB3 AAD + incremental HASH(K, A) + packet API\n");

  if (test_streaming_files () != 0)
    {
      return 1;
    }

  (void)printf (
      "[PASS] SPK1 chunked streaming file encryption & tamper suite\n");

  return 0;
}

/*****************************************************************************/

static int
read_password_line (const char *prompt, char *buf, size_t cap, int interactive)
{
#if defined(_WIN32) || defined(_WIN64)
  HANDLE hStdin = GetStdHandle (STD_INPUT_HANDLE);
  DWORD old_mode = 0;
  int echo_disabled = 0;
#else
  struct termios old_t, new_t;
  int echo_disabled = 0;
#endif /* if defined(_WIN32) || defined(_WIN64) */
  size_t len;

  if (interactive)
    {
      (void)fprintf (stderr, "%s", prompt);
      (void)fflush (stderr);
#if defined(_WIN32) || defined(_WIN64)
      if (hStdin != INVALID_HANDLE_VALUE && GetConsoleMode (hStdin, &old_mode))
        {
          if (SetConsoleMode (hStdin, old_mode & ~ENABLE_ECHO_INPUT))
            {
              echo_disabled = 1;
            }
        }
#else
      if (tcgetattr (STDIN_FILENO, &old_t) == 0)
        {
          new_t = old_t;
          new_t.c_lflag &= (tcflag_t)(~ECHO);

          if (tcsetattr (STDIN_FILENO, TCSANOW, &new_t) == 0)
            {
              echo_disabled = 1;
            }
        }
#endif /* if defined(_WIN32) || defined(_WIN64) */
    }

  if (fgets (buf, (int)cap, stdin) == NULL)
    {
      buf[0] = '\0';

      if (echo_disabled)
        {
#if defined(_WIN32) || defined(_WIN64)
          SetConsoleMode (hStdin, old_mode);
#else
          (void)tcsetattr (STDIN_FILENO, TCSANOW, &old_t);
#endif /* if defined(_WIN32) || defined(_WIN64) */
          (void)fprintf (stderr, "\n");
        }

      return -1;
    }

  if (echo_disabled)
    {
#if defined(_WIN32) || defined(_WIN64)
      SetConsoleMode (hStdin, old_mode);
#else
      (void)tcsetattr (STDIN_FILENO, TCSANOW, &old_t);
#endif /* if defined(_WIN32) || defined(_WIN64) */
      (void)fprintf (stderr, "\n");
    }

  len = strlen (buf);

  if (len == cap - 1 && buf[len - 1] != '\n')
    {
      secure_zero (buf, cap);
      (void)fprintf (stderr, "Error: password exceeds maximum length (%lu).\n",
                     (unsigned long)(cap - 2));

      return -1;
    }

  while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
    {
      buf[--len] = '\0';
    }

  return 0;
}

/*****************************************************************************/

static int
acquire_password (int confirm, char *pw_buf, size_t cap)
{
#if defined(_WIN32) || defined(_WIN64)
  int interactive = _isatty (_fileno (stdin));
#else
  int interactive = isatty (STDIN_FILENO);
#endif /* if defined(_WIN32) || defined(_WIN64) */
  char confirm_buf[1024];

  if (read_password_line ("Enter password: ", pw_buf, cap, interactive) != 0)
    {
      (void)fprintf (stderr, "Error: failed reading password.\n");

      return -1;
    }

  if (confirm && interactive)
    {
      if (read_password_line ("Confirm password: ", confirm_buf,
                              sizeof (confirm_buf), interactive) != 0)
        {
          secure_zero (confirm_buf, sizeof (confirm_buf));
          secure_zero (pw_buf, cap);
          (void)fprintf (stderr,
                         "Error: failed reading password confirmation.\n");

          return -1;
        }

      if (strcmp (pw_buf, confirm_buf) != 0)
        {
          secure_zero (confirm_buf, sizeof (confirm_buf));
          secure_zero (pw_buf, cap);
          (void)fprintf (stderr, "Error: passwords do not match.\n");

          return -1;
        }

      secure_zero (confirm_buf, sizeof (confirm_buf));
    }

  return 0;
}

/*****************************************************************************/

static int
parse_size_arg (const char *s, u32 *out)
{
  char *end = NULL;
  unsigned long val;
  unsigned long mult = 1UL;

  if (s == NULL || s[0] == '\0' || s[0] == '-')
    {
      return -1;
    }

  val = strtoul (s, &end, 10);

  if (end == s)
    {
      return -1;
    }

  if (*end != '\0')
    {
      if ((end[0] == 'K' || end[0] == 'k') && end[1] == '\0')
        {
          mult = 1024UL;
        }
      else if ((end[0] == 'M' || end[0] == 'm') && end[1] == '\0')
        {
          mult = 1024UL * 1024UL;
        }
      else
        {
          return -1;
        }
    }

  if (val > 0xFFFFFFFFUL / mult)
    {
      return -1;
    }

  *out = (u32)(val * mult);

  return 0;
}

/*****************************************************************************/

static int
parse_u32_arg (const char *s, u32 *out)
{
  char *end = NULL;
  unsigned long val;

  if (s == NULL || s[0] == '\0' || s[0] == '-')
    {
      return -1;
    }

  val = strtoul (s, &end, 10);

  if (end == s || *end != '\0' || val > 0xFFFFFFFFUL)
    {
      return -1;
    }

  *out = (u32)val;

  return 0;
}

/*****************************************************************************/

static int
print_license (void)
{
  FILE *stream = stdout;
  const char * const *line;

  for (line = specku_license; *line; ++line)
    {
      if (fputs (*line, stream) == EOF)
        {
          return 1;
        }
    }

  if (fflush (stream) == EOF)
    {
      return 1;
    }

  return 0;
}

/*****************************************************************************/

static int
print_version (void)
{
  FILE *stream = stdout;

  if (fprintf (stream, "%s %s\n", SPECNAME, SPECVER) < 0)
    {
      return 1;
    }

  if (fflush (stream) == EOF)
    {
      return 1;
    }

  return 0;
}

/*****************************************************************************/

static void
print_usage (const char *prog)
{
  (void)fprintf (stderr,
    "%s %s\n\n", SPECNAME, SPECVER);
  (void)fprintf (stderr,
    "Usage:\n");
  (void)fprintf (stderr,
    "  %s enc [options] <input_file> <output_file>\n"
    "  %s dec [options] <input_file> <output_file>\n"
    "  %s dec --list [-A <aad_out_file>] <input_file>\n"
    "  %s test (some errors are expected)\n\n",
    prog, prog, prog, prog);
  (void)fprintf (stderr,
    "Options:\n"
    "  -p <password>    Passphrase (if omitted, reads safely from tty/stdin)\n"
    "  -a <aad_string>  enc: embed & authenticate unencrypted AAD string\n"
    "  -A <aad_file>    enc: embed & authenticate file; dec/-l: output file\n"
    "                   (required on dec when input has embedded -A file)\n");
  (void)fprintf (stderr,
    "  -l, --list       Show unverified AAD (without password or decrypting)\n"
    "  -c <bytes|K|M>   enc: chunk size (default: 64K; range: 16..16M)\n"
    "  -i <iters>       enc: PBKDF2 iterations (default: 200000)\n"
    "  -L, --license    Show the license terms and conditions and exit\n");
  (void)fprintf (stderr,
    "  -V, --version    Show program version and exit\n"
    "  -h, --help       Show this help text and exit\n");
}

/*****************************************************************************/

#define CMD_ENC 1
#define CMD_DEC 2
#define CMD_LIST 3

/*****************************************************************************/

int
main (int argc, char **argv)
{
  const char *cmd;
  const char *password = NULL;
  const char *aad_str = NULL;
  const char *aad_path = NULL;
  const char *in_path = NULL;
  const char *out_path = NULL;
  u32 chunk_size = DEFAULT_CHUNK_SIZE;
  u32 kdf_iters = KDF_ITERS;
  char pw_buf[1024];
  int mode = 0;
  int arg_start = 2;
  int stop_flags = 0;
  int rc = 1;
  int ii;
  const char *progname;

  if (argc < 0 || (char **)0 == argv)
    {
      (void)fprintf (stderr, "Invalid argument vector.\n");

      return 2;
    }

  for (ii = 0; ii < argc; ++ii)
    {
      if ((char *)0 == argv[ii])
        {
          (void)fprintf (stderr, "Invalid argument vector.\n");

          return 2;
        }
    }

  progname = (argc > 0 && '\0' != *argv[0])
                 ? ('\0' == argv[0][1] ? SPECCMD : argv[0]) : SPECCMD;

  if (argc < 2)
    {
      print_usage (progname);

      return 1;
    }

  cmd = argv[1];

  if (strcmp (cmd, "-V") == 0 || strcmp (cmd, "--version") == 0)
    {
      return print_version () ? 1 : 0;
    }

  if (strcmp (cmd, "-L") == 0 || strcmp (cmd, "--license") == 0)
    {
      return print_license () ? 1 : 0;
    }

  if (strcmp (cmd, "-h") == 0 || strcmp (cmd, "--help") == 0)
    {
      print_usage (progname);

      return 0;
    }

  if (strcmp (cmd, "test") == 0)
    {
      if (argc != 2)
        {
          print_usage (progname);

          return 1;
        }

      return run_self_tests ();
    }

  if (strcmp (cmd, "enc") == 0)
    {
      mode = CMD_ENC;
    }
  else if (strcmp (cmd, "dec") == 0)
    {
      mode = CMD_DEC;
    }
  else if (strcmp (cmd, "list") == 0)
    {
      mode = CMD_LIST;
    }
  else if (cmd[0] == '-')
    {
      mode = CMD_LIST;
      arg_start = 1;
    }
  else
    {
      (void)fprintf (stderr, "Error: unknown command '%s'.\n", cmd);
      print_usage (progname);

      return 1;
    }

  {
    int saw_list_flag = (mode == CMD_LIST && arg_start == 2) ? 1 : 0;
    int i;

    for (i = arg_start; i < argc; i++)
      {
        const char *arg = argv[i];

        if (!stop_flags && strcmp (arg, "--") == 0)
          {
            stop_flags = 1;

            continue;
          }

        if (!stop_flags && arg[0] == '-' && arg[1] != '\0')
          {
            if (strcmp (arg, "-h") == 0 || strcmp (arg, "--help") == 0)
              {
                print_usage (progname);

                return 0;
              }
            else if (((strcmp (arg, "-l") == 0) ||
                     (strcmp (arg, "--list") == 0)) && mode != CMD_ENC)
              {
                mode = CMD_LIST;
                saw_list_flag = 1;
              }
            else if (strcmp (arg, "-A") == 0 && i + 1 < argc)
              {
                aad_path = argv[++i];
              }
            else if (mode != CMD_LIST && strcmp (arg, "-p") == 0
                     && i + 1 < argc)
              {
                password = argv[++i];
              }
            else if (strcmp (arg, "-a") == 0 && i + 1 < argc)
              {
                if (mode == CMD_ENC)
                  {
                    aad_str = argv[++i];
                  }
                else
                  {
                    (void)fprintf (stderr,
                             "Error: -a is not used when decoding/listing; "
                             "embedded AAD is shown automatically.\n");

                    return 1;
                  }
              }
            else if (mode == CMD_ENC && strcmp (arg, "-c") == 0
                     && i + 1 < argc)
              {
                if (parse_size_arg (argv[++i], &chunk_size) != 0
                    || chunk_size < MIN_CHUNK_SIZE
                    || chunk_size > MAX_CHUNK_SIZE)
                  {
                    (void)fprintf (stderr, "Error: invalid chunk size.\n");

                    return 1;
                  }
              }
            else if (mode == CMD_ENC && strcmp (arg, "-i") == 0
                     && i + 1 < argc)
              {
                if (parse_u32_arg (argv[++i], &kdf_iters) != 0
                    || kdf_iters == 0 || kdf_iters > MAX_KDF_ITERS)
                  {
                    (void)fprintf (stderr,
                                   "Error: invalid iteration count.\n");

                    return 1;
                  }
              }
            else
              {
                (void)fprintf (stderr,
                               "Error: invalid or incomplete option '%s'.\n",
                               arg);
                print_usage (progname);

                return 1;
              }
          }
        else if (in_path == NULL)
          {
            in_path = arg;
          }
        else if (mode != CMD_LIST && out_path == NULL)
          {
            out_path = arg;
          }
        else
          {
            (void)fprintf (stderr, "Error: unexpected argument '%s'.\n", arg);
            print_usage (progname);

            return 1;
          }
      }

    if (mode == CMD_LIST && !saw_list_flag)
      {
        (void)fprintf (stderr, "Error: unknown command or missing -l.\n");
        print_usage (progname);

        return 1;
      }
  }

  if (mode == CMD_LIST)
    {
      if (in_path == NULL)
        {
          (void)fprintf (stderr, "Error: missing <input_file>.\n");
          print_usage (progname);

          return 1;
        }

      return list_file (in_path, aad_path) == 0 ? 0 : 1;
    }

  if (in_path == NULL || out_path == NULL)
    {
      (void)fprintf (stderr,
                     "Error: missing <input_file> or <output_file>.\n");
      print_usage (progname);

      return 1;
    }

  if (password == NULL)
    {
      if (mode == CMD_DEC
          && preview_dec_aad_before_password (in_path, out_path, aad_path)
                 != 0)
        {
          return 1;
        }

      if (acquire_password (mode == CMD_ENC, pw_buf, sizeof (pw_buf)) != 0)
        {
          return 1;
        }

      password = pw_buf;

      if (mode == CMD_DEC)
        {
          if (decrypt_file_ex (password, aad_path, in_path, out_path, 0) == 0)
            {
              (void)printf ("Decrypted and verified '%s' -> '%s'\n", in_path,
                            out_path);
              rc = 0;
            }

          secure_zero (pw_buf, sizeof (pw_buf));

          return rc;
        }
    }

  if (mode == CMD_ENC)
    {
      if (encrypt_file (password, (const u8 *)aad_str,
                        aad_str != NULL ? strlen (aad_str) : 0, aad_path,
                        kdf_iters, chunk_size, in_path, out_path) == 0)
        {
          (void)printf (
                  "Encrypted '%s' -> '%s' (chunk_size=%lu, kdf_iters=%lu)\n",
                  in_path, out_path, (unsigned long)chunk_size,
                  (unsigned long)kdf_iters);
          rc = 0;
        }
    }
  else
    {
      if (decrypt_file (password, aad_path, in_path, out_path) == 0)
        {
          (void)printf ("Decrypted and verified '%s' -> '%s'\n",
                        in_path, out_path);
          rc = 0;
        }
    }

  secure_zero (pw_buf, sizeof (pw_buf));

  return rc;
}

/*****************************************************************************/

/*
 * Local Variables:
 * mode: c
 * tab-width: 2
 * fill-column: 80
 * eval: (setq-local display-fill-column-indicator-column 80)
 * eval: (display-fill-column-indicator-mode 1)
 * End:
 */

/*****************************************************************************/
/* vim: set ft=c ts=2 sw=2 tw=0 ai expandtab cc=80 : */
/*****************************************************************************/
