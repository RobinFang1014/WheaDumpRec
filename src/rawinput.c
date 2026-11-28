/*
 * rawinput.c - locate CPER records in binary or textual input.
 */
#include "rawinput.h"
#include "cper.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

/* ------------------------------------------------------ byte buffer -- */

typedef struct {
    uint8_t *p;
    size_t n, cap;
} bytebuf;

static int bb_push(bytebuf *b, uint8_t v)
{
    if (b->n == b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 4096;
        uint8_t *np = (uint8_t *)realloc(b->p, nc);
        if (!np) {
            return -1;
        }
        b->p = np;
        b->cap = nc;
    }
    b->p[b->n++] = v;
    return 0;
}

/* ------------------------------------------------------- scanning -- */

static size_t scan_bytes(const uint8_t *buf, size_t len, dr_found_fn fn, void *ctx)
{
    size_t i = 0, found = 0;
    while (len >= CPER_HEADER_SIZE && i + CPER_HEADER_SIZE <= len) {
        const uint8_t *p = buf + i;
        if (p[0] == 'C' && p[1] == 'P' && p[2] == 'E' && p[3] == 'R' &&
            rd32(p, 6) == CPER_SIGNATURE_END && rd32(p, 20) >= CPER_HEADER_SIZE) {
            size_t reclen = rd32(p, 20);
            size_t avail = reclen < len - i ? reclen : len - i;
            found++;
            if (fn(p, avail, i, ctx)) {
                break;
            }
            i += avail;
        } else {
            i++;
        }
    }
    return found;
}

/* ------------------------------------------------------ hex text -- */

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int is_sep(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == ',' || c == ';' || c == '<' ||
           c == '>' || c == '"' || c == '\'' || c == '=' || c == ':' || c == '|' ||
           c == '[' || c == ']' || c == '{' || c == '}' || c == '(' || c == ')';
}

typedef struct {
    const char *s;
    size_t n;
    int hex;
    int colon_after;
} token;

#define MAX_TOKENS_PER_LINE 4096

static void emit_token(bytebuf *out, const token *t, int swap)
{
    size_t nbytes = t->n / 2, i;
    if (swap && (t->n == 8 || t->n == 4)) {
        for (i = nbytes; i-- > 0;) {
            bb_push(out, (uint8_t)(hexval(t->s[2 * i]) << 4 | hexval(t->s[2 * i + 1])));
        }
        return;
    }
    for (i = 0; i < nbytes; i++) {
        bb_push(out, (uint8_t)(hexval(t->s[2 * i]) << 4 | hexval(t->s[2 * i + 1])));
    }
}

/* Returns 1 if the line was a hex-dump line. dump_only: ignore other lines. */
static int parse_line(const char *s, size_t n, bytebuf *out, int swap, int dump_only, token *tok)
{
    size_t i = 0, nt = 0, t, first;
    int dumpline = 0;

    /* tokenize */
    while (i < n && nt < MAX_TOKENS_PER_LINE) {
        size_t start;
        while (i < n && (is_sep((unsigned char)s[i]) || (s[i] == '-' && nt > 0 && tok[nt - 1].n == 2 &&
                                                          tok[nt - 1].s + 2 == s + i))) {
            i++;
        }
        if (i >= n) {
            break;
        }
        start = i;
        while (i < n && !is_sep((unsigned char)s[i])) {
            /* UEFI Shell dmem prints "... 07 08-09 0A ...": split "xx-xx" */
            if (s[i] == '-' && i - start == 2 && i + 2 < n &&
                hexval((unsigned char)s[start]) >= 0 && hexval((unsigned char)s[start + 1]) >= 0 &&
                hexval((unsigned char)s[i + 1]) >= 0 && hexval((unsigned char)s[i + 2]) >= 0 &&
                (i + 3 >= n || is_sep((unsigned char)s[i + 3]))) {
                break;
            }
            i++;
        }
        tok[nt].s = s + start;
        tok[nt].n = i - start;
        tok[nt].colon_after = (i < n && s[i] == ':');
        if (tok[nt].n > 2 && tok[nt].s[0] == '0' && (tok[nt].s[1] == 'x' || tok[nt].s[1] == 'X')) {
            tok[nt].s += 2;
            tok[nt].n -= 2;
        }
        tok[nt].hex = tok[nt].n > 0;
        for (t = 0; t < tok[nt].n && tok[nt].hex; t++) {
            if (hexval((unsigned char)tok[nt].s[t]) < 0) {
                tok[nt].hex = 0;
            }
        }
        nt++;
    }
    if (nt == 0) {
        return 0;
    }

    /* drop an offset column: "0000:", "00000000:" or Format-Hex "00000000   43 50" */
    first = 0;
    if (tok[0].hex && tok[0].colon_after) {
        first = 1;
    } else if (nt >= 2 && tok[0].hex && tok[1].hex && tok[0].n >= 4 && tok[1].n < tok[0].n &&
               (tok[1].n == 2 || tok[1].n == 4)) {
        first = 1;
    }

    /* A hex-dump line (>= 4 equal-sized short tokens): use only that run, so a
     * trailing ASCII column cannot inject bytes. */
    if (first < nt && tok[first].hex && tok[first].n <= 8) {
        size_t k = first;
        while (k < nt && tok[k].hex && tok[k].n == tok[first].n) {
            k++;
        }
        if (k - first >= 4) {
            dumpline = 1;
            for (t = first; t < k; t++) {
                emit_token(out, &tok[t], swap);
            }
        }
    }
    if (!dumpline && !dump_only) {
        for (t = first; t < nt; t++) {
            if (tok[t].hex) {
                emit_token(out, &tok[t], swap);
            }
        }
    }
    return dumpline;
}

static int hex_to_bytes(const char *s, size_t n, int swap, int dump_only, bytebuf *out,
                        size_t *dump_lines)
{
    size_t i = 0;
    *dump_lines = 0;
    token *tok = (token *)malloc(sizeof(token) * MAX_TOKENS_PER_LINE);
    if (!tok) {
        return -1;
    }
    while (i < n) {
        size_t start = i;
        while (i < n && s[i] != '\n') {
            i++;
        }
        *dump_lines += (size_t)parse_line(s + start, i - start, out, swap, dump_only, tok);
        i++;
    }
    free(tok);
    return 0;
}

/* ---------------------------------------------------- text helpers -- */

/* UTF-16 -> ASCII (non-ASCII becomes '?'). Returns malloc'ed buffer or NULL. */
static char *utf16_to_ascii(const uint8_t *buf, size_t len, int big_endian, size_t *outlen)
{
    size_t i, o = 0;
    char *s = (char *)malloc(len / 2 + 1);
    if (!s) {
        return NULL;
    }
    for (i = 0; i + 1 < len; i += 2) {
        unsigned c = big_endian ? (unsigned)(buf[i] << 8 | buf[i + 1]) : (unsigned)(buf[i] | buf[i + 1] << 8);
        if (c == 0xFEFF) {
            continue;
        }
        s[o++] = (c < 0x80) ? (char)c : '?';
    }
    s[o] = '\0';
    *outlen = o;
    return s;
}

static int looks_utf16(const uint8_t *b, size_t len, int *big_endian)
{
    if (len >= 2 && b[0] == 0xFF && b[1] == 0xFE) {
        *big_endian = 0;
        return 1;
    }
    if (len >= 2 && b[0] == 0xFE && b[1] == 0xFF) {
        *big_endian = 1;
        return 1;
    }
    if (len >= 8 && b[0] && !b[1] && b[2] && !b[3] && b[4] && !b[5]) {
        *big_endian = 0;
        return 1;
    }
    return 0;
}

size_t dr_scan_input(const uint8_t *buf, size_t len, dr_found_fn fn, void *ctx,
                     const char **format)
{
    size_t found;
    const char *text;
    size_t tlen;
    char *conv = NULL;
    int be = 0, pass;
    const char *names[2] = { "hex text", "hex text (little-endian DWORDs)" };

    *format = "unrecognized";

    /* 1) binary */
    found = scan_bytes(buf, len, fn, ctx);
    if (found) {
        *format = "binary";
        return found;
    }

    /* 2) text (optionally UTF-16) */
    if (looks_utf16(buf, len, &be)) {
        conv = utf16_to_ascii(buf, len, be, &tlen);
        if (!conv) {
            return 0;
        }
        text = conv;
        names[0] = "hex text (UTF-16)";
        names[1] = "hex text (UTF-16, little-endian DWORDs)";
    } else {
        text = (const char *)buf;
        tlen = len;
        if (tlen >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) {
            text += 3;
            tlen -= 3;
        }
    }

    for (pass = 0; pass < 2 && !found; pass++) {
        bytebuf bb = { NULL, 0, 0 };
        size_t nd;
        if (hex_to_bytes(text, tlen, pass, 0, &bb, &nd) == 0 && bb.n) {
            found = scan_bytes(bb.p, bb.n, fn, ctx);
            if (found) {
                *format = names[pass];
            }
        }
        free(bb.p);
    }
    free(conv);
    return found;
}

static int is_text(const uint8_t *b, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        if (b[i] < 0x20 && b[i] != '\n' && b[i] != '\r' && b[i] != '\t') {
            return 0;
        }
        if (b[i] >= 0x80 && !(i < 3 && (b[0] == 0xEF))) {
            return 0;
        }
    }
    return 1;
}

uint8_t *dr_input_to_bytes(const uint8_t *buf, size_t len, size_t *outlen, const char **format)
{
    const char *text;
    size_t tlen, nd;
    char *conv = NULL;
    int be = 0;
    bytebuf bb = { NULL, 0, 0 };

    if (looks_utf16(buf, len, &be)) {
        conv = utf16_to_ascii(buf, len, be, &tlen);
        if (!conv) {
            return NULL;
        }
        text = conv;
    } else if (!is_text(buf, len)) {
        uint8_t *copy = (uint8_t *)malloc(len ? len : 1);
        if (copy) {
            memcpy(copy, buf, len);
            *outlen = len;
            *format = "binary";
        }
        return copy;
    } else {
        text = (const char *)buf;
        tlen = len;
        if (tlen >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) {
            text += 3;
            tlen -= 3;
        }
    }

    /* Prefer hex-dump lines only (skips headers such as dmem's "Memory Address ..."). */
    hex_to_bytes(text, tlen, 0, 1, &bb, &nd);
    if (nd > 0) {
        *format = "hex dump";
    } else {
        free(bb.p);
        bb.p = NULL;
        bb.n = bb.cap = 0;
        hex_to_bytes(text, tlen, 0, 0, &bb, &nd);
        *format = "hex text";
    }
    free(conv);
    if (!bb.p) {
        bb.p = (uint8_t *)malloc(1);
    }
    *outlen = bb.n;
    return bb.p;
}

uint8_t *dr_read_file(const char *path, size_t *len)
{
    FILE *f;
    uint8_t *buf = NULL;
    size_t n = 0, cap = 0;
    int is_stdin = strcmp(path, "-") == 0;

    if (is_stdin) {
#ifdef _WIN32
        _setmode(_fileno(stdin), _O_BINARY);
#endif
        f = stdin;
    } else {
        f = fopen(path, "rb");
        if (!f) {
            return NULL;
        }
    }
    for (;;) {
        size_t r;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 65536;
            uint8_t *nb = (uint8_t *)realloc(buf, nc + 1);
            if (!nb) {
                free(buf);
                buf = NULL;
                break;
            }
            buf = nb;
            cap = nc;
        }
        r = fread(buf + n, 1, cap - n, f);
        n += r;
        if (r == 0) {
            break;
        }
    }
    if (!is_stdin) {
        fclose(f);
    }
    if (buf) {
        buf[n] = 0;
        *len = n;
    }
    return buf;
}
