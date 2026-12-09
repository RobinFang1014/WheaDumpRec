/*
 * main.c - WHEA DumpRec command line.
 *
 * Based on the Microsoft Windows-classic-samples "DumpRec" WHEA sample
 * (MIT License). Rewritten with a portable CPER decoder, raw-data input,
 * PCIe AER / MCA decoding and version information.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "cper.h"
#include "evtlog.h"
#include "gesb.h"
#include "rawinput.h"
#include "reclist.h"
#include "dumprec_version.h"
#include "dumprec_gitversion.h"

#ifdef _WIN32
#include <direct.h>
#define dr_mkdir(p) _mkdir(p)
#define strcasecmp _stricmp
#else
#include <strings.h>
#include <sys/stat.h>
#define dr_mkdir(p) mkdir(p, 0777)
#endif

#if defined(_M_ARM64) || defined(__aarch64__)
#define DR_ARCH "arm64"
#elif defined(_M_X64) || defined(__x86_64__)
#define DR_ARCH "x64"
#elif defined(_M_IX86) || defined(__i386__)
#define DR_ARCH "x86"
#else
#define DR_ARCH "unknown"
#endif

#if defined(_MSC_VER)
#define DR_STR2(x) #x
#define DR_STR(x) DR_STR2(x)
#define DR_COMPILER "MSVC " DR_STR(_MSC_VER)
#elif defined(__clang__)
#define DR_COMPILER "clang " __clang_version__
#elif defined(__GNUC__)
#define DR_COMPILER "gcc " __VERSION__
#else
#define DR_COMPILER "unknown"
#endif

typedef enum { MODE_EVENTLOG, MODE_RAW_FILE, MODE_RAW_HEX, MODE_GESB } run_mode;

typedef struct {
    run_mode mode;
    const char *raw_path;      /* /b or /g */
    char *hex;                 /* /x (joined) */
    const char *evtx;          /* exported log */
    const char *computer;
    char *user;
    const char *password;
    const char *outdir;        /* /o */
    long newest;               /* /n */
    int reverse;               /* /r */
    int summary;               /* /l */
    int hexdump;               /* /d */
    int quiet;                 /* /q */
    int verbose;               /* /verbose */
} options;

static void print_version_line(FILE *f)
{
    fprintf(f, "WHEA DumpRec %s (%s)", DUMPREC_VERSION_STRING, DUMPREC_GIT_DESCRIBE);
}

static void print_version(void)
{
    printf("dumprec %s\n", DUMPREC_VERSION_STRING);
    printf("  git      : %s (commit %s%s)\n", DUMPREC_GIT_DESCRIBE, DUMPREC_GIT_HASH,
           DUMPREC_GIT_DIRTY ? ", modified working tree" : "");
    printf("  built    : %s %s, %s, %s\n", __DATE__, __TIME__, DR_COMPILER, DR_ARCH);
    printf("  based on : Microsoft Windows-classic-samples WHEA DumpRec (MIT)\n");
}

static void usage(void)
{
    print_version_line(stdout);
    printf(" - WHEA / UEFI CPER error record decoder\n\n"
           "Usage:\n"
           "  dumprec [options]                     Local event log (System/WHEA-Logger and\n"
           "                                        Kernel-WHEA/Errors)\n"
           "  dumprec [options] <file.evtx>         Exported event log (also: /f <file>)\n"
           "  dumprec [options] /m <computer> [/u <[domain\\]user> <password>|*]\n"
           "                                        Remote computer event log\n"
           "  dumprec [options] /b <file|->         Raw CPER data: binary, hex text, hex dump,\n"
           "                                        Event Viewer XML/\"In Words\" text; '-' = stdin\n"
           "  dumprec [options] /x <hex> [hex...]   Raw CPER data given as hex on the command line\n"
           "  dumprec [/l] [/d] /g <file|hex|->     ACPI Generic Error Status Block: BERT Boot\n"
           "                                        Error Region or GHES status block (not CPER)\n"
           "\n"
           "Options:\n"
           "  /l          One-line summary per record instead of full decode\n"
           "  /d          Also hex-dump every section body\n"
           "  /n <N>      Only the newest N records\n"
           "  /r          Newest record first\n"
           "  /o <dir>    Save every record as <dir>\\rec_NNNN.bin (re-decode with /b)\n"
           "  /q          Do not print the version banner\n"
           "  /verbose    Report per-channel query statistics\n"
           "  /v          Show version information\n"
           "  /?          Show this help\n"
           "\n"
           "Options accept '/' or '-' and are case-insensitive.\n"
           "\n"
           "/b vs /g:\n"
           "  /b  data that contains complete CPER records (\"CPER\" signature): event log\n"
           "      RawData, ERST, anything Windows logged.\n"
           "  /g  data as firmware wrote it before the OS converted it: the BERT region\n"
           "      or a GHES Generic Error Status Block (no signature; must start at byte 0).\n"
           "\n"
           "Exit codes: 0 ok, 1 error / nothing decoded, 2 usage error,\n"
           "            3 /g found consistency problems in the block.\n");
}

static int is_opt(const char *a, const char *name)
{
    return (a[0] == '/' || a[0] == '-') && strcasecmp(a + 1, name) == 0;
}

/* Only treat "/xyz" as an option if it is one we know; on Linux an absolute
 * path also starts with '/'. */
static int looks_like_option(const char *a)
{
    static const char *const known[] = { "?", "h", "help", "-help", "v", "version", "-version",
                                         "b", "g", "x", "f", "m", "u", "l", "d", "n", "r", "o", "q",
                                         "verbose" };
    size_t i;
    if (a[0] != '/' && a[0] != '-') {
        return 0;
    }
    if (a[0] == '-' && a[1] == '\0') {
        return 0;
    }
    for (i = 0; i < DR_COUNTOF(known); i++) {
        if (strcasecmp(a + 1, known[i]) == 0) {
            return 1;
        }
    }
    return a[0] == '-' || strchr(a + 1, '/') == NULL;
}

static char *join_args(int argc, char **argv, int from)
{
    size_t total = 1;
    int i;
    char *s;
    for (i = from; i < argc; i++) {
        total += strlen(argv[i]) + 1;
    }
    s = (char *)malloc(total);
    if (!s) {
        return NULL;
    }
    s[0] = '\0';
    for (i = from; i < argc; i++) {
        strcat(s, argv[i]);
        strcat(s, " ");
    }
    return s;
}

/* Returns 0 ok, 1 = show help and exit 0, 2 = version, -1 = error */
static int parse_args(int argc, char **argv, options *o)
{
    int i;
    memset(o, 0, sizeof(*o));
    o->mode = MODE_EVENTLOG;
    o->newest = -1;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (is_opt(a, "?") || is_opt(a, "h") || is_opt(a, "help") || is_opt(a, "-help")) {
            return 1;
        } else if (is_opt(a, "v") || is_opt(a, "version") || is_opt(a, "-version")) {
            return 2;
        } else if (is_opt(a, "b")) {
            if (++i >= argc) {
                fprintf(stderr, "/b requires a file name (or '-' for stdin)\n");
                return -1;
            }
            o->mode = MODE_RAW_FILE;
            o->raw_path = argv[i];
        } else if (is_opt(a, "g")) {
            if (++i >= argc) {
                fprintf(stderr, "/g requires a file name, hex data or '-' for stdin\n");
                return -1;
            }
            o->mode = MODE_GESB;
            o->raw_path = argv[i];
        } else if (is_opt(a, "x")) {
            if (i + 1 >= argc) {
                fprintf(stderr, "/x requires hex data\n");
                return -1;
            }
            o->mode = MODE_RAW_HEX;
            o->hex = join_args(argc, argv, i + 1);
            break; /* everything after /x is data */
        } else if (is_opt(a, "f")) {
            if (++i >= argc) {
                fprintf(stderr, "/f requires a file name\n");
                return -1;
            }
            o->evtx = argv[i];
        } else if (is_opt(a, "m")) {
            if (++i >= argc) {
                fprintf(stderr, "/m requires a computer name\n");
                return -1;
            }
            o->computer = argv[i];
        } else if (is_opt(a, "u")) {
            if (i + 2 >= argc) {
                fprintf(stderr, "/u requires <user> <password|*>\n");
                return -1;
            }
            o->user = argv[++i];
            o->password = argv[++i];
        } else if (is_opt(a, "o")) {
            if (++i >= argc) {
                fprintf(stderr, "/o requires a directory\n");
                return -1;
            }
            o->outdir = argv[i];
        } else if (is_opt(a, "n")) {
            char *end;
            if (++i >= argc) {
                fprintf(stderr, "/n requires a number\n");
                return -1;
            }
            o->newest = strtol(argv[i], &end, 10);
            if (*end || o->newest < 0) {
                fprintf(stderr, "invalid /n value '%s'\n", argv[i]);
                return -1;
            }
        } else if (is_opt(a, "r")) {
            o->reverse = 1;
        } else if (is_opt(a, "l")) {
            o->summary = 1;
        } else if (is_opt(a, "d")) {
            o->hexdump = 1;
        } else if (is_opt(a, "q")) {
            o->quiet = 1;
        } else if (is_opt(a, "verbose")) {
            o->verbose = 1;
        } else if (looks_like_option(a)) {
            fprintf(stderr, "unknown option '%s' (try /?)\n", a);
            return -1;
        } else {
            if (o->evtx) {
                fprintf(stderr, "only one log file may be given\n");
                return -1;
            }
            o->evtx = a;
        }
    }

    if (o->mode != MODE_EVENTLOG && (o->evtx || o->computer)) {
        fprintf(stderr, "/b, /g and /x cannot be combined with an event log source\n");
        return -1;
    }
    if (o->mode == MODE_GESB && (o->newest >= 0 || o->reverse || o->outdir)) {
        fprintf(stderr, "/n, /r and /o do not apply to /g (one status block per input)\n");
        return -1;
    }
    if (o->user && !o->computer) {
        fprintf(stderr, "/u requires /m <computer>\n");
        return -1;
    }
    if (o->evtx && o->computer) {
        fprintf(stderr, "a log file cannot be combined with /m\n");
        return -1;
    }
    return 0;
}

/* ----------------------------------------------------------- raw -- */

typedef struct {
    dr_list *list;
    const char *name;
    size_t index;
} raw_ctx;

static int on_raw_record(const uint8_t *data, size_t len, size_t off, void *vctx)
{
    raw_ctx *c = (raw_ctx *)vctx;
    char src[200];
    snprintf(src, sizeof(src), "%s, offset 0x%zx", c->name, off);
    dr_list_add(c->list, data, len, c->index++, "", src, 0);
    return 0;
}

/* /b or /g argument: a file, '-' for stdin, or hex data if no such file
 * exists. On success *owned must be freed. Returns 0 or 1 (error). */
static int load_input(const char *arg, uint8_t **owned, const uint8_t **buf, size_t *len,
                      const char **name)
{
    *owned = dr_read_file(arg, len);
    *buf = *owned;
    *name = arg;
    if (!*owned) {
        size_t plen = strlen(arg);
        if (plen >= 16 && strspn(arg, "0123456789abcdefABCDEFxX ,\t\r\n") == plen) {
            *buf = (const uint8_t *)arg;
            *len = plen;
            *name = "command line";
        } else {
            fprintf(stderr, "cannot read '%s': %s\n", arg, strerror(errno));
            return 1;
        }
    }
    return 0;
}

static void hint_if_gesb(const uint8_t *buf, size_t len)
{
    size_t blen = 0;
    const char *fmt;
    uint8_t *b = dr_input_to_bytes(buf, len, &blen, &fmt);
    if (b && gesb_is_bert_table(b, blen)) {
        fprintf(stderr, "hint: this is an ACPI BERT table; use /g to show where its Boot Error"
                        " Region is\n");
    } else if (b && gesb_looks_plausible(b, blen)) {
        fprintf(stderr, "hint: this looks like a Generic Error Status Block (BERT region / GHES);"
                        " decode it with /g\n");
    }
    free(b);
}

static int collect_raw(const options *o, dr_list *list)
{
    uint8_t *owned = NULL;
    const uint8_t *buf;
    size_t len = 0, found;
    const char *fmt;
    raw_ctx c;

    if (o->mode == MODE_RAW_HEX) {
        buf = (const uint8_t *)o->hex;
        len = strlen(o->hex);
        c.name = "command line";
    } else if (load_input(o->raw_path, &owned, &buf, &len, &c.name)) {
        return 1;
    }
    c.list = list;
    c.index = 0;
    found = dr_scan_input(buf, len, on_raw_record, &c, &fmt);
    if (!found) {
        fprintf(stderr, "no CPER record (signature \"CPER\" ... FFFFFFFF) found in %s\n", c.name);
        hint_if_gesb(buf, len);
        free(owned);
        return 1;
    }
    free(owned);
    if (strcmp(fmt, "binary") != 0) {
        /* byte offsets are meaningless for text input: number the records instead */
        size_t i;
        for (i = 0; i < list->n; i++) {
            snprintf(list->v[i].source, sizeof(list->v[i].source), "%s, %s, record %zu of %zu",
                     c.name, fmt, i + 1, list->n);
        }
    }
    if (o->verbose) {
        fprintf(stderr, "[%s] %zu record(s), input format: %s\n", c.name, found, fmt);
    }
    return 0;
}

/* ------------------------------------------------------------ /g -- */

static int run_gesb(const options *o)
{
    uint8_t *owned = NULL, *bytes;
    const uint8_t *buf;
    size_t len = 0, blen = 0;
    const char *name, *fmt;
    int problems;

    if (load_input(o->raw_path, &owned, &buf, &len, &name)) {
        return 1;
    }
    bytes = dr_input_to_bytes(buf, len, &blen, &fmt);
    free(owned);
    if (!bytes) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    printf("Input: %s (%s, %zu bytes)\n\n", name, fmt, blen);
    fflush(stdout);

    if (gesb_is_bert_table(bytes, blen)) {
        gesb_print_bert_table(bytes, blen);
        free(bytes);
        return 1;
    }
    if (blen >= 10 && memcmp(bytes, "CPER", 4) == 0 && rd32(bytes, 6) == CPER_SIGNATURE_END) {
        fprintf(stderr, "this input is a CPER record, not a Generic Error Status Block - use /b\n");
        free(bytes);
        return 1;
    }

    if (o->summary) {
        char sum[512];
        gesb_summary(bytes, blen, sum, sizeof(sum));
        printf("%-13s %s\n", "Severity", "First entry: details  [entries, problems]");
        out_rule('-');
        printf("%s\n", sum);
        problems = strstr(sum, "problem(s)") != NULL;
    } else {
        problems = gesb_decode(bytes, blen, o->hexdump);
    }
    free(bytes);
    return problems ? 3 : 0;
}

/* -------------------------------------------------------- output -- */

static int save_records(const options *o, const dr_list *l, size_t first, size_t count)
{
    size_t i;
    dr_mkdir(o->outdir);
    for (i = 0; i < count; i++) {
        char path[1024];
        FILE *f;
        const dr_item *it = &l->v[first + i];
        snprintf(path, sizeof(path), "%s/rec_%04zu.bin", o->outdir, first + i + 1);
        f = fopen(path, "wb");
        if (!f || fwrite(it->data, 1, it->len, f) != it->len) {
            fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
            if (f) {
                fclose(f);
            }
            return 1;
        }
        fclose(f);
    }
    fprintf(stderr, "saved %zu record(s) to %s\n", count, o->outdir);
    return 0;
}

static void print_records(const options *o, const dr_list *l, size_t first, size_t count)
{
    dr_decode_opts dopts;
    size_t k;
    dopts.hexdump = o->hexdump;

    if (o->summary) {
        printf("%5s  %-19s  %-13s %-9s %s\n", "#", "Time", "Severity", "Notify",
               "Primary section: details");
        out_rule('-');
    }
    for (k = 0; k < count; k++) {
        size_t idx = o->reverse ? first + count - 1 - k : first + k;
        const dr_item *it = &l->v[idx];
        if (o->summary) {
            char ts[64], sum[512];
            cper_timestamp_str(it->data, it->len, ts, sizeof(ts));
            if (!ts[0]) {
                snprintf(ts, sizeof(ts), "%s", it->when[0] ? it->when : "-");
            }
            cper_summary(it->data, it->len, sum, sizeof(sum));
            printf("%5zu  %-19s  %s\n", idx + 1, ts, sum);
        } else {
            out_rule('=');
            printf("Record %zu of %zu", idx + 1, l->n);
            if (it->source[0]) {
                printf("   [%s]", it->source);
            }
            printf("\n");
            if (it->when[0]) {
                printf("Event logged: %s (local time)\n", it->when);
            }
            out_rule('-');
            cper_decode_record(it->data, it->len, &dopts);
            printf("\n");
        }
    }
}

int main(int argc, char **argv)
{
    options o;
    dr_list list;
    int rc;
    size_t first, count;
    char pwbuf[256];
    char *domain = NULL;

    g_out = stdout;
    memset(&list, 0, sizeof(list));

    rc = parse_args(argc, argv, &o);
    if (rc == 1) {
        usage();
        return 0;
    }
    if (rc == 2) {
        print_version();
        return 0;
    }
    if (rc < 0) {
        return 2;
    }

    if (!o.quiet) {
        print_version_line(stdout);
        printf("\n\n");
        fflush(stdout);
    }

    if (o.mode == MODE_GESB) {
        return run_gesb(&o);
    }

    if (o.mode == MODE_EVENTLOG) {
        dr_evt_opts eo;
        memset(&eo, 0, sizeof(eo));
        eo.computer = o.computer;
        eo.file = o.evtx;
        eo.verbose = o.verbose;
        if (o.user) {
            char *bs = strchr(o.user, '\\');
            if (bs) {
                *bs = '\0';
                domain = o.user;
                eo.user = bs + 1;
            } else {
                eo.user = o.user;
            }
            eo.domain = domain;
            if (strcmp(o.password, "*") == 0) {
                fprintf(stderr, "Password: ");
                if (dr_read_password(pwbuf, sizeof(pwbuf))) {
                    fprintf(stderr, "\n");
                    return 1;
                }
                fprintf(stderr, "\n");
                eo.password = pwbuf;
            } else {
                eo.password = o.password;
            }
        }
        rc = dr_evt_collect(&eo, &list);
        memset(pwbuf, 0, sizeof(pwbuf));
        if (rc) {
            return 1;
        }
        dr_list_sort(&list);
        if (list.n == 0) {
            printf("No WHEA error records found.\n");
            return 0;
        }
    } else {
        rc = collect_raw(&o, &list);
        free(o.hex);
        if (rc) {
            return 1;
        }
    }

    count = list.n;
    first = 0;
    if (o.newest >= 0 && (size_t)o.newest < count) {
        first = count - (size_t)o.newest;
        count = (size_t)o.newest;
    }

    printf("%zu record(s)", list.n);
    if (count != list.n) {
        printf(", showing newest %zu", count);
    }
    if (list.duplicates) {
        printf(", %zu duplicate(s) across channels skipped", list.duplicates);
    }
    printf("\n\n");

    print_records(&o, &list, first, count);

    rc = 0;
    if (o.outdir) {
        rc = save_records(&o, &list, first, count);
    }
    dr_list_free(&list);
    return rc;
}
