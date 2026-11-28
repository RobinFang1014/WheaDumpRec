/*
 * evtlog_win.c - read WHEA error records from the Windows event log
 *                (wevtapi). Compiled to a stub on non-Windows hosts.
 *
 * Sources queried for the live log (local or remote):
 *   - "System" channel, provider Microsoft-Windows-WHEA-Logger
 *     (RawData of events such as 1, 17, 18, 19, 46, 47 ...)
 *   - "Microsoft-Windows-Kernel-WHEA/Errors" channel, provider
 *     Microsoft-Windows-Kernel-WHEA (ErrorRecord of event 20) - the source
 *     used by the original Microsoft sample; falls back to the legacy
 *     channel name "Microsoft-Windows-Kernel-WHEA".
 *
 * Each event is rendered as XML and passed to the same CPER scanner used for
 * raw input, so any binary property containing a CPER record is found
 * regardless of its name or position. Identical records seen in several
 * channels are reported once.
 */
#include "evtlog.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

#include <windows.h>
#include <winevt.h>
#include <conio.h>

#include "rawinput.h"

#define WHEA_XPATH L"*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger' or " \
                   L"@Name='Microsoft-Windows-Kernel-WHEA']]]"

typedef struct {
    void *sys;
    DWORD syscap;
    void *xml;
    DWORD xmlcap;
    char *asc;
    size_t asccap;
} render_bufs;

typedef struct {
    dr_list *list;
    char source[200];
    char when[32];
    uint64_t key;
    size_t added;
} evt_ctx;

static wchar_t *to_wide(const char *s)
{
    int n;
    wchar_t *w;
    if (!s) {
        return NULL;
    }
    n = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
    if (n <= 0) {
        return NULL;
    }
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (w) {
        MultiByteToWideChar(CP_ACP, 0, s, -1, w, n);
    }
    return w;
}

static void w_to_ascii(const wchar_t *w, char *out, size_t size)
{
    size_t i;
    for (i = 0; w && w[i] && i + 1 < size; i++) {
        out[i] = (w[i] < 0x80) ? (char)w[i] : '?';
    }
    out[i] = '\0';
}

static BOOL render(EVT_HANDLE ctx, EVT_HANDLE ev, DWORD flags, void **buf, DWORD *cap,
                   DWORD *used, DWORD *count)
{
    for (;;) {
        void *nb;
        if (EvtRender(ctx, ev, flags, *cap, *buf, used, count)) {
            return TRUE;
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            return FALSE;
        }
        nb = realloc(*buf, *used);
        if (!nb) {
            return FALSE;
        }
        *buf = nb;
        *cap = *used;
    }
}

static int on_record(const uint8_t *data, size_t len, size_t off, void *vctx)
{
    evt_ctx *c = (evt_ctx *)vctx;
    (void)off;
    if (dr_list_add(c->list, data, len, c->key, c->when, c->source, 1) == 0) {
        c->added++;
    }
    return 0;
}

static void format_filetime(ULONGLONG ft, char *buf, size_t size)
{
    FILETIME f;
    SYSTEMTIME utc, loc;
    f.dwLowDateTime = (DWORD)ft;
    f.dwHighDateTime = (DWORD)(ft >> 32);
    buf[0] = '\0';
    if (FileTimeToSystemTime(&f, &utc) && SystemTimeToTzSpecificLocalTime(NULL, &utc, &loc)) {
        snprintf(buf, size, "%04u-%02u-%02u %02u:%02u:%02u", loc.wYear, loc.wMonth, loc.wDay,
                 loc.wHour, loc.wMinute, loc.wSecond);
    }
}

static size_t process_event(EVT_HANDLE ev, EVT_HANDLE sysctx, render_bufs *b, dr_list *list)
{
    DWORD used = 0, n = 0;
    evt_ctx c;
    char provider[128] = "?", channel[128] = "?";
    const char *pshort;
    unsigned evid = 0;
    ULONGLONG recid = 0;
    const char *fmt;
    size_t i, wn;
    const wchar_t *w;

    memset(&c, 0, sizeof(c));
    c.list = list;

    if (render(sysctx, ev, EvtRenderEventValues, &b->sys, &b->syscap, &used, &n)) {
        PEVT_VARIANT v = (PEVT_VARIANT)b->sys;
        if (n > EvtSystemProviderName && v[EvtSystemProviderName].Type == EvtVarTypeString) {
            w_to_ascii(v[EvtSystemProviderName].StringVal, provider, sizeof(provider));
        }
        if (n > EvtSystemEventID && v[EvtSystemEventID].Type == EvtVarTypeUInt16) {
            evid = v[EvtSystemEventID].UInt16Val;
        }
        if (n > EvtSystemTimeCreated && v[EvtSystemTimeCreated].Type == EvtVarTypeFileTime) {
            c.key = v[EvtSystemTimeCreated].FileTimeVal;
            format_filetime(c.key, c.when, sizeof(c.when));
        }
        if (n > EvtSystemEventRecordId && v[EvtSystemEventRecordId].Type == EvtVarTypeUInt64) {
            recid = v[EvtSystemEventRecordId].UInt64Val;
        }
        if (n > EvtSystemChannel && v[EvtSystemChannel].Type == EvtVarTypeString) {
            w_to_ascii(v[EvtSystemChannel].StringVal, channel, sizeof(channel));
        }
    }
    pshort = strncmp(provider, "Microsoft-Windows-", 18) == 0 ? provider + 18 : provider;
    snprintf(c.source, sizeof(c.source), "%s / %s, Event ID %u, Record #%llu", channel, pshort,
             evid, (unsigned long long)recid);

    if (!render(NULL, ev, EvtRenderEventXml, &b->xml, &b->xmlcap, &used, &n)) {
        return 0;
    }
    w = (const wchar_t *)b->xml;
    wn = used / sizeof(wchar_t);
    if (b->asccap < wn + 1) {
        char *na = (char *)realloc(b->asc, wn + 1);
        if (!na) {
            return 0;
        }
        b->asc = na;
        b->asccap = wn + 1;
    }
    for (i = 0; i < wn && w[i]; i++) {
        b->asc[i] = (w[i] < 0x80) ? (char)w[i] : '?';
    }
    b->asc[i] = '\0';
    dr_scan_input((const uint8_t *)b->asc, i, on_record, &c, &fmt);
    return c.added;
}

/* Returns ERROR_SUCCESS or the Win32 error of EvtQuery/EvtNext. */
static DWORD query_path(EVT_HANDLE session, const wchar_t *path, DWORD flags, EVT_HANDLE sysctx,
                        render_bufs *b, dr_list *list, size_t *events, size_t *records)
{
    EVT_HANDLE q, evs[32];
    DWORD got, i, err = ERROR_SUCCESS;

    q = EvtQuery(session, path, WHEA_XPATH, flags | EvtQueryForwardDirection);
    if (!q) {
        return GetLastError();
    }
    for (;;) {
        if (!EvtNext(q, 32, evs, INFINITE, 0, &got)) {
            DWORD e = GetLastError();
            if (e != ERROR_NO_MORE_ITEMS) {
                err = e;
            }
            break;
        }
        for (i = 0; i < got; i++) {
            *records += process_event(evs[i], sysctx, b, list);
            (*events)++;
            EvtClose(evs[i]);
        }
    }
    EvtClose(q);
    return err;
}

static void report(int verbose, const char *what, DWORD err, size_t events, size_t records)
{
    if (err == ERROR_SUCCESS) {
        if (verbose) {
            fprintf(stderr, "[%s] %zu WHEA event(s), %zu new CPER record(s)\n", what, events, records);
        }
    } else if (err == ERROR_ACCESS_DENIED) {
        fprintf(stderr, "[%s] access denied - run from an elevated (Administrator) prompt\n", what);
    } else if (err == ERROR_EVT_CHANNEL_NOT_FOUND) {
        if (verbose) {
            fprintf(stderr, "[%s] channel not found\n", what);
        }
    } else {
        fprintf(stderr, "[%s] query failed, error %lu\n", what, (unsigned long)err);
    }
}

int dr_evt_collect(const dr_evt_opts *o, dr_list *list)
{
    EVT_HANDLE session = NULL, sysctx = NULL;
    render_bufs b;
    int ok = 0;
    wchar_t *wserver = NULL, *wuser = NULL, *wdomain = NULL, *wpass = NULL, *wfile = NULL;

    memset(&b, 0, sizeof(b));

    sysctx = EvtCreateRenderContext(0, NULL, EvtRenderContextSystem);
    if (!sysctx) {
        fprintf(stderr, "EvtCreateRenderContext failed, error %lu\n", (unsigned long)GetLastError());
        return 1;
    }

    if (o->computer) {
        EVT_RPC_LOGIN login;
        wserver = to_wide(o->computer);
        wuser = to_wide(o->user);
        wdomain = to_wide(o->domain);
        wpass = to_wide(o->password);
        memset(&login, 0, sizeof(login));
        login.Server = wserver;
        login.User = wuser;
        login.Domain = wdomain;
        login.Password = wpass;
        login.Flags = EvtRpcLoginAuthDefault;
        session = EvtOpenSession(EvtRpcLogin, &login, 0, 0);
        if (wpass) {
            SecureZeroMemory(wpass, wcslen(wpass) * sizeof(wchar_t));
        }
        if (!session) {
            fprintf(stderr, "Cannot open event log session to %s, error %lu\n", o->computer,
                    (unsigned long)GetLastError());
            goto done;
        }
    }

    if (o->file) {
        size_t ev = 0, rec = 0;
        DWORD err;
        wfile = to_wide(o->file);
        err = query_path(NULL, wfile, EvtQueryFilePath, sysctx, &b, list, &ev, &rec);
        report(o->verbose, o->file, err, ev, rec);
        ok = (err == ERROR_SUCCESS);
    } else {
        size_t ev = 0, rec = 0;
        DWORD err;

        err = query_path(session, L"System", EvtQueryChannelPath, sysctx, &b, list, &ev, &rec);
        report(o->verbose, "System", err, ev, rec);
        ok |= (err == ERROR_SUCCESS);

        ev = rec = 0;
        err = query_path(session, L"Microsoft-Windows-Kernel-WHEA/Errors", EvtQueryChannelPath,
                         sysctx, &b, list, &ev, &rec);
        if (err == ERROR_EVT_CHANNEL_NOT_FOUND) {
            ev = rec = 0;
            err = query_path(session, L"Microsoft-Windows-Kernel-WHEA", EvtQueryChannelPath,
                             sysctx, &b, list, &ev, &rec);
            report(o->verbose, "Microsoft-Windows-Kernel-WHEA", err, ev, rec);
        } else {
            report(o->verbose, "Microsoft-Windows-Kernel-WHEA/Errors", err, ev, rec);
        }
        ok |= (err == ERROR_SUCCESS);
    }

done:
    if (session) {
        EvtClose(session);
    }
    EvtClose(sysctx);
    free(b.sys);
    free(b.xml);
    free(b.asc);
    free(wserver);
    free(wuser);
    free(wdomain);
    free(wpass);
    free(wfile);
    return ok ? 0 : 1;
}

int dr_read_password(char *buf, size_t size)
{
    size_t n = 0;
    for (;;) {
        int c = _getch();
        if (c == '\r' || c == '\n' || c == EOF) {
            break;
        }
        if (c == 3) { /* Ctrl+C */
            SecureZeroMemory(buf, size);
            return 1;
        }
        if (c == '\b') {
            if (n) {
                n--;
            }
            continue;
        }
        if (c == 0 || c == 0xE0) { /* function / arrow key prefix */
            (void)_getch();
            continue;
        }
        if (n + 1 < size) {
            buf[n++] = (char)c;
        }
    }
    buf[n] = '\0';
    return 0;
}

#else /* !_WIN32 */

int dr_evt_collect(const dr_evt_opts *o, dr_list *list)
{
    (void)o;
    (void)list;
    fprintf(stderr, "Reading the Windows event log is only supported on Windows.\n"
                    "Use /b <file> or /x <hex> to decode raw CPER data.\n");
    return 1;
}

int dr_read_password(char *buf, size_t size)
{
    (void)buf;
    (void)size;
    return 1;
}

#endif
