/*
 * evtlog.h - collect WHEA error records from the Windows event log.
 */
#pragma once

#include "reclist.h"

typedef struct {
    const char *computer;   /* NULL = local machine */
    const char *user;       /* remote credentials (optional) */
    const char *domain;
    const char *password;
    const char *file;       /* exported .evtx, NULL = live log */
    int verbose;
} dr_evt_opts;

/* Returns 0 if at least one log source could be queried, nonzero otherwise.
 * Records are appended to list (de-duplicated). */
int dr_evt_collect(const dr_evt_opts *opts, dr_list *list);

/* Read a password from the console without echo. Returns 0 on success. */
int dr_read_password(char *buf, size_t size);
