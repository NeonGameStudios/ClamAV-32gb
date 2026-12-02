/*
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Tomasz Kojm, Trog
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 *
 */

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <stdbool.h>
#ifndef _WIN32
#include <sys/wait.h>
#include <sys/time.h>
#endif
#include <time.h>
#include <fcntl.h>
#ifdef HAVE_PWD_H
#include <pwd.h>
#endif
#include <errno.h>
#include "target.h"
#ifdef HAVE_SYS_PARAM_H
#include <sys/param.h>
#endif
#ifdef HAVE_MALLOC_H
#include <malloc.h>
#endif

#ifdef CL_THREAD_SAFE
#include <pthread.h>
#endif

#include <libxml/parser.h>

#ifndef _WIN32
#include <dlfcn.h>
#endif

#include "clamav.h"
#include "others.h"
#include "deferred-root.h"
#include "dconf.h"
#include "ram_owned_input.h"
#include "filetypes.h"
#include "regex/regex.h"
#include "matcher-ac.h"
#include "matcher-pcre.h"
#include "default.h"
#include "scanners.h"
#include "r89-pcre-trace.h"
#include "bytecode.h"
#include "bytecode_api_impl.h"
#include "cache.h"
#include "readdb.h"
#include "stats.h"
#include "json_api.h"
#include "mpool.h"

#ifdef _WIN32
#include "libgen.h"
#endif

#include "clamav_rust.h"

cl_unrar_error_t (*cli_unrar_open)(const char *filename, void **hArchive, char **comment, uint32_t *comment_size, uint8_t debug_flag);
cl_unrar_error_t (*cli_unrar_peek_file_header)(void *hArchive, unrar_metadata_t *file_metadata);
cl_unrar_error_t (*cli_unrar_extract_file)(void *hArchive, const char *destPath, char *outputBuffer);
cl_unrar_error_t (*cli_unrar_skip_file)(void *hArchive);
cl_unrar_error_t (*cli_unrar_extract_file_ex)(void *hArchive, const char *destPath, char *outputBuffer,
                                              cl_unrar_progress_callback_t progress, void *progress_context,
                                              uint64_t output_limit);
cl_unrar_error_t (*cli_unrar_skip_file_ex)(void *hArchive, cl_unrar_progress_callback_t progress,
                                           void *progress_context);
cl_unrar_error_t (*cli_unrar_close_ex)(void *hArchive);
void (*cli_unrar_close)(void *hArchive);

int have_rar             = 0;
static int is_rar_inited = 0;

#ifndef UNRAR_LINKED
#define PASTE2(a, b) a #b
#define PASTE(a, b) PASTE2(a, b)

#ifdef _WIN32

static void *load_module(const char *name, const char *featurename)
{
    HMODULE rhandle = NULL;
    char modulename[512];
    size_t i;

    /*
     * For Windows, just try a standard LoadLibraryA() with each of the different possible suffixes.
     * For more information on the DLL search order, see:
     *  https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order
     */
    cli_dbgmsg("searching for %s\n", featurename);

    snprintf(modulename, sizeof(modulename), "%s%s", name, LT_MODULE_EXT);

    rhandle = LoadLibraryA(modulename);
    if (NULL == rhandle) {
        char *err = NULL;

        DWORD lasterr = GetLastError();
        if (0 < lasterr) {
            FormatMessageA(
                FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS,
                NULL,
                lasterr,
                MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                (LPTSTR)&err,
                0,
                NULL);
        }

        if (NULL == err) {
            cli_dbgmsg("Cannot LoadLibraryA %s: Unknown error - %s support unavailable\n", name, featurename);
        } else {
            cli_dbgmsg("Cannot LoadLibraryA %s: %s - %s support unavailable\n", name, err, featurename);
            LocalFree(err);
        }

        goto done;
    }

    cli_dbgmsg("%s support loaded from %s\n", featurename, modulename);

done:

    return (void *)rhandle;
}

#else

static void *load_module(const char *name, const char *featurename)
{
    static const char *suffixes[] = {
        LT_MODULE_EXT "." LIBCLAMAV_FULLVER,
        PASTE(LT_MODULE_EXT ".", LIBCLAMAV_MAJORVER),
        LT_MODULE_EXT,
        "." LT_LIBEXT};
    void *rhandle                = NULL;
    char *tokenized_library_path = NULL;
    char *ld_library_path        = NULL;
    const char *err;

    char modulename[512];
    size_t i;

    /*
     * First try using LD_LIBRARY_PATH environment variable for the path.
     * We do this first because LD_LIBRARY_PATH is intended as an option to override the installed library path.
     *
     * We don't do this for Windows because Windows doesn't have an equivalent to LD_LIBRARY_PATH
     * and because LoadLibraryA() will search the executable's folder, which works for the unit tests.
     */
#ifdef _AIX
    ld_library_path = getenv("LIBPATH");
#else
    ld_library_path = getenv("LD_LIBRARY_PATH");
#endif
    if (NULL != ld_library_path && strlen(ld_library_path) > 0) {
#define MAX_LIBRARY_PATHS 10
        size_t token_index;
        size_t tokens_count;
        const char *tokens[MAX_LIBRARY_PATHS];

        /*
         * LD_LIBRARY_PATH may be a colon-separated list of directories.
         * Tokenize the list and try to load the library from each directory.
         */
        tokenized_library_path = strdup(ld_library_path);
        tokens_count           = cli_strtokenize(tokenized_library_path, ':', MAX_LIBRARY_PATHS, tokens);

        for (token_index = 0; token_index < tokens_count; token_index++) {
            cli_dbgmsg("searching for %s, LD_LIBRARY_PATH: %s\n", featurename, tokens[token_index]);

            for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
#ifdef _AIX
                snprintf(modulename, sizeof(modulename),
                         "%s%s(%s%s.%d)",
                         name, ".a", name, LT_MODULE_EXT, LIBCLAMAV_MAJORVER);
#else
                snprintf(modulename, sizeof(modulename),
                         "%s" PATHSEP "%s%s",
                         tokens[token_index], name, suffixes[i]);
#endif
                rhandle = dlopen(modulename, RTLD_NOW);
                if (NULL != rhandle) {
                    cli_dbgmsg("%s support loaded from %s\n", featurename, modulename);
                    goto done;
                }

                cli_dbgmsg("searching for %s: %s not found\n", featurename, modulename);
            }
        }
    }

    /*
     * Search in "<prefix>/lib" checking with each of the different possible suffixes.
     */
    cli_dbgmsg("searching for %s, user-searchpath: %s\n", featurename, SEARCH_LIBDIR);

    for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
#ifdef _AIX
        snprintf(modulename, sizeof(modulename),
                 "%s%s(%s%s.%d)",
                 name, ".a", name, LT_MODULE_EXT, LIBCLAMAV_MAJORVER);
#else
        snprintf(modulename, sizeof(modulename),
                 "%s" PATHSEP "%s%s",
                 SEARCH_LIBDIR, name, suffixes[i]);
#endif
        rhandle = dlopen(modulename, RTLD_NOW);
        if (NULL != rhandle) {
            cli_dbgmsg("%s support loaded from %s\n", featurename, modulename);
            goto done;
        }

        cli_dbgmsg("searching for %s: %s not found\n", featurename, modulename);
    }

    err = dlerror();
    if (NULL == err) {
        cli_dbgmsg("Cannot dlopen %s: Unknown error - %s support unavailable\n", name, featurename);
    } else {
        cli_dbgmsg("Cannot dlopen %s: %s - %s support unavailable\n", name, err, featurename);
    }

done:

    free(tokenized_library_path);

    return (void *)rhandle;
}

#endif

#ifdef _WIN32

static void *get_module_function(HMODULE handle, const char *name)
{
    void *procAddress = NULL;
    procAddress       = GetProcAddress(handle, name);
    if (NULL == procAddress) {
        char *err     = NULL;
        DWORD lasterr = GetLastError();
        if (0 < lasterr) {
            FormatMessageA(
                FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS,
                NULL,
                lasterr,
                MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                (LPSTR)&err,
                0,
                NULL);
        }
        if (NULL == err) {
            cli_warnmsg("Failed to get function \"%s\": Unknown error.\n", name);
        } else {
            cli_warnmsg("Failed to get function \"%s\": %s\n", name, err);
            LocalFree(err);
        }
    }
    return procAddress;
}

#else  // !_WIN32

static void *get_module_function(void *handle, const char *name)
{
    void *procAddress = NULL;
    procAddress       = dlsym(handle, name);
    if (NULL == procAddress) {
        const char *err = dlerror();
        if (NULL == err) {
            cli_warnmsg("Failed to get function \"%s\": Unknown error.\n", name);
        } else {
            cli_warnmsg("Failed to get function \"%s\": %s\n", name, err);
        }
    }
    return procAddress;
}
#endif // !_WIN32
#endif // !UNRAR_LINKED

static void rarload(void)
{
#ifndef UNRAR_LINKED
#ifdef _WIN32
    HMODULE rhandle = NULL;
#else
    void *rhandle = NULL;
#endif
#endif

    if (is_rar_inited) return;
    is_rar_inited = 1;

    if (have_rar) return;

#ifdef UNRAR_LINKED
    cli_unrar_open             = unrar_open;
    cli_unrar_peek_file_header = unrar_peek_file_header;
    cli_unrar_extract_file     = unrar_extract_file;
    cli_unrar_skip_file        = unrar_skip_file;
    cli_unrar_extract_file_ex  = unrar_extract_file_ex;
    cli_unrar_skip_file_ex     = unrar_skip_file_ex;
    cli_unrar_close_ex         = unrar_close_ex;
    cli_unrar_close            = unrar_close;
#else
    rhandle = load_module("libclamunrar_iface", "unrar");
    if (NULL == rhandle)
        return;

    if ((NULL == (cli_unrar_open = (cl_unrar_error_t(*)(const char *, void **, char **, uint32_t *, uint8_t))get_module_function(rhandle, "libclamunrar_iface_LTX_unrar_open"))) ||
        (NULL == (cli_unrar_peek_file_header = (cl_unrar_error_t(*)(void *, unrar_metadata_t *))get_module_function(rhandle, "libclamunrar_iface_LTX_unrar_peek_file_header"))) ||
        (NULL == (cli_unrar_extract_file = (cl_unrar_error_t(*)(void *, const char *, char *))get_module_function(rhandle, "libclamunrar_iface_LTX_unrar_extract_file"))) ||
        (NULL == (cli_unrar_skip_file = (cl_unrar_error_t(*)(void *))get_module_function(rhandle, "libclamunrar_iface_LTX_unrar_skip_file"))) ||
        (NULL == (cli_unrar_extract_file_ex = (cl_unrar_error_t(*)(void *, const char *, char *, cl_unrar_progress_callback_t, void *, uint64_t))get_module_function(rhandle, "libclamunrar_iface_LTX_unrar_extract_file_ex"))) ||
        (NULL == (cli_unrar_skip_file_ex = (cl_unrar_error_t(*)(void *, cl_unrar_progress_callback_t, void *))get_module_function(rhandle, "libclamunrar_iface_LTX_unrar_skip_file_ex"))) ||
        (NULL == (cli_unrar_close_ex = (cl_unrar_error_t(*)(void *))get_module_function(rhandle, "libclamunrar_iface_LTX_unrar_close_ex"))) ||
        (NULL == (cli_unrar_close = (void (*)(void *))get_module_function(rhandle, "libclamunrar_iface_LTX_unrar_close")))) {

        cli_warnmsg("Failed to load function from UnRAR module\n");
        cli_warnmsg("Version mismatch?\n");
        cli_warnmsg("UnRAR support unavailable\n");
        return;
    }
#endif

    have_rar = 1;
}

void cl_debug(void)
{
    cli_debug_flag = 1;
}

void cl_always_gen_section_hash(void)
{
    cli_always_gen_section_hash = 1;
}

unsigned int cl_retflevel(void)
{
    return CL_FLEVEL;
}

const char *cl_strerror(cl_error_t clerror)
{
    switch (clerror) {
        /* libclamav specific codes */
        case CL_CLEAN:
            return "No viruses detected";
        case CL_VIRUS:
            return "Virus(es) detected";
        case CL_ENULLARG:
            return "Null argument passed to function";
        case CL_EARG:
            return "Invalid argument passed to function";
        case CL_EMALFDB:
            return "Malformed database";
        case CL_ECVD:
            return "Broken or not a CVD file";
        case CL_EVERIFY:
            return "Can't verify database integrity";
        case CL_EUNPACK:
            return "Can't unpack some data";
        case CL_EPARSE: /* like CL_EFORMAT but reported outside magicscan() */
            return "Can't parse data";

        /* I/O and memory errors */
        case CL_EOPEN:
            return "Can't open file or directory";
        case CL_ECREAT:
            return "Can't create new file";
        case CL_EUNLINK:
            return "Can't unlink file";
        case CL_ESTAT:
            return "Can't get file status";
        case CL_EREAD:
            return "Can't read file";
        case CL_ESEEK:
            return "Can't set file offset";
        case CL_EWRITE:
            return "Can't write to file";
        case CL_EDUP:
            return "Can't duplicate file descriptor";
        case CL_EACCES:
            return "Can't access file";
        case CL_ETMPFILE:
            return "Can't create temporary file";
        case CL_ETMPDIR:
            return "Can't create temporary directory";
        case CL_EMAP:
            return "Can't map file into memory";
        case CL_EMEM:
            return "Can't allocate memory";
        case CL_ETIMEOUT:
            return "Exceeded time limit";
        case CL_ERESOURCE:
            return "Shared scan resource limit exceeded";
        /* internal (needed for debug messages) */
        case CL_BREAK:
            return "Process aborted";
        case CL_EMAXREC:
            return "Exceeded max recursion depth";
        case CL_EMAXSIZE:
            return "Exceeded max scan size";
        case CL_EMAXFILES:
            return "Exceeded max scan files";
        case CL_EFORMAT:
            return "Bad format or broken data";
        case CL_EBYTECODE:
            return "Error during bytecode execution";
        case CL_EBYTECODE_TESTFAIL:
            return "Failure in bytecode testmode";
        case CL_ELOCK:
            return "Mutex lock failed";
        case CL_EBUSY:
            return "Scanner still active";
        case CL_ESTATE:
            return "Bad state (engine not initialized, or already initialized)";
        case CL_VERIFIED:
            return "The scanned object was verified and deemed trusted";
        case CL_ERROR:
            return "Unspecified error";
        default:
            return "Unknown error code";
    }
}

cl_error_t cl_init(unsigned int initoptions)
{
    cl_error_t rc;
    struct timeval tv;
    unsigned int pid = (unsigned int)getpid();

    UNUSEDPARAM(initoptions);

    /* Rust logging initialization */
    if (!clrs_log_init()) {
        cli_dbgmsg("Unexpected problem occurred while setting up rust logging... continuing without rust logging. \
                    Please submit an issue to https://github.com/Cisco-Talos/clamav");
    }

    cl_initialize_crypto();

    rarload();

    gettimeofday(&tv, (struct timezone *)0);
    srand(pid + tv.tv_usec * (pid + 1) + clock());
    rc = bytecode_init();
    if (rc)
        return rc;

    xmlInitParser();

    return CL_SUCCESS;
}

struct cl_engine *cl_engine_new(void)
{
    cl_error_t status = CL_ERROR;

    struct cl_engine *new = NULL;
    cli_intel_t *intel    = NULL;
    char *cvdcertsdir     = NULL;

    new = (struct cl_engine *)calloc(1, sizeof(struct cl_engine));
    if (!new) {
        cli_errmsg("cl_engine_new: Can't allocate memory for cl_engine\n");
        goto done;
    }

    /* Setup default limits */
    new->maxscantime         = CLI_DEFAULT_TIMELIMIT;
    new->maxscansize         = CLI_DEFAULT_MAXSCANSIZE;
    new->maxfilesize         = CLI_DEFAULT_MAXFILESIZE;
    new->max_recursion_level = CLI_DEFAULT_MAXRECLEVEL;
    new->maxfiles            = CLI_DEFAULT_MAXFILES;
    new->min_cc_count        = CLI_DEFAULT_MIN_CC_COUNT;
    new->min_ssn_count       = CLI_DEFAULT_MIN_SSN_COUNT;
    /* Engine Max sizes */
    new->maxembeddedpe      = CLI_DEFAULT_MAXEMBEDDEDPE;
    new->maxhtmlnormalize   = CLI_DEFAULT_MAXHTMLNORMALIZE;
    new->maxhtmlnotags      = CLI_DEFAULT_MAXHTMLNOTAGS;
    new->maxscriptnormalize = CLI_DEFAULT_MAXSCRIPTNORMALIZE;
    new->maxziptypercg      = CLI_DEFAULT_MAXZIPTYPERCG;
    new->maxmatcherwork     = CLI_DEFAULT_MAX_MATCHER_WORK;
    new->maxtemporarysize   = CLI_DEFAULT_MAX_TEMPORARY_SIZE;
    new->maxcontiguoussize  = CLI_DEFAULT_MAX_CONTIGUOUS_SIZE;
    new->cache_size         = CLI_DEFAULT_CACHE_SIZE;

    new->bytecode_security = CL_BYTECODE_TRUST_SIGNED;
    /* 5 seconds timeout */
    new->bytecode_timeout = 60000;
    new->bytecode_mode    = CL_BYTECODE_MODE_AUTO;
    new->refcount         = 1;
    new->ac_only          = 0;
    new->ac_mindepth      = CLI_DEFAULT_AC_MINDEPTH;
    new->ac_maxdepth      = CLI_DEFAULT_AC_MAXDEPTH;

    /* Enable FIPS limits if the linked OpenSSL library is in FIPS mode. */
#if OPENSSL_VERSION_MAJOR >= 3
    if (EVP_default_properties_is_fips_enabled(NULL)) new->engine_options |= ENGINE_OPTIONS_FIPS_LIMITS;
#else
    if (FIPS_mode()) new->engine_options |= ENGINE_OPTIONS_FIPS_LIMITS;
#endif

#ifdef USE_MPOOL
    if (!(new->mempool = mpool_create())) {
        cli_errmsg("cl_engine_new: Can't allocate memory for memory pool\n");
        goto done;
    }
#endif

    new->root = MPOOL_CALLOC(new->mempool, CLI_MTARGETS, sizeof(struct cli_matcher *));
    if (!new->root) {
        cli_errmsg("cl_engine_new: Can't allocate memory for roots\n");
        goto done;
    }

    new->dconf = cli_mpool_dconf_init(new->mempool);
    if (!new->dconf) {
        cli_errmsg("cl_engine_new: Can't initialize dynamic configuration\n");
        goto done;
    }

    new->pwdbs = MPOOL_CALLOC(new->mempool, CLI_PWDB_COUNT, sizeof(struct cli_pwdb *));
    if (!new->pwdbs) {
        cli_errmsg("cl_engine_new: Can't initialize password databases\n");
        goto done;
    }

    crtmgr_init(&(new->cmgr));
    if (crtmgr_add_roots(new, &(new->cmgr), 0)) {
        cli_errmsg("cl_engine_new: Can't initialize root certificates\n");
        goto done;
    }

    /* Set up default stats/intel gathering callbacks */
    intel = calloc(1, sizeof(cli_intel_t));
    if ((intel)) {
#ifdef CL_THREAD_SAFE
        if (pthread_mutex_init(&(intel->mutex), NULL)) {
            cli_errmsg("cli_engine_new: Cannot initialize stats gathering mutex\n");
            goto done;
        }
#endif
        intel->engine     = new;
        intel->maxsamples = STATS_MAX_SAMPLES;
        intel->maxmem     = STATS_MAX_MEM;
        intel->timeout    = 10;
        new->stats_data   = intel;
    } else {
        new->stats_data = NULL;
    }

    new->cb_stats_add_sample      = NULL;
    new->cb_stats_submit          = NULL;
    new->cb_stats_flush           = clamav_stats_flush;
    new->cb_stats_remove_sample   = clamav_stats_remove_sample;
    new->cb_stats_decrement_count = clamav_stats_decrement_count;
    new->cb_stats_get_num         = clamav_stats_get_num;
    new->cb_stats_get_size        = clamav_stats_get_size;
    new->cb_stats_get_hostid      = clamav_stats_get_hostid;

    /* Setup raw disk image max settings */
    new->maxpartitions = CLI_DEFAULT_MAXPARTITIONS;

    /* Engine max settings */
    new->maxiconspe = CLI_DEFAULT_MAXICONSPE;
    new->maxrechwp3 = CLI_DEFAULT_MAXRECHWP3;

    /* PCRE matching limitations */
    new->pcre_match_limit    = CLI_DEFAULT_PCRE_MATCH_LIMIT;
    new->pcre_recmatch_limit = CLI_DEFAULT_PCRE_RECMATCH_LIMIT;
    new->pcre_max_filesize   = CLI_DEFAULT_PCRE_MAX_FILESIZE;

#ifdef HAVE_YARA

    /* YARA */
    if (cli_yara_init(new) != CL_SUCCESS) {
        cli_errmsg("cli_engine_new: failed to initialize YARA\n");
        goto done;
    }

#endif

    // Check if the CVD_CERTS_DIR environment variable is set
    cvdcertsdir = getenv("CVD_CERTS_DIR");
    if (NULL == cvdcertsdir) {
#ifdef _WIN32
        // On Windows, CERTSDIR is NOT defined in clamav-config.h.
        // So instead we'll use the certs directory next to the module file.
        char module_path[MAX_PATH]     = "";
        char certs_directory[MAX_PATH] = "";
        char *dir;
        DWORD get_module_name_ret;

        get_module_name_ret = GetModuleFileNameA(NULL, module_path, sizeof(module_path));
        if (0 == get_module_name_ret) {
            cli_errmsg("cl_engine_new: Can't get module file name\n");
            goto done;
        }

        // Ensure null-termination before using dirname()
        module_path[sizeof(module_path) - 1] = '\0';
        dir                                  = dirname(module_path);

        // set the certs directory to be the module directory + certs
        snprintf(certs_directory, sizeof(certs_directory), "%s\\certs", dir);

        cvdcertsdir = certs_directory;
#else
        cvdcertsdir = CERTSDIR;
#endif
    }
    new->certs_directory = CLI_MPOOL_STRDUP(new->mempool, cvdcertsdir);

    status = CL_SUCCESS;
    cli_dbgmsg("Initialized %s engine\n", cl_retver());

done:
    if (CL_SUCCESS != status) {
        if (NULL != new) {
            if (NULL != new->mempool) {
                if (NULL != new->certs_directory) {
                    MPOOL_FREE(new->mempool, new->certs_directory);
                }
                if (NULL != new->pwdbs) {
                    MPOOL_FREE(new->mempool, new->pwdbs);
                }
                if (NULL != new->dconf) {
                    MPOOL_FREE(new->mempool, new->dconf);
                }
                if (NULL != new->root) {
                    MPOOL_FREE(new->mempool, new->root);
                }
#ifdef USE_MPOOL
                mpool_destroy(new->mempool);
#endif
            }
            free(new);
            new = NULL;
        }
        if (NULL != intel) {
            free(intel);
        }
    }

    return new;
}

static cl_error_t cli_validate_maxfilesize(uint64_t requested, uint64_t *validated)
{
    if (!validated)
        return CL_ENULLARG;

    if (requested == 0) {
        *validated = CLI_MAX_LARGE_FILESIZE;
        return CL_SUCCESS;
    }

    if (requested > CLI_MAX_LARGE_FILESIZE) {
        cli_errmsg("MaxFileSize: values above 32 GiB are not supported\n");
        return CL_EARG;
    }

    *validated = requested;
    return CL_SUCCESS;
}

static cl_error_t cli_validate_pcre_maxfilesize(uint64_t requested, uint64_t *validated)
{
    if (!validated)
        return CL_ENULLARG;

    if (requested == 0 || requested > (uint64_t)CLI_MAX_PCRE_CONTIGUOUS_FILESIZE) {
        *validated = (uint64_t)CLI_MAX_PCRE_CONTIGUOUS_FILESIZE;
        return CL_SUCCESS;
    }

    *validated = requested;
    return CL_SUCCESS;
}

static cl_error_t cli_validate_32g_limit(const char *name, uint64_t requested)
{
    if (requested > CLI_MAX_LARGE_FILESIZE) {
        cli_errmsg("%s: values above 32 GiB are not supported\n", name);
        return CL_EARG;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_validate_32g_nonnegative(const char *name,
                                               long long requested,
                                               uint64_t *validated)
{
    if (!validated)
        return CL_ENULLARG;

    if (requested < 0 || (uint64_t)requested > CLI_MAX_LARGE_FILESIZE) {
        cli_errmsg("%s: values must be between 0 and 32 GiB\n", name);
        return CL_EARG;
    }

    *validated = (uint64_t)requested;
    return CL_SUCCESS;
}

static cl_error_t cli_validate_resource_limit(const char *name,
                                              long long requested,
                                              uint64_t ceiling,
                                              uint64_t default_value,
                                              uint64_t *validated)
{
    if (!validated)
        return CL_ENULLARG;

    if (requested < 0 || (uint64_t)requested > ceiling) {
        cli_errmsg("%s: value must be between 0 and " STDu64 " bytes\n", name, ceiling);
        return CL_EARG;
    }

    *validated = requested == 0 ? default_value : (uint64_t)requested;
    return CL_SUCCESS;
}

static cl_error_t cli_validate_u32_setting(const char *name, long long requested, uint32_t *validated)
{
    if (!validated)
        return CL_ENULLARG;

    if (requested < 0 || (uint64_t)requested > UINT32_MAX) {
        cli_errmsg("%s: value must be between 0 and " STDu64 "\n", name, (uint64_t)UINT32_MAX);
        return CL_EARG;
    }

    *validated = (uint32_t)requested;
    return CL_SUCCESS;
}

static cl_error_t cli_validate_u8_setting(const char *name, long long requested, uint8_t *validated)
{
    if (!validated)
        return CL_ENULLARG;

    if (requested < 0 || (uint64_t)requested > UINT8_MAX) {
        cli_errmsg("%s: value must be between 0 and %u\n", name, (unsigned)UINT8_MAX);
        return CL_EARG;
    }

    *validated = (uint8_t)requested;
    return CL_SUCCESS;
}

/* Keep the 64-GiB certified/default budget; permit a separately configured,
 * bounded logical scan budget for nested RAM-resident archive views. */
#define CLI_MAX_CONFIGURABLE_LOGICAL_SCAN_SIZE ((uint64_t)128 * 1024 * 1024 * 1024)

cl_error_t cl_engine_set_num(struct cl_engine *engine, enum cl_engine_field field, long long num)
{
    cl_error_t ret;
    uint32_t value32;
    uint8_t value8;

    if (!engine)
        return CL_ENULLARG;

    switch (field) {
        case CL_ENGINE_MAX_SCANSIZE:
            if (num < 0 || (uint64_t)num > CLI_MAX_CONFIGURABLE_LOGICAL_SCAN_SIZE) {
                cli_errmsg("MaxScanSize: values must be between 0 and 128 GiB\n");
                return CL_EARG;
            }
            engine->maxscansize = (uint64_t)num;
            break;
        case CL_ENGINE_MAX_FILESIZE:
            if (num < 0) {
                cli_errmsg("MaxFileSize: negative values are not allowed\n");
                return CL_EARG;
            }
            ret = cli_validate_maxfilesize((uint64_t)num, &engine->maxfilesize);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MAX_RECURSION:
            ret = cli_validate_u32_setting("MaxRecursion", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (!value32) {
                cli_warnmsg("MaxRecursion: the value of 0 is not allowed, using default: %u\n", CLI_DEFAULT_MAXRECLEVEL);
                engine->max_recursion_level = CLI_DEFAULT_MAXRECLEVEL;
            } else
                engine->max_recursion_level = value32;
            break;
        case CL_ENGINE_MAX_FILES:
            ret = cli_validate_u32_setting("MaxFiles", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->maxfiles = value32;
            break;
        case CL_ENGINE_MAX_EMBEDDEDPE:
            ret = cli_validate_32g_nonnegative("MaxEmbeddedPE", num, &engine->maxembeddedpe);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MAX_HTMLNORMALIZE:
            ret = cli_validate_32g_nonnegative("MaxHTMLNormalize", num, &engine->maxhtmlnormalize);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MAX_HTMLNOTAGS:
            ret = cli_validate_32g_nonnegative("MaxHTMLNoTags", num, &engine->maxhtmlnotags);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MAX_SCRIPTNORMALIZE:
            ret = cli_validate_32g_nonnegative("MaxScriptNormalize", num, &engine->maxscriptnormalize);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MAX_ZIPTYPERCG:
            ret = cli_validate_32g_nonnegative("MaxZipTypeRcg", num, &engine->maxziptypercg);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MAX_MATCHER_WORK:
            ret = cli_validate_resource_limit("MaxMatcherWork", num, CLI_MAX_MATCHER_WORK,
                                              CLI_DEFAULT_MAX_MATCHER_WORK, &engine->maxmatcherwork);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MAX_TEMPORARY_SIZE:
            ret = cli_validate_resource_limit("MaxTemporarySize", num, CLI_MAX_TEMPORARY_SIZE,
                                              CLI_DEFAULT_MAX_TEMPORARY_SIZE, &engine->maxtemporarysize);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MAX_CONTIGUOUS_SIZE:
            ret = cli_validate_resource_limit("MaxContiguousSize", num, CLI_MAX_CONTIGUOUS_SIZE,
                                              CLI_DEFAULT_MAX_CONTIGUOUS_SIZE, &engine->maxcontiguoussize);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_MIN_CC_COUNT:
            ret = cli_validate_u32_setting("MinCCCount", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->min_cc_count = value32;
            break;
        case CL_ENGINE_MIN_SSN_COUNT:
            ret = cli_validate_u32_setting("MinSSNCount", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->min_ssn_count = value32;
            break;
        case CL_ENGINE_DB_OPTIONS:
        case CL_ENGINE_DB_VERSION:
        case CL_ENGINE_DB_TIME:
            cli_warnmsg("cl_engine_set_num: The field is read only\n");
            return CL_EARG;
        case CL_ENGINE_AC_ONLY:
            ret = cli_validate_u32_setting("ACOnly", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->ac_only = value32;
            break;
        case CL_ENGINE_AC_MINDEPTH:
            ret = cli_validate_u8_setting("ACMinDepth", num, &value8);
            if (ret != CL_SUCCESS)
                return ret;
            engine->ac_mindepth = value8;
            break;
        case CL_ENGINE_AC_MAXDEPTH:
            ret = cli_validate_u8_setting("ACMaxDepth", num, &value8);
            if (ret != CL_SUCCESS)
                return ret;
            engine->ac_maxdepth = value8;
            break;
        case CL_ENGINE_KEEPTMP:
            ret = cli_validate_u32_setting("KeepTemporary", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->keeptmp = value32;
            break;
        case CL_ENGINE_TMPDIR_RECURSION:
            ret = cli_validate_u32_setting("TmpDirRecursion", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32)
                engine->engine_options |= ENGINE_OPTIONS_TMPDIR_RECURSION;
            else
                engine->engine_options &= ~(ENGINE_OPTIONS_TMPDIR_RECURSION);
            break;
        case CL_ENGINE_FORCETODISK:
            ret = cli_validate_u32_setting("ForceToDisk", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32)
                engine->engine_options |= ENGINE_OPTIONS_FORCE_TO_DISK;
            else
                engine->engine_options &= ~(ENGINE_OPTIONS_FORCE_TO_DISK);
            break;
        case CL_ENGINE_BYTECODE_SECURITY:
            if (engine->dboptions & CL_DB_COMPILED) {
                cli_errmsg("cl_engine_set_num: CL_ENGINE_BYTECODE_SECURITY cannot be set after engine was compiled\n");
                return CL_EARG;
            }
            ret = cli_validate_u32_setting("BytecodeSecurity", num, &value32);
            if (ret != CL_SUCCESS || value32 > CL_BYTECODE_TRUST_NOTHING)
                return CL_EARG;
            engine->bytecode_security = (enum bytecode_security)value32;
            break;
        case CL_ENGINE_BYTECODE_TIMEOUT:
            ret = cli_validate_u32_setting("BytecodeTimeout", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->bytecode_timeout = value32;
            break;
        case CL_ENGINE_BYTECODE_MODE:
            if (engine->dboptions & CL_DB_COMPILED) {
                cli_errmsg("cl_engine_set_num: CL_ENGINE_BYTECODE_MODE cannot be set after engine was compiled\n");
                return CL_EARG;
            }
            ret = cli_validate_u32_setting("BytecodeMode", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32 == CL_BYTECODE_MODE_OFF || value32 > CL_BYTECODE_MODE_TEST) {
                cli_errmsg("cl_engine_set_num: CL_BYTECODE_MODE_OFF is not settable, use dboptions to turn off!\n");
                return CL_EARG;
            }
            engine->bytecode_mode = (enum bytecode_mode)value32;
            if (value32 == CL_BYTECODE_MODE_TEST)
                cli_infomsg(NULL, "bytecode engine in test mode\n");
            break;
        case CL_ENGINE_DISABLE_CACHE:
            ret = cli_validate_u32_setting("DisableCache", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32) {
                engine->engine_options |= ENGINE_OPTIONS_DISABLE_CACHE;
            } else {
                engine->engine_options &= ~(ENGINE_OPTIONS_DISABLE_CACHE);
                if (!(engine->cache)) {
                    ret = clean_cache_init(engine);
                    if (ret != CL_SUCCESS) {
                        cli_errmsg("cl_engine_set_num: clean_cache_init failed with error %s\n", cl_strerror(ret));
                        return ret;
                    }
                }
            }
            break;
        case CL_ENGINE_CACHE_SIZE:
            ret = cli_validate_u32_setting("CacheSize", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32) {
                engine->cache_size = value32;
            }
            break;
        case CL_ENGINE_DISABLE_PE_STATS:
            ret = cli_validate_u32_setting("DisablePEStats", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32) {
                engine->engine_options |= ENGINE_OPTIONS_DISABLE_PE_STATS;
            } else {
                engine->engine_options &= ~(ENGINE_OPTIONS_DISABLE_PE_STATS);
            }
            break;
        case CL_ENGINE_STATS_TIMEOUT:
            ret = cli_validate_u32_setting("StatsTimeout", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if ((engine->stats_data)) {
                cli_intel_t *intel = (cli_intel_t *)(engine->stats_data);

                intel->timeout = value32;
            }
            break;
        case CL_ENGINE_MAX_PARTITIONS:
            ret = cli_validate_u32_setting("MaxPartitions", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->maxpartitions = value32;
            break;
        case CL_ENGINE_MAX_ICONSPE:
            ret = cli_validate_u32_setting("MaxIconsPE", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->maxiconspe = value32;
            break;
        case CL_ENGINE_MAX_RECHWP3:
            ret = cli_validate_u32_setting("MaxRecHWP3", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            engine->maxrechwp3 = value32;
            break;
        case CL_ENGINE_MAX_SCANTIME:
            if (num < 0 || (uint64_t)num > UINT32_MAX) {
                cli_errmsg("MaxScanTime: value does not fit the supported uint32 range\n");
                return CL_EARG;
            }
            engine->maxscantime = (uint32_t)num;
            break;
        case CL_ENGINE_PCRE_MATCH_LIMIT:
            if (num < 0)
                return CL_EARG;
            engine->pcre_match_limit = (uint64_t)num;
            break;
        case CL_ENGINE_PCRE_RECMATCH_LIMIT:
            if (num < 0)
                return CL_EARG;
            engine->pcre_recmatch_limit = (uint64_t)num;
            break;
        case CL_ENGINE_PCRE_MAX_FILESIZE:
            if (num < 0) {
                cli_errmsg("PCREMaxFileSize: negative values are not allowed\n");
                return CL_EARG;
            }
            ret = cli_validate_pcre_maxfilesize((uint64_t)num, &engine->pcre_max_filesize);
            if (ret != CL_SUCCESS)
                return ret;
            break;
        case CL_ENGINE_DISABLE_PE_CERTS:
            ret = cli_validate_u32_setting("DisablePECerts", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32) {
                engine->engine_options |= ENGINE_OPTIONS_DISABLE_PE_CERTS;
            } else {
                engine->engine_options &= ~(ENGINE_OPTIONS_DISABLE_PE_CERTS);
            }
            break;
        case CL_ENGINE_PE_DUMPCERTS:
            ret = cli_validate_u32_setting("PEDumpCerts", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32) {
                engine->engine_options |= ENGINE_OPTIONS_PE_DUMPCERTS;
            } else {
                engine->engine_options &= ~(ENGINE_OPTIONS_PE_DUMPCERTS);
            }
            break;
        case CL_ENGINE_FIPS_LIMITS:
            ret = cli_validate_u32_setting("FIPSLimits", num, &value32);
            if (ret != CL_SUCCESS)
                return ret;
            if (value32) {
                engine->engine_options |= ENGINE_OPTIONS_FIPS_LIMITS;
            } else {
                engine->engine_options &= ~(ENGINE_OPTIONS_FIPS_LIMITS);
            }
            break;
        default:
            cli_errmsg("cl_engine_set_num: Incorrect field number\n");
            return CL_EARG;
    }

    return CL_SUCCESS;
}

long long cl_engine_get_num(const struct cl_engine *engine, enum cl_engine_field field, int *err)
{
    if (!engine) {
        cli_errmsg("cl_engine_get_num: engine == NULL\n");
        if (err)
            *err = CL_ENULLARG;
        return -1;
    }

    if (err)
        *err = CL_SUCCESS;

    switch (field) {
        case CL_ENGINE_DB_OPTIONS:
            return engine->dboptions;
        case CL_ENGINE_MAX_SCANSIZE:
            return engine->maxscansize;
        case CL_ENGINE_MAX_FILESIZE:
            return engine->maxfilesize;
        case CL_ENGINE_MAX_RECURSION:
            return engine->max_recursion_level;
        case CL_ENGINE_MAX_FILES:
            return engine->maxfiles;
        case CL_ENGINE_MAX_EMBEDDEDPE:
            return engine->maxembeddedpe;
        case CL_ENGINE_MAX_HTMLNORMALIZE:
            return engine->maxhtmlnormalize;
        case CL_ENGINE_MAX_HTMLNOTAGS:
            return engine->maxhtmlnotags;
        case CL_ENGINE_MAX_SCRIPTNORMALIZE:
            return engine->maxscriptnormalize;
        case CL_ENGINE_MAX_ZIPTYPERCG:
            return engine->maxziptypercg;
        case CL_ENGINE_MIN_CC_COUNT:
            return engine->min_cc_count;
        case CL_ENGINE_MIN_SSN_COUNT:
            return engine->min_ssn_count;
        case CL_ENGINE_DB_VERSION:
            return engine->dbversion[0];
        case CL_ENGINE_DB_TIME:
            return engine->dbversion[1];
        case CL_ENGINE_AC_ONLY:
            return engine->ac_only;
        case CL_ENGINE_AC_MINDEPTH:
            return engine->ac_mindepth;
        case CL_ENGINE_AC_MAXDEPTH:
            return engine->ac_maxdepth;
        case CL_ENGINE_KEEPTMP:
            return engine->keeptmp;
        case CL_ENGINE_TMPDIR_RECURSION:
            return engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION;
        case CL_ENGINE_FORCETODISK:
            return engine->engine_options & ENGINE_OPTIONS_FORCE_TO_DISK;
        case CL_ENGINE_BYTECODE_SECURITY:
            return engine->bytecode_security;
        case CL_ENGINE_BYTECODE_TIMEOUT:
            return engine->bytecode_timeout;
        case CL_ENGINE_BYTECODE_MODE:
            return engine->bytecode_mode;
        case CL_ENGINE_DISABLE_CACHE:
            return engine->engine_options & ENGINE_OPTIONS_DISABLE_CACHE;
        case CL_ENGINE_CACHE_SIZE:
            return engine->cache_size;
        case CL_ENGINE_STATS_TIMEOUT:
            return ((cli_intel_t *)(engine->stats_data))->timeout;
        case CL_ENGINE_MAX_PARTITIONS:
            return engine->maxpartitions;
        case CL_ENGINE_MAX_ICONSPE:
            return engine->maxiconspe;
        case CL_ENGINE_MAX_RECHWP3:
            return engine->maxrechwp3;
        case CL_ENGINE_MAX_SCANTIME:
            return engine->maxscantime;
        case CL_ENGINE_PCRE_MATCH_LIMIT:
            return engine->pcre_match_limit;
        case CL_ENGINE_PCRE_RECMATCH_LIMIT:
            return engine->pcre_recmatch_limit;
        case CL_ENGINE_PCRE_MAX_FILESIZE:
            return engine->pcre_max_filesize;
        case CL_ENGINE_MAX_MATCHER_WORK:
            return engine->maxmatcherwork;
        case CL_ENGINE_MAX_TEMPORARY_SIZE:
            return engine->maxtemporarysize;
        case CL_ENGINE_MAX_CONTIGUOUS_SIZE:
            return engine->maxcontiguoussize;
        default:
            cli_errmsg("cl_engine_get: Incorrect field number\n");
            if (err)
                *err = CL_EARG;
            return -1;
    }
}

cl_error_t cl_engine_set_str(struct cl_engine *engine, enum cl_engine_field field, const char *str)
{
    if (!engine)
        return CL_ENULLARG;

    switch (field) {
        case CL_ENGINE_PUA_CATEGORIES:
            if (NULL != engine->pua_cats) {
                MPOOL_FREE(engine->mempool, engine->pua_cats);
                engine->pua_cats = NULL;
            }
            engine->pua_cats = CLI_MPOOL_STRDUP(engine->mempool, str);
            if (NULL == engine->pua_cats)
                return CL_EMEM;
            break;
        case CL_ENGINE_TMPDIR:
            if (NULL != engine->tmpdir) {
                MPOOL_FREE(engine->mempool, engine->tmpdir);
                engine->tmpdir = NULL;
            }
            engine->tmpdir = CLI_MPOOL_STRDUP(engine->mempool, str);
            if (NULL == engine->tmpdir)
                return CL_EMEM;
            break;
        case CL_ENGINE_CVDCERTSDIR:
            if (NULL != engine->certs_directory) {
                MPOOL_FREE(engine->mempool, engine->certs_directory);
                engine->certs_directory = NULL;
            }
            engine->certs_directory = CLI_MPOOL_STRDUP(engine->mempool, str);
            if (NULL == engine->certs_directory)
                return CL_EMEM;
            break;
        default:
            cli_errmsg("cl_engine_set_num: Incorrect field number\n");
            return CL_EARG;
    }

    return CL_SUCCESS;
}

const char *cl_engine_get_str(const struct cl_engine *engine, enum cl_engine_field field, int *err)
{
    if (!engine) {
        cli_errmsg("cl_engine_get_str: engine == NULL\n");
        if (err)
            *err = CL_ENULLARG;
        return NULL;
    }

    if (err)
        *err = CL_SUCCESS;

    switch (field) {
        case CL_ENGINE_PUA_CATEGORIES:
            return engine->pua_cats;
        case CL_ENGINE_TMPDIR:
            return engine->tmpdir;
        case CL_ENGINE_CVDCERTSDIR:
            return engine->certs_directory;
        default:
            cli_errmsg("cl_engine_get: Incorrect field number\n");
            if (err)
                *err = CL_EARG;
            return NULL;
    }
}

struct cl_settings *cl_engine_settings_copy(const struct cl_engine *engine)
{
    struct cl_settings *settings;

    settings = (struct cl_settings *)malloc(sizeof(struct cl_settings));
    if (!settings) {
        cli_errmsg("cl_engine_settings_copy: Unable to allocate memory for settings %llu\n",
                   (long long unsigned)sizeof(struct cl_settings));
        return NULL;
    }

    settings->ac_only             = engine->ac_only;
    settings->ac_mindepth         = engine->ac_mindepth;
    settings->ac_maxdepth         = engine->ac_maxdepth;
    settings->tmpdir              = engine->tmpdir ? strdup(engine->tmpdir) : NULL;
    settings->keeptmp             = engine->keeptmp;
    settings->maxscantime         = engine->maxscantime;
    settings->maxscansize         = engine->maxscansize;
    settings->maxfilesize         = engine->maxfilesize;
    settings->max_recursion_level = engine->max_recursion_level;
    settings->maxfiles            = engine->maxfiles;
    settings->maxembeddedpe       = engine->maxembeddedpe;
    settings->maxhtmlnormalize    = engine->maxhtmlnormalize;
    settings->maxhtmlnotags       = engine->maxhtmlnotags;
    settings->maxscriptnormalize  = engine->maxscriptnormalize;
    settings->maxziptypercg       = engine->maxziptypercg;
    settings->maxmatcherwork      = engine->maxmatcherwork;
    settings->maxtemporarysize    = engine->maxtemporarysize;
    settings->maxcontiguoussize   = engine->maxcontiguoussize;
    settings->min_cc_count        = engine->min_cc_count;
    settings->min_ssn_count       = engine->min_ssn_count;
    settings->bytecode_security   = engine->bytecode_security;
    settings->bytecode_timeout    = engine->bytecode_timeout;
    settings->bytecode_mode       = engine->bytecode_mode;
    settings->pua_cats            = engine->pua_cats ? strdup(engine->pua_cats) : NULL;

    settings->cb_pre_cache                   = engine->cb_pre_cache;
    settings->cb_pre_scan                    = engine->cb_pre_scan;
    settings->cb_post_scan                   = engine->cb_post_scan;
    settings->cb_virus_found                 = engine->cb_virus_found;
    settings->cb_sigload                     = engine->cb_sigload;
    settings->cb_sigload_ctx                 = engine->cb_sigload_ctx;
    settings->cb_sigload_progress            = engine->cb_sigload_progress;
    settings->cb_sigload_progress_ctx        = engine->cb_sigload_progress_ctx;
    settings->cb_engine_compile_progress     = engine->cb_engine_compile_progress;
    settings->cb_engine_compile_progress_ctx = engine->cb_engine_compile_progress_ctx;
    settings->cb_engine_free_progress        = engine->cb_engine_free_progress;
    settings->cb_engine_free_progress_ctx    = engine->cb_engine_free_progress_ctx;
    settings->cb_hash                        = engine->cb_hash;
    settings->cb_meta                        = engine->cb_meta;
    settings->cb_file_props                  = engine->cb_file_props;
    settings->engine_options                 = engine->engine_options;
    settings->cache_size                     = engine->cache_size;

    settings->cb_stats_add_sample      = engine->cb_stats_add_sample;
    settings->cb_stats_remove_sample   = engine->cb_stats_remove_sample;
    settings->cb_stats_decrement_count = engine->cb_stats_decrement_count;
    settings->cb_stats_submit          = engine->cb_stats_submit;
    settings->cb_stats_flush           = engine->cb_stats_flush;
    settings->cb_stats_get_num         = engine->cb_stats_get_num;
    settings->cb_stats_get_size        = engine->cb_stats_get_size;
    settings->cb_stats_get_hostid      = engine->cb_stats_get_hostid;

    settings->maxpartitions = engine->maxpartitions;

    settings->maxiconspe = engine->maxiconspe;
    settings->maxrechwp3 = engine->maxrechwp3;

    settings->pcre_match_limit    = engine->pcre_match_limit;
    settings->pcre_recmatch_limit = engine->pcre_recmatch_limit;
    settings->pcre_max_filesize   = engine->pcre_max_filesize;

    return settings;
}

cl_error_t cl_engine_settings_apply(struct cl_engine *engine, const struct cl_settings *settings)
{
    uint64_t maxfilesize;
    uint64_t pcre_max_filesize;
    uint64_t maxmatcherwork;
    uint64_t maxtemporarysize;
    uint64_t maxcontiguoussize;

    if (!engine || !settings)
        return CL_ENULLARG;

    if (settings->maxscansize > CLI_MAX_CONFIGURABLE_LOGICAL_SCAN_SIZE)
        return CL_EARG;
    if (settings->ac_mindepth > UINT8_MAX || settings->ac_maxdepth > UINT8_MAX)
        return CL_EARG;
    if (cli_validate_maxfilesize(settings->maxfilesize, &maxfilesize) != CL_SUCCESS)
        return CL_EARG;
    if (cli_validate_32g_limit("MaxEmbeddedPE", settings->maxembeddedpe) != CL_SUCCESS ||
        cli_validate_32g_limit("MaxHTMLNormalize", settings->maxhtmlnormalize) != CL_SUCCESS ||
        cli_validate_32g_limit("MaxHTMLNoTags", settings->maxhtmlnotags) != CL_SUCCESS ||
        cli_validate_32g_limit("MaxScriptNormalize", settings->maxscriptnormalize) != CL_SUCCESS ||
        cli_validate_32g_limit("MaxZipTypeRcg", settings->maxziptypercg) != CL_SUCCESS)
        return CL_EARG;
    if (cli_validate_pcre_maxfilesize(settings->pcre_max_filesize, &pcre_max_filesize) != CL_SUCCESS)
        return CL_EARG;
    if (cli_validate_resource_limit("MaxMatcherWork", (long long)settings->maxmatcherwork,
                                    CLI_MAX_MATCHER_WORK, CLI_DEFAULT_MAX_MATCHER_WORK,
                                    &maxmatcherwork) != CL_SUCCESS)
        return CL_EARG;
    if (cli_validate_resource_limit("MaxTemporarySize", (long long)settings->maxtemporarysize,
                                    CLI_MAX_TEMPORARY_SIZE, CLI_DEFAULT_MAX_TEMPORARY_SIZE,
                                    &maxtemporarysize) != CL_SUCCESS)
        return CL_EARG;
    if (cli_validate_resource_limit("MaxContiguousSize", (long long)settings->maxcontiguoussize,
                                    CLI_MAX_CONTIGUOUS_SIZE, CLI_DEFAULT_MAX_CONTIGUOUS_SIZE,
                                    &maxcontiguoussize) != CL_SUCCESS)
        return CL_EARG;

    engine->ac_only             = settings->ac_only;
    engine->ac_mindepth         = settings->ac_mindepth;
    engine->ac_maxdepth         = settings->ac_maxdepth;
    engine->keeptmp             = settings->keeptmp;
    engine->maxscantime         = settings->maxscantime;
    engine->maxscansize         = settings->maxscansize;
    engine->maxfilesize         = maxfilesize;
    engine->max_recursion_level = settings->max_recursion_level;
    engine->maxfiles            = settings->maxfiles;
    engine->maxembeddedpe       = settings->maxembeddedpe;
    engine->maxhtmlnormalize    = settings->maxhtmlnormalize;
    engine->maxhtmlnotags       = settings->maxhtmlnotags;
    engine->maxscriptnormalize  = settings->maxscriptnormalize;
    engine->maxziptypercg       = settings->maxziptypercg;
    engine->maxmatcherwork      = maxmatcherwork;
    engine->maxtemporarysize    = maxtemporarysize;
    engine->maxcontiguoussize   = maxcontiguoussize;
    engine->min_cc_count        = settings->min_cc_count;
    engine->min_ssn_count       = settings->min_ssn_count;
    engine->bytecode_security   = settings->bytecode_security;
    engine->bytecode_timeout    = settings->bytecode_timeout;
    engine->bytecode_mode       = settings->bytecode_mode;
    engine->engine_options      = settings->engine_options;
    engine->cache_size          = settings->cache_size;

    if (engine->tmpdir)
        MPOOL_FREE(engine->mempool, engine->tmpdir);
    if (settings->tmpdir) {
        engine->tmpdir = CLI_MPOOL_STRDUP(engine->mempool, settings->tmpdir);
        if (!engine->tmpdir)
            return CL_EMEM;
    } else {
        engine->tmpdir = NULL;
    }

    if (engine->pua_cats)
        MPOOL_FREE(engine->mempool, engine->pua_cats);
    if (settings->pua_cats) {
        engine->pua_cats = CLI_MPOOL_STRDUP(engine->mempool, settings->pua_cats);
        if (!engine->pua_cats)
            return CL_EMEM;
    } else {
        engine->pua_cats = NULL;
    }

    engine->cb_pre_cache                   = settings->cb_pre_cache;
    engine->cb_pre_scan                    = settings->cb_pre_scan;
    engine->cb_post_scan                   = settings->cb_post_scan;
    engine->cb_virus_found                 = settings->cb_virus_found;
    engine->cb_sigload                     = settings->cb_sigload;
    engine->cb_sigload_ctx                 = settings->cb_sigload_ctx;
    engine->cb_sigload_progress            = settings->cb_sigload_progress;
    engine->cb_sigload_progress_ctx        = settings->cb_sigload_progress_ctx;
    engine->cb_engine_compile_progress     = settings->cb_engine_compile_progress;
    engine->cb_engine_compile_progress_ctx = settings->cb_engine_compile_progress_ctx;
    engine->cb_engine_free_progress        = settings->cb_engine_free_progress;
    engine->cb_engine_free_progress_ctx    = settings->cb_engine_free_progress_ctx;
    engine->cb_hash                        = settings->cb_hash;
    engine->cb_meta                        = settings->cb_meta;
    engine->cb_file_props                  = settings->cb_file_props;

    engine->cb_stats_add_sample      = settings->cb_stats_add_sample;
    engine->cb_stats_remove_sample   = settings->cb_stats_remove_sample;
    engine->cb_stats_decrement_count = settings->cb_stats_decrement_count;
    engine->cb_stats_submit          = settings->cb_stats_submit;
    engine->cb_stats_flush           = settings->cb_stats_flush;
    engine->cb_stats_get_num         = settings->cb_stats_get_num;
    engine->cb_stats_get_size        = settings->cb_stats_get_size;
    engine->cb_stats_get_hostid      = settings->cb_stats_get_hostid;

    engine->maxpartitions = settings->maxpartitions;

    engine->maxiconspe = settings->maxiconspe;
    engine->maxrechwp3 = settings->maxrechwp3;

    engine->pcre_match_limit    = settings->pcre_match_limit;
    engine->pcre_recmatch_limit = settings->pcre_recmatch_limit;
    engine->pcre_max_filesize   = pcre_max_filesize;

    return CL_SUCCESS;
}

cl_error_t cl_engine_settings_free(struct cl_settings *settings)
{
    if (!settings)
        return CL_ENULLARG;

    free(settings->tmpdir);
    free(settings->pua_cats);
    free(settings);
    return CL_SUCCESS;
}

/* Private actual configured-limit publication. False keeps the ordinary path.
 * This is not a caller-supplied certificate or a signature-name dispatcher. */
static bool deferred_root_publish_configured_limit(cli_ctx *ctx,
    const char *name, cl_error_t limit_result);

void cli_append_potentially_unwanted_if_heur_exceedsmax(cli_ctx *ctx, const char *vname, cl_error_t limit_result)
{
    if (NULL == ctx) {
        return;
    }

    /* Reaching a configured limit means required content was not inspected.
     * The heuristic remains an optional, detection-visible representation of
     * that condition; it must not be the only thing preventing a clean result
     * because it may be disabled or rejected by an application callback. */
    cli_mark_scan_incomplete(ctx, vname);

    if (!ctx->limit_exceeded) {
        ctx->limit_exceeded_result = limit_result;
        ctx->limit_exceeded        = true; // guard against adding an alert (or metadata) a million times for non-fatal exceeds-max conditions
                                           // TODO: consider changing this from a bool to a threshold so we could at least see more than 1 limits exceeded

        if (ctx->options && SCAN_HEURISTIC_EXCEEDS_MAX) {
            /* The sticky limit is already recorded above. Do not collect a
             * real terminal policy alert as a speculative root finding. */
            if (!deferred_root_publish_configured_limit(ctx, vname, limit_result))
                cli_append_potentially_unwanted(ctx, vname);
            cli_dbgmsg("%s: scanning may be incomplete and additional analysis needed for this file.\n", vname);
        }

        /* Also record the event in the scan metadata, under "ParseErrors" */
        if (ctx->options && SCAN_COLLECT_METADATA && ctx->this_layer_metadata_json) {
            cli_json_parse_error(ctx->this_layer_metadata_json, vname);
        }
    }
}

cl_error_t cli_checklimits(const char *who, cli_ctx *ctx, uint64_t need1, uint64_t need2, uint64_t need3)
{
    cl_error_t ret = CL_SUCCESS;
    uint64_t needed;

    if (!ctx) {
        /* if called without limits, go on, unpack, scan */
        goto done;
    }
    if (!ctx->engine)
        return CL_ENULLARG;

    needed = (need1 > need2) ? need1 : need2;
    needed = (needed > need3) ? needed : need3;

    /* Enforce global time limit, if limit enabled */
    ret = cli_checktimelimit(ctx);
    if (CL_SUCCESS != ret) {
        // Exceeding the time limit will abort the scan.
        // The logic for this and the possible heuristic is done inside the cli_checktimelimit function.
        goto done;
    }

    /* Enforce the more specific per-file limit before the cumulative scan
     * limit. If one object exceeds both, report MaxFileSize; callers and
     * AlertExceedsMax have historically distinguished that condition from a
     * container whose individually allowed members exhaust MaxScanSize. */
    if (needed && (ctx->engine->maxfilesize != 0) && (ctx->engine->maxfilesize < needed)) {
        /* The size needed is greater than that limit ... Skip this file. */
        cli_dbgmsg("%s: filesize exceeded (allowed: " STDu64 ", needed: " STDu64 ")\n", who, ctx->engine->maxfilesize, needed);
        ret = CL_EMAXSIZE;
        cli_append_potentially_unwanted_if_heur_exceedsmax(ctx, "Heuristics.Limits.Exceeded.MaxFileSize", CL_EMAXSIZE);
        goto done;
    }

    /* Enforce global scan-size limit, if limit enabled */
    if (needed &&
        (ctx->engine->maxscansize != 0) &&
        ((ctx->scansize > ctx->engine->maxscansize) ||
         (ctx->engine->maxscansize - ctx->scansize < needed))) {
        /* The size needed is greater than the remaining scansize ... Skip this file. */
        cli_dbgmsg("%s: scansize exceeded (initial: " STDu64 ", consumed: " STDu64 ", needed: " STDu64 ")\n", who, ctx->engine->maxscansize, ctx->scansize, needed);
        ret = CL_EMAXSIZE;
        cli_append_potentially_unwanted_if_heur_exceedsmax(ctx, "Heuristics.Limits.Exceeded.MaxScanSize", CL_EMAXSIZE);
        goto done;
    }

    /* Enforce limit on number of embedded files, if limit enabled */
    if ((ctx->engine->maxfiles != 0) && (ctx->scannedfiles >= ctx->engine->maxfiles)) {
        /* This file would exceed the max # of files ... Skip this file. */
        cli_dbgmsg("%s: files limit reached (max: %u)\n", who, ctx->engine->maxfiles);
        ret = CL_EMAXFILES;
        cli_append_potentially_unwanted_if_heur_exceedsmax(ctx, "Heuristics.Limits.Exceeded.MaxFiles", CL_EMAXFILES);

        // We don't need to set the `ctx->abort_scan` flag here.
        // We want `cli_magic_scan()` to finish scanning the current file, but not any future files.
        // We keep track of the # scanned files with `ctx->scannedfiles`, and that should be sufficient to prevent
        // additional files from being scanned.
        goto done;
    }

done:

    return ret;
}

static cl_error_t cli_scan_resource_failure(cli_ctx *ctx, const char *reason);

cl_error_t cli_updatelimits(cli_ctx *ctx, uint64_t needed)
{
    cl_error_t ret;

    if (!ctx || !ctx->engine)
        return CL_ENULLARG;

    ret = cli_checklimits("cli_updatelimits", ctx, needed, 0, 0);

    if (ret != CL_SUCCESS) {
        return ret;
    }

    /* scannedfiles is intentionally kept at its established ABI width. An
     * unlimited MaxFiles setting must not turn its native counter wrap into
     * a second pass through the file-count admission check. Stop before the
     * increment and make the accounting boundary an explicit incomplete
     * resource result instead. */
    if (ctx->scannedfiles == UINT32_MAX) {
        return cli_scan_resource_failure(ctx, "scan file-count accounting reached its native counter limit");
    }

    ctx->scannedfiles++;
    if (UINT64_MAX - ctx->scansize < (uint64_t)needed) {
        ctx->scansize = UINT64_MAX;
    } else {
        ctx->scansize += (uint64_t)needed;
    }
    if ((ctx->engine->maxscansize != 0) &&
        (ctx->scansize > ctx->engine->maxscansize))
        ctx->scansize = ctx->engine->maxscansize;

    cli_scan_report_note_logical(ctx->report, (uint64_t)needed, ctx->recursion_level);

    return CL_SUCCESS;
}

static bool cli_scan_resource_would_exceed(uint64_t current, uint64_t bytes, uint64_t limit)
{
    return (UINT64_MAX - current < bytes) ||
           ((limit != 0) && (current > limit || bytes > limit - current));
}

static cl_error_t cli_scan_resource_failure(cli_ctx *ctx, const char *reason)
{
    if (NULL == ctx)
        return CL_ENULLARG;

    cli_mark_scan_incomplete(ctx, reason);
    if (!ctx->limit_exceeded) {
        ctx->limit_exceeded        = true;
        ctx->limit_exceeded_result = CL_ERESOURCE;
    }
    return CL_ERESOURCE;
}

cl_error_t cli_scan_account_matcher_work(cli_ctx *ctx, uint64_t bytes)
{
    if (NULL == ctx || NULL == ctx->engine)
        return CL_ENULLARG;

    if (cli_scan_resource_would_exceed(ctx->matcher_work, bytes, ctx->engine->maxmatcherwork)) {
        cli_dbgmsg("Matcher work limit exceeded (limit: " STDu64 ", current: " STDu64 ", requested: " STDu64 ")\n",
                   ctx->engine->maxmatcherwork, ctx->matcher_work, bytes);
        return cli_scan_resource_failure(ctx, "matcher work exceeded the configured resource limit");
    }

    ctx->matcher_work += bytes;
    cli_scan_report_note_matcher(ctx->report, bytes);
    return CL_SUCCESS;
}

cl_error_t cli_scan_reserve_contiguous(cli_ctx *ctx, uint64_t bytes)
{
    if (NULL == ctx || NULL == ctx->engine)
        return CL_ENULLARG;

    if (bytes > ctx->engine->maxcontiguoussize ||
        cli_scan_resource_would_exceed(ctx->contiguous_bytes, bytes, ctx->engine->maxcontiguoussize)) {
        cli_dbgmsg("Contiguous subject limit exceeded (limit: " STDu64 ", current: " STDu64 ", requested: " STDu64 ")\n",
                   ctx->engine->maxcontiguoussize, ctx->contiguous_bytes, bytes);
        return cli_scan_resource_failure(ctx, "contiguous matcher subject exceeded the configured resource limit");
    }

    ctx->contiguous_bytes += bytes;
    if (ctx->contiguous_bytes > ctx->contiguous_peak)
        ctx->contiguous_peak = ctx->contiguous_bytes;
    cli_scan_report_note_contiguous(ctx->report, ctx->contiguous_peak);
    return CL_SUCCESS;
}

void cli_scan_release_contiguous(cli_ctx *ctx, uint64_t bytes)
{
    if (NULL == ctx)
        return;

    if (bytes >= ctx->contiguous_bytes)
        ctx->contiguous_bytes = 0;
    else
        ctx->contiguous_bytes -= bytes;
}

cl_error_t cli_scan_residency_guard(cli_ctx *ctx)
{
    if (!cli_ram_residency_is_terminal()) return CL_SUCCESS;
    if (ctx) {
        ctx->abort_scan = true;
        if (!ctx->scan_incomplete)
            cli_mark_scan_incomplete(ctx, "native residency custody is terminal; backing release unconfirmed");
        cli_scan_report_capture_ram_residency(ctx->report);
    }
    return CL_ERESOURCE;
}

cl_error_t cli_scan_reserve_temporary(cli_ctx *ctx, uint64_t bytes)
{
    if (cli_scan_residency_guard(ctx) != CL_SUCCESS) return CL_ERESOURCE;
    if (NULL == ctx || NULL == ctx->engine)
        return CL_ENULLARG;

    if (cli_scan_resource_would_exceed(ctx->temporary_bytes, bytes, ctx->engine->maxtemporarysize)) {
        cli_dbgmsg("Temporary storage limit exceeded (limit: " STDu64 ", current: " STDu64 ", requested: " STDu64 ")\n",
                   ctx->engine->maxtemporarysize, ctx->temporary_bytes, bytes);
        return cli_scan_resource_failure(ctx, "temporary storage exceeded the configured resource limit");
    }

    ctx->temporary_bytes += bytes;
    if (ctx->temporary_bytes > ctx->temporary_peak)
        ctx->temporary_peak = ctx->temporary_bytes;
    cli_scan_report_note_temporary(ctx->report, ctx->temporary_peak);
    return CL_SUCCESS;
}

void cli_scan_release_temporary(cli_ctx *ctx, uint64_t bytes)
{
    /* Closing a caller FD or unlinking its name is not backing release. */
    if (cli_scan_residency_guard(ctx) != CL_SUCCESS) return;
    if (NULL == ctx)
        return;

    if (bytes >= ctx->temporary_bytes)
        ctx->temporary_bytes = 0;
    else
        ctx->temporary_bytes -= bytes;
}

static cl_error_t cli_scan_monotonic_now_ns(uint64_t *now_ns)
{
#if defined(CLOCK_MONOTONIC)
    struct timespec now;

    if (now_ns == NULL || clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L ||
        (uint64_t)now.tv_sec > (UINT64_MAX - (uint64_t)now.tv_nsec) / 1000000000U)
        return CL_EREAD;

    *now_ns = (uint64_t)now.tv_sec * 1000000000U + (uint64_t)now.tv_nsec;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(now_ns);
    return CL_ERESOURCE;
#endif
}

cl_error_t cli_scan_set_monotonic_deadline(cli_ctx *ctx, uint64_t milliseconds)
{
    uint64_t now_ns;
    uint64_t duration_ns;

    if (ctx == NULL)
        return CL_ENULLARG;
    if (milliseconds > UINT64_MAX / 1000000U)
        return CL_ERESOURCE;

    if (cli_scan_monotonic_now_ns(&now_ns) != CL_SUCCESS)
        return CL_ERESOURCE;
    duration_ns = milliseconds * 1000000U;
    if (now_ns > UINT64_MAX - duration_ns)
        return CL_ERESOURCE;

    ctx->monotonic_time_limit_ns  = now_ns + duration_ns;
    ctx->monotonic_time_limit_set = true;
    return CL_SUCCESS;
}

static cl_error_t cli_scan_deadline_expired(cli_ctx *ctx)
{
    if (ctx == NULL)
        return CL_ENULLARG;

    ctx->abort_scan     = true;
    ctx->scan_timed_out = true;
    cli_append_potentially_unwanted_if_heur_exceedsmax(
        ctx, "Heuristics.Limits.Exceeded.MaxScanTime", CL_ETIMEOUT);
    return CL_ETIMEOUT;
}

static cl_error_t cli_scan_deadline_unreadable(cli_ctx *ctx)
{
    if (ctx == NULL)
        return CL_ENULLARG;

    ctx->abort_scan     = true;
    ctx->scan_timed_out = true;
    cli_mark_scan_incomplete(ctx, "scan deadline could not be checked");
    return CL_ETIMEOUT;
}

cl_error_t cli_scan_time_remaining_ms(cli_ctx *ctx, uint32_t *remaining_ms)
{
    if (ctx == NULL || remaining_ms == NULL)
        return CL_ENULLARG;

    if (ctx->monotonic_time_limit_set) {
        uint64_t now_ns;
        uint64_t remaining_ns;

        if (cli_scan_monotonic_now_ns(&now_ns) != CL_SUCCESS)
            return cli_scan_deadline_unreadable(ctx);
        if (now_ns >= ctx->monotonic_time_limit_ns)
            return cli_scan_deadline_expired(ctx);

        remaining_ns = ctx->monotonic_time_limit_ns - now_ns;
        remaining_ns = (remaining_ns + 999999U) / 1000000U;
        *remaining_ms = remaining_ns > UINT32_MAX ? UINT32_MAX : (uint32_t)remaining_ns;
        if (*remaining_ms == 0)
            *remaining_ms = 1;
        return CL_SUCCESS;
    }

    /* Direct parser/unit callers historically seed time_limit themselves.
     * Retain that compatibility path, but do not silently continue when the
     * clock read needed to enforce it fails. Production scan_common() uses
     * the monotonic deadline above. */
    if (ctx->time_limit.tv_sec == 0) {
        *remaining_ms = UINT32_MAX;
        return CL_SUCCESS;
    }

    {
        struct timeval now;
        uint64_t seconds;
        int64_t useconds;
        uint64_t remaining;

        if (gettimeofday(&now, NULL) != 0)
            return cli_scan_deadline_unreadable(ctx);
        if (now.tv_sec > ctx->time_limit.tv_sec ||
            (now.tv_sec == ctx->time_limit.tv_sec &&
             now.tv_usec >= ctx->time_limit.tv_usec))
            return cli_scan_deadline_expired(ctx);

        seconds   = (uint64_t)(ctx->time_limit.tv_sec - now.tv_sec);
        useconds  = (int64_t)ctx->time_limit.tv_usec - now.tv_usec;
        if (useconds < 0) {
            seconds--;
            useconds += 1000000;
        }
        remaining = seconds * 1000U + ((uint64_t)useconds + 999U) / 1000U;
        *remaining_ms = remaining > UINT32_MAX ? UINT32_MAX : (uint32_t)remaining;
        if (*remaining_ms == 0)
            *remaining_ms = 1;
    }

    return CL_SUCCESS;
}

/**
 * @brief Check if we've exceeded the time limit.
 * If ctx is NULL, there can be no timelimit so just return success.
 *
 * @param ctx         The scanning context.
 * @return cl_error_t CL_SUCCESS if has not exceeded, CL_ETIMEOUT if has exceeded.
 */
cl_error_t cli_checktimelimit(cli_ctx *ctx)
{
    uint32_t remaining_ms;

    if (cli_scan_residency_guard(ctx) != CL_SUCCESS) return CL_ERESOURCE;
    if (NULL == ctx) {
        return CL_SUCCESS;
    }

    return cli_scan_time_remaining_ms(ctx, &remaining_ms);
}

char *cli_hashstream(FILE *fs, uint8_t *hash, cli_hash_type_t type)
{
    uint8_t digest[CLI_HASHLEN_MAX];
    char buff[FILEBUFF];
    char *hashstr = NULL;
    char *pt;
    size_t i, bytes;
    const char *hash_alg = NULL;
    size_t hash_len;
    void *ctx = NULL;

    if (!fs) {
        cli_errmsg("cli_hashstream: NULL file stream\n");
        goto done;
    }

    if (type < CLI_HASH_MD5 || type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("cli_hashstream: Unsupported hash type %d\n", type);
        goto done;
    }

    hash_alg = cli_hash_name(type);
    hash_len = cli_hash_len(type);

    ctx = cl_hash_init(hash_alg);
    if (!(ctx)) {
        cli_errmsg("cli_hashstream: Unable to initialize hash context for %s\n", hash_alg);
        goto done;
    }

    while (0 != (bytes = fread(buff, 1, FILEBUFF, fs))) {
        if (cl_update_hash(ctx, buff, bytes) != 0) {
            cli_errmsg("cli_hashstream: Failed to update hash for %s\n", hash_alg);
            goto done;
        }
    }
    if (ferror(fs)) {
        cli_errmsg("cli_hashstream: Failed to read input for %s\n", hash_alg);
        goto done;
    }
    if (cl_finish_hash(ctx, digest) != 0) {
        cli_errmsg("cli_hashstream: Failed to finalize hash for %s\n", hash_alg);
        ctx = NULL;
        goto done;
    }
    ctx = NULL;

    if (!(hashstr = (char *)calloc(hash_len * 2 + 1, sizeof(char)))) {
        cli_errmsg("cli_hashstream: Unable to allocate memory for hash string\n");
        goto done;
    }

    pt = hashstr;
    for (i = 0; i < hash_len; i++) {
        sprintf(pt, "%02x", digest[i]);
        pt += 2;
    }

    if (hash) {
        memcpy(hash, digest, hash_len);
    }

done:
    if (ctx) {
        cl_hash_destroy(ctx);
    }

    return hashstr;
}

char *cli_hashfile(const char *filename, uint8_t *hash, cli_hash_type_t type)
{
    FILE *fs;
    char *hashstr;

    if ((fs = fopen(filename, "rb")) == NULL) {
        cli_errmsg("cli_hashfile(): Can't open file %s\n", filename);
        return NULL;
    }

    hashstr = cli_hashstream(fs, hash, type);

    if (fclose(fs) != 0) {
        cli_errmsg("cli_hashfile(): Failed to close file %s\n", filename);
        free(hashstr);
        return NULL;
    }
    return hashstr;
}

/* Function: unlink
        unlink() with error checking
*/
cl_error_t cli_unlink(const char *pathname)
{
    if (unlink(pathname) == -1) {
#ifdef _WIN32
        /* Windows may fail to unlink a file if it is marked read-only,
         * even if the user has permissions to delete the file. */
        if (-1 == _chmod(pathname, _S_IWRITE)) {
            char err[128];
            cli_warnmsg("cli_unlink: _chmod failure for %s - %s\n", pathname, cli_strerror(errno, err, sizeof(err)));
            return CL_EUNLINK;
        } else if (unlink(pathname) == -1) {
            char err[128];
            cli_warnmsg("cli_unlink: unlink failure for %s - %s\n", pathname, cli_strerror(errno, err, sizeof(err)));
            return CL_EUNLINK;
        }
        return CL_SUCCESS;
#else
        char err[128];
        cli_warnmsg("cli_unlink: unlink failure for %s - %s\n", pathname, cli_strerror(errno, err, sizeof(err)));
        return CL_EUNLINK;
#endif
    }
    return CL_SUCCESS;
}

cl_error_t cli_virus_found_cb(cli_ctx *ctx, const char *virname, bool is_potentially_unwanted)
{
    cl_error_t status = CL_VIRUS;

    if (!ctx || !virname || !ctx->engine) {
        return CL_ENULLARG;
    }

    /* Run deprecated legacy virus callback */
    if (ctx->engine->cb_virus_found) {
        ctx->engine->cb_virus_found(
            fmap_fd(ctx->fmap),
            virname,
            ctx->cb_ctx);
    }

    /* Run the alert callback */
    status = cli_dispatch_scan_callback(ctx, CL_SCAN_CALLBACK_ALERT);

    if (CL_CLEAN == status) {
        // An alert callback returning CL_CLEAN means to ignore this alert and keep scanning.
        // We need to remove the last alerting indicator from the evidence.
        bool remove_successful;
        FFIError *remove_indicator_error = NULL;

        remove_successful = evidence_remove_indicator(
            ctx->this_layer_evidence,
            virname,
            is_potentially_unwanted ? IndicatorType_PotentiallyUnwanted : IndicatorType_Strong,
            &remove_indicator_error);
        if (!remove_successful) {
            cli_errmsg("cli_virus_found_cb: Failed to remove indicator from scan evidence: %s\n",
                       remove_indicator_error ? ffierror_fmt(remove_indicator_error) : "unspecified evidence error");
            if (remove_indicator_error != NULL)
                ffierror_free(remove_indicator_error);
            cli_mark_scan_incomplete(ctx, "alert callback evidence could not be updated");
            status = CL_ERROR;
            goto done;
        }

        if (SCAN_COLLECT_METADATA && ctx->this_layer_metadata_json) {
            // Remove the last alert from the "Alerts" array.
            json_object *alerts = NULL;
            if (json_object_object_get_ex(ctx->this_layer_metadata_json, "Alerts", &alerts)) {
                int json_ret = 0;

                // Get the index of the last alert.
                size_t num_alerts = json_object_array_length(alerts);
                if (0 == num_alerts) {
                    cli_errmsg("cli_virus_found_cb: Attempting to ignore an alert, but alert not found in metadata Alerts array.\n");
                    cli_mark_scan_incomplete(ctx, "alert callback metadata could not be updated");
                    status = CL_ERROR;
                    goto done;
                }

                // Remove the alert from the Alerts array.
                json_ret = json_object_array_del_idx(alerts, num_alerts - 1, 1);
                if (0 != json_ret) {
                    cli_errmsg("cli_virus_found_cb: Failed to remove alert from metadata JSON.\n");
                    cli_mark_scan_incomplete(ctx, "alert callback metadata could not be updated");
                    status = CL_ERROR;
                    goto done;
                }

                // If there aren't any other alerts, we should also delete the "Alerts" array.
                if (num_alerts == 1) {
                    json_object_object_del(ctx->this_layer_metadata_json, "Alerts");
                }
            }

            // Add "Ignored" key to the last alert from the "Indicators" array.
            json_object *indicators = NULL;
            if (json_object_object_get_ex(ctx->this_layer_metadata_json, "Indicators", &indicators)) {
                int json_ret = 0;

                // Get the index of the last indicator.
                size_t num_indicators = json_object_array_length(indicators);
                if (0 == num_indicators) {
                    cli_errmsg("cli_virus_found_cb: Attempting to ignore an alert, but alert not found in metadata Alerts array.\n");
                    cli_mark_scan_incomplete(ctx, "alert callback metadata could not be updated");
                    status = CL_ERROR;
                    goto done;
                }

                // Get the last indicator.
                json_object *indicator_obj = json_object_array_get_idx(indicators, num_indicators - 1);
                if (NULL == indicator_obj) {
                    cli_errmsg("cli_virus_found_cb: Failed to get last indicator from Indicators array.\n");
                    cli_mark_scan_incomplete(ctx, "alert callback metadata could not be updated");
                    status = CL_ERROR;
                    goto done;
                }

                // Add an "Ignored" string to the indicator object.
                json_object *ignored = json_object_new_string("Signature ignored by alert application callback");
                if (!ignored) {
                    cli_errmsg("cli_virus_found_cb: no memory for json ignored indicator object\n");
                    cli_mark_scan_incomplete(ctx, "ignored indicator metadata could not be recorded");
                    status = CL_EMEM;
                    goto done;
                }
                json_ret = json_object_object_add(indicator_obj, "Ignored", ignored);
                if (0 != json_ret) {
                    cli_errmsg("cli_virus_found_cb: Failed to add Ignored boolean to indicator object\n");
                    json_object_put(ignored);
                    cli_mark_scan_incomplete(ctx, "ignored indicator metadata could not be recorded");
                    status = CL_EMEM;
                    goto done;
                }
            }
        }
    }

done:
    return status;
}

/* Translate a matcher offset into the coordinate space of the original scan
 * input only when both layers are views of the same fmap backing source.
 * Extracted, decompressed, normalized, and otherwise materialized child maps
 * have independent backing owners and intentionally retain no root offset. */
static bool cli_scan_match_offset_to_root(
    const cli_ctx *ctx,
    uint64_t match_offset,
    uint64_t *root_offset_out)
{
    const fmap_t *root_fmap;
    const fmap_t *current_fmap;
    size_t relative_offset;

    if ((NULL == ctx) || (NULL == root_offset_out) ||
        (NULL == ctx->recursion_stack) ||
        (ctx->recursion_stack_size == 0) ||
        (ctx->recursion_level >= ctx->recursion_stack_size))
        return false;

    root_fmap    = ctx->recursion_stack[0].fmap;
    current_fmap = ctx->recursion_stack[ctx->recursion_level].fmap;
    if ((NULL == root_fmap) || (NULL == current_fmap))
        return false;

    if (current_fmap != root_fmap &&
        ((NULL == root_fmap->aging_owner) ||
         (root_fmap->aging_owner != current_fmap->aging_owner)))
        return false;

    if ((current_fmap->nested_offset < root_fmap->nested_offset) ||
        (match_offset >= (uint64_t)current_fmap->len))
        return false;

    relative_offset = current_fmap->nested_offset - root_fmap->nested_offset;
    if ((relative_offset > root_fmap->len) ||
        (current_fmap->len > root_fmap->len - relative_offset) ||
        ((uint64_t)relative_offset > UINT64_MAX - match_offset))
        return false;

    *root_offset_out = (uint64_t)relative_offset + match_offset;
    return true;
}

/**
 * @brief Add an indicator to the scan evidence.
 *
 * @param ctx
 * @param virname Name of the indicator
 * @param type Type of the indicator
 * @return Returns CL_SUCCESS if added and IS in ALLMATCH mode, or if was PUA and not in HEURISTIC-PRECEDENCE-mode.
 * @return Returns CL_VIRUS if added and NOT in ALLMATCH mode, or if was PUA and not in ALLMATCH but IS in HEURISTIC-PRECEDENCE-mode.
 * @return Returns some other error code like CL_ERROR or CL_EMEM if something went wrong.
 */
static cl_error_t append_virus(cli_ctx *ctx, const char *virname, IndicatorType type)
{
    cl_error_t status             = CL_ERROR;
    cl_error_t metadata_status    = CL_SUCCESS;
    cl_error_t callback_ret       = CL_VIRUS;
    FFIError *add_indicator_error = NULL;
    bool add_successful;
    bool has_match_offset = false;
    uint64_t match_offset = 0;
    char *location = NULL;

    if (!ctx || !virname || !ctx->engine || !ctx->recursion_stack ||
        ctx->recursion_stack_size == 0 ||
        ctx->recursion_level >= ctx->recursion_stack_size) {
        return CL_ENULLARG;
    }

    if (NULL != ctx->report)
        has_match_offset = cli_scan_report_take_match_offset(ctx->report, &match_offset);
    if (has_match_offset &&
        !cli_scan_match_offset_to_root(ctx, match_offset, &match_offset))
        has_match_offset = false;

    if (NULL == ctx->recursion_stack[ctx->recursion_level].evidence) {
        // evidence storage for this layer not initialized, initialize a new evidence store.
        ctx->recursion_stack[ctx->recursion_level].evidence = evidence_new();
        if (NULL == ctx->recursion_stack[ctx->recursion_level].evidence) {
            cli_errmsg("append_virus: no memory for evidence store\n");
            cli_mark_scan_incomplete(ctx, "indicator evidence could not be recorded");
            status = CL_EMEM;
            goto done;
        }
    }
    ctx->this_layer_evidence = ctx->recursion_stack[ctx->recursion_level].evidence;

    add_successful = evidence_add_indicator(
        ctx->this_layer_evidence,
        virname,
        type,
        ctx->recursion_stack[ctx->recursion_level].object_id,
        has_match_offset,
        match_offset,
        &add_indicator_error);
    if (!add_successful) {
        cli_errmsg("Failed to add indicator to scan evidence: %s\n",
                   add_indicator_error ? ffierror_fmt(add_indicator_error) : "unspecified evidence error");
        cli_mark_scan_incomplete(ctx, "indicator evidence could not be recorded");
        status = CL_ERROR;
        goto done;
    }

    if (SCAN_COLLECT_METADATA && ctx->this_layer_metadata_json) {
        // Add the indicator to the metadata.
        json_object *indicators = NULL;
        json_object *indicator_obj;
        bool indicator_added = false;
        if (!json_object_object_get_ex(ctx->this_layer_metadata_json, "Indicators", &indicators)) {
            indicators = json_object_new_array();
            if (NULL == indicators) {
                cli_errmsg("append_virus: no memory for json Indicators array\n");
                cli_mark_scan_incomplete(ctx, "indicator metadata JSON array could not be allocated");
                metadata_status = cli_merge_scan_status(metadata_status, CL_EMEM);
            } else {
                if (json_object_object_add(ctx->this_layer_metadata_json, "Indicators", indicators) != 0) {
                    cli_errmsg("append_virus: failed to add json Indicators array\n");
                    json_object_put(indicators);
                    indicators = NULL;
                    cli_mark_scan_incomplete(ctx, "indicator metadata JSON array could not be recorded");
                    metadata_status = cli_merge_scan_status(metadata_status, CL_EMEM);
                }
            }
        }

        // Create json object containing name, type, depth, and object_id
        indicator_obj = indicators ? json_object_new_object() : NULL;
        if (NULL == indicator_obj) {
            if (indicators) {
                cli_errmsg("append_virus: no memory for json indicator object\n");
                cli_mark_scan_incomplete(ctx, "indicator metadata JSON object could not be allocated");
                metadata_status = cli_merge_scan_status(metadata_status, CL_EMEM);
            }
        } else {
            cl_error_t json_status;

            json_status = cli_jsonstr(indicator_obj, "Name", virname);
            if (json_status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "indicator metadata JSON could not be recorded");
                metadata_status = cli_merge_scan_status(metadata_status, json_status);
            }
            json_status = CL_SUCCESS;
            switch (type) {
                case IndicatorType_Strong: {
                    json_status = cli_jsonstr(indicator_obj, "Type", "Strong");
                } break;
                case IndicatorType_PotentiallyUnwanted: {
                    json_status = cli_jsonstr(indicator_obj, "Type", "PotentiallyUnwanted");
                } break;
                case IndicatorType_Weak: {
                    json_status = cli_jsonstr(indicator_obj, "Type", "Weak");
                } break;
            }
            if (json_status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "indicator metadata JSON could not be recorded");
                metadata_status = cli_merge_scan_status(metadata_status, json_status);
            }
            json_status = cli_jsonint(indicator_obj, "Depth", 0); // 0 for this layer
            if (json_status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "indicator metadata JSON could not be recorded");
                metadata_status = cli_merge_scan_status(metadata_status, json_status);
            }
            json_status = cli_jsonuint64(indicator_obj, "ObjectID", (uint64_t)ctx->recursion_stack[ctx->recursion_level].object_id);
            if (json_status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "indicator metadata JSON could not be recorded");
                metadata_status = cli_merge_scan_status(metadata_status, json_status);
            }
            if (json_object_array_add(indicators, indicator_obj) != 0) {
                cli_mark_scan_incomplete(ctx, "indicator metadata JSON array could not be recorded");
                metadata_status = cli_merge_scan_status(metadata_status, CL_EMEM);
                json_object_put(indicator_obj);
                indicator_obj = NULL;
            } else {
                indicator_added = true;
            }
        }

        // If this is a strong or potentially unwanted indicator, we add it to the "Alerts" array.
        if (type != IndicatorType_Weak && indicator_added) {
            json_object *arrobj = NULL;
            if (!json_object_object_get_ex(ctx->this_layer_metadata_json, "Alerts", &arrobj)) {
                arrobj = json_object_new_array();
                if (NULL == arrobj) {
                    cli_errmsg("append_virus: no memory for json virus array\n");
                    cli_mark_scan_incomplete(ctx, "indicator metadata Alerts array could not be allocated");
                    metadata_status = cli_merge_scan_status(metadata_status, CL_EMEM);
                }
                if (arrobj && json_object_object_add(ctx->this_layer_metadata_json, "Alerts", arrobj) != 0) {
                    cli_errmsg("append_virus: failed to add json Alerts array\n");
                    json_object_put(arrobj);
                    arrobj = NULL;
                    cli_mark_scan_incomplete(ctx, "indicator metadata Alerts array could not be recorded");
                    metadata_status = cli_merge_scan_status(metadata_status, CL_EMEM);
                }
            }

            if (arrobj) {
                // Increment the indicator_obj reference count, so that it can be added to the "Alerts" array.
                (void)json_object_get(indicator_obj);

                // Add the same indicator object to the "Alerts" array.
                if (json_object_array_add(arrobj, indicator_obj) != 0) {
                    cli_mark_scan_incomplete(ctx, "indicator metadata JSON array could not be recorded");
                    metadata_status = cli_merge_scan_status(metadata_status, CL_EMEM);
                    json_object_put(indicator_obj);
                }
            }
        }
    }

    // Check for false positive hash signature matches for the current and parent layers.
    // Do this after running the virus callback, so that the callback always gets called.
    // Also do this after adding metadata, so that the metadata will correctly show ignored alerts.
    if (ctx->fmap != NULL) {
        // Check for ctx->fmap is because `do_phishing_test()` in the `check_regex.c` unit tests
        // calls append_virus() through cli_append_potentially_unwanted() without actually providing
        // an fmap.
        // TODO: Add a basic fmap for unit tests since it makes no sense to append alerts when your scan
        //       context doesn't even have an fmap.

        status = cli_check_fp(ctx, virname);
        if (CL_VERIFIED == status || CL_VIRUS != status) {
            // Ignore a verified indicator, or preserve a required hash failure.
            goto done;
        }
    }

    if (type == IndicatorType_Strong) {
        // Run the virus callbacks which in clamscan says "<signature name> FOUND"
        callback_ret = cli_virus_found_cb(ctx, virname, type);

        switch (callback_ret) {
            case CL_SUCCESS:
            case CL_VERIFIED: {
                /* Caller says this thing is clean! */
                status = callback_ret;
                goto done;
            }
            default: {
                /*
                 * Keep this alert!
                 * In case of CL_BREAK, we'll handle it after we add metadata.
                 */
                break;
            }
        }

        // Set the verdict
        ctx->recursion_stack[ctx->recursion_level].verdict = CL_VERDICT_STRONG_INDICATOR;
        cli_dbgmsg("append_virus: Strong indicator '%s' added to evidence\n", virname);
    } else if (type == IndicatorType_PotentiallyUnwanted) {
        // Set the verdict, but don't override a strong indicator verdict.
        if (CL_VERDICT_STRONG_INDICATOR != ctx->recursion_stack[ctx->recursion_level].verdict) {
            ctx->recursion_stack[ctx->recursion_level].verdict = CL_VERDICT_POTENTIALLY_UNWANTED;
        }
        cli_dbgmsg("append_virus: Potentially Unwanted indicator '%s' added to evidence\n", virname);
    } else if (type == IndicatorType_Weak) {
        cli_dbgmsg("append_virus: Weak indicator '%s' added to evidence\n", virname);
    }

    if (callback_ret == CL_BREAK) {
        // Callback requested to break the scan.
        // Do that now that we've added the indicator to the evidence and metadata.
        status = CL_BREAK;
        goto done;
    }

    if (SCAN_ALLMATCHES) {
        // Never break.
        status = CL_SUCCESS;
    } else {
        // Usually break.
        switch (type) {
            case IndicatorType_Strong: {
                status = CL_VIRUS;
                // abort_scan flag is set so that in cli_magic_scan() we *will* stop scanning, even if we lose the status code.
                ctx->abort_scan = true;
                break;
            }
            case IndicatorType_PotentiallyUnwanted: {
                status = CL_SUCCESS;
                break;
            }
            default: {
                status = CL_SUCCESS;
            }
        }
    }

done:
    if (add_indicator_error != NULL)
        ffierror_free(add_indicator_error);
    if (NULL != location) {
        free(location);
    }

    /* Do not normalize terminal alert-callback decisions into a clean
     * metadata result.  Central-directory parsers may call cli_matchmeta()
     * more than once for one member; preserving these decisions prevents a
     * break or trust response from reaching a second pass or extraction. */
    if ((status == CL_BREAK || status == CL_VERIFIED) && metadata_status == CL_SUCCESS)
        return status;

    return cli_merge_scan_status(status, metadata_status);
}

#ifdef C_LINUX
static bool deferred_root_route_if_active(cli_ctx *ctx, enum cli_deferred_entry entry,
                                          const char *name, cl_error_t *status);
#endif

cl_error_t cli_append_potentially_unwanted(cli_ctx *ctx, const char *virname)
{
#ifdef C_LINUX
    cl_error_t deferred_status;
    if (deferred_root_route_if_active(ctx, CLI_DEFERRED_APPEND_PUP, virname, &deferred_status))
        return deferred_status;
#endif

    if (!ctx || !virname || !ctx->engine || !ctx->recursion_stack ||
        ctx->recursion_stack_size == 0 || ctx->recursion_level >= ctx->recursion_stack_size) {
        return CL_ENULLARG;
    }

    if (SCAN_HEURISTIC_PRECEDENCE) {
        return append_virus(ctx, virname, IndicatorType_Strong);
    } else {
        return append_virus(ctx, virname, IndicatorType_PotentiallyUnwanted);
    }
}

cl_error_t cli_append_virus(cli_ctx *ctx, const char *virname)
{
    cl_error_t status;
#ifdef C_LINUX
    cl_error_t deferred_status;
    if (deferred_root_route_if_active(ctx, CLI_DEFERRED_APPEND_VIRUS, virname, &deferred_status))
        return deferred_status;
#endif


    if (!ctx || !virname || !ctx->engine || !ctx->recursion_stack ||
        ctx->recursion_stack_size == 0 || ctx->recursion_level >= ctx->recursion_stack_size) {
        return CL_ENULLARG;
    }

    if ((strncmp(virname, "PUA.", 4) == 0) ||
        (strncmp(virname, "Heuristics.", 11) == 0) ||
        (strncmp(virname, "BC.Heuristics.", 14) == 0)) {
        status = cli_append_potentially_unwanted(ctx, virname);
    } else if (strncmp(virname, "Weak.", 5) == 0) {
        status = append_virus(ctx, virname, IndicatorType_Weak);
    } else {
        status = append_virus(ctx, virname, IndicatorType_Strong);
    }

    return status;
}

/* Private finding transaction. Ordinary route stays null; R6 explicitly scopes only its root matcher collection. */
#define DEFERRED_ROOT_METADATA_MAX ((size_t)1024 * 1024)
#define DEFERRED_ROOT_ENGINE_VALUES 26
struct deferred_root_finding {
    char *name;
    const char *publication_name; /* report-owned, never stage-owned */
    enum cli_deferred_entry entry;
    IndicatorType type;
    bool has_offset;
    uint64_t offset;
    cl_error_t fp_decision;
    bool fp_validated, publication_attempted, publication_completed, reconcile_attempted;
    cl_error_t reconcile_return;
    struct cli_deferred_flow flow;
};
struct cli_deferred_root {
    cli_ctx *ctx;
    const struct cl_engine *engine;
    const struct cli_consumed_ram_profile *profile_address;
    struct cli_consumed_ram_profile profile;
    clcb_virus_found active_virus_found;
    clcb_meta active_meta;
    clcb_pre_cache active_pre_cache;
    clcb_post_scan active_post_scan;
    struct cl_scan_options options;
    struct cli_dconf dconf;
    const struct cli_dconf *dconf_address;
    const void *roots, *fp_matcher, *cache;
    cl_scan_report_t *report;
    cli_scan_layer_t *stack;
    uint32_t stack_size;
    size_t object_id;
    fmap_t *map;
    struct roi_admission_observation admission;
    struct cli_deferred_original_metadata original_metadata;
    struct cli_prepared_ancestor_value ancestor;
    struct cli_deferred_root **ancestor_slot;
    bool ancestor_prepared, ancestor_recorded;
    uint64_t engine_values[DEFERRED_ROOT_ENGINE_VALUES];
    uint64_t deadline_ns;
    bool deadline_set;
    size_t allocated, maximum, count, publication_attempts, name_capacity, name_used;
    enum cli_deferred_state state;
    cl_error_t failure, matcher_status, integration_failure;
    bool terminal;
    bool collector_started, collector_returned, local_abort, consuming_report;
    cl_error_t actual_matcher_return;
    uint64_t actual_work_before, actual_work_after;
    unsigned consumer_callbacks;
    struct cli_deferred_flow last_flow;
    /* Ensure trailing finding array has sufficient GNU90 alignment. */
    struct deferred_root_finding alignment_member;
};
static void deferred_root_engine_values(const struct cl_engine *e, uint64_t *out)
{
    uint64_t values[DEFERRED_ROOT_ENGINE_VALUES] = {
        e->dboptions, e->engine_options, e->maxscantime, e->maxscansize,
        e->maxfilesize, e->max_recursion_level, e->maxfiles, e->maxmatcherwork,
        e->maxtemporarysize, e->maxcontiguoussize, e->maxscriptnormalize,
        e->maxhtmlnormalize, e->maxhtmlnotags, e->maxziptypercg,
        e->pcre_match_limit, e->pcre_recmatch_limit, e->pcre_max_filesize,
        e->keeptmp, e->sdb, e->cache_size, e->ac_only, e->ac_mindepth,
        e->ac_maxdepth, e->bytecode_timeout, e->bytecode_mode,
        e->bytecode_security
    };
    memcpy(out, values, sizeof(values));
}
static bool deferred_root_configuration_shared(const struct cli_deferred_root *s,
                                         const cli_ctx *ctx)
{
    const struct cli_consumed_ram_profile *p;
    uint64_t values[DEFERRED_ROOT_ENGINE_VALUES];
    if (ctx != s->ctx || !ctx || ctx->engine != s->engine ||
        ctx->report != s->report ||
        ctx->recursion_stack != s->stack || ctx->recursion_stack_size != s->stack_size ||
        !ctx->recursion_stack || !ctx->recursion_stack_size ||
        ctx->recursion_level >= ctx->recursion_stack_size ||
        ctx->fmap != ctx->recursion_stack[ctx->recursion_level].fmap ||
        ctx->recursion_stack[0].fmap != s->map ||
        ctx->recursion_stack[0].object_id != s->object_id ||
        ctx->recursion_stack[0].type != CL_TYPE_ZIP ||
        ctx->recursion_stack[0].attributes != LAYER_ATTRIBUTES_NONE ||
        !ctx->options || !ctx->dconf || ctx->dconf != ctx->engine->dconf ||
        ctx->dconf != s->dconf_address ||
        ctx->options->general != s->options.general ||
        ctx->options->parse != s->options.parse ||
        ctx->options->heuristic != s->options.heuristic ||
        ctx->options->mail != s->options.mail || ctx->options->dev != s->options.dev ||
        memcmp(ctx->dconf, &s->dconf, sizeof(s->dconf)) != 0 ||
        ctx->monotonic_time_limit_set != s->deadline_set ||
        ctx->monotonic_time_limit_ns != s->deadline_ns ||
        ctx->engine->root != s->roots || ctx->engine->hm_fp != s->fp_matcher ||
        ctx->engine->cache != s->cache ||
        ctx->consumed_ram_profile != s->profile_address)
        return false;
    p = ctx->consumed_ram_profile;
    if (!p || p->version != s->profile.version || p->fixed_engine != s->profile.fixed_engine ||
        p->callback_context != s->profile.callback_context ||
        p->no_original_postwork != s->profile.no_original_postwork ||
        p->cb_virus_found != s->profile.cb_virus_found || p->cb_meta != s->profile.cb_meta ||
        p->cb_pre_cache != s->profile.cb_pre_cache || p->cb_post_scan != s->profile.cb_post_scan ||
        ctx->cb_ctx != s->profile.callback_context)
        return false;
    if (ctx->engine->cb_scan_pre_hash || ctx->engine->cb_scan_pre_scan ||
        ctx->engine->cb_scan_post_scan || ctx->engine->cb_scan_alert ||
        ctx->engine->cb_scan_file_type || ctx->engine->cb_file_inspection ||
        ctx->engine->cb_pre_scan || ctx->engine->cb_hash || ctx->engine->cb_vba ||
        ctx->engine->cb_file_props || ctx->engine->cb_stats_add_sample ||
        ctx->engine->cb_virus_found != s->active_virus_found ||
        ctx->engine->cb_meta != s->active_meta ||
        ctx->engine->cb_pre_cache != s->active_pre_cache ||
        ctx->engine->cb_post_scan != s->active_post_scan ||
        !cli_deferred_root_engine_programs_absent(ctx->engine))
        return false;
    deferred_root_engine_values(ctx->engine, values);
    return memcmp(values, s->engine_values, sizeof(values)) == 0;
}
/* Root-only original callers retain their exact current-root constraint.
 * Shared checks merely inspect a genuine CURRENT child ctx without copying,
 * restoring, or pretending its fmap/recursion level is the original root. */
static bool deferred_root_configuration(const struct cli_deferred_root *s,
                                         const cli_ctx *ctx)
{
    return s && ctx && ctx->recursion_level == 0 && ctx->fmap == s->map &&
           deferred_root_configuration_shared(s, ctx);
}
static cl_error_t deferred_root_fail(struct cli_deferred_root *s,
                                    cl_error_t status, const char *why)
{
    if (status == CL_SUCCESS || status == CL_VIRUS || status == CL_VERIFIED)
        status = CL_EREAD;
    if (s) {
        if (s->state != CLI_DEFERRED_FAILED)
            s->failure = status;
        s->state = CLI_DEFERRED_FAILED;
        cli_mark_scan_incomplete(s->ctx, why);
        return s->failure;
    }
    return status;
}
/* R19: only the actual post-parser root continuation can use this branch.
 * A released reservation alone is insufficient: require actual verified member
 * close, immutable original seals and exact recorded catalogue/range identity.
 * This is not permission to call commit after parser abort/first-hit/failure. */
static cl_error_t deferred_root_metadata_binding(struct cli_deferred_root *s, cli_ctx *ctx)
{
    struct fmap_original_transition ledger;
    const struct cli_deferred_original_metadata *o = &s->original_metadata;
    const struct cli_deferred_original_metadata *a = &s->ancestor.original;
    const struct roi_transform_stats *t;
    cl_error_t status;
    if (!s->collector_started || !s->collector_returned || !s->ancestor_recorded ||
        s->ancestor_prepared || s->ancestor_slot ||
        !ctx->report || ctx->report->deferred_root_binding != s)
        return deferred_root_fail(s, CL_EARG, "metadata root continuation custody unavailable");
    status = fmap_original_transition_snapshot(s->map,
        &ctx->report->deferred_root_binding, &ledger);
    if (status != CL_SUCCESS)
        return deferred_root_fail(s, status, "metadata root transaction unavailable");
    if (ledger.member_state != FMAP_TRANSITION_MEMBER_CLOSED_VERIFIED)
        return deferred_root_fail(s, CL_EBUSY, "metadata root member not checked closed");
    t = &ledger.transaction;
    if (o->format != CLI_DEFERRED_ORIGINAL_METADATA_FORMAT ||
        o->root_bytes != s->admission.bytes || o->root_device != s->admission.device ||
        o->root_inode != s->admission.inode || o->admission_epoch != 0 || s->admission.epoch != 0 ||
        o->root_object_id != (uint64_t)s->object_id ||
        memcmp(o->sha256, s->admission.admitted_sha256, 32) ||
        memcmp(o->admission_sha256, s->admission.admitted_sha256, 32) ||
        a->format != o->format || a->root_bytes != o->root_bytes ||
        a->root_device != o->root_device || a->root_inode != o->root_inode ||
        a->admission_epoch != o->admission_epoch || a->root_object_id != o->root_object_id ||
        memcmp(a->admission_sha256, o->admission_sha256, 32) ||
        memcmp(a->md5, o->md5, 16) || memcmp(a->sha1, o->sha1, 20) || memcmp(a->sha256, o->sha256, 32) ||
        t->original_bytes != o->root_bytes || t->root_device != o->root_device ||
        t->root_inode != o->root_inode || memcmp(t->original_md5, o->md5, 16) ||
        memcmp(t->original_sha1, o->sha1, 20) || memcmp(t->original_sha256, o->sha256, 32) ||
        t->source_offset != s->ancestor.catalogue.data_offset ||
        t->member_bytes != s->ancestor.catalogue.member_bytes ||
        t->member.crc32 != s->ancestor.catalogue.expected_crc)
        return deferred_root_fail(s, CL_EREAD, "metadata original seal/catalogue mismatch");
    return CL_SUCCESS;
}
static cl_error_t deferred_root_binding(struct cli_deferred_root *s, cli_ctx *ctx)
{
    struct roi_admission_observation now;
    cl_error_t status;
    if (!s)
        return CL_ENULLARG;
    if (!ctx)
        return deferred_root_fail(s, CL_ENULLARG, "deferred root missing bound context");
    if (s->state == CLI_DEFERRED_PENDING_FAILURE || s->consuming_report)
        return CL_EBUSY;
    if (s->state == CLI_DEFERRED_FAILED)
        return s->failure;
    if (!deferred_root_configuration(s, ctx))
        return deferred_root_fail(s, CL_EARG, "deferred root configuration/context changed");
    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS)
        return deferred_root_fail(s, status, "deferred root deadline failed");
    status = cli_deferred_root_reader_gate(ctx);
    if (status != CL_SUCCESS)
        return deferred_root_fail(s, status, "deferred root reader eligibility changed");
    if (fmap_original_ancestor_state(s->map) == FMAP_ORIGINAL_METADATA)
        return deferred_root_metadata_binding(s, ctx);
    if (!fmap_observe_consumed_root_admission(ctx->fmap, &now) ||
        now.bytes != s->admission.bytes || now.device != s->admission.device ||
        now.inode != s->admission.inode || now.epoch != 0 ||
        now.epoch != s->admission.epoch ||
        memcmp(now.admitted_sha256, s->admission.admitted_sha256, 32) != 0)
        return deferred_root_fail(s, CL_EREAD, "deferred root intact epoch0 admission unavailable");
    return CL_SUCCESS;
}
/* Called only after canonical whole-original sealing. fmap_get_hash_ctx's
 * consumed-root sealed branch (fmap.c) is health-checked CACHE COPY, with no
 * byte fallback on that branch. Preserve immutable root digests independently
 * of the ROI/fmap lifetime for a future metadata-only ancestor; not authority. */
static cl_error_t deferred_capture_original_metadata(cli_ctx *ctx,
    const struct roi_admission_observation *before,
    struct cli_deferred_original_metadata *out)
{
    struct roi_admission_observation after;
    struct cli_deferred_original_metadata value;
    const cli_hash_type_t types[3] = {CLI_HASH_MD5, CLI_HASH_SHA1, CLI_HASH_SHA2_256};
    const size_t sizes[3] = {16, 20, 32};
    unsigned char *destinations[3];
    uint8_t *digest;
    size_t kind;
    cl_error_t status;
    if (!ctx || !before || !out)
        return CL_ENULLARG;
    if (!ctx->fmap || !ctx->recursion_stack || ctx->recursion_stack_size == 0 ||
        ctx->recursion_level != 0 || ctx->recursion_stack[0].fmap != ctx->fmap ||
        !fmap_has_consumed_ram(ctx->fmap) || ctx->fmap->aging_owner != ctx->fmap ||
        ctx->fmap->offset != 0 || ctx->fmap->nested_offset != 0 ||
        ctx->fmap->real_len != ctx->fmap->len)
        return CL_EARG;
    if ((size_t)(uint64_t)ctx->recursion_stack[0].object_id != ctx->recursion_stack[0].object_id)
        return CL_ERESOURCE;
    memset(&value, 0, sizeof(value));
    destinations[0] = value.md5; destinations[1] = value.sha1; destinations[2] = value.sha256;
    for (kind = 0; kind < 3; ++kind) {
        digest = NULL;
        status = fmap_get_hash_ctx(ctx->fmap, &digest, types[kind], ctx);
        if (status != CL_SUCCESS)
            return status;
        if (!digest)
            return CL_EREAD;
        memcpy(destinations[kind], digest, sizes[kind]);
    }
    if (!fmap_observe_consumed_root_admission(ctx->fmap, &after) ||
        before->epoch != 0 || after.epoch != before->epoch || after.bytes != before->bytes ||
        after.device != before->device || after.inode != before->inode ||
        memcmp(after.admitted_sha256, before->admitted_sha256, 32) != 0 ||
        memcmp(value.sha256, before->admitted_sha256, 32) != 0)
        return CL_EREAD;
    value.root_bytes = before->bytes; value.root_device = before->device;
    value.root_inode = before->inode; value.admission_epoch = before->epoch;
    value.root_object_id = (uint64_t)ctx->recursion_stack[0].object_id;
    memcpy(value.admission_sha256, before->admitted_sha256, 32);
    value.format = CLI_DEFERRED_ORIGINAL_METADATA_FORMAT;
    *out = value;
    return CL_SUCCESS;
}

cl_error_t cli_deferred_root_open(cli_ctx *ctx, size_t metadata_cap,
                                 size_t max_findings, struct cli_deferred_root **out)
{
    struct cli_deferred_root *s;
    struct roi_admission_observation admission;
    struct cli_deferred_original_metadata original_metadata;
    size_t fixed;
    cl_error_t status;
    if (!ctx || !out)
        return CL_ENULLARG;
    if (*out != NULL || !max_findings || max_findings > 4096 ||
        metadata_cap > DEFERRED_ROOT_METADATA_MAX || metadata_cap <= sizeof(*s))
        return CL_EARG;
    if (max_findings > (metadata_cap - sizeof(*s)) / sizeof(struct deferred_root_finding))
        return CL_ERESOURCE;
    fixed = sizeof(*s) + max_findings * sizeof(struct deferred_root_finding);
    if (fixed >= metadata_cap)
        return CL_ERESOURCE;
    status = cli_deferred_root_reader_gate(ctx);
    if (status != CL_SUCCESS)
        return status;
    if (!ctx->dconf || ctx->dconf != ctx->engine->dconf || !ctx->monotonic_time_limit_set)
        return CL_EARG;
    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS)
        return status;
    status = fmap_seal_consumed_ram_original_hashes(ctx->fmap);
    if (status != CL_SUCCESS)
        return status;
    if (!fmap_observe_consumed_root_admission(ctx->fmap, &admission) || admission.epoch != 0)
        return CL_EREAD;
    status = deferred_capture_original_metadata(ctx, &admission, &original_metadata);
    if (status != CL_SUCCESS)
        return status;
    s = calloc(1, metadata_cap);
    if (!s)
        return CL_EMEM;
    s->ctx = ctx; s->engine = ctx->engine;
    s->profile_address = ctx->consumed_ram_profile;
    s->profile = *ctx->consumed_ram_profile;
    s->active_virus_found = ctx->engine->cb_virus_found;
    s->active_meta = ctx->engine->cb_meta;
    s->active_pre_cache = ctx->engine->cb_pre_cache;
    s->active_post_scan = ctx->engine->cb_post_scan;
    s->options = *ctx->options;
    s->dconf_address = ctx->dconf;
    memcpy(&s->dconf, ctx->dconf, sizeof(s->dconf));
    s->roots = ctx->engine->root; s->fp_matcher = ctx->engine->hm_fp;
    s->cache = ctx->engine->cache; s->report = ctx->report;
    s->stack = ctx->recursion_stack; s->stack_size = ctx->recursion_stack_size;
    s->object_id = ctx->recursion_stack[0].object_id;
    s->map = ctx->fmap; s->admission = admission;
    s->original_metadata = original_metadata;
    deferred_root_engine_values(ctx->engine, s->engine_values);
    s->deadline_ns = ctx->monotonic_time_limit_ns;
    s->deadline_set = ctx->monotonic_time_limit_set;
    s->allocated = metadata_cap; s->maximum = max_findings;
    s->name_capacity = metadata_cap - fixed;
    s->state = CLI_DEFERRED_COLLECTING;
    *out = s;
    return CL_SUCCESS;
}
/* History-only copy: deliberately does not dereference ctx/engine/map/ROI.
 * In particular, a pending package has already stripped those capabilities. */
static cl_error_t deferred_original_metadata_value(const struct cli_deferred_root *s,
                                                   struct cli_deferred_original_metadata *out)
{
    if (!s || !out)
        return CL_ENULLARG;
    if (s->consuming_report)
        return CL_EBUSY;
    if (!s->collector_started || !s->collector_returned ||
        s->original_metadata.format != CLI_DEFERRED_ORIGINAL_METADATA_FORMAT ||
        s->original_metadata.root_bytes != s->admission.bytes ||
        s->original_metadata.root_device != s->admission.device ||
        s->original_metadata.root_inode != s->admission.inode ||
        s->original_metadata.admission_epoch != 0 || s->admission.epoch != 0 ||
        s->original_metadata.root_object_id != (uint64_t)s->object_id ||
        memcmp(s->original_metadata.sha256, s->admission.admitted_sha256, 32) != 0 ||
        memcmp(s->original_metadata.admission_sha256, s->admission.admitted_sha256, 32) != 0)
        return CL_EARG;
    *out = s->original_metadata;
    return CL_SUCCESS;
}
static cl_error_t deferred_original_metadata_copy(const struct cli_deferred_root *s,
                                                   bool pending,
                                                   struct cli_deferred_original_metadata *out)
{
    if (!s || !out) return CL_ENULLARG;
    if (s->consuming_report) return CL_EBUSY;
    if (pending ? s->state != CLI_DEFERRED_PENDING_FAILURE :
        (s->state != CLI_DEFERRED_ENDED && s->state != CLI_DEFERRED_COMMITTED))
        return CL_EARG;
    return deferred_original_metadata_value(s, out);
}
cl_error_t cli_deferred_root_original_metadata_copy(const struct cli_deferred_root *s,
                                                   struct cli_deferred_original_metadata *out)
{
    return deferred_original_metadata_copy(s, false, out);
}
cl_error_t cli_deferred_pending_original_metadata_copy(const struct cli_deferred_pending *pending,
                                                      struct cli_deferred_original_metadata *out)
{
    return deferred_original_metadata_copy((const struct cli_deferred_root *)pending, true, out);
}

#ifdef C_LINUX
static __thread struct cli_deferred_root *deferred_root_active;
/* Only the actual configured-limit helper can arm this transient publication.
 * Pointers are borrowed for ONE synchronous append; no heap/FD/counter charge.
 * Ordinary callbacks/engine lifetime remain serialized by the fixed profile. */
static __thread struct cli_deferred_root *deferred_limit_publisher;
static __thread const char *deferred_limit_name;
#endif

static bool deferred_root_publish_configured_limit(cli_ctx *ctx,
    const char *name, cl_error_t limit_result)
{
#ifdef C_LINUX
    struct cli_deferred_root *s, *collecting;
    cl_error_t status;
    if (!ctx || !ctx->report || !ctx->report->deferred_root_binding ||
        ctx->report->deferred_binding_owned)
        return false; /* Ordinary/default-off or detached history, no override. */
    s = ctx->report->deferred_root_binding;
    /* The actual helper enrolled the first limit BEFORE entering this route.
     * No bytes, epoch, deadline, sticky state, counters or limits are reset. */
    if (!name || !ctx->scan_incomplete || !ctx->limit_exceeded ||
        ctx->limit_exceeded_result != limit_result ||
        !ctx->options || !SCAN_HEURISTIC_EXCEEDS_MAX ||
        s->consuming_report || !deferred_root_configuration_shared(s, ctx) ||
        deferred_limit_publisher ||
        (deferred_root_active && deferred_root_active != s) ||
        fmap_original_ancestor_state(s->map) == FMAP_ORIGINAL_MOVING) {
        (void)deferred_root_fail(s, CL_ERESOURCE,
            "configured-limit publication lost its live deferred context");
        return true; /* Never fall back through a mismatched/active collector. */
    }
    collecting = deferred_root_active;
    deferred_root_active = NULL;
    deferred_limit_publisher = s;
    deferred_limit_name = name;
    /* Execute ordinary append/evidence/FP/trust/callback policy, not a copied
     * finding or synthetic report verdict. During root commit only this exact
     * call bypasses the staged-name provider; the ordinary fmap hash getter
     * then enforces PHYSICAL health or CLOSED_VERIFIED original metadata.
     * A live/failed/moving metadata root cannot provide hashes or raw fallback. */
    status = cli_append_potentially_unwanted(ctx, name);
    deferred_limit_name = NULL;
    deferred_limit_publisher = NULL;
    deferred_root_active = collecting;
    if (status != CL_SUCCESS && status != CL_VIRUS &&
        status != CL_VERIFIED && status != CL_BREAK)
        (void)deferred_root_fail(s, status,
            "configured-limit ordinary publication failed");
    /* ctx incomplete/timeout/limit remain sticky even when FP trusts the alert.
     * Collector/commit will fail normally; existing consumer retains confirmed
     * findings without replay. No callback or append is retried here. */
    return true;
#else
    UNUSEDPARAM(ctx); UNUSEDPARAM(name); UNUSEDPARAM(limit_result);
    return false;
#endif
}
/* No new byte provider here: read immutable stage values after preserving
 * all actual R8 context/configuration/health barriers. Never accept a bare
 * caller-made digest record as authority, or route detached failure history
 * back into a live FP/trust/publication path. */
cl_error_t cli_deferred_root_fp_original_snapshot(struct cli_deferred_root *s,
    cli_ctx *ctx, struct cli_deferred_original_metadata *out)
{
    cl_error_t status;
    if (!s || !ctx || !out)
        return CL_ENULLARG;
    if (s->consuming_report || s->state != CLI_DEFERRED_ENDED ||
        !s->collector_started || !s->collector_returned ||
        !ctx->report || ctx->report->deferred_root_binding != s ||
        ctx->recursion_level != 0)
        return CL_EARG;
#ifdef C_LINUX
    if (deferred_root_active)
        return CL_EBUSY;
#endif
    if (!ctx->engine)
        return CL_ENULLARG;
    /* Statistics can call cli_genhash_pe; a callback's fd parameter can be
     * an arbitrary reader. Refuse configuration; never disable callbacks. */
    if (ctx->engine->cb_hash || ctx->engine->cb_stats_add_sample)
        return CL_ERESOURCE;
    status = deferred_root_binding(s, ctx);
    if (status != CL_SUCCESS)
        return status;
    if (fmap_original_ancestor_state(ctx->fmap) != FMAP_ORIGINAL_METADATA &&
        fmap_owned_read_guard_failed(ctx->fmap))
        return deferred_root_fail(s, CL_EREAD, "cached original FP root guard failed");
    return cli_deferred_root_original_metadata_copy(s, out);
}

/* R15: only the actual commit's currently attempted, report-owned finding
 * can select the original digest provider in the ordinary publishing FP path.
 * No TLS callback/replay or caller Boolean can manufacture this route. */
cl_error_t cli_deferred_root_publication_fp_snapshot(struct cli_deferred_root *s,
    cli_ctx *ctx, const char *name, struct cli_deferred_original_metadata *out)
{
    struct deferred_root_finding *records, *record;
    cl_error_t status;
    if (!s || !ctx || !name || !out) return CL_ENULLARG;
    if (s->consuming_report || s->state != CLI_DEFERRED_COMMITTING ||
        !s->collector_started || !s->collector_returned ||
        !ctx->report || ctx->report->deferred_root_binding != s ||
        ctx->recursion_level != 0 || !s->publication_attempts ||
        s->count > s->maximum || s->publication_attempts > s->count)
        return CL_EARG;
#ifdef C_LINUX
    if (deferred_root_active) return CL_EBUSY;
#endif
    records = (struct deferred_root_finding *)(s + 1);
    record = &records[s->publication_attempts - 1];
    if (!record->publication_attempted || record->publication_completed ||
        !record->fp_validated || record->flow.sequence != s->publication_attempts ||
        record->reconcile_attempted ||
        !record->publication_name || record->publication_name != name)
        return CL_EARG;
    if (!ctx->engine) return CL_ENULLARG;
    if (ctx->engine->cb_hash || ctx->engine->cb_stats_add_sample)
        return CL_ERESOURCE; /* Never disable arbitrary/raw-content callbacks. */
    status = deferred_root_binding(s, ctx);
    if (status != CL_SUCCESS) return status;
    if (fmap_original_ancestor_state(ctx->fmap) != FMAP_ORIGINAL_METADATA &&
        fmap_owned_read_guard_failed(ctx->fmap))
        return deferred_root_fail(s, CL_EREAD, "original publication FP root guard failed");
    return deferred_original_metadata_value(s, out);
}
cl_error_t cli_deferred_root_publication_fp_provider(cli_ctx *ctx,
    const char *name, struct cli_deferred_root **out)
{
    struct cli_deferred_root *s;
    struct cli_deferred_original_metadata original;
    cl_error_t status;
    if (!out || *out) return CL_EARG;
    /* Genuine default-off route: no stage dereference absent bound report.
     * Preserve the ordinary FP function's own null-context diagnostics. */
    if (!ctx || !ctx->engine || !ctx->recursion_stack ||
        !ctx->recursion_stack_size || ctx->recursion_level >= ctx->recursion_stack_size ||
        !ctx->report || !ctx->report->deferred_root_binding)
        return CL_SUCCESS;
    s = ctx->report->deferred_root_binding;
#ifdef C_LINUX
    /* A genuine configured limit may arise in a commit-time deadline check.
     * It is not the current staged signature and must not borrow its name or
     * original-stage publication authority. Exact synchronous helper scope
     * selects the ordinary provider, whose metadata getter still validates
     * authentic closed-member/original-digest custody before returning hashes. */
    if (deferred_limit_publisher == s && deferred_limit_name == name) {
        if (!ctx->scan_incomplete || !ctx->limit_exceeded ||
            !deferred_root_configuration_shared(s, ctx))
            return deferred_root_fail(s, CL_ERESOURCE,
                "configured-limit FP publication context changed");
        return CL_SUCCESS;
    }
#endif
    if (s->state != CLI_DEFERRED_COMMITTING)
        return CL_SUCCESS; /* ENDED child/ancestor walks remain ordinary. */
    status = cli_deferred_root_publication_fp_snapshot(s, ctx, name, &original);
    if (status != CL_SUCCESS)
        return deferred_root_fail(s, status, "original publication FP provenance unavailable");
    *out = s;
    return CL_SUCCESS;
}

/* Actual ancestor layer source selection in the EXISTING FP walk. This is
 * ORIGINAL digest provision from a real PREPARED physical root or an actual
 * R17 metadata transition and tracked live member. NOT a reader certificate.
 * Ordinary unpromoted
 * descendants keep their existing provider; no parser/DB rule is disabled. */
cl_error_t cli_deferred_root_ancestor_fp_snapshot(cli_ctx *ctx, uint32_t layer,
    struct cli_deferred_original_metadata *out, struct cli_deferred_root **provider)
{
    struct cli_deferred_root *s;
    struct cli_deferred_original_metadata original;
    struct roi_admission_observation observed;
    const struct cli_deferred_original_metadata *prepared;
    cl_error_t status;
    if (!out || !provider || *provider) return CL_EARG;
    if (!ctx || !ctx->engine || !ctx->recursion_stack ||
        !ctx->recursion_stack_size || ctx->recursion_level >= ctx->recursion_stack_size ||
        layer != 0 || ctx->recursion_level == 0 ||
        !ctx->report || !ctx->report->deferred_root_binding)
        return CL_SUCCESS; /* No override and NO out publication. */
    s = ctx->report->deferred_root_binding;
    if (s->state != CLI_DEFERRED_ENDED || !s->ancestor_prepared)
        return CL_SUCCESS;
    if (s->consuming_report || !s->collector_started || !s->collector_returned ||
        !s->ancestor_recorded || s->ancestor_slot != &ctx->report->deferred_root_binding ||
        !deferred_root_configuration_shared(s, ctx))
        return deferred_root_fail(s, CL_EARG, "prepared original ancestor FP binding changed");
#ifdef C_LINUX
    if (deferred_root_active) return CL_EBUSY;
#endif
    /* The active stack's FIRST member must be the actual owning root edge.
     * A bounded ordinary FD-derived child further down the stack need not be
     * an owned ROI: its current provider remains ordinary, root is still root.
     * No owning first edge => not this scope, preserve the intact raw provider. */
    if (!ctx->recursion_stack[1].fmap)
        return deferred_root_fail(s, CL_EARG, "prepared ancestor first member missing");
    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS)
        return deferred_root_fail(s, status, "prepared ancestor FP deadline failed");
    if (fmap_original_ancestor_state(s->map) == FMAP_ORIGINAL_METADATA) {
        status = fmap_observe_consumed_metadata_ancestor(s->map, s->ancestor_slot,
            ctx->recursion_stack[1].fmap, &observed);
        /* Metadata ancestors have no intact original byte fallback. */
    } else {
        status = fmap_observe_consumed_prepared_ancestor(s->map, s->ancestor_slot,
            ctx->recursion_stack[1].fmap, &observed);
        if (status == CL_BREAK) return CL_SUCCESS; /* Physical ordinary edge only. */
    }
    if (status != CL_SUCCESS)
        return deferred_root_fail(s, status, "prepared ancestor original epoch0 unavailable");
    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS)
        return deferred_root_fail(s, status, "prepared ancestor FP observation exceeded deadline");
    if ((uint64_t)ctx->recursion_stack[1].fmap->len != s->ancestor.catalogue.member_bytes)
        return deferred_root_fail(s, CL_EARG, "prepared ancestor member extent changed");
    status = deferred_original_metadata_value(s, &original);
    if (status != CL_SUCCESS) return status;
    prepared = &s->ancestor.original;
    if (observed.bytes != original.root_bytes || observed.device != original.root_device ||
        observed.inode != original.root_inode || observed.epoch != 0 ||
        memcmp(observed.admitted_sha256, original.admission_sha256, 32) != 0 ||
        prepared->format != original.format || prepared->root_bytes != original.root_bytes ||
        prepared->root_device != original.root_device || prepared->root_inode != original.root_inode ||
        prepared->admission_epoch != original.admission_epoch ||
        prepared->root_object_id != original.root_object_id ||
        memcmp(prepared->admission_sha256, original.admission_sha256, 32) != 0 ||
        memcmp(prepared->md5, original.md5, 16) != 0 || memcmp(prepared->sha1, original.sha1, 20) != 0 ||
        memcmp(prepared->sha256, original.sha256, 32) != 0)
        return deferred_root_fail(s, CL_EREAD, "prepared original ancestor digest identity mismatch");
    *out = original; *provider = s;
    return CL_SUCCESS;
}

static bool deferred_catalogue_same(const struct cli_prepared_zip_catalogue *a,
                                     const struct cli_prepared_zip_catalogue *b)
{
    return a->data_offset == b->data_offset && a->central_offset == b->central_offset &&
        a->central_bytes == b->central_bytes && a->local_bytes == b->local_bytes &&
        a->member_bytes == b->member_bytes && a->expected_crc == b->expected_crc &&
        !memcmp(a->local, b->local, sizeof(a->local)) &&
        !memcmp(a->central, b->central, sizeof(a->central)) &&
        !memcmp(a->tail, b->tail, sizeof(a->tail)) && !memcmp(a->name, b->name, sizeof(a->name));
}
fmap_t *cli_deferred_root_prototype_consume_stored(cli_ctx *ctx,
    size_t transform_cap, size_t member_cap, cl_error_t *status)
{
    struct cli_deferred_root *s;
    struct cli_prepared_zip_catalogue actual;
    char *name;
    fmap_t *child;
    if (!status) return NULL;
    *status = CL_EARG;
    if (!ctx || !ctx->report || !ctx->report->deferred_root_binding) return NULL;
    s = ctx->report->deferred_root_binding;
    if (s->state != CLI_DEFERRED_ENDED || !s->ancestor_prepared || !s->ancestor_recorded ||
        s->ancestor_slot != &ctx->report->deferred_root_binding) return NULL;
    *status = deferred_root_binding(s, ctx);
    if (*status != CL_SUCCESS) return NULL;
    *status = cli_deferred_zip_take_checked_catalogue(ctx, &actual);
    if (*status != CL_SUCCESS) return NULL; /* no copied flags outside genuine TLS */
    if (!deferred_catalogue_same(&actual, &s->ancestor.catalogue)) { *status = CL_EARG; return NULL; }
    name = strdup(actual.name); /* fallible metadata allocation BEFORE consumption */
    if (!name) { *status = CL_EMEM; return NULL; }
    child = fmap_prototype_consume_prepared_stored(s->map, s->ancestor_slot,
        actual.data_offset, actual.member_bytes, actual.expected_crc,
        transform_cap, member_cap, status);
    if (!child) {
        free(name);
        (void)deferred_root_fail(s, *status, "prototype Stored transition refused");
        return NULL;
    }
    child->name = name; /* no fallible caller work after canonical member creation */
    return child;
}
cl_error_t cli_deferred_root_check_metadata_catalogue(cli_ctx *ctx,
    const struct cli_deferred_zip_plan *p)
{
    struct cli_deferred_root *s;
    struct cli_prepared_zip_catalogue value;
    struct fmap_original_transition ledger;
    const struct cli_deferred_original_metadata *original;
    cl_error_t status;
    if (!ctx || !p || !ctx->report || !ctx->report->deferred_root_binding) return CL_ENULLARG;
    s = ctx->report->deferred_root_binding;
    if (!s->collector_started || !s->collector_returned || !s->ancestor_recorded ||
        !s->ancestor_prepared || s->ancestor_slot != &ctx->report->deferred_root_binding ||
        s->consuming_report || s->state == CLI_DEFERRED_PENDING_FAILURE ||
        !deferred_root_configuration(s, ctx) || p->ctx != ctx || p->root != s->map ||
        p->object_id != s->object_id || !p->parser_entered || !p->catalogue_checked)
        return CL_EARG;
    status = cli_checktimelimit(ctx); if (status != CL_SUCCESS) return status;
    status = fmap_original_transition_snapshot(s->map, s->ancestor_slot, &ledger);
    if (status != CL_SUCCESS) return status;
    memset(&value, 0, sizeof(value));
    value.data_offset = p->data_offset; value.central_offset = p->central_offset;
    value.central_bytes = p->central_bytes; value.local_bytes = p->local_bytes;
    value.member_bytes = p->member_bytes; value.expected_crc = p->expected_crc;
    memcpy(value.local, p->local, sizeof(value.local)); memcpy(value.central, p->central, sizeof(value.central));
    memcpy(value.tail, p->tail, sizeof(value.tail)); memcpy(value.name, p->name, sizeof(value.name));
    original = &s->original_metadata;
    if (!deferred_catalogue_same(&value, &s->ancestor.catalogue) ||
        ledger.transaction.original_bytes != original->root_bytes ||
        ledger.transaction.root_device != original->root_device ||
        ledger.transaction.root_inode != original->root_inode ||
        original->format != CLI_DEFERRED_ORIGINAL_METADATA_FORMAT ||
        original->admission_epoch != 0 || original->root_object_id != (uint64_t)s->object_id ||
        memcmp(ledger.transaction.original_md5, original->md5, 16) ||
        memcmp(ledger.transaction.original_sha1, original->sha1, 20) ||
        memcmp(ledger.transaction.original_sha256, original->sha256, 32) ||
        memcmp(ledger.transaction.original_sha256, p->admission.admitted_sha256, 32) ||
        ledger.transaction.original_bytes != p->admission.bytes ||
        ledger.transaction.root_device != p->admission.device || ledger.transaction.root_inode != p->admission.inode ||
        p->admission.epoch != 0 || ledger.transaction.source_offset != p->data_offset ||
        ledger.transaction.member_bytes != p->member_bytes ||
        ledger.transaction.member.crc32 != p->expected_crc)
        return CL_EREAD;
    /* Data/readback agreement only; do not clear any earlier ctx/stage error. */
    return cli_checktimelimit(ctx);
}

/* Only the actual catalogue TLS gate can supply this value. The parent slot
 * itself is a lifetime-bound identity, never emitted as reusable authority. */
cl_error_t cli_deferred_root_prepare_ancestor(cli_ctx *ctx,
    struct cli_deferred_root **owner_slot)
{
    struct cli_deferred_root *s;
    struct cli_prepared_ancestor_value value;
    cl_error_t status;
    if (!ctx || !owner_slot || !*owner_slot) return CL_ENULLARG;
    if (!ctx->report || owner_slot != &ctx->report->deferred_root_binding)
        return CL_EARG;
    s = *owner_slot;
    if (s->ancestor_prepared || s->ancestor_recorded || s->consuming_report)
        return CL_EBUSY;
    if (s->state != CLI_DEFERRED_ENDED || !s->collector_started ||
        !s->collector_returned)
        return CL_EARG;
#ifdef C_LINUX
    if (deferred_root_active) return CL_EBUSY;
#endif
    status = deferred_root_binding(s, ctx);
    if (status != CL_SUCCESS) return status;
    memset(&value, 0, sizeof(value));
    status = cli_deferred_root_original_metadata_copy(s, &value.original);
    if (status != CL_SUCCESS) return status;
    status = cli_deferred_zip_checked_catalogue_copy(ctx, &value.catalogue);
    if (status != CL_SUCCESS) return status;
    status = fmap_consumed_ram_reserve_prepared(s->map, owner_slot);
    if (status != CL_SUCCESS) return status;
    /* No fallible operation follows reserve. Existing metadata_cap includes
     * the enlarged sizeof(*s); no additional heap/FD/pin acquisition. */
    s->ancestor = value; s->ancestor_slot = owner_slot;
    s->ancestor_recorded = true; s->ancestor_prepared = true;
    return CL_SUCCESS;
}
cl_error_t cli_deferred_root_finish_ancestor(cli_ctx *ctx,
    struct cli_deferred_root **owner_slot)
{
    struct cli_deferred_root *s;
    cl_error_t status;
    if (!ctx || !owner_slot || !*owner_slot) return CL_ENULLARG;
    if (!ctx->report || owner_slot != &ctx->report->deferred_root_binding)
        return CL_EARG;
    s = *owner_slot;
    if (s->ctx != ctx || s->report != ctx->report || !s->map) return CL_EARG;
    if (!s->ancestor_prepared) return CL_SUCCESS;
    if (s->ancestor_slot != owner_slot) return CL_EARG;
    status = fmap_consumed_ram_release_prepared(s->map, owner_slot);
    if (status != CL_SUCCESS) return status; /* retain both exact owners */
    s->ancestor_slot = NULL; s->ancestor_prepared = false;
    return CL_SUCCESS;
}
static cl_error_t deferred_ancestor_copy(const struct cli_deferred_root *s,
    bool pending, struct cli_prepared_ancestor_value *out)
{
    struct cli_deferred_original_metadata original;
    cl_error_t status;
    if (!s || !out) return CL_ENULLARG;
    if (s->ancestor_prepared || s->consuming_report) return CL_EBUSY;
    status = deferred_original_metadata_copy(s, pending, &original);
    if (status != CL_SUCCESS) return status;
    if (!s->ancestor_recorded || s->ancestor_slot ||
        original.root_bytes != s->ancestor.original.root_bytes ||
        original.root_device != s->ancestor.original.root_device ||
        original.root_inode != s->ancestor.original.root_inode ||
        original.admission_epoch != s->ancestor.original.admission_epoch ||
        original.root_object_id != s->ancestor.original.root_object_id ||
        original.format != s->ancestor.original.format ||
        memcmp(original.admission_sha256, s->ancestor.original.admission_sha256, 32) != 0 ||
        memcmp(original.md5, s->ancestor.original.md5, 16) != 0 ||
        memcmp(original.sha1, s->ancestor.original.sha1, 20) != 0 ||
        memcmp(original.sha256, s->ancestor.original.sha256, 32) != 0)
        return CL_EARG;
    *out = s->ancestor;
    return CL_SUCCESS;
}
cl_error_t cli_deferred_root_ancestor_copy(const struct cli_deferred_root *s,
    struct cli_prepared_ancestor_value *out)
{
    return deferred_ancestor_copy(s, false, out);
}
cl_error_t cli_deferred_pending_ancestor_copy(const struct cli_deferred_pending *pending,
    struct cli_prepared_ancestor_value *out)
{
    return deferred_ancestor_copy((const struct cli_deferred_root *)pending, true, out);
}

cl_error_t cli_deferred_root_evaluate(struct cli_deferred_root *s, cli_ctx *ctx,
                                     enum cli_deferred_entry entry, const char *name,
                                     struct cli_deferred_flow *flow)
{
    struct deferred_root_finding *records, *record;
    struct cli_deferred_flow result;
    char *names;
    size_t length, available;
    IndicatorType type;
    cl_error_t status;
    if (!s)
        return CL_ENULLARG;
    if (!ctx || !name || !flow)
        return deferred_root_fail(s, CL_ENULLARG, "deferred root missing finding argument");
    status = deferred_root_binding(s, ctx);
    if (status != CL_SUCCESS)
        return status;
    if (s->state != CLI_DEFERRED_COLLECTING || s->terminal ||
        (entry != CLI_DEFERRED_APPEND_VIRUS && entry != CLI_DEFERRED_APPEND_PUP))
        return deferred_root_fail(s, CL_EARG, "deferred root invalid append continuation");
    if (s->count == s->maximum)
        return deferred_root_fail(s, CL_ERESOURCE, "deferred root finding capacity exhausted");
    available = s->name_capacity - s->name_used;
    for (length = 0; length < available && name[length] != '\0'; ++length) {}
    if (length == available)
        return deferred_root_fail(s, CL_ERESOURCE, "deferred root owned name capacity exhausted");
    records = (struct deferred_root_finding *)(s + 1);
    names = (char *)(records + s->maximum);
    record = &records[s->count];
    record->name = names + s->name_used;
    memcpy(record->name, name, length + 1);
    s->name_used += length + 1; record->entry = entry; ++s->count;
    record->has_offset = cli_scan_report_take_match_offset(ctx->report, &record->offset);
    if (record->has_offset && !cli_scan_match_offset_to_root(ctx, record->offset, &record->offset))
        record->has_offset = false;
    type = IndicatorType_Strong;
    if (entry == CLI_DEFERRED_APPEND_PUP || strncmp(name, "PUA.", 4) == 0 ||
        strncmp(name, "Heuristics.", 11) == 0 || strncmp(name, "BC.Heuristics.", 14) == 0) {
        type = SCAN_HEURISTIC_PRECEDENCE ? IndicatorType_Strong : IndicatorType_PotentiallyUnwanted;
    } else if (strncmp(name, "Weak.", 5) == 0) {
        type = IndicatorType_Weak;
    }
    record->type = type;
    status = cli_probe_deferred_root_fp(ctx, record->name);
    record->fp_decision = status;
    if (status != CL_VIRUS && status != CL_VERIFIED)
        return deferred_root_fail(s, status, "deferred root FP decision failed");
    record->fp_validated = true;
    result.sequence = s->count;
    result.abort_root = false;
    if (status == CL_VERIFIED) {
        result.matcher_status = CL_VERIFIED;
    } else if (type == IndicatorType_Strong && !SCAN_ALLMATCHES) {
        result.matcher_status = CL_VIRUS;
        result.abort_root = true;
    } else {
        result.matcher_status = CL_SUCCESS;
    }
    record->flow = result; s->last_flow = result;
    s->terminal = result.matcher_status != CL_SUCCESS;
    *flow = result;
    return CL_SUCCESS;
}
cl_error_t cli_deferred_root_end(struct cli_deferred_root *s, cli_ctx *ctx,
                               cl_error_t matcher_status)
{
    cl_error_t status = deferred_root_binding(s, ctx);
    if (status != CL_SUCCESS)
        return status;
    if (s->state != CLI_DEFERRED_COLLECTING)
        return deferred_root_fail(s, CL_EARG, "deferred root collection already ended");
    if (matcher_status != (s->terminal ? s->last_flow.matcher_status : CL_SUCCESS))
        return deferred_root_fail(s, matcher_status, "deferred root matcher termination mismatch");
    s->matcher_status = matcher_status;
    s->state = CLI_DEFERRED_ENDED;
    return CL_SUCCESS;
}
/* Evidence retains the original C name pointer, even though its lookup key
 * is copied by Rust. Publish only a report-owned stable name. Link ownership
 * BEFORE append: an error return may already have inserted evidence. Never
 * roll this allocation back or replay an append after an ambiguous return.
 * Report/evidence lifetime is serialized by the private caller contract. */
static cl_error_t deferred_publication_name(cl_scan_report_t *report,
                                          struct deferred_root_finding *record)
{
    struct cli_deferred_alert_storage *owned;
    size_t length, bytes;
    if (!report || !record || !record->name)
        return CL_ENULLARG;
    if (record->publication_name)
        return CL_SUCCESS;
    length = strlen(record->name);
    if (length >= DEFERRED_ROOT_METADATA_MAX ||
        sizeof(*owned) > DEFERRED_ROOT_METADATA_MAX - length)
        return CL_ERESOURCE;
    bytes = sizeof(*owned) + length;
    if (report->deferred_publication_bytes > DEFERRED_ROOT_METADATA_MAX - bytes)
        return CL_ERESOURCE;
    owned = malloc(bytes);
    if (!owned)
        return CL_EMEM;
    memcpy(owned->name, record->name, length + 1);
    owned->next = report->deferred_publications;
    report->deferred_publications = owned;
    report->deferred_publication_bytes += bytes;
    record->publication_name = owned->name;
    return CL_SUCCESS;
}

cl_error_t cli_deferred_root_commit(struct cli_deferred_root *s, cli_ctx *ctx,
                                  struct cli_deferred_flow *flow)
{
    struct deferred_root_finding *records, *record;
    struct cli_deferred_flow result;
    cl_error_t status;
    uint64_t pending;
    size_t index;
    if (s && s->ancestor_prepared) return CL_EBUSY;
    if (!s)
        return CL_ENULLARG;
    if (!ctx || !flow)
        return deferred_root_fail(s, CL_ENULLARG, "deferred root missing commit argument");
    status = deferred_root_binding(s, ctx);
    if (status != CL_SUCCESS)
        return status;
    if (s->state != CLI_DEFERRED_ENDED)
        return deferred_root_fail(s, CL_EARG, "deferred root commit is not single-use ended collection");
    /* Preserve unrelated pending bookkeeping exactly; never overwrite it. */
    if (cli_scan_report_take_match_offset(ctx->report, &pending)) {
        cli_scan_report_note_match_offset(ctx->report, pending);
        return deferred_root_fail(s, CL_EBUSY, "deferred root unrelated pending match offset");
    }
    status = fmap_verify_consumed_ram_remaining(ctx->fmap);
    if (status != CL_SUCCESS)
        return deferred_root_fail(s, status, "deferred root required remaining verification failed");
    status = deferred_root_binding(s, ctx);
    if (status != CL_SUCCESS)
        return status;
    records = (struct deferred_root_finding *)(s + 1);
    /* No publication until every decision passes the same immutable root. */
    for (index = 0; index < s->count; ++index) {
        record = &records[index];
        status = cli_probe_deferred_original_root_fp(s, ctx, record->name);
        if (status != record->fp_decision)
            return deferred_root_fail(s, status, "deferred root FP decision drift at commit");
    }
    s->state = CLI_DEFERRED_COMMITTING;
    memset(&result, 0, sizeof(result));
    result.matcher_status = s->matcher_status;
    for (index = 0; index < s->count; ++index) {
        record = &records[index];
        if (!deferred_root_configuration(s, ctx))
            return deferred_root_fail(s, CL_EREAD, "deferred root publication configuration changed");
        status = deferred_publication_name(s->report, record);
        if (status != CL_SUCCESS)
            return deferred_root_fail(s, status, "deferred root stable alert allocation failed");
        if (record->has_offset)
            cli_set_match_offset(ctx, record->offset);
        /* Count attempted publication even when original append fails after
         * adding evidence: there is deliberately no rollback/retry. */
        ++s->publication_attempts;
        record->publication_attempted = true;
        status = record->entry == CLI_DEFERRED_APPEND_VIRUS ?
            cli_append_virus(ctx, record->publication_name) : cli_append_potentially_unwanted(ctx, record->publication_name);
        if (status != record->flow.matcher_status)
            return deferred_root_fail(s, status, "deferred root original append disposition mismatch");
        if (s->state != CLI_DEFERRED_COMMITTING || ctx->scan_incomplete ||
            ctx->scan_timed_out || ctx->abort_scan != record->flow.abort_root ||
            !deferred_root_configuration(s, ctx))
            return deferred_root_fail(s, CL_EREAD, "deferred root callback/publication state changed");
        record->publication_completed = true;
        result = record->flow;
    }
    s->state = CLI_DEFERRED_COMMITTED;
    *flow = result;
    return CL_SUCCESS;
}
cl_error_t cli_deferred_root_inspect(const struct cli_deferred_root *s,
                                   struct cli_deferred_stats *out)
{
    struct cli_deferred_stats result;
    if (!s || !out)
        return CL_ENULLARG;
    result.allocated_bytes = s->allocated; result.findings = s->count;
    result.publication_attempts = s->publication_attempts; result.state = s->state; result.failure = s->failure;
    *out = result;
    return CL_SUCCESS;
}
/* Unresolved findings cannot be erased by cleanup. Ownership transfer below
 * retains copied metadata without borrowed map/engine/context lifetime. */
static size_t deferred_root_unresolved(const struct cli_deferred_root *s)
{
    const struct deferred_root_finding *records;
    size_t index, count = 0;
    records = (const struct deferred_root_finding *)(s + 1);
    for (index = 0; index < s->count; ++index) {
        if (!records[index].publication_completed)
            ++count;
    }
    return count;
}
cl_error_t cli_deferred_root_close(struct cli_deferred_root **slot)
{
    struct cli_deferred_root *s;
    cl_error_t status;
    if (!slot)
        return CL_ENULLARG;
    if (!*slot)
        return CL_SUCCESS;
    s = *slot;
    if (s->ancestor_prepared) return CL_EBUSY;
    if (s->consuming_report || s->state == CLI_DEFERRED_COMMITTING ||
        s->state == CLI_DEFERRED_PENDING_FAILURE || deferred_root_unresolved(s) != 0)
        return CL_EBUSY;
    status = s->failure;
    if (s->report && s->report->deferred_root_binding == s)
        s->report->deferred_root_binding = NULL;
    *slot = NULL;
    free(s);
    /* A cleared metadata owner is not proof that its scan succeeded. */
    return status;
}
cl_error_t cli_deferred_root_abort_pending(struct cli_deferred_root **slot,
                                           cl_error_t integration_failure,
                                           struct cli_deferred_pending **out)
{
    struct cli_deferred_root *s;
    if (!slot || !*slot || !out)
        return CL_ENULLARG;
    if (*out != NULL || integration_failure == CL_SUCCESS ||
        integration_failure == CL_VIRUS || integration_failure == CL_VERIFIED)
        return CL_EARG;
    s = *slot;
    if (s->ancestor_prepared) return CL_EBUSY;
    if (s->consuming_report || s->state == CLI_DEFERRED_COMMITTING || s->state == CLI_DEFERRED_PENDING_FAILURE)
        return CL_EBUSY;
    if (deferred_root_unresolved(s) == 0)
        return CL_EARG;
    /* Genuine integration status must be supplied by the future scanner.
     * Record it distinctly; it is not an independently observed child event. */
    s->integration_failure = integration_failure;
    if (s->ctx)
        cli_mark_scan_incomplete(s->ctx, "deferred root findings require failure disposition");
    s->state = CLI_DEFERRED_PENDING_FAILURE;
    /* Detach all borrowed capabilities. The package keeps only owned names,
     * decisions, historical admission/object identity and error obligation.
     * It can outlive scan_common's stack without retaining its ctx pointer. */
    s->ctx = NULL; s->engine = NULL; s->profile_address = NULL;
    memset(&s->profile, 0, sizeof(s->profile));
    s->active_virus_found=NULL; s->active_meta=NULL;
    s->active_pre_cache=NULL; s->active_post_scan=NULL;
    s->dconf_address = NULL; s->roots = NULL; s->fp_matcher = NULL; s->cache = NULL;
    s->report = NULL; s->stack = NULL; s->map = NULL;
    *slot = NULL;
    *out = (struct cli_deferred_pending *)s;
    return CL_SUCCESS;
}
cl_error_t cli_deferred_pending_inspect(const struct cli_deferred_pending *pending,
                                       struct cli_deferred_pending_summary *out)
{
    const struct cli_deferred_root *s = (const struct cli_deferred_root *)pending;
    const struct deferred_root_finding *records, *r;
    struct cli_deferred_pending_summary result;
    size_t index;
    if (!s || !out)
        return CL_ENULLARG;
    if (s->state != CLI_DEFERRED_PENDING_FAILURE)
        return CL_EARG;
    memset(&result, 0, sizeof(result));
    result.resolution = CLI_DEFERRED_NEEDS_FAILURE_DISPOSITION;
    result.stage_failure = s->failure;
    result.integration_failure = s->integration_failure;
    result.allocated_bytes = s->allocated; result.findings = s->count;
    result.publication_attempts = s->publication_attempts;
    result.original_bytes = s->admission.bytes; result.original_device = s->admission.device;
    result.original_inode = s->admission.inode; result.original_epoch = s->admission.epoch;
    memcpy(result.original_sha256, s->admission.admitted_sha256, 32);
    result.original_object_id = s->object_id;
    records = (const struct deferred_root_finding *)(s + 1);
    for (index = 0; index < s->count; ++index) {
        r = &records[index];
        if (r->publication_completed) {
            ++result.append_completed;
            continue;
        }
        ++result.unresolved;
        if (r->publication_attempted)
            ++result.ambiguous_attempts;
        if (!r->fp_validated) {
            ++result.fp_unvalidated;
        } else if (r->fp_decision == CL_VERIFIED) {
            ++result.fp_allowlisted;
        } else if (r->type == IndicatorType_Strong) {
            ++result.fp_kept_strong;
        } else if (r->type == IndicatorType_PotentiallyUnwanted) {
            ++result.fp_kept_pup;
        } else {
            ++result.fp_kept_weak;
        }
    }
    *out = result;
    return CL_SUCCESS;
}
cl_error_t cli_deferred_pending_get(const struct cli_deferred_pending *pending,
                                   size_t index, struct cli_deferred_pending_finding *out,
                                   char *name, size_t name_capacity)
{
    const struct cli_deferred_root *s = (const struct cli_deferred_root *)pending;
    const struct deferred_root_finding *records, *r;
    struct cli_deferred_pending_finding result;
    size_t length;
    if (!s || !out || !name)
        return CL_ENULLARG;
    if (s->state != CLI_DEFERRED_PENDING_FAILURE || index >= s->count)
        return CL_EARG;
    records = (const struct deferred_root_finding *)(s + 1); r = &records[index];
    length = strlen(r->name);
    if (length >= name_capacity)
        return CL_ERESOURCE;
    memset(&result, 0, sizeof(result));
    result.name_bytes = length + 1; result.entry = r->entry;
    result.strength = r->type == IndicatorType_Strong ? CLI_DEFERRED_STRONG :
        r->type == IndicatorType_PotentiallyUnwanted ? CLI_DEFERRED_PUP : CLI_DEFERRED_WEAK;
    result.validation = !r->fp_validated ? CLI_DEFERRED_FP_UNVALIDATED :
        r->fp_decision == CL_VERIFIED ? CLI_DEFERRED_FP_ALLOWLISTED : CLI_DEFERRED_FP_KEPT;
    result.fp_status = r->fp_decision;
    result.has_offset = r->has_offset; result.offset = r->offset;
    result.publication = r->publication_completed ? CLI_DEFERRED_APPEND_COMPLETED :
        r->publication_attempted ? CLI_DEFERRED_APPEND_AMBIGUOUS : CLI_DEFERRED_APPEND_UNTRIED;
    result.flow_valid = r->fp_validated;
    if (result.flow_valid)
        result.flow = r->flow;
    memcpy(name, r->name, length + 1);
    *out = result;
    return CL_SUCCESS;
}
#ifdef C_LINUX
/* One current-thread collection; no ctx/Rust layout or process-global mode. */

static bool deferred_root_route_if_active(cli_ctx *ctx, enum cli_deferred_entry entry,
                                          const char *name, cl_error_t *status)
{
    struct cli_deferred_flow flow;
    cl_error_t operation;
    struct cli_deferred_root *s = deferred_root_active;
    if (!s)
        return false;
    operation = cli_deferred_root_evaluate(s, ctx, entry, name, &flow);
    if (operation != CL_SUCCESS) {
        *status = operation;
    } else {
        s->local_abort |= flow.abort_root;
        *status = flow.matcher_status;
    }
    return true;
}
#endif
cl_error_t cli_deferred_root_collect(cli_ctx *ctx, size_t cap, size_t maximum,
                                     cl_error_t *matcher_result,
                                     struct cli_deferred_root **out)
{
#ifdef C_LINUX
    struct cli_deferred_root *s = NULL;
    struct cli_matched_type *types = NULL, *next;
    cl_error_t operation, actual;
    bool unexpected_types;
    if (!ctx || !out || !matcher_result)
        return CL_ENULLARG;
    if (*out || deferred_root_active || !ctx->report || ctx->report->finalized ||
        ctx->report->deferred_root_binding || ctx->report->deferred_receipts_json)
        return CL_EBUSY;
    operation = cli_deferred_root_open(ctx, cap, maximum, &s);
    if (operation != CL_SUCCESS)
        return operation;
    *out = s; /* Every post-dispatch failure retains an owned stage. */
    ctx->report->deferred_root_binding = s;
    s->collector_started = true;
    s->actual_work_before = ctx->matcher_work;
    /* Root R24 context is emitted once by scan_common before dispatch. */
    deferred_root_active = s;
    /* Same recognized-ZIP virus-only raw matcher choice as scanraw(). */
    actual = cli_scan_fmap(ctx, CL_TYPE_ZIP, false, &types, AC_SCAN_VIR, NULL);
    deferred_root_active = NULL;
    s->collector_returned = true;
    s->actual_matcher_return = actual;
    s->actual_work_after = ctx->matcher_work;
    *matcher_result = actual;
    unexpected_types = types != NULL;
    while (types) {
        next = types->next;
        free(types);
        types = next;
    }
    if (unexpected_types)
        return deferred_root_fail(s, CL_EPARSE, "deferred ZIP matcher unexpectedly returned embedded types");
    if (s->state == CLI_DEFERRED_FAILED)
        return s->failure;
    if (actual != CL_SUCCESS && actual != CL_VIRUS && actual != CL_VERIFIED)
        return deferred_root_fail(s, actual, "actual deferred root matcher failed");
    if (ctx->abort_scan || ctx->scan_incomplete || ctx->scan_timed_out)
        return deferred_root_fail(s, CL_EREAD, "actual deferred root matcher left required failure");
    return cli_deferred_root_end(s, ctx, actual);
#else
    UNUSEDPARAM(ctx); UNUSEDPARAM(cap); UNUSEDPARAM(maximum);
    UNUSEDPARAM(matcher_result); UNUSEDPARAM(out);
    return CL_ERESOURCE;
#endif
}

#define DEFERRED_RECEIPT_LIMIT ((size_t)8 * 1024 * 1024)
static cl_error_t deferred_json_owned(json_object *parent, const char *key,
                                     json_object *value)
{
    if (!value)
        return CL_EMEM;
    if (json_object_object_add(parent, key, value) != 0) {
        json_object_put(value);
        return CL_EMEM;
    }
    return CL_SUCCESS;
}
static int deferred_verdict_rank(cl_verdict_t verdict)
{
    if (verdict == CL_VERDICT_STRONG_INDICATOR) return 4;
    if (verdict == CL_VERDICT_POTENTIALLY_UNWANTED) return 3;
    if (verdict == CL_VERDICT_TRUSTED) return 2;
    return 1;
}
static bool deferred_live_reconciliation(struct cli_deferred_root *s, cli_ctx *ctx)
{
    struct roi_admission_observation now;
    if (!ctx || s->ctx != ctx || !deferred_root_configuration(s, ctx) ||
        ctx->report->finalized)
        return false;
    if (fmap_original_ancestor_state(s->map) == FMAP_ORIGINAL_METADATA) {
        /* First-hit reconciliation is report-only, NOT a root continuation.
         * Check original capsule/transaction and actual successful member
         * close without the consumed original ROI or the abort-rejecting
         * publication gate. Never invoke FP/trust/append here. */
        return deferred_root_metadata_binding(s,ctx) == CL_SUCCESS;
    }
    if (!fmap_observe_consumed_root_admission(ctx->fmap, &now)) return false;
    return now.epoch == 0 && now.bytes == s->admission.bytes &&
        now.device == s->admission.device && now.inode == s->admission.inode &&
        memcmp(now.admitted_sha256, s->admission.admitted_sha256, 32) == 0;
}
static cl_error_t deferred_consume_failure(struct cli_deferred_root *s, cli_ctx *ctx,
                                          cl_error_t failure, cl_scan_report_t *report,
                                          bool parser_first_hit)
{
    struct deferred_root_finding *records, *r, *best = NULL;
    json_object *array = NULL, *receipt = NULL, *rows = NULL, *row = NULL;
    const char *serialized;
    char digest[65], *text = NULL, *alert = NULL;
    size_t index, bytes;
    cl_error_t status = CL_SUCCESS;
    cl_verdict_t best_verdict = CL_VERDICT_NOTHING_FOUND;
    unsigned i;
    if (s && s->ancestor_prepared) return CL_EBUSY;
    if (!s || !report)
        return CL_ENULLARG;
    if (!parser_first_hit && (failure == CL_SUCCESS || failure == CL_VIRUS || failure == CL_VERIFIED))
        return CL_EARG;
    if (parser_first_hit && (failure != CL_SUCCESS || !ctx || SCAN_ALLMATCHES ||
        ctx->scan_incomplete || ctx->scan_timed_out || !ctx->abort_scan ||
        evidence_num_indicators_type(ctx->this_layer_evidence, IndicatorType_Strong) == 0 ||
        !deferred_live_reconciliation(s, ctx) || s->state != CLI_DEFERRED_ENDED))
        return CL_EARG;
    if (s->consuming_report || s->state == CLI_DEFERRED_COMMITTING)
        return CL_EBUSY;
#ifdef C_LINUX
    if (deferred_root_active)
        return CL_EBUSY;
#endif
    /* Neither arbitrary manually queued names nor an unrelated report can
     * claim real matcher provenance. The actual collector binds this owner. */
    if (!s->collector_started || !s->collector_returned ||
        report->deferred_root_binding != s || report->deferred_receipts_json ||
        s->admission.epoch != 0)
        return CL_EARG;
    s->consuming_report = true;
    records = (struct deferred_root_finding *)(s + 1);
    s->integration_failure = failure;
    if (!parser_first_hit) {
        report->deferred_required_failure = failure;
        cli_scan_report_apply_deferred_failure(report);
    }
    /* Failure disposition is metadata-only, even with a still-live ctx.
     * Root configuration/admission identity cannot authorize a baseline
     * continuation the parser never reached. Do not re-probe FP, append,
     * publish trust/evidence, or replay an attempted normal commit here.
     * Only cli_deferred_root_commit at the actual healthy continuation
     * may publish; recorded validation below remains historical evidence. */
    for (index = 0; index < s->count; ++index) {
        r = &records[index];
        if (r->fp_validated && r->fp_decision == CL_VIRUS &&
            r->type != IndicatorType_Weak) {
            cl_verdict_t candidate = r->type == IndicatorType_Strong ?
                CL_VERDICT_STRONG_INDICATOR : CL_VERDICT_POTENTIALLY_UNWANTED;
            if (deferred_verdict_rank(candidate) >= deferred_verdict_rank(best_verdict)) {
                best = r; best_verdict = candidate;
            }
        }
    }
    /* Build a complete owned report receipt before consuming the package.
     * Failure leaves the caller's owner intact; attempted effects cannot be
     * replayed if the caller retries only this metadata serialization. */
    status = CL_EMEM;
    array = json_object_new_array(); receipt = json_object_new_object(); rows = json_object_new_array();
    if (!array || !receipt || !rows) goto error;
#define DJSON(expression) do { status = (expression); if (status != CL_SUCCESS) goto error; } while (0)
    DJSON(cli_jsonstr(receipt, "origin", "actual cli_scan_fmap ZIP AC_SCAN_VIR"));
    DJSON(cli_jsonstr(receipt, "disposition", parser_first_hit ?
        "baseline-parser-first-hit-no-root-publication" : "required-failure-reconciliation"));
    DJSON(cli_jsonint(receipt, "required_failure", failure));
    DJSON(cli_jsonint(receipt, "stage_failure", s->failure));
    DJSON(cli_jsonint(receipt, "matcher_return", s->actual_matcher_return));
    DJSON(cli_jsonuint64(receipt, "matcher_work_before", s->actual_work_before));
    DJSON(cli_jsonuint64(receipt, "matcher_work_after", s->actual_work_after));
    DJSON(cli_jsonuint64(receipt, "original_bytes", s->admission.bytes));
    DJSON(cli_jsonuint64(receipt, "original_device", s->admission.device));
    DJSON(cli_jsonuint64(receipt, "original_inode", s->admission.inode));
    DJSON(cli_jsonuint64(receipt, "original_epoch", s->admission.epoch));
    DJSON(cli_jsonuint64(receipt, "original_object_id", s->object_id));
    for (i = 0; i < 32; ++i) snprintf(digest + i * 2, 3, "%02x", s->admission.admitted_sha256[i]);
    DJSON(cli_jsonstr(receipt, "original_sha256", digest));
    for (index = 0; index < s->count; ++index) {
        r = &records[index]; row = json_object_new_object(); if (!row) { status = CL_EMEM; goto error; }
        DJSON(cli_jsonstr(row, "name", r->name));
        DJSON(cli_jsonint(row, "entry", r->entry));
        DJSON(cli_jsonint(row, "strength", r->type));
        DJSON(cli_jsonstr(row, "fp_validation", !r->fp_validated ? "unvalidated" :
            r->fp_decision == CL_VERIFIED ? "allowlisted" : "kept"));
        DJSON(cli_jsonint(row, "fp_status", r->fp_decision));
        DJSON(cli_jsonstr(row, "publication", r->publication_completed ? "append_completed" :
            r->publication_attempted ? "ambiguous_no_replay" : "historical_report_only"));
        DJSON(deferred_json_owned(row, "has_offset", json_object_new_boolean(r->has_offset)));
        if (r->has_offset) DJSON(cli_jsonuint64(row, "offset", r->offset));
        if (r->reconcile_attempted) DJSON(cli_jsonint(row, "reconcile_return", r->reconcile_return));
        if (json_object_array_add(rows, row) != 0) { status = CL_EMEM; goto error; }
        row = NULL;
    }
    status = deferred_json_owned(receipt, "findings", rows); rows = NULL;
    if (status != CL_SUCCESS) goto error;
    if (json_object_array_add(array, receipt) != 0) { status = CL_EMEM; goto error; }
    receipt = NULL;
    serialized = json_object_to_json_string_ext(array, JSON_C_TO_STRING_PLAIN);
    if (!serialized) { status = CL_EMEM; goto error; }
    bytes = strlen(serialized);
    if (bytes > DEFERRED_RECEIPT_LIMIT) { status = CL_ERESOURCE; goto error; }
    text = strdup(serialized); if (!text) { status = CL_EMEM; goto error; }
    if (best && !parser_first_hit) { alert = strdup(best->name); if (!alert) { status = CL_EMEM; goto error; } }
    /* Actual report ownership is the disposition, not a caller bool ack.
     * Existing stronger/same-rank primary alert remains authoritative. */
    if (!parser_first_hit) {
        report->deferred_required_failure = failure;
        report->deferred_verdict = best_verdict;
        report->deferred_alert = alert; alert = NULL;
        report->deferred_alert_offset_valid = best && best->has_offset;
        if (best) report->deferred_alert_offset = best->offset;
    }
    report->deferred_receipts_json = text; text = NULL;
    report->deferred_receipts_bytes = bytes;
    report->deferred_root_binding = NULL;
    report->deferred_binding_owned = false;
    cli_scan_report_apply_deferred_failure(report);
    json_object_put(array);
    return CL_SUCCESS;
error:
    s->consuming_report = false;
    if (parser_first_hit) {
        report->deferred_required_failure = status;
        cli_mark_scan_incomplete(ctx, "R6 parser-halt finding receipt could not be owned");
    }
    if (s->failure == CL_SUCCESS) s->failure = status;
    cli_scan_report_apply_deferred_failure(report);
    free(text); free(alert);
    if (row) json_object_put(row);
    if (rows) json_object_put(rows);
    if (receipt) json_object_put(receipt);
    if (array) json_object_put(array);
    return status;
#undef DJSON
}
cl_error_t cli_deferred_root_consume_failure(struct cli_deferred_root **slot,
                                            cli_ctx *ctx, cl_error_t failure,
                                            cl_scan_report_t *report)
{
    struct cli_deferred_root *s;
    cl_error_t status;
    if (!slot || !*slot) return CL_ENULLARG;
    s = *slot;
    status = deferred_consume_failure(s, ctx, failure, report, false);
    if (status != CL_SUCCESS) return status;
    *slot = NULL; free(s);
    return CL_SUCCESS;
}
cl_error_t cli_deferred_pending_consume_report(struct cli_deferred_pending **slot,
                                              cl_scan_report_t *report)
{
    struct cli_deferred_root *s;
    cl_error_t status;
    if (!slot || !*slot) return CL_ENULLARG;
    s = (struct cli_deferred_root *)*slot;
    if (s->state != CLI_DEFERRED_PENDING_FAILURE) return CL_EARG;
    status = deferred_consume_failure(s, NULL, s->integration_failure, report, false);
    if (status != CL_SUCCESS) return status;
    *slot = NULL; free(s);
    return CL_SUCCESS;
}
/* A genuine first-hit parser alert is a baseline branch that never reaches
 * root raw publication. Retain staged decisions, invoke NO extra callback or
 * trust action, and preserve the actual parser's primary outcome. */
cl_error_t cli_deferred_root_parser_halt(struct cli_deferred_root **slot,
                                         cli_ctx *ctx, cl_scan_report_t *report)
{
    struct cli_deferred_root *s;
    cl_error_t status;
    if (!slot || !*slot) return CL_ENULLARG;
    s=*slot;status=deferred_consume_failure(s,ctx,CL_SUCCESS,report,true);
    if (status!=CL_SUCCESS) return status;
    *slot=NULL;free(s);return CL_SUCCESS;
}

static const struct deferred_root_finding *deferred_pending_best(const struct cli_deferred_root *s)
{
    const struct deferred_root_finding *records,*best=NULL;
    size_t i;
    records=(const struct deferred_root_finding *)(s+1);
    for (i=0;i<s->count;++i)
        if (records[i].fp_validated && records[i].fp_decision==CL_VIRUS &&
            records[i].type!=IndicatorType_Weak && (!best ||
            (records[i].type==IndicatorType_Strong && best->type!=IndicatorType_Strong)))
            best=&records[i];
    return best;
}
/* Zero-allocation failure custody. This API cannot clear an obligation into
 * clean: it marks the report required failure, strips borrowed capabilities,
 * and retains the complete owned finding block until report disposal/flush. */
cl_error_t cli_deferred_root_retain_report_failure(struct cli_deferred_root **slot,
                                                   cli_ctx *ctx, cl_error_t failure,
                                                   cl_scan_report_t *report)
{
    struct cli_deferred_root *s;
    struct cli_deferred_pending *pending=NULL;
    const struct deferred_root_finding *best;
    cl_error_t status;
    if (!slot || !*slot || !ctx || !report) return CL_ENULLARG;
    s=*slot;
    if (failure==CL_SUCCESS || failure==CL_VIRUS || failure==CL_VERIFIED) failure=CL_ERESOURCE;
    if (report->deferred_root_binding!=s || report->deferred_binding_owned) return CL_EARG;
    if (report->deferred_required_failure==CL_SUCCESS) report->deferred_required_failure=failure;
    cli_mark_scan_incomplete(ctx,"R6 required deferred finding disposition retained by report");
    if (deferred_root_unresolved(s)==0) {
        status=cli_deferred_root_close(slot);
        cli_scan_report_apply_deferred_failure(report);return status;
    }
    best=deferred_pending_best(s);
    if (best) {
        cl_verdict_t verdict=best->type==IndicatorType_Strong ? CL_VERDICT_STRONG_INDICATOR : CL_VERDICT_POTENTIALLY_UNWANTED;
        if (deferred_verdict_rank(verdict)>deferred_verdict_rank(report->deferred_verdict)) {
            report->deferred_verdict=verdict;
            report->deferred_alert_offset_valid=best->has_offset;
            report->deferred_alert_offset=best->offset;
        }
    }
    status=cli_deferred_root_abort_pending(slot,failure,&pending);
    if (status!=CL_SUCCESS) return status; /* Caller still owns *slot. */
    report->deferred_root_binding=(struct cli_deferred_root *)pending;
    report->deferred_binding_owned=true;
    cli_scan_report_apply_deferred_failure(report);return CL_SUCCESS;
}
const char *cli_deferred_report_pending_alert(const cl_scan_report_t *report)
{
    const struct deferred_root_finding *best;
    if (!report || !report->deferred_binding_owned || !report->deferred_root_binding) return NULL;
    best=deferred_pending_best(report->deferred_root_binding);
    return best ? best->name : NULL;
}
cl_error_t cli_deferred_report_flush_pending(cl_scan_report_t *report)
{
    struct cli_deferred_pending *pending;
    cl_error_t status;
    if (!report || !report->deferred_binding_owned) return CL_SUCCESS;
    pending=(struct cli_deferred_pending *)report->deferred_root_binding;
    status=cli_deferred_pending_consume_report(&pending,report);
    if (status!=CL_SUCCESS) {
        report->deferred_root_binding=(struct cli_deferred_root *)pending;
        cli_scan_report_apply_deferred_failure(report);
    }
    return status;
}
void cli_deferred_report_dispose_pending(cl_scan_report_t *report)
{
    /* Explicit final report destruction, not a success acknowledgement.
     * Only detached report-owned metadata is freed; never a live/borrowed ctx. */
    if (report && report->deferred_binding_owned && report->deferred_root_binding) {
        free(report->deferred_root_binding);
        report->deferred_root_binding=NULL;report->deferred_binding_owned=false;
    }
}
#undef DEFERRED_RECEIPT_LIMIT

#undef DEFERRED_ROOT_METADATA_MAX
#undef DEFERRED_ROOT_ENGINE_VALUES

void cli_set_match_offset(cli_ctx *ctx, uint64_t offset)
{
    if ((NULL != ctx) && (NULL != ctx->report))
        cli_scan_report_note_match_offset(ctx->report, offset);
}

const char *cli_get_last_virus(const cli_ctx *ctx)
{
    if (!ctx || !ctx->this_layer_evidence) {
        return NULL;
    }

    return evidence_get_last_alert(ctx->this_layer_evidence);
}

const char *cli_get_last_virus_str(const cli_ctx *ctx)
{
    const char *ret;

    if (NULL != (ret = cli_get_last_virus(ctx))) {
        return ret;
    }

    return "";
}

/* Same admission policy used by the real push, available BEFORE an owned
 * transform consumes input. No file/byte counters or stack frame committed. */
cl_error_t cli_recursion_stack_preflight(cli_ctx *ctx, uint64_t bytes, uint32_t attributes)
{
    cl_error_t status;
    if (!ctx || !ctx->engine || !ctx->recursion_stack ||
        ctx->recursion_stack_size == 0 || ctx->recursion_level >= ctx->recursion_stack_size)
        return CL_ENULLARG;
    /* A normalized or handler-retyped layer is another view of the current
     * logical object. It must not consume MaxScanSize or MaxFiles again (the
     * matcher path charges the bytes it actually presents against
     * MaxMatcherWork). Real extracted/decompressed children still use the
     * ordinary logical-content admission path. */
    if (attributes & (LAYER_ATTRIBUTES_NORMALIZED | LAYER_ATTRIBUTES_RETYPED)) {
        status = cli_checktimelimit(ctx);
    } else {
        status = cli_checklimits("cli_recursion_stack_push", ctx, bytes, 0, 0);
    }
    if (CL_SUCCESS != status) {
        cli_dbgmsg("cli_recursion_stack_push: Some content was skipped. The scan result will not be cached.\n");
        emax_reached(ctx); // Disable caching for all recursion layers.
        return status;
    }

    // Check the recursion limit
    if (ctx->recursion_level == ctx->recursion_stack_size - 1) {
        cli_dbgmsg("cli_recursion_stack_push: Archive recursion limit exceeded (%u, max: %u)\n", ctx->recursion_level, ctx->engine->max_recursion_level);
        cli_dbgmsg("cli_recursion_stack_push: Some content was skipped. The scan result will not be cached.\n");
        emax_reached(ctx); // Disable caching for all recursion layers.
        cli_append_potentially_unwanted_if_heur_exceedsmax(ctx, "Heuristics.Limits.Exceeded.MaxRecursion", CL_EMAXREC);
        status = CL_EMAXREC;
        return status;
    }

    return CL_SUCCESS;
}

cl_error_t cli_recursion_stack_push(cli_ctx *ctx, cl_fmap_t *map, cli_file_t type, bool is_new_buffer, uint32_t attributes)
{
    cl_error_t status = CL_SUCCESS;

    cli_scan_layer_t *current_layer = NULL;
    cli_scan_layer_t *new_layer     = NULL;
    uint32_t old_recursion_level    = 0;

    char *new_temp_path = NULL;
    char *fmap_basename = NULL;

#ifdef _WIN32
    FFIError *mkdir_w32_error = NULL;
#endif

    if (!ctx || !map || !ctx->engine || !ctx->recursion_stack ||
        ctx->recursion_stack_size == 0 ||
        ctx->recursion_level >= ctx->recursion_stack_size) {
        cli_errmsg("cli_recursion_stack_push: invalid scan context or recursion stack\n");
        return CL_ENULLARG;
    }

    old_recursion_level = ctx->recursion_level;

    status = cli_recursion_stack_preflight(ctx, map->len, attributes);
    if (status != CL_SUCCESS) goto done;

    current_layer = &ctx->recursion_stack[ctx->recursion_level];
    ctx->recursion_level++;
    new_layer = &ctx->recursion_stack[ctx->recursion_level];

    memset(new_layer, 0, sizeof(cli_scan_layer_t));

    new_layer->fmap            = map;
    new_layer->type            = type;
    new_layer->size            = map->len;
    new_layer->parent          = current_layer;
    new_layer->recursion_level = current_layer->recursion_level + 1; // same as ctx->recursion_level

    // Keep track of if this is a new buffer or not.
    // And if not, how many layers deep we are in the same buffer.
    if (is_new_buffer) {
        // This the first layer in a new buffer, so we increment the number of buffer levels.
        // And reset the buffer fmap level (because it's now the zeroeth level in this new buffer).
        new_layer->recursion_level_buffer      = current_layer->recursion_level_buffer + 1;
        new_layer->recursion_level_buffer_fmap = 0;
    } else {
        // This another layer in the same buffer, so we increment the buffer fmap level.
        new_layer->recursion_level_buffer_fmap = current_layer->recursion_level_buffer_fmap + 1;
    }

    // Apply the requested next-layer attributes.
    //
    // Note that this is how we also keep track of normalized layers.
    // Normalized layers should be ignored when using the get_type() and get_intermediate_type()
    // functions so that signatures that specify the container or intermediates need not account
    // for normalized layers "contained in" HTML / Javascript / etc.
    new_layer->attributes = attributes;

    // If the current layer is marked "decrypted", all child-layers are also marked "decrypted".
    if (current_layer->attributes & LAYER_ATTRIBUTES_DECRYPTED) {
        new_layer->attributes |= LAYER_ATTRIBUTES_DECRYPTED;
    }

    // Assign a unique object_id to the new container.
    new_layer->object_id = ctx->object_count;
    ctx->object_count++;

    // Set the current layer's fmap to the new container's fmap.
    ctx->fmap = new_layer->fmap;

    // Skip initializing a new evidence object because we only need it if there are indicators found.
    // See append_virus()

    if (ctx->engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION) {
        char *parent_tmpdir = ctx->recursion_stack[ctx->recursion_level - 1].tmpdir;

        /*
         * Keep-temp enabled, so create a sub-directory to provide extraction directory recursion.
         */
        if ((NULL != ctx->fmap->name) &&
            (CL_SUCCESS == cli_basename(ctx->fmap->name, strlen(ctx->fmap->name), &fmap_basename, true /* posix_support_backslash_pathsep */))) {
            /*
             * The fmap has a name, lets include it in the new sub-directory.
             */
            new_temp_path = cli_gentemp_with_prefix(parent_tmpdir, fmap_basename);
            free(fmap_basename);
            fmap_basename = NULL;

            if (NULL == new_temp_path) {
                cli_errmsg("cli_magic_scan: Failed to generate temp directory name.\n");
                cli_mark_scan_incomplete(ctx, "nested scan temporary directory could not be allocated");
                status = CL_EMEM;
                goto done;
            }
        } else {
            /*
             * The fmap has no name or we failed to get the basename.
             */
            new_temp_path = cli_gentemp(parent_tmpdir);
            if (NULL == new_temp_path) {
                cli_errmsg("cli_magic_scan: Failed to generate temp directory name.\n");
                cli_mark_scan_incomplete(ctx, "nested scan temporary directory could not be allocated");
                status = CL_EMEM;
                goto done;
            }
        }

#ifdef _WIN32

        if (!mkdir_w32(new_temp_path, &mkdir_w32_error)) {
            cli_errmsg("cli_magic_scan: Can't create tmp sub-directory (%s) for scan. Error: %s\n", new_temp_path, ffierror_fmt(mkdir_w32_error));
            ffierror_free(mkdir_w32_error);
            cli_mark_scan_incomplete(ctx, "nested scan temporary directory could not be created");
            status = CL_EACCES;
            goto done;
        }
#else
        if (mkdir(new_temp_path, 0700)) {
            cli_errmsg("cli_magic_scan: Can't create tmp sub-directory (%s) for scan. Error: %s\n", new_temp_path, strerror(errno));
            cli_mark_scan_incomplete(ctx, "nested scan temporary directory could not be created");
            status = CL_EACCES;
            goto done;
        }
#endif

        ctx->recursion_stack[ctx->recursion_level].tmpdir = new_temp_path;
        ctx->this_layer_tmpdir                            = new_temp_path;
        new_temp_path                                     = NULL; // ownership transferred to ctx->recursion_stack[ctx->recursion_level].tmpdir
    } else {
        /*
         * Keep-temp disabled, so use the parent layer's tmpdir.
         */
        char *parent_tmpdir = ctx->recursion_stack[ctx->recursion_level - 1].tmpdir;

        ctx->recursion_stack[ctx->recursion_level].tmpdir = parent_tmpdir;
        // Don't need to set ctx->this_layer_tmpdir, it is already set to the parent layer's tmpdir.
    }

    if (SCAN_COLLECT_METADATA) {
        /*
         * Create JSON object to record metadata during the scan.
         * Add this new layer's metadata JSON object to the parent layer's "ContainedObjects" array or "EmbeddedObjects" array.
         */
        json_object *arrobj;
        struct json_object *parent_object;
        struct json_object *new_object;
        const char *array_name;

        if (new_layer->attributes & LAYER_ATTRIBUTES_EMBEDDED) {
            array_name = "EmbeddedObjects";
        } else {
            array_name = "ContainedObjects";
        }

        parent_object = ctx->this_layer_metadata_json;
        if (!json_object_object_get_ex(parent_object, array_name, &arrobj)) {
            arrobj = json_object_new_array();
            if (NULL == arrobj) {
                cli_errmsg("cli_recursion_stack_push: no memory for json properties object\n");
                status = CL_EMEM;
                goto done;
            }
            if (json_object_object_add(parent_object, array_name, arrobj) != 0) {
                cli_errmsg("cli_recursion_stack_push: failed to add layer metadata array to parent object\n");
                json_object_put(arrobj);
                cli_mark_scan_incomplete(ctx, "nested layer metadata could not be recorded");
                status = CL_EMEM;
                goto done;
            }
        }
        new_object = json_object_new_object();
        if (NULL == new_object) {
            cli_errmsg("cli_recursion_stack_push: no memory for json properties object\n");
            status = CL_EMEM;
            goto done;
        }
        if (json_object_array_add(arrobj, new_object) != 0) {
            cli_errmsg("cli_recursion_stack_push: failed to add layer metadata object to parent array\n");
            json_object_put(new_object);
            cli_mark_scan_incomplete(ctx, "nested layer metadata could not be recorded");
            status = CL_EMEM;
            goto done;
        }

        ctx->recursion_stack[ctx->recursion_level].metadata_json = new_object;
        ctx->this_layer_metadata_json                            = new_object;

        /*
         * Add basic file metadata to the JSON object.
         */
        if (new_layer->fmap->name) {
            status = cli_jsonstr(ctx->this_layer_metadata_json, "FileName", new_layer->fmap->name);
            if (status != CL_SUCCESS) {
                cli_errmsg("cli_recursion_stack_push: no memory for json FileName object\n");
                goto done;
            }
        }
        if (new_layer->attributes & LAYER_ATTRIBUTES_EMBEDDED) {
            /* For embedded files, we can just say it's at some offset in the parent file.
             * Offset is calculated from fmap->real_len - fmap->len */
            status = cli_jsonuint64(ctx->this_layer_metadata_json, "Offset", (uint64_t)(new_layer->fmap->real_len - new_layer->fmap->len));
            if (status != CL_SUCCESS) {
                cli_errmsg("cli_recursion_stack_push: no memory for json Offset object\n");
                goto done;
            }
            /* Add the file type as well, since embedded files are identifed by file type signatures. */
            status = cli_jsonstr(ctx->this_layer_metadata_json, "FileType", cli_ftname(new_layer->type));
            if (status != CL_SUCCESS) {
                cli_errmsg("cli_recursion_stack_push: no memory for json FileType object\n");
                goto done;
            }
        } else {
            /* For non-embedded files, there may be a file path. */
            if (new_layer->fmap->path) {
                status = cli_jsonstr(ctx->this_layer_metadata_json, "FilePath", new_layer->fmap->path);
                if (status != CL_SUCCESS) {
                    cli_errmsg("cli_recursion_stack_push: no memory for json FilePath object\n");
                    goto done;
                }
            }
        }
        status = cli_jsonuint64(ctx->this_layer_metadata_json, "FileSize", (uint64_t)new_layer->fmap->len);
        if (status != CL_SUCCESS) {
            goto done;
        }

        status = cli_jsonuint64(ctx->this_layer_metadata_json, "ObjectID", (uint64_t)new_layer->object_id);
        if (status != CL_SUCCESS) {
            goto done;
        }

        /*
         * Record layer attributes in the JSON object.
         */
        if (new_layer->attributes & LAYER_ATTRIBUTES_DECRYPTED) {
            status = cli_jsonbool(ctx->this_layer_metadata_json, "Decrypted", true);
            if (status != CL_SUCCESS) {
                cli_errmsg("cli_recursion_stack_push: no memory for json Decrypted object\n");
                goto done;
            }
        }

        if (new_layer->attributes & LAYER_ATTRIBUTES_NORMALIZED) {
            status = cli_jsonbool(ctx->this_layer_metadata_json, "Normalized", true);
            if (status != CL_SUCCESS) {
                cli_errmsg("cli_recursion_stack_push: no memory for json Normalized object\n");
                goto done;
            }
        }

        if (new_layer->attributes & LAYER_ATTRIBUTES_RETYPED) {
            status = cli_jsonbool(ctx->this_layer_metadata_json, "Retyped", true);
            if (status != CL_SUCCESS) {
                cli_errmsg("cli_recursion_stack_push: no memory for json Retyped object\n");
                goto done;
            }
        }
    }

done:

    if (CL_SUCCESS != status) {
        // The push failed, so roll back the recursion level change.
        ctx->recursion_level = old_recursion_level;

        ctx->this_layer_tmpdir = ctx->recursion_stack[ctx->recursion_level].tmpdir;
        ctx->fmap              = ctx->recursion_stack[ctx->recursion_level].fmap;

        if (SCAN_COLLECT_METADATA) {
            ctx->this_layer_metadata_json = ctx->recursion_stack[ctx->recursion_level].metadata_json;
        }
    }

    if (new_temp_path) {
        free(new_temp_path);
    }
    if (fmap_basename) {
        free(fmap_basename);
    }

    return status;
}

/**
 * @brief Copy indicators from a child JSON object to a parent JSON object.
 *
 * Used to copy indicators and alerts from a child layer to a parent layer in the recursion stack.
 * Will increment the Depth field in the indicators to reflect the new layer depth.
 *
 * @param parent        The parent JSON object to which indicators will be added.
 * @param child         The child JSON object from which indicators will be copied.
 * @param array_name    The name of the array in the JSON object where indicators are stored (e.g., "Indicators", "Alerts").
 * @return cl_error_t   CL_SUCCESS if successful, or an error code if something went wrong.
 */
static cl_error_t json_add_child_array(json_object *parent, json_object *child, const char *array_name)
{
    cl_error_t status = CL_SUCCESS;

    json_object *child_array = NULL;

    if (0 == json_object_object_get_ex(child, array_name, &child_array)) {
        cli_dbgmsg("cli_recursion_stack_pop: no %s array in child object\n", array_name);
        status = CL_SUCCESS;
        goto done;
    }

    /*
     * Found the array. Copy each element to the parent layer and increment the field named "Depth".
     */

    /* Get the parent layer array. Create a new one if it doesn't exist */
    json_object *parent_layer_indicators = NULL;
    if (!json_object_object_get_ex(parent, array_name, &parent_layer_indicators)) {
        parent_layer_indicators = json_object_new_array();
        if (NULL == parent_layer_indicators) {
            cli_errmsg("cli_recursion_stack_pop: no memory for json Indicators array\n");
            status = CL_ERROR;
            goto done;
        }

        if (json_object_object_add(parent, array_name, parent_layer_indicators)) {
            cli_errmsg("cli_recursion_stack_pop: failed to add json Indicators array to parent object\n");
            json_object_put(parent_layer_indicators);
            parent_layer_indicators = NULL;
            status = CL_EMEM;
            goto done;
        }
    }

    /* Get the number of indicators in this layer */
    size_t num_indicators = json_object_array_length(child_array);
    size_t i;

    /* Copy all indicators from this layer to the parent layer */
    for (i = 0; i < num_indicators; i++) {
        json_object *indicator = json_object_array_get_idx(child_array, i);
        if (NULL == indicator) {
            cli_errmsg("cli_recursion_stack_pop: Failed to get indicator at index %zu\n", i);
            status = CL_ERROR;
            goto done;
        }

        // Check if the indicator is a valid JSON object
        if (!json_object_is_type(indicator, json_type_object)) {
            continue; // Skip non-object indicators
        }

        /* Make a new object for the copy, because we need to increment the Depth field */
        json_object *indicator_copy = json_object_new_object();
        if (NULL == indicator_copy) {
            cli_errmsg("cli_recursion_stack_pop: no memory for json indicator copy\n");
            status = CL_EMEM;
            goto done;
        }

        /* Copy the indicator's properties to the new object */
        json_object_object_foreach(indicator, key, val)
        {
            if (strcmp(key, "Depth") == 0) {
                /* Depth is a new int object with incremented value */
                json_object *new_depth = json_object_new_int(json_object_get_int(val) + 1);
                if (NULL == new_depth) {
                    cli_errmsg("cli_recursion_stack_pop: no memory for json new_depth\n");
                    json_object_put(indicator_copy);
                    status = CL_EMEM;
                    goto done;
                }
                if (json_object_object_add(indicator_copy, key, new_depth) != 0) {
                    cli_errmsg("cli_recursion_stack_pop: failed to add json new_depth to indicator copy\n");
                    json_object_put(new_depth);
                    json_object_put(indicator_copy);
                    status = CL_EMEM;
                    goto done;
                }
            } else {
                /* All other fields are shallow copied. Just need to increment the reference count */
                json_object_get(val);
                if (json_object_object_add(indicator_copy, key, val) != 0) {
                    cli_errmsg("cli_recursion_stack_pop: failed to copy indicator property %s\n", key);
                    json_object_put(val);
                    json_object_put(indicator_copy);
                    status = CL_EMEM;
                    goto done;
                }
            }
        }

        /* Add the copied indicator to the parent layer's indicators */
        if (json_object_array_add(parent_layer_indicators, indicator_copy) != 0) {
            cli_errmsg("cli_recursion_stack_pop: failed to copy indicator into parent metadata\n");
            json_object_put(indicator_copy);
            status = CL_EMEM;
            goto done;
        }
    }

done:
    return status;
}

cl_fmap_t *cli_recursion_stack_pop(cli_ctx *ctx)
{
    cl_fmap_t *popped_map = NULL;

    if (!ctx || !ctx->engine || !ctx->recursion_stack ||
        ctx->recursion_stack_size == 0 ||
        ctx->recursion_level == 0 ||
        ctx->recursion_level >= ctx->recursion_stack_size) {
        if (!ctx || !ctx->recursion_stack || ctx->recursion_stack_size == 0 ||
            ctx->recursion_level >= ctx->recursion_stack_size) {
            cli_errmsg("cli_recursion_stack_pop: invalid scan context or recursion stack\n");
        }
        if (ctx && ctx->recursion_level == 0) {
            cli_dbgmsg("cli_recursion_stack_pop: recursion_level == 0, cannot pop off more layers!\n");
        }
        goto done;
    }

    /* If evidence (i.e. a collection of indicators / matches) were found for the popped layer, add it to the parents evidence */
    if (ctx->recursion_stack[ctx->recursion_level].evidence) {
        /*
         * Record contained matches in the parent layer's evidence.
         */
        if (ctx->recursion_stack[ctx->recursion_level - 1].evidence == NULL) {
            evidence_t parent_evidence   = NULL;
            FFIError *new_evidence_error = NULL;

            if (!evidence_new_from_child(
                    // child
                    ctx->recursion_stack[ctx->recursion_level].evidence,
                    // new parent evidence
                    &parent_evidence,
                    ctx->recursion_stack[ctx->recursion_level].attributes & LAYER_ATTRIBUTES_NORMALIZED,
                    &new_evidence_error)) {
                cli_errmsg("Failed create evidence for parent layer given child's evidence: %s\n",
                           ffierror_fmt(new_evidence_error));
                if (NULL != new_evidence_error) {
                    ffierror_free(new_evidence_error);
                }
                cli_mark_scan_incomplete(ctx, "nested evidence could not be recorded");
            }

            ctx->recursion_stack[ctx->recursion_level - 1].evidence = parent_evidence;
        } else {
            FFIError *add_evidence_error = NULL;

            if (!evidence_add_child_evidence(
                    // parent
                    ctx->recursion_stack[ctx->recursion_level - 1].evidence,
                    // child
                    ctx->recursion_stack[ctx->recursion_level].evidence,
                    ctx->recursion_stack[ctx->recursion_level].attributes & LAYER_ATTRIBUTES_NORMALIZED,
                    &add_evidence_error)) {
                cli_errmsg("Failed add child's evidence to parent's evidence: %s\n",
                           ffierror_fmt(add_evidence_error));
                if (NULL != add_evidence_error) {
                    ffierror_free(add_evidence_error);
                }
                cli_mark_scan_incomplete(ctx, "nested evidence could not be recorded");
            }
        }

        evidence_free(ctx->recursion_stack[ctx->recursion_level].evidence);
        ctx->recursion_stack[ctx->recursion_level].evidence = NULL;
    }

    if (SCAN_COLLECT_METADATA) {
        /*
         * Record contained indicators and alerts in the parent layer's metadata.
         * Copy the indicators and alerts from this layer to the parent layer.
         */
        json_object *this_layer_object = ctx->recursion_stack[ctx->recursion_level].metadata_json;
        json_object *parent_object     = ctx->recursion_stack[ctx->recursion_level - 1].metadata_json;

        if (this_layer_object && parent_object) {
            cl_error_t ret;

            // Copy indicators from this layer to the parent layer.
            ret = json_add_child_array(parent_object, this_layer_object, "Indicators");
            if (CL_SUCCESS != ret) {
                cli_errmsg("cli_recursion_stack_pop: Failed to copy Indicators from child to parent: %s\n", cl_strerror(ret));
                cli_mark_scan_incomplete(ctx, "nested indicator metadata could not be recorded");
            }

            // Copy alerts from this layer to the parent layer.
            ret = json_add_child_array(parent_object, this_layer_object, "Alerts");
            if (CL_SUCCESS != ret) {
                cli_errmsg("cli_recursion_stack_pop: Failed to copy Alerts from child to parent: %s\n", cl_strerror(ret));
                cli_mark_scan_incomplete(ctx, "nested alert metadata could not be recorded");
            }
        }
    }

    if ((ctx->engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION)) {
        /* Delete the layer's temporary directory.
         * Use rmdir to remove empty tmp subdirectories. If rmdir fails, it wasn't empty. */
        (void)rmdir(ctx->this_layer_tmpdir);
        /* Free the temporary directory path */
        free(ctx->this_layer_tmpdir);
    }

    /* save off the fmap to return it to the caller, in case they need it */
    popped_map = ctx->recursion_stack[ctx->recursion_level].fmap;

    /* We're done with this layer, clear it */
    memset(&ctx->recursion_stack[ctx->recursion_level], 0, sizeof(cli_scan_layer_t));
    ctx->recursion_level--;

    /* Set the ctx->fmap convenience pointer to the current layer's fmap */
    ctx->fmap = ctx->recursion_stack[ctx->recursion_level].fmap;

    /* Set the ctx->this_layer_evidence convenience pointer to the current layer's evidence */
    ctx->this_layer_evidence = ctx->recursion_stack[ctx->recursion_level].evidence;

    if ((ctx->engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION)) {
        /* Set the ctx->this_layer_tmpdir convenience pointer to the current layer's tmpdir */
        ctx->this_layer_tmpdir = ctx->recursion_stack[ctx->recursion_level].tmpdir;
    }

    if (SCAN_COLLECT_METADATA) {
        /* Set the ctx->this_layer_metadata_json convenience pointer to the current layer's metadata_json */
        ctx->this_layer_metadata_json = ctx->recursion_stack[ctx->recursion_level].metadata_json;
    }

done:
    return popped_map;
}

/**
 * @brief Reassign the type of the current recursion stack layer.
 *
 * This is used in two places:
 * 1. Immediately after determining the file type at the top of cli_magic_scan().
 * 2. When scanraw matches with a filetype signature designed to retype the file.
 *    TODO: Consider removing reassigning the type in this second case so that it would work the same way it does for
 *          HandlerType logical signatures. That is, by using `cli_recursion_stack_push()` with the new type.
 *
 * @param ctx  The scanning context.
 * @param type The new file type for the current recursion stack layer.
 *
 * @return CL_SUCCESS on success, or an error code on failure.
 */
cl_error_t cli_recursion_stack_change_type(cli_ctx *ctx, cli_file_t type, bool run_callback)
{
    cl_error_t status = CL_ERROR;

    if ((NULL == ctx) ||
        (NULL == ctx->recursion_stack) ||
        (ctx->recursion_level >= ctx->recursion_stack_size)) {
        cli_errmsg("cli_recursion_stack_change_type: invalid context or recursion stack\n");
        status = CL_EARG;
        goto done;
    }

    ctx->recursion_stack[ctx->recursion_level].type = type;

    if (run_callback) {
        /*
         * Run the file_type callback.
         */
        status = cli_dispatch_scan_callback(ctx, CL_SCAN_CALLBACK_FILE_TYPE);
        if (CL_SUCCESS != status) {
            goto done;
        }
    }

    // If metadata is being collected, update the type in the metadata JSON object as well.
    if (SCAN_COLLECT_METADATA && ctx->this_layer_metadata_json) {
        cl_error_t ret = cli_jsonstr(ctx->this_layer_metadata_json, "FileType", cli_ftname(type));
        if (ret != CL_SUCCESS) {
            cli_errmsg("cli_recursion_stack_change_type: failed to reassign the FileType in metadata JSON: %s\n", cl_strerror(ret));
            status = ret;
            goto done;
        }
    }

    status = CL_SUCCESS;

done:
    if (status == CL_ERROR) {
        cli_errmsg("cli_recursion_stack_change_type: failed to change type for current recursion stack layer\n");
    }

    return status;
}

/**
 * @brief Convert the desired index into the recursion stack to an actual index, excluding normalized layers.
 *
 * Accepts negative indexes, which is in fact the primary use case.
 *
 * For index:
 *  0 == the outermost (bottom) layer of the stack.
 *  1 == the first layer (probably never explicitly used).
 * -1 == the present innermost (top) layer of the stack.
 * -2 == the parent layer (or "container"). That is, the second from the top of the stack.
 *
 * @param ctx   The scanning context.
 * @param index The index (probably negative) of the layer we think we want.
 * @return int  -1 if layer doesn't exist, else the index of the desired layer in the recursion_stack
 */
static int recursion_stack_get(cli_ctx *ctx, int index)
{
    int desired_layer;
    int current_layer = (int)ctx->recursion_level;

    if (index < 0) {
        desired_layer = ctx->recursion_level + index + 1; // The +1 is so that -1 == the current layer
                                                          //               and -2 == the parent layer (the container)
    } else {
        desired_layer = index;
    }

    if (desired_layer > current_layer) {
        desired_layer = ctx->recursion_level + 1; // layer doesn't exist
        goto done;
    }

    while (current_layer >= desired_layer && current_layer > 0) {
        if (ctx->recursion_stack[current_layer].attributes & LAYER_ATTRIBUTES_NORMALIZED) {
            // The current layer is normalized, so we should step back an extra layer
            // It's okay if desired_layer goes negative.
            desired_layer--;
        }

        current_layer--;
    }

done:
    return desired_layer;
}

cli_file_t cli_recursion_stack_get_type(cli_ctx *ctx, int index)
{
    int index_ignoring_normalized_layers;

    if (!ctx || !ctx->recursion_stack || ctx->recursion_stack_size == 0 ||
        ctx->recursion_level >= ctx->recursion_stack_size) {
        cli_errmsg("cli_recursion_stack_get_type: invalid scan context or recursion stack\n");
        return CL_TYPE_ANY;
    }

    // translate requested index into index of non-normalized layer
    index_ignoring_normalized_layers = recursion_stack_get(ctx, index);

    if (0 > index_ignoring_normalized_layers) {
        // Layer too low, does not exist.
        // Most likely we're at the top layer and there is no container. That's okay.
        return CL_TYPE_ANY;
    } else if (ctx->recursion_level < (uint32_t)index_ignoring_normalized_layers) {
        // layer too high, does not exist. This should never happen!
        return CL_TYPE_IGNORED;
    }

    return ctx->recursion_stack[index_ignoring_normalized_layers].type;
}

size_t cli_recursion_stack_get_size(cli_ctx *ctx, int index)
{
    int index_ignoring_normalized_layers;

    if (!ctx || !ctx->recursion_stack || ctx->recursion_stack_size == 0 ||
        ctx->recursion_level >= ctx->recursion_stack_size) {
        cli_errmsg("cli_recursion_stack_get_size: invalid scan context or recursion stack\n");
        return 0;
    }

    // translate requested index into index of non-normalized layer
    index_ignoring_normalized_layers = recursion_stack_get(ctx, index);

    if (0 > index_ignoring_normalized_layers) {
        // Layer too low, does not exist.
        // Most likely we're at the top layer and there is no container. That's okay.
        return ctx->recursion_stack[0].size;
    } else if (ctx->recursion_level < (uint32_t)index_ignoring_normalized_layers) {
        // layer too high, does not exist. This should never happen!
        return 0;
    }

    return ctx->recursion_stack[index_ignoring_normalized_layers].size;
}

#ifdef C_WINDOWS
/*
 * Windows doesn't allow you to delete a directory while it is still open
 */
int cli_rmdirs(const char *dirname)
{
    int rc;
    bool readdir_failed = false;
    STATBUF statb;
    DIR *dd;
    struct dirent *dent;
    char err[128];

    if (CLAMSTAT(dirname, &statb) < 0) {
        cli_warnmsg("cli_rmdirs: Can't locate %s: %s\n", dirname, cli_strerror(errno, err, sizeof(err)));
        return -1;
    }

    if (!S_ISDIR(statb.st_mode)) {
        if (cli_unlink(dirname)) return -1;
        return 0;
    }

    if ((dd = opendir(dirname)) == NULL)
        return -1;

    rc = 0;

    for (;;) {
        char *path;

        errno = 0;
        dent  = readdir(dd);
        if (NULL == dent) {
            if (errno != 0)
                readdir_failed = true;
            break;
        }

        if (strcmp(dent->d_name, ".") == 0)
            continue;
        if (strcmp(dent->d_name, "..") == 0)
            continue;

        path = malloc(strlen(dirname) + strlen(dent->d_name) + 2);
        if (path == NULL) {
            cli_errmsg("cli_rmdirs: Unable to allocate memory for path %u\n", strlen(dirname) + strlen(dent->d_name) + 2);
            (void)closedir(dd);
            return -1;
        }

        sprintf(path, "%s\\%s", dirname, dent->d_name);
        rc = cli_rmdirs(path);
        free(path);
        if (rc != 0)
            break;
    }

    if (readdir_failed) {
        cli_warnmsg("cli_rmdirs: Directory enumeration failed for %s: %s\n", dirname, strerror(errno));
        rc = -1;
    }
    if (closedir(dd) != 0) {
        cli_warnmsg("cli_rmdirs: Could not close directory %s: %s\n", dirname, strerror(errno));
        rc = -1;
    }

    if (rc != 0)
        return -1;

    if (rmdir(dirname) < 0) {
        cli_errmsg("cli_rmdirs: Can't remove temporary directory %s: %s\n", dirname, cli_strerror(errno, err, sizeof(err)));
        return -1;
    }

    return rc;
}
#else
int cli_rmdirs(const char *dirname)
{
    int rc = 0;
    DIR *dd;
    struct dirent *dent;
    STATBUF maind, statbuf;
    char *path;
    char err[128];

    chmod(dirname, 0700);
    if ((dd = opendir(dirname)) != NULL) {
        for (;;) {
            errno = 0;
            if (CLAMSTAT(dirname, &maind) == -1) {
                if (errno == ENOENT)
                    break;
                cli_errmsg("cli_rmdirs: Can't locate %s: %s\n", dirname, cli_strerror(errno, err, sizeof(err)));
                rc = -1;
                break;
            }

            if (!rmdir(dirname))
                break;
            if (errno != ENOTEMPTY && errno != EEXIST && errno != EBADF) {
                cli_errmsg("cli_rmdirs: Can't remove temporary directory %s: %s\n", dirname, cli_strerror(errno, err, sizeof(err)));
                rc = -1;
                break;
            }

            for (;;) {
                errno = 0;
                dent  = readdir(dd);
                if (NULL == dent) {
                    if (errno != 0) {
                        cli_errmsg("cli_rmdirs: Directory enumeration failed for %s: %s\n", dirname, cli_strerror(errno, err, sizeof(err)));
                        rc = -1;
                        goto done;
                    }
                    break;
                }

                if (dent->d_ino) {
                    if (strcmp(dent->d_name, ".") && strcmp(dent->d_name, "..")) {
                        path = malloc(strlen(dirname) + strlen(dent->d_name) + 2);
                        if (!path) {
                            cli_errmsg("cli_rmdirs: Unable to allocate memory for path %llu\n", (long long unsigned)(strlen(dirname) + strlen(dent->d_name) + 2));
                            rc = -1;
                            goto done;
                        }

                        sprintf(path, "%s" PATHSEP "%s", dirname, dent->d_name);

                        /* stat the file */
                        if (LSTAT(path, &statbuf) != -1) {
                            if (S_ISDIR(statbuf.st_mode) && !S_ISLNK(statbuf.st_mode)) {
                                if (rmdir(path) == -1) { /* can't be deleted */
                                    if (errno == EACCES) {
                                        cli_errmsg("cli_rmdirs: Can't remove some temporary directories due to access problem.\n");
                                        free(path);
                                        rc = -1;
                                        goto done;
                                    }
                                    if (cli_rmdirs(path)) {
                                        cli_warnmsg("cli_rmdirs: Can't remove nested directory %s\n", path);
                                        free(path);
                                        rc = -1;
                                        goto done;
                                    }
                                }
                            } else {
                                if (cli_unlink(path)) {
                                    free(path);
                                    rc = -1;
                                    goto done;
                                }
                            }
                        } else if (errno != ENOENT) {
                            cli_errmsg("cli_rmdirs: Can't inspect temporary path %s: %s\n", path, cli_strerror(errno, err, sizeof(err)));
                            free(path);
                            rc = -1;
                            goto done;
                        }
                        free(path);
                    }
                }
            }
            rewinddir(dd);
        }

    } else {
        return -1;
    }

done:
    if (closedir(dd) != 0) {
        cli_errmsg("cli_rmdirs: Could not close directory %s: %s\n", dirname, cli_strerror(errno, err, sizeof(err)));
        rc = -1;
    }
    return rc;
}
#endif

/* Implement a generic bitset, trog@clamav.net */

#define BITS_PER_CHAR (8)
#define BITSET_DEFAULT_SIZE (1024)

static unsigned long nearest_power(unsigned long num)
{
    unsigned long n = BITSET_DEFAULT_SIZE;

    while (n < num) {
        n <<= 1;
        if (n == 0) {
            return num;
        }
    }
    return n;
}

bitset_t *cli_bitset_init(void)
{
    bitset_t *bs;

    bs = malloc(sizeof(bitset_t));
    if (!bs) {
        cli_errmsg("cli_bitset_init: Unable to allocate memory for bs %llu\n", (long long unsigned)sizeof(bitset_t));
        return NULL;
    }
    bs->length = BITSET_DEFAULT_SIZE;
    bs->bitset = calloc(BITSET_DEFAULT_SIZE, 1);
    if (!bs->bitset) {
        cli_errmsg("cli_bitset_init: Unable to allocate memory for bs->bitset %u\n", BITSET_DEFAULT_SIZE);
        free(bs);
        return NULL;
    }
    return bs;
}

void cli_bitset_free(bitset_t *bs)
{
    if (!bs) {
        return;
    }
    if (bs->bitset) {
        free(bs->bitset);
    }
    free(bs);
}

static bitset_t *bitset_realloc(bitset_t *bs, unsigned long min_size)
{
    unsigned long new_length;
    unsigned char *new_bitset;

    new_length = nearest_power(min_size);
    new_bitset = (unsigned char *)cli_max_realloc(bs->bitset, new_length);
    if (!new_bitset) {
        return NULL;
    }
    bs->bitset = new_bitset;
    memset(bs->bitset + bs->length, 0, new_length - bs->length);
    bs->length = new_length;
    return bs;
}

int cli_bitset_set(bitset_t *bs, unsigned long bit_offset)
{
    unsigned long char_offset;

    char_offset = bit_offset / BITS_PER_CHAR;
    bit_offset  = bit_offset % BITS_PER_CHAR;

    if (char_offset >= bs->length) {
        bs = bitset_realloc(bs, char_offset + 1);
        if (!bs) {
            return FALSE;
        }
    }
    bs->bitset[char_offset] |= ((unsigned char)1 << bit_offset);
    return TRUE;
}

int cli_bitset_test(bitset_t *bs, unsigned long bit_offset)
{
    unsigned long char_offset;

    char_offset = bit_offset / BITS_PER_CHAR;
    bit_offset  = bit_offset % BITS_PER_CHAR;

    if (char_offset >= bs->length) {
        return FALSE;
    }
    return (bs->bitset[char_offset] & ((unsigned char)1 << bit_offset));
}

void cl_engine_set_scan_callback(struct cl_engine *engine, clcb_scan callback, cl_scan_callback_t location)
{
    switch (location) {
        case CL_SCAN_CALLBACK_PRE_HASH:
            engine->cb_scan_pre_hash = callback;
            break;
        case CL_SCAN_CALLBACK_PRE_SCAN:
            engine->cb_scan_pre_scan = callback;
            break;
        case CL_SCAN_CALLBACK_POST_SCAN:
            engine->cb_scan_post_scan = callback;
            break;
        case CL_SCAN_CALLBACK_ALERT:
            engine->cb_scan_alert = callback;
            break;
        case CL_SCAN_CALLBACK_FILE_TYPE:
            engine->cb_scan_file_type = callback;
            break;
        default:
            cli_errmsg("cl_engine_set_scan_callback: Invalid scan callback location %d\n", location);
            break;
    }
}

#define PRE_HASH_NAME "PreHash"
#define PRE_SCAN_NAME "PreScan"
#define POST_SCAN_NAME "PostScan"
#define ALERT_NAME "Alert"
#define FILE_TYPE_NAME "FileType"
static const char *callback_name(cl_scan_callback_t location)
{
    switch (location) {
        case CL_SCAN_CALLBACK_PRE_HASH:
            return "pre-hash application callback";
        case CL_SCAN_CALLBACK_PRE_SCAN:
            return "pre-scan application callback";
        case CL_SCAN_CALLBACK_POST_SCAN:
            return "post-scan application callback";
        case CL_SCAN_CALLBACK_ALERT:
            return "alert application callback";
        case CL_SCAN_CALLBACK_FILE_TYPE:
            return "file-type application callback";
        default:
            return "Unknown";
    }
}

cl_error_t cli_dispatch_scan_callback(cli_ctx *ctx, cl_scan_callback_t location)
{
    cl_error_t status = CL_ERROR;
    cl_scan_layer_t *current_layer;
    clcb_scan callback = NULL;

    if (!ctx) {
        status = CL_ENULLARG;
        goto done;
    }
    if (!ctx->engine) {
        status = CL_ENULLARG;
        goto done;
    }

    /*
     * Determine which callback to use.
     */
    switch (location) {
        case CL_SCAN_CALLBACK_PRE_HASH:
            callback = ctx->engine->cb_scan_pre_hash;
            break;
        case CL_SCAN_CALLBACK_PRE_SCAN:
            callback = ctx->engine->cb_scan_pre_scan;
            break;
        case CL_SCAN_CALLBACK_POST_SCAN:
            callback = ctx->engine->cb_scan_post_scan;
            break;
        case CL_SCAN_CALLBACK_ALERT:
            callback = ctx->engine->cb_scan_alert;
            break;
        case CL_SCAN_CALLBACK_FILE_TYPE:
            callback = ctx->engine->cb_scan_file_type;
            break;
        default:
            status = CL_EARG;
            cli_errmsg("dispatch_scan_callback: Invalid callback location\n");
            goto done;
    }

    if (NULL == callback) {
        /*
         * Callback is not set.
         */
        if (location == CL_SCAN_CALLBACK_ALERT) {
            // Accept the alert.
            status = CL_VIRUS;
        } else {
            // Keep scanning.
            status = CL_SUCCESS;
        }
        goto done;
    }

    current_layer = (cl_scan_layer_t *)&ctx->recursion_stack[ctx->recursion_level];

    /*
     * Call the callback function.
     */
    // TODO: Add performance measurements around the new callback specific to each callback location.
    // perf_start(ctx, PERFT_PRECB);
    status = callback(
        current_layer, // current scan layer
        ctx->cb_ctx    // application context
    );
    // perf_stop(ctx, PERFT_PRECB);

    /*
     * Interpret the return code from the callback.
     */
    switch (status) {
        case CL_BREAK: {
            cli_dbgmsg("dispatch_scan_callback: scan aborted by callback\n");
            ctx->abort_scan = true;
        } break;

        case CL_SUCCESS /* aka CL_CLEAN */: {
            // An alert callback returning CL_SUCCESS/CL_CLEAN means to ignore this alert and keep scanning.
            // Other scan callbacks returning CL_SUCCESS means to keep scanning.
            // Regardless, we return CL_SUCCESS here. The calling function will decide what to do next.
            status = CL_SUCCESS;
        } break;

        case CL_VIRUS: {
            // Other scan callbacks returning CL_VIRUS the application wants to alert on the file.
            switch (location) {
                case CL_SCAN_CALLBACK_PRE_HASH:
                    status = cli_append_virus(ctx, "Detected.By.Callback." PRE_HASH_NAME);
                    cli_dbgmsg("dispatch_scan_callback: Detected.By.Callback." PRE_HASH_NAME " alert added by callback\n");
                    break;
                case CL_SCAN_CALLBACK_PRE_SCAN:
                    status = cli_append_virus(ctx, "Detected.By.Callback." PRE_SCAN_NAME);
                    cli_dbgmsg("dispatch_scan_callback: Detected.By.Callback." PRE_SCAN_NAME " alert added by callback\n");
                    break;
                case CL_SCAN_CALLBACK_POST_SCAN:
                    status = cli_append_virus(ctx, "Detected.By.Callback." POST_SCAN_NAME);
                    cli_dbgmsg("dispatch_scan_callback: Detected.By.Callback." POST_SCAN_NAME " alert added by callback\n");
                    break;
                case CL_SCAN_CALLBACK_ALERT:
                    // An alert callback returning CL_VIRUS means to accept the alert.
                    break;
                case CL_SCAN_CALLBACK_FILE_TYPE:
                    status = cli_append_virus(ctx, "Detected.By.Callback." FILE_TYPE_NAME);
                    cli_dbgmsg("dispatch_scan_callback: Detected.By.Callback." FILE_TYPE_NAME " alert added by callback\n");
                    break;
            }
        } break;

        case CL_VERIFIED: {
            cl_error_t trust_ret;

            // An alert callback returning CL_VERIFIED means the application verified the current layer as clean.
            // So we need to remove any alerts for this layer and return CL_VERIFIED (will stop scanning this layer).
            cli_dbgmsg("dispatch_scan_callback: Layer trusted by callback\n");

            // Remove any evidence for this layer and set the verdict to trusted.
            trust_ret = cli_trust_this_layer(ctx, callback_name(location));
            if (CL_SUCCESS != trust_ret) {
                cli_mark_scan_incomplete(ctx, "callback trust update failed");
                status = trust_ret;
            } else {
                status = CL_VERIFIED;
            }
        } break;

        default: {
            cli_mark_scan_incomplete(ctx, "scan callback returned an unexpected status");
            cli_warnmsg("dispatch_scan_callback: preserving callback return code %d\n", status);
        }
    }

done:

    return status;
}

void cl_engine_set_clcb_pre_cache(struct cl_engine *engine, clcb_pre_cache callback)
{
    engine->cb_pre_cache = callback;
}

void cl_engine_set_clcb_file_inspection(struct cl_engine *engine, clcb_file_inspection callback)
{
    engine->cb_file_inspection = callback;
}

void cl_engine_set_clcb_pre_scan(struct cl_engine *engine, clcb_pre_scan callback)
{
    engine->cb_pre_scan = callback;
}

void cl_engine_set_clcb_post_scan(struct cl_engine *engine, clcb_post_scan callback)
{
    engine->cb_post_scan = callback;
}

void cl_engine_set_clcb_virus_found(struct cl_engine *engine, clcb_virus_found callback)
{
    engine->cb_virus_found = callback;
}

void cl_engine_set_clcb_sigload(struct cl_engine *engine, clcb_sigload callback, void *context)
{
    engine->cb_sigload     = callback;
    engine->cb_sigload_ctx = callback ? context : NULL;
}

void cl_engine_set_clcb_sigload_progress(struct cl_engine *engine, clcb_progress callback, void *context)
{
    engine->cb_sigload_progress     = callback;
    engine->cb_sigload_progress_ctx = callback ? context : NULL;
}

void cl_engine_set_clcb_engine_compile_progress(struct cl_engine *engine, clcb_progress callback, void *context)
{
    engine->cb_engine_compile_progress     = callback;
    engine->cb_engine_compile_progress_ctx = callback ? context : NULL;
}

void cl_engine_set_clcb_engine_free_progress(struct cl_engine *engine, clcb_progress callback, void *context)
{
    engine->cb_engine_free_progress     = callback;
    engine->cb_engine_free_progress_ctx = callback ? context : NULL;
}

void cl_engine_set_clcb_hash(struct cl_engine *engine, clcb_hash callback)
{
    engine->cb_hash = callback;
}

void cl_engine_set_clcb_meta(struct cl_engine *engine, clcb_meta callback)
{
    engine->cb_meta = callback;
}

void cl_engine_set_clcb_file_props(struct cl_engine *engine, clcb_file_props callback)
{
    engine->cb_file_props = callback;
}

void cl_engine_set_clcb_vba(struct cl_engine *engine, clcb_generic_data callback)
{
    engine->cb_vba = callback;
}

uint8_t cli_get_debug_flag()
{
    return cli_debug_flag;
}

uint8_t cli_set_debug_flag(uint8_t debug_flag)
{
    uint8_t was    = cli_debug_flag;
    cli_debug_flag = debug_flag;

    return was;
}

/**
 * @brief Update the metadata JSON object to reflect that the current layer was trusted.
 *
 * This involves deleting "Alerts" arrays and adding "Ignored" keys to the affected "Indicators".
 * This function recursively processes any contained or embedded objects to do the same for them.
 *
 * @param scan_layer_json   The JSON object representing the current scan layer's metadata.
 * @return cl_error_t       CL_SUCCESS on success, or an error code on failure.
 */
static cl_error_t metadata_json_trust_this_layer(json_object *scan_layer_json, const char *reason)
{
    cl_error_t status = CL_ERROR;
    cl_error_t ret;
    int json_ret;

    if (!scan_layer_json) {
        cli_errmsg("metadata_json_trust_this_layer: invalid JSON object\n");
        status = CL_ENULLARG;
        goto done;
    }

    // Trust the current layer's metadata by renaming the "Indicators" and "Alerts" arrays.
    json_object *indicators = NULL;
    if (json_object_object_get_ex(scan_layer_json, "Indicators", &indicators)) {
        // For each indicator in the array, add the "Ignored" string and set to the "reason".
        size_t num_indicators = json_object_array_length(indicators);
        size_t i;
        for (i = 0; i < num_indicators; i++) {
            json_object *indicator = json_object_array_get_idx(indicators, i);
            if (indicator) {
                json_object *ignored = json_object_new_string(reason);
                if (!ignored) {
                    cli_errmsg("metadata_json_trust_this_layer: no memory for json ignored indicator object\n");
                    status = CL_EMEM;
                    goto done;
                }
                json_ret = json_object_object_add(indicator, "Ignored", ignored);
                if (0 != json_ret) {
                    cli_errmsg("metadata_json_trust_this_layer: Failed to add Ignored boolean to indicator object\n");
                    json_object_put(ignored);
                    status = CL_EMEM;
                    goto done;
                }
            }
        }

        // Now recursively find any contained objects and rename their "Indicators" arrays too.
        json_object *contained_objects = NULL;
        if (json_object_object_get_ex(scan_layer_json, "ContainedObjects", &contained_objects)) {
            size_t i;
            size_t num_objects = json_object_array_length(contained_objects);
            for (i = 0; i < num_objects; i++) {
                json_object *contained_object = json_object_array_get_idx(contained_objects, i);
                if (contained_object) {
                    ret = metadata_json_trust_this_layer(contained_object, reason);
                    if (ret != CL_SUCCESS) {
                        cli_errmsg("metadata_json_trust_this_layer: failed to update metadata JSON for contained object: %s\n", cl_strerror(ret));
                        status = ret;
                        goto done;
                    }
                }
            }
        }

        // Do the same process for any "EmbeddedObjects" too.
        json_object *embedded_objects = NULL;
        if (json_object_object_get_ex(scan_layer_json, "EmbeddedObjects", &embedded_objects)) {
            size_t i;
            size_t num_objects = json_object_array_length(embedded_objects);
            for (i = 0; i < num_objects; i++) {
                json_object *embedded_object = json_object_array_get_idx(embedded_objects, i);
                if (embedded_object) {
                    ret = metadata_json_trust_this_layer(embedded_object, reason);
                    if (ret != CL_SUCCESS) {
                        cli_errmsg("metadata_json_trust_this_layer: failed to update metadata JSON for embedded object: %s\n", cl_strerror(ret));
                        status = ret;
                        goto done;
                    }
                }
            }
        }
    }

    // Remove the "Alerts" entry.
    json_object_object_del(scan_layer_json, "Alerts");

    status = CL_SUCCESS;

done:
    return status;
}

cl_error_t cli_trust_this_layer(cli_ctx *ctx, const char *source)
{
    cl_error_t status = CL_ERROR;

    char *reason      = NULL;
    size_t reason_len = 0;

    if (!ctx) {
        cli_errmsg("cli_trust_this_layer: invalid context\n");
        status = CL_ENULLARG;
        goto done;
    }

    if (NULL != ctx->recursion_stack[ctx->recursion_level].evidence) {
        evidence_free(ctx->recursion_stack[ctx->recursion_level].evidence);
        ctx->recursion_stack[ctx->recursion_level].evidence = NULL;
        ctx->this_layer_evidence                            = NULL;
    }

    if (SCAN_COLLECT_METADATA && ctx->this_layer_metadata_json) {
        if (NULL == source) {
            cli_errmsg("cli_trust_this_layer: missing trust reason\n");
            cli_mark_scan_incomplete(ctx, "trust-layer metadata reason is missing");
            status = CL_ENULLARG;
            goto done;
        }
        reason_len = strlen("Object ") + SIZE_T_CHARLEN + strlen(" trusted by ") + strlen(source) + 1;
        reason     = malloc(reason_len);
        if (!reason) {
            cli_errmsg("cli_trust_this_layer: no memory for reason string\n");
            cli_mark_scan_incomplete(ctx, "trust-layer metadata reason could not be allocated");
            status = CL_EMEM;
            goto done;
        }
        snprintf(reason, reason_len, "Object %zu trusted by %s",
                 ctx->recursion_stack[ctx->recursion_level].object_id, source);

        status = metadata_json_trust_this_layer(ctx->this_layer_metadata_json, reason);
        if (status != CL_SUCCESS) {
            cli_errmsg("cli_trust_this_layer: failed to update metadata JSON to reflect trusted layer: %s\n", cl_strerror(status));
            cli_mark_scan_incomplete(ctx, "trust-layer metadata could not be updated");
            goto done;
        }
    }

    ctx->recursion_stack[ctx->recursion_level].verdict = CL_VERDICT_TRUSTED;
    status = CL_SUCCESS;

done:

    CLI_FREE_AND_SET_NULL(reason);

    return status;
}

cl_error_t cli_trust_layers(cli_ctx *ctx, uint32_t start_layer, uint32_t end_layer, const char *source)
{
    cl_error_t status = CL_ERROR;
    size_t i;

    char *reason      = NULL;
    size_t reason_len = 0;

    if (!ctx) {
        cli_errmsg("cli_trust_layers: invalid context\n");
        status = CL_ENULLARG;
        goto done;
    }

    for (i = start_layer; i <= end_layer; i++) {

        if (NULL != ctx->recursion_stack[i].evidence) {
            evidence_free(ctx->recursion_stack[i].evidence);
            ctx->recursion_stack[i].evidence = NULL;
            ctx->this_layer_evidence         = NULL;
        }

        if (SCAN_COLLECT_METADATA && ctx->recursion_stack[i].metadata_json) {
            if (NULL == source) {
                cli_errmsg("cli_trust_layers: missing trust reason\n");
                cli_mark_scan_incomplete(ctx, "trusted-layer metadata reason is missing");
                status = CL_ENULLARG;
                goto done;
            }
            reason_len = strlen("Object ") + SIZE_T_CHARLEN + strlen(" trusted by ") + strlen(source) + 1;
            reason     = malloc(reason_len);
            if (!reason) {
                cli_errmsg("cli_trust_layers: no memory for reason string\n");
                cli_mark_scan_incomplete(ctx, "trusted-layer metadata reason could not be allocated");
                status = CL_EMEM;
                goto done;
            }
            snprintf(reason, reason_len, "Object %zu trusted by %s",
                     ctx->recursion_stack[i].object_id, source);

            status = metadata_json_trust_this_layer(ctx->recursion_stack[i].metadata_json, reason);
            if (status != CL_SUCCESS) {
                cli_errmsg("cli_trust_this_layer: failed to update metadata JSON to reflect trusted layer: %s\n", cl_strerror(status));
                cli_mark_scan_incomplete(ctx, "trusted-layer metadata could not be updated");
                goto done;
            }
            CLI_FREE_AND_SET_NULL(reason);
        }

        ctx->recursion_stack[i].verdict = CL_VERDICT_TRUSTED;
    }

    status = CL_SUCCESS;

done:

    CLI_FREE_AND_SET_NULL(reason);

    return status;
}
