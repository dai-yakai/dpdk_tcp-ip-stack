#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PS_MAX_EAL_ARGS 64

int ps_parse_eal_args(const char *env, int *argc_out, char ***argv_out){
    char *buf = NULL;
    char **argv = NULL;
    char *saveptr = NULL;
    char *tok = NULL;
    int argc = 0;

    if (env == NULL || env[0] == '\0') {
        return -1;
    }

    buf = strdup(env);
    if (buf == NULL) {
        return -1;
    }

    argv = calloc(PS_MAX_EAL_ARGS + 1, sizeof(char *));
    if (argv == NULL) {
        free(buf);
        return -1;
    }

    argv[argc++] = strdup("libustack");

    tok = strtok_r(buf, " \t", &saveptr);
    while (tok != NULL && argc < PS_MAX_EAL_ARGS) {
        argv[argc] = strdup(tok);
        if (argv[argc] == NULL) {
            goto error;
        }

        argc++;
        tok = strtok_r(NULL, " \t", &saveptr);
    }

    argv[argc] = NULL;

    free(buf);

    *argc_out = argc;
    *argv_out = argv;
    return 0;

error:
    free(buf);
    for (int i = 0; i < argc; i++) {
        free(argv[i]);
    }
    free(argv);
    return -1;
}

void ps_free_eal_args(int argc, char **argv){
    for (int i = 0; i < argc; i++) {
        free(argv[i]);
    }

    free(argv);
}