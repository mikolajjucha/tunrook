#pragma once
#include <openconnect.h>

typedef void (*StatusCallback)(void *, int);
typedef struct {
    struct openconnect_info *vpn;
    int cancel;
    int error;
    StatusCallback status;
    void *context;
} Login;

void register_sso(Login *login);
