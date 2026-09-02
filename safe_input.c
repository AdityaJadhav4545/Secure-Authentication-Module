/* safe_input.c
 * Demonstrates safe memory handling to prevent buffer overflows.
 * Compile: gcc -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2
 *               -pie -fPIE -o safe_input safe_input.c
 */

#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <errno.h>

#define MAX_USERNAME_LEN  64
#define MAX_PASSWORD_LEN  128
#define MAX_OTP_LEN       6

typedef enum {
    INPUT_OK        =  0,
    INPUT_TOO_LONG  = -1,
    INPUT_EMPTY     = -2,
    INPUT_INVALID   = -3,
} InputStatus;

/**
 * safe_read_string – reads at most (dest_size - 1) bytes from src,
 * null-terminates, and rejects null bytes and control characters.
 *
 * Unlike strcpy/strcat, this will NEVER write past dest_size bytes.
 */
InputStatus safe_read_string(const char *src, char *dest,
                              size_t dest_size, const char *field_name) {
    if (!src || !dest || dest_size == 0) return INPUT_INVALID;

    size_t src_len = strnlen(src, dest_size);    /* Bounded scan */

    if (src_len == 0)       { fprintf(stderr, "[ERR] %s is empty\n",    field_name); return INPUT_EMPTY;   }
    if (src_len >= dest_size){ fprintf(stderr, "[ERR] %s too long\n",   field_name); return INPUT_TOO_LONG; }

    /* Reject null bytes and ASCII control chars (injection hardening) */
    for (size_t i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == 0x00 || c < 0x20) {
            fprintf(stderr, "[ERR] %s contains invalid byte 0x%02X\n", field_name, c);
            return INPUT_INVALID;
        }
    }

    memcpy(dest, src, src_len);
    dest[src_len] = '\0';    /* Explicit null termination */
    return INPUT_OK;
}

/**
 * validate_auth_input – entry point called before any credential lookup.
 * Returns 0 on success, non-zero on any validation failure.
 */
int validate_auth_input(const char *raw_username, const char *raw_password,
                        const char *raw_otp,
                        char out_user[MAX_USERNAME_LEN + 1],
                        char out_pass[MAX_PASSWORD_LEN + 1],
                        char out_otp [MAX_OTP_LEN     + 1]) {
    if (safe_read_string(raw_username, out_user, MAX_USERNAME_LEN + 1, "username") != INPUT_OK) return -1;
    if (safe_read_string(raw_password, out_pass, MAX_PASSWORD_LEN + 1, "password") != INPUT_OK) return -1;
    if (safe_read_string(raw_otp,      out_otp,  MAX_OTP_LEN      + 1, "otp")      != INPUT_OK) return -1;

    /* OTP must be exactly 6 decimal digits */
    if (strlen(out_otp) != MAX_OTP_LEN) return -1;
    for (int i = 0; i < MAX_OTP_LEN; i++) {
        if (out_otp[i] < '0' || out_otp[i] > '9') return -1;
    }

    return 0;   /* All checks passed */
}

/*
 * Recommended compiler flags to layer OS-level protections:
 *   -fstack-protector-strong   Stack canaries on vulnerable functions
 *   -D_FORTIFY_SOURCE=2        Compile-time + runtime buffer checks (glibc)
 *   -pie -fPIE                 Position-Independent Executable (ASLR)
 *   -Wl,-z,relro,-z,now        Full RELRO — read-only after dynamic linking
 */
int main() {
    char username[MAX_USERNAME_LEN + 1];
    char password[MAX_PASSWORD_LEN + 1];
    char otp[MAX_OTP_LEN + 1];

    char input_user[100], input_pass[100], input_otp[100];

    printf("Enter username: ");
    scanf("%99s", input_user);

    printf("Enter password: ");
    scanf("%99s", input_pass);

    printf("Enter OTP: ");
    scanf("%99s", input_otp);

    if (validate_auth_input(input_user, input_pass, input_otp,
                            username, password, otp) == 0) {
        printf("✅ Input is valid and safe\n");
    } else {
        printf("❌ Invalid input detected\n");
    }

    return 0;
}