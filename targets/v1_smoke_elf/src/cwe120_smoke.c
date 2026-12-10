/* V1 smoke target (ELF edition): trivial stack buffer overflow via strcpy.
 *
 * This is the same vulnerability as targets/v1_smoke (the Mach-O ARM64 build),
 * recompiled as a Linux x86-64 ELF with -no-pie -fno-stack-protector so that
 * angr models it faithfully and a concrete witness reproduces deterministically.
 *
 * Build (see ../Makefile, runs inside Docker linux/amd64):
 *   gcc -O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 \
 *       -o bin/cwe120_smoke src/cwe120_smoke.c
 *
 * Expected behaviour:
 *   ./bin/cwe120_smoke AAAAAAAAAAAAAAAA                  -> "Got: ..."   (exit 0)
 *   ./bin/cwe120_smoke "$(python3 -c 'print("A"*100)')"  -> SIGSEGV      (exit 139)
 *
 * Sink: strcpy(buf, input). buf is 16 bytes on the stack. Any argv[1] longer
 * than 15 (+ NUL) overflows; long enough inputs overwrite the saved return
 * address and hand PC control to the attacker.
 */
#include <stdio.h>
#include <string.h>

void vulnerable(const char *input) {
    char buf[16];
    strcpy(buf, input);  /* CWE-120 sink */
    printf("Got: %s\n", buf);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <input>\n", argv[0]);
        return 1;
    }
    vulnerable(argv[1]);
    return 0;
}
