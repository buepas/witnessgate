/* Concrete PC-control oracle for the verifier.
 *
 * usage: ptrace_rip <target_elf> <witness_file>
 *
 * Reads the witness (up to the first NUL — argv/strcpy semantics), execs the
 * target with it as argv[1] under ptrace, and on a fatal fault prints the
 * child's faulting RIP straight out of its registers. If the saved return
 * address was overwritten with a *canonical, unmapped* attacker value, the CPU
 * faults fetching that instruction and FAULT_RIP == the attacker-chosen value
 * — concrete proof of control-flow hijack. Disables ASLR so addresses are
 * reproducible.
 *
 * Prints exactly one line:
 *   EXIT=<code>                                  (no crash)
 *   FAULT_SIG=<n> FAULT_RIP=0x.. FAULT_RSP=0x..  (crash; regs captured)
 *   TERMSIG=<n>                                  (killed, regs unavailable)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/personality.h>

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s target witness_file\n", argv[0]); return 2; }
    FILE *f = fopen(argv[2], "rb");
    if (!f) { perror("fopen witness"); return 2; }
    static unsigned char buf[1 << 20];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    size_t len = 0;
    while (len < n && buf[len] != 0) len++;   /* argv arg ends at first NUL */
    buf[len] = 0;

    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        personality(ADDR_NO_RANDOMIZE);
        char *cargv[] = { argv[1], (char *)buf, NULL };
        execv(argv[1], cargv);
        perror("execv");
        _exit(127);
    }

    int status;
    for (;;) {
        if (waitpid(pid, &status, 0) < 0) { perror("waitpid"); return 2; }
        if (WIFEXITED(status)) { printf("EXIT=%d\n", WEXITSTATUS(status)); return 0; }
        if (WIFSIGNALED(status)) { printf("TERMSIG=%d\n", WTERMSIG(status)); return 0; }
        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL) {
                struct user_regs_struct regs;
                if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == 0)
                    printf("FAULT_SIG=%d FAULT_RIP=0x%llx FAULT_RSP=0x%llx\n",
                           sig, (unsigned long long)regs.rip,
                           (unsigned long long)regs.rsp);
                else
                    printf("TERMSIG=%d\n", sig);
                ptrace(PTRACE_KILL, pid, 0, 0);
                return 0;
            }
            /* pass through the exec SIGTRAP and any other signal */
            ptrace(PTRACE_CONT, pid, 0, sig == SIGTRAP ? 0 : sig);
        }
    }
}
