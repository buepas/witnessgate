/* Reach-address oracle for the verifier: did execution reach address TARGET?
 *
 * usage: trace_addr <target_elf> <witness_file> <target_addr_hex>
 *
 * Reads the witness (up to the first NUL — argv/strcpy semantics), execs the
 * target with it as argv[1] under ptrace, patches a software breakpoint (int3)
 * at TARGET, and reports whether instruction flow ever lands there — before any
 * normal exit or fatal fault. Disables ASLR so absolute addresses match
 * (targets are built -no-pie). This is the INDEPENDENT reach check for the
 * `reach_addr` claim: the engine runs the REAL binary and confirms the witness
 * actually gets to the sink/address the LLM claimed.
 *
 * Prints exactly one line:
 *   REACHED=1                                (breakpoint at TARGET was hit)
 *   REACHED=0 EXIT=<code>                     (exited cleanly before TARGET)
 *   REACHED=0 FAULT_SIG=<n>                    (crashed before TARGET)
 *   REACHED=0 TERMSIG=<n>                       (killed, regs unavailable)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/personality.h>
#include <sys/uio.h>

static int read_mem(pid_t pid, unsigned long addr, void *buf, size_t len) {
    struct iovec iov_local = { .iov_base = buf, .iov_len = len };
    struct iovec iov_remote = { .iov_base = (void *)addr, .iov_len = len };
    ssize_t r = process_vm_readv(pid, &iov_local, 1, &iov_remote, 1, 0);
    return r == (ssize_t)len ? 0 : -1;
}

static int write_mem(pid_t pid, unsigned long addr, const void *buf, size_t len) {
    struct iovec iov_local = { .iov_base = (void *)buf, .iov_len = len };
    struct iovec iov_remote = { .iov_base = (void *)addr, .iov_len = len };
    ssize_t r = process_vm_writev(pid, &iov_local, 1, &iov_remote, 1, 0);
    return r == (ssize_t)len ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s target witness_file target_addr_hex\n", argv[0]); return 2; }
    unsigned long target = strtoul(argv[3], NULL, 16);
    if (target == 0) { fprintf(stderr, "bad target addr\n"); return 2; }

    FILE *f = fopen(argv[2], "rb");
    if (!f) { perror("fopen witness"); return 2; }
    static unsigned char buf[1 << 20];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    size_t len = 0;
    while (len < n && buf[len] != 0) len++;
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

    int status, bp_set = 0;
    unsigned char orig = 0;
    for (;;) {
        if (waitpid(pid, &status, 0) < 0) { perror("waitpid"); return 2; }
        if (WIFEXITED(status)) { printf("REACHED=0 EXIT=%d\n", WEXITSTATUS(status)); return 0; }
        if (WIFSIGNALED(status)) { printf("REACHED=0 TERMSIG=%d\n", WTERMSIG(status)); return 0; }
        if (!WIFSTOPPED(status)) continue;
        int sig = WSTOPSIG(status);

        if (sig == SIGTRAP) {
            if (!bp_set) {
                /* the initial exec-stop: arm the software breakpoint at TARGET */
                if (read_mem(pid, target, &orig, 1) != 0) {
                    printf("REACHED=0 EXIT=%d (could not arm bp; likely invalid addr)\n", -1);
                    ptrace(PTRACE_KILL, pid, 0, 0);
                    return 0;
                }
                unsigned char cc = 0xCC;
                if (write_mem(pid, target, &cc, 1) != 0) {
                    printf("REACHED=0 EXIT=%d (could not write bp)\n", -1);
                    ptrace(PTRACE_KILL, pid, 0, 0);
                    return 0;
                }
                bp_set = 1;
                ptrace(PTRACE_CONT, pid, 0, 0);
                continue;
            }
            /* a real breakpoint hit: did the int3 fire at our patched byte? */
            struct user_regs_struct regs;
            if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == 0) {
                if ((unsigned long)regs.rip == target + 1) {
                    /* reached! restore original byte, rewind RIP, report */
                    write_mem(pid, target, &orig, 1);
                    regs.rip -= 1;
                    ptrace(PTRACE_SETREGS, pid, 0, &regs);
                    printf("REACHED=1\n");
                    ptrace(PTRACE_KILL, pid, 0, 0);
                    return 0;
                }
            }
            /* int3 not at our site — keep going */
            ptrace(PTRACE_CONT, pid, 0, 0);
            continue;
        }

        if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL) {
            printf("REACHED=0 FAULT_SIG=%d\n", sig);
            ptrace(PTRACE_KILL, pid, 0, 0);
            return 0;
        }
        ptrace(PTRACE_CONT, pid, 0, sig);
    }
}
