// Decompiled by angr 9.2.215 from ./targets/v1_smoke_elf/bin/cwe120_smoke
// arch: AMD64    main_object: cwe120_smoke

// ======================================================================
// function:  _init
// address:   0x401000
// signature: _init(...)
// size:      23 bytes    stack_frame: 8
// callees:   UnresolvableCallTarget
// returns:   0x401016
// ======================================================================
typedef struct struct_0 {
    unsigned long long field_0;
} struct_0;

extern struct_0 *g_403fe0;

unsigned long long * _init(void)
{
    unsigned long long *v1;  // rax

    v1 = &g_403fe0->field_0;
    if (g_403fe0)
        v1 = g_403fe0();
    return v1;
}


// ======================================================================
// function:  sub_401020
// address:   0x401020
// signature: sub_401020(...)
// size:      12 bytes    stack_frame: None
// callees:   (none)
// returns:   (none found)
// ======================================================================
extern unsigned long long g_403ff0;
extern unsigned long long g_403ff8;

void sub_401020(void)
{
    unsigned long v0;  // [bp-0x8]

    v0 = g_403ff0;
    goto g_403ff8;
}


// ======================================================================
// function:  sub_40102c
// address:   0x40102c
// signature: sub_40102c(...)
// size:      4 bytes    stack_frame: None
// callees:   strcpy
// returns:   (none found)
// ======================================================================
char * sub_40102c(void)
{
    char *v1;  // rdi
    char *v2;  // rsi

    return strcpy(v1, v2);
}


// ======================================================================
// function:  _start
// address:   0x401060
// signature: _start(...)
// size:      33 bytes    stack_frame: None
// callees:   __libc_start_main
// returns:   (none found)
// ======================================================================
void _start(unsigned long a0, unsigned long a1, long long a2)
{
    unsigned long v3;  // rax
    unsigned long v0;  // [bp+0x0]
    long long v1;  // [bp+0x0]
    unsigned long v2;  // [bp+0x8]

    v0 = v3;
    __libc_start_main(main, v1, &v2, 0, 0, a2, &v1, v3); /* do not return */
}


// ======================================================================
// function:  sub_401081
// address:   0x401081
// signature: sub_401081(...)
// size:      1 bytes    stack_frame: None
// callees:   (none)
// returns:   (none found)
// ======================================================================
void sub_401081(void)
{
    [D] Unsupported jumpkind Ijk_SigTRAP at address 4198529()
}


// ======================================================================
// function:  sub_401082
// address:   0x401082
// signature: sub_401082(...)
// size:      14 bytes    stack_frame: None
// callees:   _dl_relocate_static_pie
// returns:   0x401090
// ======================================================================
void sub_401082(void)
{
    _dl_relocate_static_pie();
    return;
}


// ======================================================================
// function:  _dl_relocate_static_pie
// address:   0x401090
// signature: _dl_relocate_static_pie(...)
// size:      1 bytes    stack_frame: None
// callees:   (none)
// returns:   0x401090
// ======================================================================
void _dl_relocate_static_pie(void)
{
    return;
}


// ======================================================================
// function:  sub_401091
// address:   0x401091
// signature: sub_401091(...)
// size:      15 bytes    stack_frame: None
// callees:   deregister_tm_clones
// returns:   (none found)
// ======================================================================
void sub_401091(void)
{
    deregister_tm_clones();
    return;
}


// ======================================================================
// function:  deregister_tm_clones
// address:   0x4010a0
// signature: deregister_tm_clones(...)
// size:      33 bytes    stack_frame: None
// callees:   UnresolvableJumpTarget
// returns:   0x4010c0, 0x4010c0
// ======================================================================
extern unsigned int __TMC_END__;

unsigned int deregister_tm_clones(void)
{
    return &__TMC_END__;
}


// ======================================================================
// function:  sub_4010c1
// address:   0x4010c1
// signature: sub_4010c1(...)
// size:      15 bytes    stack_frame: None
// callees:   register_tm_clones
// returns:   (none found)
// ======================================================================
void sub_4010c1(void)
{
    register_tm_clones();
    return;
}


// ======================================================================
// function:  register_tm_clones
// address:   0x4010d0
// signature: register_tm_clones(...)
// size:      49 bytes    stack_frame: None
// callees:   UnresolvableJumpTarget
// returns:   0x401100
// ======================================================================
unsigned int register_tm_clones(void)
{
    return 0;
}


// ======================================================================
// function:  sub_401101
// address:   0x401101
// signature: sub_401101(...)
// size:      15 bytes    stack_frame: None
// callees:   __do_global_dtors_aux
// returns:   (none found)
// ======================================================================
void sub_401101(void)
{
    __do_global_dtors_aux();
    return;
}


// ======================================================================
// function:  __do_global_dtors_aux
// address:   0x401110
// signature: __do_global_dtors_aux(...)
// size:      32 bytes    stack_frame: None
// callees:   deregister_tm_clones
// returns:   0x401130, 0x40112e
// ======================================================================
extern char completed.0;

unsigned int __do_global_dtors_aux(void)
{
    unsigned int v1;  // eax
    unsigned int v2;  // eax

    if (completed.0)
        return v2;
    v1 = deregister_tm_clones();
    completed.0 = 1;
    return v1;
}


// ======================================================================
// function:  sub_40112f
// address:   0x40112f
// signature: sub_40112f(...)
// size:      1 bytes    stack_frame: None
// callees:   __do_global_dtors_aux
// returns:   0x401130
// ======================================================================
void sub_40112f(void)
{
}


// ======================================================================
// function:  sub_401131
// address:   0x401131
// signature: sub_401131(...)
// size:      15 bytes    stack_frame: None
// callees:   frame_dummy
// returns:   (none found)
// ======================================================================
void sub_401131(void)
{
    frame_dummy();
    return;
}


// ======================================================================
// function:  frame_dummy
// address:   0x401140
// signature: frame_dummy(...)
// size:      6 bytes    stack_frame: None
// callees:   register_tm_clones
// returns:   (none found)
// ======================================================================
unsigned int frame_dummy(void)
{
    return register_tm_clones();
}


// ======================================================================
// function:  vulnerable
// address:   0x401146
// signature: vulnerable(...)
// size:      56 bytes    stack_frame: 32
// callees:   strcpy, printf
// returns:   0x40117d
// ======================================================================
int vulnerable(char *a0)
{
    char v0[16];  // [bp-0x18]

    strcpy(&v0, a0);
    return printf("Got: %s\n", &v0);
}


// ======================================================================
// function:  main
// address:   0x40117e
// signature: main(...)
// size:      86 bytes    stack_frame: 16
// callees:   fprintf, vulnerable
// returns:   0x4011d3, 0x4011d3
// ======================================================================
typedef struct FILE {
} FILE;

extern FILE *GLIBC_2.2.5::stderr;

unsigned int main(int a0, char **a1)
{
    if (a0 > 1)
    {
        vulnerable(a1[1]);
        return 0;
    }
    fprintf(GLIBC_2.2.5::stderr, "usage: %s <input>\n", *(a1));
    return 1;
}


// ======================================================================
// function:  _fini
// address:   0x4011d4
// signature: _fini(...)
// size:      9 bytes    stack_frame: 8
// callees:   (none)
// returns:   0x4011dc
// ======================================================================
void _fini(void)
{
    return;
}

