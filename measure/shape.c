// The shape of the example server, in C and without a library: a loop makes a thread for each round on a fresh stack of its own. The thread
// maps and unmaps memory, writes a file, asks the clock, sleeps in a futex, unmaps its stack and ends. shape SECONDS
typedef unsigned long u; typedef unsigned char b;
static u sys(u n, u a, u c, u d, u e, u f, u g) { register u r10 __asm__("r10") = e, r8 __asm__("r8") = f, r9 __asm__("r9") = g; u r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(c), "d"(d), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory"); return r; }
#define S(n, ...) sys(n, __VA_ARGS__)
#define STACK 274432UL
static int lock, file; static volatile int open_; static volatile u done;
static void die(char c) { b m[] = { 'b', 'a', 'd', ' ', c, '\n' }; S(1, 2, (u)m, 6, 0, 0, 0); S(231, 3, 0, 0, 0, 0, 0); }
static u now(void) { u t[2]; if (S(228, 1, (u)t, 0, 0, 0, 0)) die('c'); return t[0] * 1000000000UL + t[1]; }
static void take(void) { int o = 0; if (__atomic_compare_exchange_n(&lock, &o, 1, 0, 5, 5)) return; while (__atomic_exchange_n(&lock, 2, 5)) S(202, (u)&lock, 128, 2, 0, 0, 0); }
static void give(void) { if (__atomic_exchange_n(&lock, 0, 5) == 2) S(202, (u)&lock, 129, 1, 0, 0, 0); }
__attribute__((noreturn, used)) static void body(b *stack) {
    b *m = (b *)S(9, 0, 2104, 3, 34, -1, 0); if ((long)m < 0 && (long)m > -4096) die('m'); S(28, (u)m, 2104, 15, 0, 0, 0);
    for (int i = 0; i < 2104; i++) { if (m[i]) die('z'); m[i] = i ^ (u)stack >> 12; }
    for (int k = 0; k < 20; k++) for (int i = 0; i < 2104; i++) if (m[i] != (b)(i ^ (u)stack >> 12)) die('v');
    now(); take(); u w = S(1, file, (u)m, 800, 0, 0, 0); if (w != 800) { b e[] = { 'e', '0' + -w / 10 % 10, '0' + -w % 10, '\n' }; S(1, 2, (u)e, 4, 0, 0, 0); die('w'); } S(75, file, 0, 0, 0, 0, 0); if (++done % 5000 == 0) S(77, file, 0, 0, 0, 0, 0); give();
    if (S(11, (u)m, 2104, 0, 0, 0, 0)) die('u'); __atomic_sub_fetch(&open_, 1, 5);
    __asm__ volatile("mov $11, %%eax; syscall; xor %%edi, %%edi; mov $60, %%eax; syscall; ud2" : : "D"(stack), "S"(STACK)); __builtin_unreachable();
}
__attribute__((used)) void go(u *sp) {
    u secs = 0; for (char *p = (char *)sp[2]; *p; p++) secs = secs * 10 + *p - '0';
    file = S(2, (u)"/tmp/c-file", 02002 | 0100 | 0200, 0600, 0, 0, 0); if (file < 0) die('f'); S(87, (u)"/tmp/c-file", 0, 0, 0, 0, 0); u end = now() + secs * 1000000000UL, n = 0;
    while (now() < end) {
        while (open_ >= 8) S(24, 0, 0, 0, 0, 0, 0);
        b *s = (b *)S(9, 0, STACK, 3, 34, -1, 0); if ((long)s < 0 && (long)s > -4096) die('s'); __atomic_add_fetch(&open_, 1, 5); n++;
        long r; __asm__ volatile("syscall; test %%rax, %%rax; jnz 1f; xor %%ebp, %%ebp; mov %%r12, %%rdi; call body; ud2; 1:" : "=a"(r) : "a"(56), "D"(0x50f00UL), "S"(s + STACK), "d"(0UL), "r"(({ register b *x __asm__("r12") = s; x; })) : "rcx", "r11", "memory");
        if (r < 0) die('t');
    }
    while (open_) S(24, 0, 0, 0, 0, 0, 0); b o[32]; int i = 32; o[--i] = '\n'; u d = done; if (d != n) die('n'); do o[--i] = '0' + d % 10; while (d /= 10); S(1, 1, (u)o + i, 32 - i, 0, 0, 0); S(231, 0, 0, 0, 0, 0, 0);
}
__asm__(".globl _start\n_start: mov %rsp, %rdi; and $-16, %rsp; call go; ud2");
