// Does the system refuse a good address? One thread asks the clock into an area that stays mapped. Two others map and unmap the areas on its two sides. clock SECONDS OTHERS, with at most 2 others: each needs an area of its own
typedef unsigned long u; typedef unsigned char b;
static u sys(u n, u a, u c, u d, u e, u f, u g) { register u r10 __asm__("r10") = e, r8 __asm__("r8") = f, r9 __asm__("r9") = g; u r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(c), "d"(d), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory"); return r; }
#define P 274432UL
static volatile int stop, turn; static u place; static b stacks[8][65536] __attribute__((aligned(64)));
static void say(const char *t, u v) { b o[64]; int i = 64; o[--i] = '\n'; do o[--i] = '0' + v % 10; while (v /= 10); int n = 0; while (t[n]) n++; for (int k = n; k--;) o[--i] = t[k]; sys(1, 1, (u)o + i, 64 - i, 0, 0, 0); }
__attribute__((noreturn, used)) static void other(void) { u at = place + (__atomic_fetch_add(&turn, 1, 5) % 2 ? P : -P); while (!stop) { sys(9, at, P, 3, 50, -1, 0); *(volatile b *)at = 1; sys(11, at, P, 0, 0, 0, 0); } for (;;) sys(60, 0, 0, 0, 0, 0, 0); }
static u number(char *p) { u n = 0; for (; *p; p++) n = n * 10 + *p - '0'; return n; }
__attribute__((used)) void go(u *sp) {
    u secs = number((char *)sp[2]), others = number((char *)sp[3]), *t = (u *)(place = sys(9, 0, 3 * P, 3, 34, -1, 0) + P), calls = 0, bad = 0, last = 0; sys(228, 1, (u)t, 0, 0, 0, 0); u end = t[0] + secs;
    for (u k = 0; k < others && k < 8; k++) { u r; __asm__ volatile("syscall; test %%rax, %%rax; jnz 1f; xor %%ebp, %%ebp; call other; ud2; 1:" : "=a"(r) : "a"(56), "D"(0x50f00UL), "S"(stacks[k] + 65536), "d"(0UL) : "rcx", "r11", "memory"); }
    while (t[0] < end) { u r = sys(228, 1, (u)t, 0, 0, 0, 0); calls++; if (r) { bad++; last = -r; } }
    stop = 1; say("calls ", calls); say("refused ", bad); say("last error ", last); sys(231, bad != 0, 0, 0, 0, 0, 0);
}
__asm__(".globl _start\n_start: mov %rsp, %rdi; and $-16, %rsp; call go; ud2");
