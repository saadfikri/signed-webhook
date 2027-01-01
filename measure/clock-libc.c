// clock.c once more for any processor, with the C library: the control without the emulator. clock-libc SECONDS OTHERS (at most 2)
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#define P 274432L
static char *place; static volatile int stop;
static void *other(void *x) { char *at = place + ((long)x % 2 ? P : -P); while (!stop) { mmap(at, P, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); *(volatile char *)at = 1; munmap(at, P); } return 0; }
int main(int n, char **a) {
    place = (char *)mmap(0, 3 * P, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) + P; struct timespec *t = (void *)place; unsigned long calls = 0, bad = 0; int last = 0; pthread_t p;
    syscall(SYS_clock_gettime, 1, t); long end = t->tv_sec + atoi(a[1]); for (long k = 0; k < atoi(a[2]); k++) pthread_create(&p, 0, other, (void *)k);
    while (t->tv_sec < end) { calls++; if (syscall(SYS_clock_gettime, 1, t)) { bad++; last = errno; } }
    stop = 1; printf("calls %lu\nrefused %lu\nlast error %d\n", calls, bad, last); return bad != 0;
}
