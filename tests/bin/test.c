/* Test program for rghidra. Intentionally avoids headers so it can target ELF without a libc sysroot. */
int printf(const char *fmt, ...);
int puts(const char *s);
void *malloc(unsigned long n);
void free(void *p);
void exit(int code);
unsigned long strlen(const char *s);

struct point { int x; int y; struct point *next; };

int g_counter = 7;
const char *g_names[] = { "alpha", "beta", "gamma" };

int fib(int n) {
    if (n < 2) return n;
    return fib(n - 1) + fib(n - 2);
}

int sum_array(int *arr, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += arr[i];
    }
    return total;
}

int classify(int v) {
    switch (v) {
        case 0: return 10;
        case 1: return 20;
        case 2: return 35;
        case 3: return 41;
        case 4: return 57;
        case 5: return 66;
        default: return -1;
    }
}

int walk(struct point *p) {
    int n = 0;
    while (p != 0) {
        if (p->x > p->y) {
            n += p->x;
        } else {
            n -= p->y;
        }
        p = p->next;
    }
    return n;
}

void check(int ok) {
    if (!ok) {
        puts("check failed");
        exit(1);
    }
}

unsigned hash(const char *s) {
    unsigned h = 5381;
    while (*s) {
        h = h * 33 + (unsigned char)*s;
        s++;
    }
    return h;
}

int main(int argc, char **argv) {
    int arr[5] = { 1, 2, 3, 4, 5 };
    struct point a = { 3, 1, 0 };
    struct point b = { 1, 4, &a };
    printf("fib(10) = %d\n", fib(10));
    printf("sum = %d\n", sum_array(arr, 5));
    printf("classify(%d) = %d\n", argc, classify(argc));
    printf("walk = %d\n", walk(&b));
    printf("hash = %u\n", hash(g_names[argc % 3]));
    check(g_counter == 7);
    if (argc > 1) {
        char *buf = malloc(strlen(argv[1]) + 1);
        free(buf);
    }
    return 0;
}
