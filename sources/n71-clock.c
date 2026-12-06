/* Minimal, device-independent boot clock helper. No private SDK is required. */
typedef unsigned long size_t;
struct timeval { long tv_sec; int tv_usec; };
extern int sysctlbyname(const char *, void *, size_t *, void *, size_t);
extern int settimeofday(const struct timeval *, const void *);
extern char *strstr(const char *, const char *);
extern long long strtoll(const char *, char **, int);
extern int printf(const char *, ...);

int main(void) {
    static char arguments[4096];
    size_t length = sizeof(arguments) - 1;
    if (sysctlbyname("kern.bootargs", arguments, &length, (void *)0, 0) != 0)
        return 1;
    arguments[length < sizeof(arguments) ? length : sizeof(arguments)-1] = 0;
    char *value = strstr(arguments, "surreal_epoch=");
    if (!value) return 0;
    long long epoch = strtoll(value + 14, (char **)0, 10);
    if (epoch < 1577836800LL || epoch > 4102444800LL) return 2;
    struct timeval clock;
    clock.tv_sec = (long)epoch;
    clock.tv_usec = 0;
    int result = settimeofday(&clock, (void *)0);
    printf("N71 clock: epoch=%lld result=%d\n", epoch, result);
    return result == 0 ? 0 : 3;
}
