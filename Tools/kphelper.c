#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "KPHELPER_RESULT uid=%u euid=%u pid=%d ppid=%d\n",
                     (unsigned)getuid(), (unsigned)geteuid(),
                     (int)getpid(), (int)getppid());
    if (n > 0) {
        size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf);
        (void)write(1, buf, len);
    }
    return 0;
}
