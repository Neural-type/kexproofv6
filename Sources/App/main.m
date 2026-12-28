// Sources/App/main.m
#import <UIKit/UIKit.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>
#import "KPAppDelegate.h"

int main(int argc, char *argv[]) {
    for (int i = 1; i < argc; i++) {
        if (argv[i] && strcmp(argv[i], "--child-probe") == 0) {
            _exit(0);
        }
        if (argv[i] && strcmp(argv[i], "--kphelper") == 0) {
            printf("KPHELPER_RESULT uid=%u euid=%u pid=%d ppid=%d\n",
                   (unsigned)getuid(), (unsigned)geteuid(),
                   (int)getpid(), (int)getppid());
            fflush(stdout);
            return 0;
        }
    }
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(KPAppDelegate.class));
    }
}
