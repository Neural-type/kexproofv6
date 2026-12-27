// Sources/Modules/KPTerminusKRWModule.m
#import "KPTerminusKRWModule.h"
#import "KPLog.h"
#import "krw.h"
#import "target_profile.h"

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <unistd.h>

@interface KPTerminusKRWModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@property (nonatomic, assign) BOOL excludedFromRunAll;
@property (nonatomic, assign, readwrite) BOOL lastRunPassed;
@property (nonatomic, assign, readwrite) uint64_t lastKernelBase;
@property (nonatomic, assign, readwrite) uint64_t lastKernelSlide;
@end

@implementation KPTerminusKRWModule

static NSString *KPKRWSysctlString(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) {
        return @"?";
    }
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"?";
    }
    return [NSString stringWithUTF8String:data.bytes] ?: @"?";
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"krw.terminus";
        _title = @"Terminus KRW (ANE)";
        _subtitle = @"Resolve KASLR slide, initialize ANE KRW and verify kernel R/W probe";
        _icon = @"bolt.shield";
        _section = KPTestSectionKRW;
        _excludedFromRunAll = YES;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    NSString *machine = KPKRWSysctlString("hw.machine");
    NSString *build = KPKRWSysctlString("kern.osversion");
    const KRWTargetProfile *profile = KRWTargetProfileFind(machine, build);

    [report appendString:@"=== KexProofV6 · Terminus KRW Engine ===\n"];
    [report appendFormat:@"Device: %@ / %@ (iOS %@) uid=%d pid=%d\n",
     machine, build, UIDevice.currentDevice.systemVersion, getuid(), getpid()];
    [report appendFormat:@"Profile: %@\n", KRWTargetProfileName(profile)];

    if (!profile) {
        self.lastRunPassed = NO;
        [report appendString:@"ERROR: No matching Terminus target profile for this device/build.\n"];
        [report appendString:@"VERDICT: KRW_UNSUPPORTED_TARGET\n"];
        return report;
    }

    NSMutableArray<NSString *> *captured = [NSMutableArray array];
    krw_log_block_t logger = ^(NSString *line) {
        if (!line.length) return;
        [KPLog.shared appendFormat:@"[krw] %@", line];
        @synchronized (captured) {
            if (captured.count < 400) {
                [captured addObject:line];
            }
        }
    };

    BOOL alreadyReady = krw_is_ready();
    int status = KRWStatusOK;

    if (!alreadyReady) {
        [KPLog.shared append:@"[krw] 1/2 Initializing KASLR and ANE kernel primitive..."];
        status = krw_init(logger);
        if (status == KRWStatusSlideStaged) {
            [KPLog.shared append:@"[krw] KASLR slide cached; continuing KRW initialization..."];
            status = krw_init(logger);
        }
        if (status != KRWStatusOK) {
            NSString *err = krw_last_error();
            self.lastRunPassed = NO;
            [report appendFormat:@"Init failed (status=%d): %@\n", status, err.length ? err : @"unknown"];
            [report appendString:@"VERDICT: KRW_INIT_FAIL\n"];
            return report;
        }
    } else {
        [KPLog.shared append:@"[krw] KRW already active in process; running live probe check..."];
    }

    KRWInfo sessionInfo = krw_info();
    BOOL stableSocket = (sessionInfo.primitiveReadSize == sizeof(uint64_t) &&
                         sessionInfo.sourceGuardSize == 0);
    BOOL useBulkProbe = (!stableSocket && sessionInfo.bulkReadWindowSize > 0);
    [KPLog.shared appendFormat:@"[krw] 2/2 Running %@ probe...",
     stableSocket ? @"stable socket regression" :
         (useBulkProbe ? @"bulk cache I/O" : @"kernel I/O conformance")];
    status = useBulkProbe ? krw_run_bulk_probe() : krw_run_probe();
    if (status != KRWStatusOK) {
        NSString *probeErr = [krw_last_error() copy];
        if (stableSocket) {
            int closeStatus = krw_deinit();
            if (closeStatus != KRWStatusOK) {
                [report appendFormat:@"Socket cleanup error: %@\n", krw_last_error()];
            }
        }
        self.lastRunPassed = NO;
        [report appendFormat:@"Probe failed (status=%d): %@\n",
         status, probeErr.length ? probeErr : @"conformance failed"];
        [report appendString:@"VERDICT: KRW_PROBE_FAIL\n"];
        return report;
    }

    KRWInfo info = krw_info();
    self.lastKernelBase = info.kernelBase;
    self.lastKernelSlide = info.kernelSlide;

    if (stableSocket) {
        int closeStatus = krw_deinit();
        if (closeStatus != KRWStatusOK) {
            self.lastRunPassed = NO;
            [report appendFormat:@"Socket cleanup failed (status=%d): %@\n", closeStatus, krw_last_error()];
            [report appendString:@"VERDICT: KRW_CLEANUP_FAIL\n"];
            return report;
        }
    }

    self.lastRunPassed = YES;
    [report appendFormat:@"Mode: %@\n", alreadyReady ? @"reverified" : @"fresh_init"];
    [report appendFormat:@"Probe: %@\n",
     stableSocket ? @"socket_regression" : (useBulkProbe ? @"bulk_ack_cache" : @"sealed_conformance")];
    [report appendFormat:@"Kernel base:  0x%016llx\n", (unsigned long long)info.kernelBase];
    [report appendFormat:@"Kernel slide: 0x%016llx\n", (unsigned long long)info.kernelSlide];
    [report appendFormat:@"Capabilities: 0x%016llx\n", (unsigned long long)info.capabilities];
    [report appendFormat:@"Scratch:      0x%016llx (size=0x%zx)\n",
     (unsigned long long)info.reversibleScratchBase, info.reversibleScratchSize];
    [report appendFormat:@"Read guard:   %zu bytes (primitiveReadSize=%zu)\n",
     info.sourceGuardSize, info.primitiveReadSize];
    [report appendFormat:@"Persistent krw_is_ready(): %@\n", krw_is_ready() ? @"YES" : @"NO"];
    [report appendFormat:@"Captured log lines: %lu\n", (unsigned long)captured.count];
    [report appendString:@"\nVERDICT: KRW_PASS\n"];
    return report;
}

@end
