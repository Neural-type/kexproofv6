// Sources/Modules/KPSileoLaunchModule.m
#import "KPSileoLaunchModule.h"
#import "KPRootRemoteCallModule.h"
#import "KPSoftSymbols.h"
#import "KPStage3KernelHelpers.h"
#import "KexProofV6-Swift.h"
#import "krw.h"

#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <libkern/OSByteOrder.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <objc/message.h>
#import <stdint.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <unistd.h>
#import <zlib.h>

static const uint32_t kKSCopyfileStat = (1U << 2);
static const uint32_t kKSCopyfileData = (1U << 3);
static const uint32_t kKSCopyfileRecursive = (1U << 15);
static const uint32_t kKSRemovefileRecursive = 1U;

static const uint32_t kKSProcTaskOff = 0x768;
static const uint32_t kKSTROTaskOff = 0x28;

@interface KPSileoLaunchModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@property (nonatomic, assign) BOOL excludedFromRunAll;
@property (nonatomic, assign, readwrite) BOOL lastRunPassed;
@property (nonatomic, copy, readwrite) NSString *statusSummary;
@end

@implementation KPSileoLaunchModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage3.jailbreak.sileo_launch";
        _title = @"Stage & Launch Sileo";
        _subtitle = @"Unpack Sileo.app into /var/jb via launchd uid=0, test uicache/spawn & LaunchServices";
        _icon = @"shippingbox.fill";
        _section = KPTestSectionRoot;
        _excludedFromRunAll = YES;
        _lastRunPassed = NO;
        _statusSummary = @"Not run";
    }
    return self;
}

static uint64_t KSParseOctal(const char *p, size_t len) {
    uint64_t val = 0;
    size_t i = 0;
    while (i < len && (p[i] == ' ' || p[i] == '\0')) i++;
    while (i < len && p[i] >= '0' && p[i] <= '7') {
        val = (val << 3) | (uint64_t)(p[i] - '0');
        i++;
    }
    return val;
}

static BOOL KSIsSafeRelativePath(NSString *rel) {
    if (!rel.length || [rel hasPrefix:@"/"]) return NO;
    for (NSString *part in rel.pathComponents) {
        if ([part isEqualToString:@".."]) return NO;
    }
    return YES;
}

static BOOL KSUnpackTarGz(NSString *archivePath, NSString *destDir,
                          NSUInteger *outEntries, NSError **outError) {
    NSData *gzData = [NSData dataWithContentsOfFile:archivePath options:0 error:outError];
    if (!gzData.length) return NO;

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) {
        if (outError) {
            *outError = [NSError errorWithDomain:@"KPSileoStage" code:1
                                        userInfo:@{NSLocalizedDescriptionKey: @"inflateInit2 failed"}];
        }
        return NO;
    }

    NSMutableData *tarData = [NSMutableData dataWithCapacity:gzData.length * 3];
    BOOL inflated = NO;
    @try {
        zs.next_in = (Bytef *)gzData.bytes;
        zs.avail_in = (uInt)gzData.length;
        uint8_t chunk[65536];
        int zret = Z_OK;
        do {
            zs.next_out = chunk;
            zs.avail_out = sizeof(chunk);
            zret = inflate(&zs, Z_NO_FLUSH);
            size_t have = sizeof(chunk) - zs.avail_out;
            if (have > 0) [tarData appendBytes:chunk length:have];
        } while (zret == Z_OK);
        inflated = (zret == Z_STREAM_END);
        if (!inflated && outError) {
            *outError = [NSError errorWithDomain:@"KPSileoStage" code:zret
                                        userInfo:@{NSLocalizedDescriptionKey: @"gzip inflate incomplete"}];
        }
    } @finally {
        inflateEnd(&zs);
    }
    if (!inflated) return NO;

    NSFileManager *fm = NSFileManager.defaultManager;
    [fm removeItemAtPath:destDir error:nil];
    if (![fm createDirectoryAtPath:destDir withIntermediateDirectories:YES attributes:nil error:outError]) {
        return NO;
    }

    const uint8_t *bytes = (const uint8_t *)tarData.bytes;
    size_t total = tarData.length;
    size_t pos = 0;
    NSUInteger count = 0;

    while (pos + 512 <= total) {
        const uint8_t *hdr = bytes + pos;
        BOOL allZero = YES;
        for (size_t i = 0; i < 512; i++) {
            if (hdr[i] != 0) { allZero = NO; break; }
        }
        if (allZero) break;

        char nameBuf[101];
        char prefixBuf[156];
        char linkBuf[101];
        memcpy(nameBuf, hdr, 100); nameBuf[100] = '\0';
        memcpy(prefixBuf, hdr + 345, 155); prefixBuf[155] = '\0';
        memcpy(linkBuf, hdr + 157, 100); linkBuf[100] = '\0';

        NSString *nameStr = [NSString stringWithUTF8String:nameBuf] ?: @"";
        NSString *prefixStr = [NSString stringWithUTF8String:prefixBuf] ?: @"";
        NSString *rel = prefixStr.length ? [prefixStr stringByAppendingPathComponent:nameStr] : nameStr;
        while ([rel hasPrefix:@"./"]) rel = [rel substringFromIndex:2];
        while ([rel hasSuffix:@"/"] && rel.length > 1) rel = [rel substringToIndex:rel.length - 1];

        uint64_t mode = KSParseOctal((const char *)(hdr + 100), 8);
        uint64_t size = KSParseOctal((const char *)(hdr + 124), 12);
        char typeflag = (char)hdr[156];
        pos += 512;

        size_t padded = (size_t)(((size + 511ULL) / 512ULL) * 512ULL);
        if (pos + padded > total) {
            if (outError) {
                *outError = [NSError errorWithDomain:@"KPSileoStage" code:2
                                            userInfo:@{NSLocalizedDescriptionKey: @"truncated tar payload"}];
            }
            return NO;
        }

        if (rel.length && ![rel isEqualToString:@"."] && KSIsSafeRelativePath(rel)) {
            NSString *fullPath = [destDir stringByAppendingPathComponent:rel];
            NSString *parent = fullPath.stringByDeletingLastPathComponent;
            [fm createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:nil error:nil];

            if (typeflag == '5') {
                [fm createDirectoryAtPath:fullPath withIntermediateDirectories:YES attributes:nil error:nil];
                chmod(fullPath.fileSystemRepresentation, (mode_t)(mode & 0777));
            } else if (typeflag == '2') {
                NSString *target = [NSString stringWithUTF8String:linkBuf] ?: @"";
                if (target.length) {
                    unlink(fullPath.fileSystemRepresentation);
                    symlink(target.fileSystemRepresentation, fullPath.fileSystemRepresentation);
                }
            } else if (typeflag == '0' || typeflag == '\0') {
                NSData *fileBytes = [NSData dataWithBytesNoCopy:(void *)(bytes + pos)
                                                         length:(NSUInteger)size
                                                   freeWhenDone:NO];
                if (![fileBytes writeToFile:fullPath options:NSDataWritingAtomic error:outError]) {
                    return NO;
                }
                chmod(fullPath.fileSystemRepresentation, (mode_t)(mode ? (mode & 07777) : 0644));
            }
            count++;
        }
        pos += padded;
    }

    if (outEntries) *outEntries = count;
    return YES;
}

static NSString *KSCopyBootManifestHash(void) {
    typedef mach_port_t (*KSIORegEntryFromPathFn)(mach_port_t, const char *);
    const KPIOKitAPI *io = KPGetIOKitAPI();
    void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    KSIORegEntryFromPathFn entryFromPath = h ? (KSIORegEntryFromPathFn)dlsym(h, "IORegistryEntryFromPath") : NULL;
    if (!io || !io->ready || !io->createCFProperty || !entryFromPath) return @"default";
    mach_port_t chosen = entryFromPath(0, "IODeviceTree:/chosen");
    if (!chosen) return @"default";
    CFTypeRef prop = io->createCFProperty(chosen, CFSTR("boot-manifest-hash"), kCFAllocatorDefault, 0);
    io->objectRelease(chosen);
    if (!prop) return @"default";
    NSData *data = CFBridgingRelease(prop);
    if (![data isKindOfClass:NSData.class] || !data.length) return @"default";
    const uint8_t *b = (const uint8_t *)data.bytes;
    NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 2];
    for (NSUInteger i = 0; i < data.length; i++) {
        [hex appendFormat:@"%02x", b[i]];
    }
    return hex.length ? hex : @"default";
}

static BOOL KSQuerySileoWorkspace(BOOL *canOpenURLOut, NSString **bundlePathOut) {
    __block BOOL canOpen = NO;
    void (^checkURL)(void) = ^{
        canOpen = [UIApplication.sharedApplication canOpenURL:[NSURL URLWithString:@"sileo://"]];
    };
    if (NSThread.isMainThread) {
        checkURL();
    } else {
        dispatch_sync(dispatch_get_main_queue(), checkURL);
    }
    if (canOpenURLOut) *canOpenURLOut = canOpen;

    Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
    if (!wsCls) return NO;
    SEL defSel = NSSelectorFromString(@"defaultWorkspace");
    SEL instSel = NSSelectorFromString(@"applicationIsInstalled:");
    if (![wsCls respondsToSelector:defSel]) return NO;
    id ws = ((id (*)(Class, SEL))objc_msgSend)(wsCls, defSel);
    if (!ws || ![ws respondsToSelector:instSel]) return NO;
    BOOL installed = ((BOOL (*)(id, SEL, NSString *))objc_msgSend)(ws, instSel, @"org.coolstar.SileoStore");
    if (installed && bundlePathOut) {
        Class proxyCls = NSClassFromString(@"LSApplicationProxy");
        SEL pSel = NSSelectorFromString(@"applicationProxyForIdentifier:");
        if (proxyCls && [proxyCls respondsToSelector:pSel]) {
            id proxy = ((id (*)(Class, SEL, NSString *))objc_msgSend)(proxyCls, pSel, @"org.coolstar.SileoStore");
            SEL urlSel = NSSelectorFromString(@"bundleURL");
            if (proxy && [proxy respondsToSelector:urlSel]) {
                NSURL *u = ((NSURL *(*)(id, SEL))objc_msgSend)(proxy, urlSel);
                *bundlePathOut = u.path;
            }
        }
    }
    return installed;
}

static BOOL KSTryOpenSileoInWorkspace(NSMutableString *report) {
    Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
    SEL defSel = NSSelectorFromString(@"defaultWorkspace");
    SEL openSel = NSSelectorFromString(@"openApplicationWithBundleID:");
    BOOL opened = NO;
    if (wsCls && [wsCls respondsToSelector:defSel]) {
        id ws = ((id (*)(Class, SEL))objc_msgSend)(wsCls, defSel);
        if (ws && [ws respondsToSelector:openSel]) {
            opened = ((BOOL (*)(id, SEL, NSString *))objc_msgSend)(ws, openSel, @"org.coolstar.SileoStore");
            [report appendFormat:@"  LSApplicationWorkspace openApplicationWithBundleID -> %d\n", opened];
        }
    }
    if (!opened) {
        __block BOOL urlOK = NO;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        dispatch_async(dispatch_get_main_queue(), ^{
            NSURL *u = [NSURL URLWithString:@"sileo://"];
            if ([UIApplication.sharedApplication canOpenURL:u]) {
                [UIApplication.sharedApplication openURL:u options:@{} completionHandler:^(BOOL ok) {
                    urlOK = ok;
                    dispatch_semaphore_signal(sem);
                }];
            } else {
                dispatch_semaphore_signal(sem);
            }
        });
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
        opened = urlOK;
        [report appendFormat:@"  UIApplication openURL(sileo://) -> %d\n", opened];
    }
    return opened;
}

static void KSAuditStagedMachO(NSString *path, const char *label, NSMutableString *report) {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!data || data.length < sizeof(struct mach_header_64)) {
        [report appendFormat:@"  macho[%s]: missing/short (%lu)\n", label, (unsigned long)data.length];
        return;
    }
    const uint8_t *b = (const uint8_t *)data.bytes;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)b;
    if (mh->magic != MH_MAGIC_64) {
        [report appendFormat:@"  macho[%s]: magic=0x%08x\n", label, mh->magic];
        return;
    }

    uint32_t csOff = 0, csSize = 0;
    size_t off = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds && off + sizeof(struct load_command) <= data.length; i++) {
        const struct load_command *lc = (const struct load_command *)(b + off);
        if (lc->cmdsize < sizeof(struct load_command) || off + lc->cmdsize > data.length) break;
        if (lc->cmd == LC_CODE_SIGNATURE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
            const struct linkedit_data_command *ldc = (const struct linkedit_data_command *)lc;
            csOff = ldc->dataoff;
            csSize = ldc->datasize;
            break;
        }
        off += lc->cmdsize;
    }

    uint32_t csFlags = 0, tidOff = 0;
    BOOL hasCD = NO, hasCMS = NO, hasEnts = NO;
    if (csOff > 0 && csSize >= 12 && (uint64_t)csOff + csSize <= data.length) {
        uint32_t sbMagic = OSSwapBigToHostInt32(*(const uint32_t *)(b + csOff));
        uint32_t sbCnt = OSSwapBigToHostInt32(*(const uint32_t *)(b + csOff + 8));
        if (sbMagic == 0xfade0cc0U && sbCnt <= 32 && (uint64_t)csOff + 12 + sbCnt * 8 <= data.length) {
            for (uint32_t i = 0; i < sbCnt; i++) {
                uint32_t btype = OSSwapBigToHostInt32(*(const uint32_t *)(b + csOff + 12 + i * 8));
                uint32_t boff = OSSwapBigToHostInt32(*(const uint32_t *)(b + csOff + 16 + i * 8));
                if (btype == 0x10000U) hasCMS = YES;
                if (btype == 5U || btype == 7U) hasEnts = YES;
                if ((btype == 0U || btype == 0x1000U) && boff + 52 <= csSize) {
                    const uint8_t *cd = b + csOff + boff;
                    if (OSSwapBigToHostInt32(*(const uint32_t *)cd) == 0xfade0c02U) {
                        hasCD = YES;
                        csFlags = OSSwapBigToHostInt32(*(const uint32_t *)(cd + 12));
                        tidOff = OSSwapBigToHostInt32(*(const uint32_t *)(cd + 48));
                    }
                }
            }
        }
    }

    struct stat st = {0};
    unsigned mode = (stat(path.fileSystemRepresentation, &st) == 0) ? (unsigned)(st.st_mode & 07777) : 0;
    [report appendFormat:@"  macho[%s]: cpu=0x%x/0x%x mode=0%o cd=%d flags=0x%x tidOff=%u cms=%d ents=%d\n",
     label, mh->cputype, mh->cpusubtype, mode, hasCD, csFlags, tidOff, hasCMS, hasEnts];
}

static void KSFormatWaitSummary(const KPRSpawnResult *sr, char *buf, size_t sz) {
    if (!sr->called) {
        snprintf(buf, sz, "not-called");
    } else if (sr->spawnRet != 0) {
        snprintf(buf, sz, "posix_spawn=%d (%s)", sr->spawnRet,
                 sr->spawnRet > 0 ? strerror(sr->spawnRet) : "err");
    } else if (sr->stillRunning) {
        snprintf(buf, sz, "pid=%d running", (int)sr->childPid);
    } else if (sr->haveWait && WIFEXITED(sr->waitStatus)) {
        snprintf(buf, sz, "pid=%d exit=%d", (int)sr->childPid, WEXITSTATUS(sr->waitStatus));
    } else if (sr->haveWait && WIFSIGNALED(sr->waitStatus)) {
        snprintf(buf, sz, "pid=%d sig=%d", (int)sr->childPid, WTERMSIG(sr->waitStatus));
    } else {
        snprintf(buf, sz, "pid=%d ret=0", (int)sr->childPid);
    }
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Stage & Launch Sileo ===\n"];

    NSString *machine = KPS3SysctlString("hw.machine");
    NSString *build = KPS3SysctlString("kern.osversion");
    [report appendFormat:@"Device: %@ / %@ | pid=%d uid=%d euid=%d\n",
     machine, build, getpid(), getuid(), geteuid()];

    self.lastRunPassed = NO;
    self.statusSummary = @"Failed";

    BOOL preCanOpen = NO;
    NSString *preBundlePath = nil;
    BOOL preInstalled = KSQuerySileoWorkspace(&preCanOpen, &preBundlePath);
    [report appendFormat:@"Pre-check LaunchServices: installed=%d canOpenURL=%d path=%@\n",
     preInstalled, preCanOpen, preBundlePath ?: @"(none)"];
    if (preInstalled && KSTryOpenSileoInWorkspace(report)) {
        self.lastRunPassed = YES;
        self.statusSummary = @"Sileo already installed & opened";
        [report appendString:@"\nVERDICT: SILEO_LAUNCHED\n"];
        return report;
    }

    if (![machine isEqualToString:@"iPhone16,1"] || ![build isEqualToString:@"24A446"]) {
        self.statusSummary = @"Target mismatch (not 24A446)";
        [report appendString:@"VERDICT: TARGET_MISMATCH\n"];
        return report;
    }
    if (!krw_is_ready()) {
        self.statusSummary = @"KRW not ready";
        [report appendString:@"BLOCKED: KRW is not initialized. Tap 'KRW (Terminus)' first.\nVERDICT: KRW_NOT_READY\n"];
        return report;
    }

    NSString *archivePath = [NSBundle.mainBundle pathForResource:@"sileo_stage" ofType:@"tar.gz"];
    if (!archivePath.length || ![NSFileManager.defaultManager fileExistsAtPath:archivePath]) {
        self.statusSummary = @"Missing sileo_stage.tar.gz resource";
        [report appendString:@"ERROR: sileo_stage.tar.gz missing from app bundle.\nVERDICT: RESOURCE_MISSING\n"];
        return report;
    }

    NSString *docsDir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject
        ?: NSTemporaryDirectory();
    NSString *stageDir = [docsDir stringByAppendingPathComponent:@"sileo_stage"];
    NSUInteger entryCount = 0;
    NSError *unpackErr = nil;
    if (!KSUnpackTarGz(archivePath, stageDir, &entryCount, &unpackErr)) {
        self.statusSummary = unpackErr.localizedDescription ?: @"Unpack failed";
        [report appendFormat:@"ERROR unpacking sileo_stage.tar.gz: %@\nVERDICT: UNPACK_FAIL\n", self.statusSummary];
        [NSFileManager.defaultManager removeItemAtPath:stageDir error:nil];
        return report;
    }

    NSString *stagedSileoBin = [stageDir stringByAppendingPathComponent:@"Applications/Sileo.app/Sileo"];
    NSString *stagedGmrBin = [stageDir stringByAppendingPathComponent:@"Applications/Sileo.app/giveMeRoot"];
    NSString *stagedUicacheBin = [stageDir stringByAppendingPathComponent:@"usr/bin/uicache"];
    [report appendFormat:@"Unpacked local stage: entries=%lu sileo=%d uicache=%d\n",
     (unsigned long)entryCount,
     [NSFileManager.defaultManager fileExistsAtPath:stagedSileoBin],
     [NSFileManager.defaultManager fileExistsAtPath:stagedUicacheBin]];

    NSArray<NSString *> *stagedDylibs = @[
        @"usr/lib/liblzma.5.dylib",
        @"usr/lib/libzstd.1.5.2.dylib",
        @"usr/lib/libiosexec.1.dylib",
        @"usr/lib/libintl.8.dylib",
    ];
    for (NSString *rel in stagedDylibs) {
        chmod([stageDir stringByAppendingPathComponent:rel].fileSystemRepresentation, 0755);
    }

    [report appendString:@"Staged Mach-O code-signature preflight:\n"];
    KSAuditStagedMachO(stagedSileoBin, "Sileo", report);
    KSAuditStagedMachO(stagedUicacheBin, "uicache", report);
    KSAuditStagedMachO(stagedGmrBin, "giveMeRoot", report);
    for (NSString *rel in stagedDylibs) {
        KSAuditStagedMachO([stageDir stringByAppendingPathComponent:rel], rel.lastPathComponent.UTF8String, report);
    }

    NSString *bootHash = KSCopyBootManifestHash();
    [report appendFormat:@"Boot manifest hash (IODeviceTree:/chosen): %@\n", bootHash];

    KRWInfo info = krw_info();
    uint64_t slide = info.kernelSlide;
    BOOL bulkActive = KPS3BeginBulkSession(report);
    if (!bulkActive) {
        [NSFileManager.defaultManager removeItemAtPath:stageDir error:nil];
        self.statusSummary = @"Bulk session unavailable";
        [report appendString:@"VERDICT: BULK_SESSION_UNAVAILABLE\n"];
        return report;
    }

    NSString *verdict = @"SILEO_STAGE_ABORT";
    NSString *summary = @"Aborted";

    @try {
        uint64_t roStart = 0, roEnd = 0;
        KPRead64(KP24A446ROZoneBoundsUnslid + slide, &roStart);
        KPRead64(KP24A446ROZoneBoundsUnslid + 8 + slide, &roEnd);
        KPRSetROZoneBounds(roStart, roEnd);

        uint64_t selfProc = KPFindSelfProc24A446(slide, report);
        uint64_t selfTask = selfProc ? (selfProc + kKSProcTaskOff) : 0;
        uint64_t procRO = selfProc ? KPRReadKObjPtr(selfProc + KP24A446ProcROOffset) : 0;
        uint64_t prTask = procRO ? KPRReadKObjPtr(procRO + KP24A446ProcROTaskOffset) : 0;
        uint64_t taskPortKobj = selfTask ? KPRThreadByPort(selfTask, mach_task_self()) : 0;
        mach_port_t selfMach = mach_thread_self();
        uint64_t selfThreadKobj = selfTask ? KPRThreadByPort(selfTask, selfMach) : 0;
        KPRDeallocPort(selfMach);
        uint64_t selfTro = selfThreadKobj ? KPRTroForThread(selfThreadKobj) : 0;
        uint64_t selfTroTask = selfTro ? KPRReadKObjPtr(selfTro + kKSTROTaskOff) : 0;
        BOOL layoutOK = (roStart && roEnd > roStart && selfProc && selfTask &&
                         prTask == selfTask && taskPortKobj == selfTask &&
                         selfTro && selfTroTask == selfTask);

        uint64_t launchdProc = layoutOK ? KPS3FindProcByPid24A446(1, slide, report) : 0;
        uint64_t launchdTask = launchdProc ? (launchdProc + kKSProcTaskOff) : 0;
        uint64_t lProcRO = launchdProc ? KPRReadKObjPtr(launchdProc + KP24A446ProcROOffset) : 0;
        uint64_t lPrTask = lProcRO ? KPRReadKObjPtr(lProcRO + KP24A446ProcROTaskOffset) : 0;
        uint32_t lPid = 0, lCredUid = UINT32_MAX;
        if (launchdProc) KPRead32(launchdProc + KP24A446ProcPidOffset, &lPid);
        uint64_t lUcred = lProcRO ? KPRReadKObjPtr(lProcRO + KP24A446ProcROUcredOffset) : 0;
        if (lUcred) KPRead32(lUcred + KP24A446UcredPosixOffset, &lCredUid);

        if (!layoutOK || !launchdProc || lPid != 1 || lPrTask != launchdTask || lCredUid != 0) {
            verdict = @"PREFLIGHT_OR_LAUNCHD_FAIL";
            summary = @"Preflight or launchd validation failed";
        } else {
            uint64_t localScrSlide = KPRLocalSharedCacheSlide();
            uint32_t taskSharedOff = 0;
            if (localScrSlide && localScrSlide < 0x100000000ULL) {
                uint8_t blob[0x200];
                if (KPRReadBuf(selfTask + 0x500, blob, sizeof(blob))) {
                    for (size_t o = 0; o + 4 <= sizeof(blob); o += 4) {
                        uint32_t v = 0;
                        memcpy(&v, blob + o, 4);
                        if (v == (uint32_t)localScrSlide) {
                            taskSharedOff = (uint32_t)(0x500 + o);
                            break;
                        }
                    }
                }
            }
            int64_t fnAdjust = 0;
            if (taskSharedOff && localScrSlide) {
                uint32_t tScr = 0;
                if (KPRRead32(launchdTask + taskSharedOff, &tScr) && tScr != 0 &&
                    tScr != (uint32_t)localScrSlide && tScr < 0x10000000U) {
                    fnAdjust = (int64_t)tScr - (int64_t)(uint32_t)localScrSlide;
                }
            }

            KPRSession ls;
            NSString *ldVerdict = nil, *ldSummary = nil;
            if (!KPRLaunchdSessionStart(&ls, launchdTask, slide, selfTask,
                                        report, "sileo-ld", &ldVerdict, &ldSummary)) {
                verdict = ldVerdict ?: @"LAUNCHD_SESSION_START_FAIL";
                summary = ldSummary ?: @"launchd session start failed";
            } else {
                uint64_t lbuf = 0;
                uint64_t freeFn = KPRTargetFn(KPRFnAddr("free"), fnAdjust);
                BOOL ldRestored = NO;
                @try {
                    uint64_t mallocFn = KPRTargetFn(KPRFnAddr("malloc"), fnAdjust);
                    uint64_t memsetFn = KPRTargetFn(KPRFnAddr("memset"), fnAdjust);
                    uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
                    if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
                    uint64_t accessFn = KPRTargetFn(KPRFnAddr("access"), fnAdjust);
                    uint64_t mkdirFn = KPRTargetFn(KPRFnAddr("mkdir"), fnAdjust);
                    uint64_t copyfileFn = KPRTargetFn(KPRFnAddr("copyfile"), fnAdjust);
                    uint64_t removefileFn = KPRTargetFn(KPRFnAddr("removefile"), fnAdjust);
                    uint64_t unlinkFn = KPRTargetFn(KPRFnAddr("unlink"), fnAdjust);
                    uint64_t symlinkFn = KPRTargetFn(KPRFnAddr("symlink"), fnAdjust);
                    uint64_t readlinkFn = KPRTargetFn(KPRFnAddr("readlink"), fnAdjust);
                    uint64_t openFn = KPRTargetFn(KPRFnAddr("open"), fnAdjust);
                    uint64_t writeFn = KPRTargetFn(KPRFnAddr("write"), fnAdjust);
                    uint64_t closeFn = KPRTargetFn(KPRFnAddr("close"), fnAdjust);
                    uint64_t chmodFn = KPRTargetFn(KPRFnAddr("chmod"), fnAdjust);
                    uint64_t chownFn = KPRTargetFn(KPRFnAddr("chown"), fnAdjust);

                    uint64_t ma[1] = { 0x8000 };
                    BOOL lmallocOK = KPRSessionCall(&ls, mallocFn, ma, 1, NULL, 0, 6000, &lbuf, report, "sl.malloc") &&
                        KPRIsPlausibleUserPtr(lbuf);
                    if (!lmallocOK) lbuf = 0;

                    BOOL setupOK = lmallocOK && setjmpFn && memsetFn && accessFn && mkdirFn && copyfileFn && symlinkFn;
                    if (setupOK) {
                        uint64_t msArgs[3] = { lbuf, 0, 0x8000 };
                        uint64_t msRet = 0;
                        setupOK = KPRSessionCall(&ls, memsetFn, msArgs, 3, NULL, 0, 6000, &msRet, report, "sl.zero");
                    }

                    if (setupOK && readlinkFn && openFn && writeFn && closeFn) {
                        uint64_t pActivePath = lbuf + 0x1b00;
                        uint64_t pActiveOut = lbuf + 0x1c00;
                        uint64_t pLocalLink = lbuf + 0x1e00;
                        NSString *localLink = [docsDir stringByAppendingPathComponent:@"kp6_active_link.txt"];
                        unlink(localLink.fileSystemRepresentation);
                        if (KPRPlantString(&ls, setjmpFn, pActivePath, "/private/preboot/active", report, "sl.p_active") &&
                            KPRPlantString(&ls, setjmpFn, pLocalLink, localLink.fileSystemRepresentation, report, "sl.p_llink")) {
                            uint64_t rla[3] = { pActivePath, pActiveOut, 255 };
                            uint64_t rlr = 0;
                            if (KPRSessionCall(&ls, readlinkFn, rla, 3, NULL, 0, 5000, &rlr, report, "sl.readlink_active")) {
                                int32_t rlLen = KPRRetInt32(rlr);
                                NSString *actStr = nil;
                                if (rlLen > 0 && rlLen < 256) {
                                    [[NSData data] writeToFile:localLink atomically:NO];
                                    chmod(localLink.fileSystemRepresentation, 0644);
                                    uint64_t oa[3] = { pLocalLink, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 };
                                    uint64_t fdr = 0;
                                    if (KPRSessionCall(&ls, openFn, oa, 3, NULL, 0, 5000, &fdr, report, "sl.open_link")) {
                                        int32_t lfd = KPRRetInt32(fdr);
                                        if (lfd >= 0) {
                                            uint64_t wa[3] = { (uint64_t)lfd, pActiveOut, (uint64_t)rlLen };
                                            uint64_t wr = 0;
                                            BOOL wok = KPRSessionCall(&ls, writeFn, wa, 3, NULL, 0, 5000, &wr, report, "sl.write_link");
                                            uint64_t ca[1] = { (uint64_t)lfd };
                                            uint64_t cr = 0;
                                            KPRSessionCall(&ls, closeFn, ca, 1, NULL, 0, 5000, &cr, report, "sl.close_link");
                                            if (wok && (int64_t)wr == rlLen) {
                                                NSData *linkData = [NSData dataWithContentsOfFile:localLink];
                                                if (linkData.length > 0) {
                                                    actStr = [[NSString alloc] initWithData:linkData encoding:NSUTF8StringEncoding];
                                                }
                                            }
                                        }
                                    }
                                    unlink(localLink.fileSystemRepresentation);
                                }
                                NSString *cand = actStr ? actStr.lastPathComponent : nil;
                                [report appendFormat:@"/private/preboot/active readlink=%d -> %@ (cand=%@)\n",
                                 rlLen, actStr ?: @"(none)", cand ?: @"(none)"];
                                if ([bootHash isEqualToString:@"default"] && cand.length >= 16 &&
                                    KSIsSafeRelativePath(cand)) {
                                    bootHash = cand;
                                }
                            }
                        }
                    }

                    NSString *jbRoot = [NSString stringWithFormat:@"/private/preboot/%@/jb-kp6/procursus", bootHash];
                    [report appendFormat:@"Target jbroot: %@\n", jbRoot];

                    NSString *jbBase = [jbRoot stringByDeletingLastPathComponent];
                    NSString *jbHashDir = [jbBase stringByDeletingLastPathComponent];
                    NSString *dstApps = [jbRoot stringByAppendingPathComponent:@"Applications"];
                    NSString *dstSileoApp = [dstApps stringByAppendingPathComponent:@"Sileo.app"];
                    NSString *dstSileoBin = [dstSileoApp stringByAppendingPathComponent:@"Sileo"];
                    NSString *dstGiveMeRoot = [dstSileoApp stringByAppendingPathComponent:@"giveMeRoot"];
                    NSString *dstUsr = [jbRoot stringByAppendingPathComponent:@"usr"];
                    NSString *dstUsrBin = [dstUsr stringByAppendingPathComponent:@"bin"];
                    NSString *dstUicache = [dstUsrBin stringByAppendingPathComponent:@"uicache"];
                    NSString *srcSileoApp = [stageDir stringByAppendingPathComponent:@"Applications/Sileo.app"];
                    NSString *srcUsr = [stageDir stringByAppendingPathComponent:@"usr"];

                    NSArray<NSString *> *mkdirDirs = @[
                        jbHashDir, jbBase, jbRoot, dstApps,
                        [jbRoot stringByAppendingPathComponent:@"etc"],
                        [jbRoot stringByAppendingPathComponent:@"etc/apt"],
                        [jbRoot stringByAppendingPathComponent:@"etc/apt/sources.list.d"],
                        [jbRoot stringByAppendingPathComponent:@"Library"],
                        [jbRoot stringByAppendingPathComponent:@"Library/dpkg"],
                        [jbRoot stringByAppendingPathComponent:@"Library/dpkg/info"],
                    ];

                    uint64_t scratchStr = lbuf;
                    uint64_t pPreboot = lbuf + 0x000;
                    uint64_t pSrcSileo = lbuf + 0x100;
                    uint64_t pDstSileo = lbuf + 0x300;
                    uint64_t pSrcUsr = lbuf + 0x500;
                    uint64_t pDstUsr = lbuf + 0x700;
                    uint64_t pJbRoot = lbuf + 0x900;
                    uint64_t pVarJb = lbuf + 0xb00;
                    uint64_t pDstSileoBin = lbuf + 0xc00;
                    uint64_t pDstGiveMeRoot = lbuf + 0xe00;
                    uint64_t pDstUicache = lbuf + 0x1000;
                    uint64_t pFlagP = lbuf + 0x1200;
                    uint64_t pVarJbSileoApp = lbuf + 0x1300;
                    uint64_t pVarJbSileoBin = lbuf + 0x1500;
                    uint64_t pVarJbUicache = lbuf + 0x1700;
                    uint64_t pDirTmp = lbuf + 0x1900;

                    if (setupOK) {
                        setupOK =
                            KPRPlantString(&ls, setjmpFn, pPreboot, "/private/preboot", report, "sl.p_preboot") &&
                            KPRPlantString(&ls, setjmpFn, pSrcSileo, srcSileoApp.fileSystemRepresentation, report, "sl.p_src_sileo") &&
                            KPRPlantString(&ls, setjmpFn, pDstSileo, dstSileoApp.fileSystemRepresentation, report, "sl.p_dst_sileo") &&
                            KPRPlantString(&ls, setjmpFn, pSrcUsr, srcUsr.fileSystemRepresentation, report, "sl.p_src_usr") &&
                            KPRPlantString(&ls, setjmpFn, pDstUsr, dstUsr.fileSystemRepresentation, report, "sl.p_dst_usr") &&
                            KPRPlantString(&ls, setjmpFn, pJbRoot, jbRoot.fileSystemRepresentation, report, "sl.p_jbroot") &&
                            KPRPlantString(&ls, setjmpFn, pVarJb, "/var/jb", report, "sl.p_varjb") &&
                            KPRPlantString(&ls, setjmpFn, pDstSileoBin, dstSileoBin.fileSystemRepresentation, report, "sl.p_dst_bin") &&
                            KPRPlantString(&ls, setjmpFn, pDstGiveMeRoot, dstGiveMeRoot.fileSystemRepresentation, report, "sl.p_dst_gmr") &&
                            KPRPlantString(&ls, setjmpFn, pDstUicache, dstUicache.fileSystemRepresentation, report, "sl.p_dst_ui") &&
                            KPRPlantString(&ls, setjmpFn, pFlagP, "-p", report, "sl.p_flagp") &&
                            KPRPlantString(&ls, setjmpFn, pVarJbSileoApp, "/var/jb/Applications/Sileo.app", report, "sl.p_vj_app") &&
                            KPRPlantString(&ls, setjmpFn, pVarJbSileoBin, "/var/jb/Applications/Sileo.app/Sileo", report, "sl.p_vj_bin") &&
                            KPRPlantString(&ls, setjmpFn, pVarJbUicache, "/var/jb/usr/bin/uicache", report, "sl.p_vj_ui");
                    }
                    (void)scratchStr;

                    if (!setupOK) {
                        verdict = @"REMOTE_SETUP_FAIL";
                        summary = @"Remote string/buffer setup failed";
                    } else {
                        uint64_t aw[2] = { pPreboot, W_OK };
                        uint64_t awr = 0;
                        int32_t prebootW = KPRSessionCall(&ls, accessFn, aw, 2, NULL, 0, 5000, &awr, report, "sl.preboot_w")
                            ? KPRRetInt32(awr) : -999;
                        [report appendFormat:@"/private/preboot W_OK -> %d\n", prebootW];

                        for (NSString *dir in mkdirDirs) {
                            if (KPRPlantString(&ls, setjmpFn, pDirTmp, dir.fileSystemRepresentation, report, "sl.mkdir_p")) {
                                uint64_t mka[2] = { pDirTmp, 0755 };
                                uint64_t mkr = 0;
                                KPRSessionCall(&ls, mkdirFn, mka, 2, NULL, 0, 5000, &mkr, report, "sl.mkdir");
                            }
                        }

                        if (removefileFn) {
                            uint64_t rfa1[3] = { pDstSileo, 0, kKSRemovefileRecursive };
                            uint64_t rfr1 = 0;
                            KPRSessionCall(&ls, removefileFn, rfa1, 3, NULL, 0, 10000, &rfr1, report, "sl.rm_sileo");
                            uint64_t rfa2[3] = { pDstUsr, 0, kKSRemovefileRecursive };
                            uint64_t rfr2 = 0;
                            KPRSessionCall(&ls, removefileFn, rfa2, 3, NULL, 0, 10000, &rfr2, report, "sl.rm_usr");
                        }

                        uint32_t cpFlags = kKSCopyfileData | kKSCopyfileStat | kKSCopyfileRecursive;
                        uint64_t cpa1[4] = { pSrcSileo, pDstSileo, 0, cpFlags };
                        uint64_t cpr1 = 0;
                        BOOL cp1Call = KPRSessionCall(&ls, copyfileFn, cpa1, 4, NULL, 0, 15000, &cpr1, report, "sl.copy_sileo");
                        int32_t cp1Ret = cp1Call ? KPRRetInt32(cpr1) : -999;

                        uint64_t cpa2[4] = { pSrcUsr, pDstUsr, 0, cpFlags };
                        uint64_t cpr2 = 0;
                        BOOL cp2Call = KPRSessionCall(&ls, copyfileFn, cpa2, 4, NULL, 0, 15000, &cpr2, report, "sl.copy_usr");
                        int32_t cp2Ret = cp2Call ? KPRRetInt32(cpr2) : -999;

                        if (unlinkFn) {
                            uint64_t ula[1] = { pVarJb };
                            uint64_t ulr = 0;
                            KPRSessionCall(&ls, unlinkFn, ula, 1, NULL, 0, 5000, &ulr, report, "sl.unlink_varjb");
                        }
                        uint64_t sya[2] = { pJbRoot, pVarJb };
                        uint64_t syr = 0;
                        BOOL syCall = KPRSessionCall(&ls, symlinkFn, sya, 2, NULL, 0, 5000, &syr, report, "sl.symlink_varjb");
                        int32_t syRet = syCall ? KPRRetInt32(syr) : -999;

                        if (chmodFn) {
                            uint64_t ch1[2] = { pDstSileoBin, 0755 }; uint64_t r1 = 0;
                            KPRSessionCall(&ls, chmodFn, ch1, 2, NULL, 0, 5000, &r1, report, "sl.chmod_sileo");
                            uint64_t ch2[2] = { pDstGiveMeRoot, 04755 }; uint64_t r2 = 0;
                            KPRSessionCall(&ls, chmodFn, ch2, 2, NULL, 0, 5000, &r2, report, "sl.chmod_gmr");
                            uint64_t ch3[2] = { pDstUicache, 0755 }; uint64_t r3 = 0;
                            KPRSessionCall(&ls, chmodFn, ch3, 2, NULL, 0, 5000, &r3, report, "sl.chmod_ui");
                            for (NSString *rel in stagedDylibs) {
                                NSString *dstDylib = [jbRoot stringByAppendingPathComponent:rel];
                                if (KPRPlantString(&ls, setjmpFn, pDirTmp, dstDylib.fileSystemRepresentation, report, "sl.p_dylib")) {
                                    uint64_t chd[2] = { pDirTmp, 0755 }; uint64_t rd = 0;
                                    KPRSessionCall(&ls, chmodFn, chd, 2, NULL, 0, 5000, &rd, report, "sl.chmod_dylib");
                                    if (chownFn) {
                                        uint64_t owd[3] = { pDirTmp, 0, 0 }; uint64_t rwd = 0;
                                        KPRSessionCall(&ls, chownFn, owd, 3, NULL, 0, 5000, &rwd, report, "sl.chown_dylib");
                                    }
                                }
                            }
                        }
                        if (chownFn) {
                            uint64_t ow1[3] = { pDstSileo, 0, 0 }; uint64_t r1 = 0;
                            KPRSessionCall(&ls, chownFn, ow1, 3, NULL, 0, 5000, &r1, report, "sl.chown_app");
                            uint64_t ow2[3] = { pDstSileoBin, 0, 0 }; uint64_t r2 = 0;
                            KPRSessionCall(&ls, chownFn, ow2, 3, NULL, 0, 5000, &r2, report, "sl.chown_bin");
                            uint64_t ow3[3] = { pDstGiveMeRoot, 0, 0 }; uint64_t r3 = 0;
                            KPRSessionCall(&ls, chownFn, ow3, 3, NULL, 0, 5000, &r3, report, "sl.chown_gmr");
                            uint64_t ow4[3] = { pDstUicache, 0, 0 }; uint64_t r4 = 0;
                            KPRSessionCall(&ls, chownFn, ow4, 3, NULL, 0, 5000, &r4, report, "sl.chown_ui");
                        }

                        uint64_t ax1[2] = { pVarJbSileoBin, X_OK }; uint64_t ax1r = 0;
                        int32_t sileoXOK = KPRSessionCall(&ls, accessFn, ax1, 2, NULL, 0, 5000, &ax1r, report, "sl.access_sileo")
                            ? KPRRetInt32(ax1r) : -999;
                        uint64_t ax2[2] = { pVarJbUicache, X_OK }; uint64_t ax2r = 0;
                        int32_t uicacheXOK = KPRSessionCall(&ls, accessFn, ax2, 2, NULL, 0, 5000, &ax2r, report, "sl.access_ui")
                            ? KPRRetInt32(ax2r) : -999;

                        [report appendFormat:@"\nSTAGING SUMMARY:\n"
                          "  copyfile(Sileo.app)=%d copyfile(usr)=%d symlink(/var/jb)=%d\n"
                          "  access(/var/jb/Applications/Sileo.app/Sileo, X_OK)=%d\n"
                          "  access(/var/jb/usr/bin/uicache, X_OK)=%d\n",
                         cp1Ret, cp2Ret, syRet, sileoXOK, uicacheXOK];

                        KPRSpawnResult uiRes = {0}, sileoRes = {0};
                        uiRes.spawnRet = -999;
                        sileoRes.spawnRet = -999;

                        if (uicacheXOK == 0) {
                            uint64_t uiArgs[2] = { pFlagP, pVarJbSileoApp };
                            KPRLaunchdSpawnAndCapture(&ls, fnAdjust, lbuf + 0x4000, pVarJbUicache,
                                                      uiArgs, 2, docsDir, @"uicache", 3000, YES, &uiRes, report);
                        }
                        if (sileoXOK == 0) {
                            KPRLaunchdSpawnAndCapture(&ls, fnAdjust, lbuf + 0x4000, pVarJbSileoBin,
                                                      NULL, 0, docsDir, @"sileo", 1500, YES, &sileoRes, report);
                        }

                        if (openFn && closeFn) {
                            NSString *strappedMarker = [jbRoot stringByAppendingPathComponent:@".procursus_strapped"];
                            if (KPRPlantString(&ls, setjmpFn, pDirTmp, strappedMarker.fileSystemRepresentation, report, "sl.p_strapped")) {
                                uint64_t oa[3] = { pDirTmp, (uint64_t)(O_WRONLY | O_CREAT), 0644 };
                                uint64_t fdr = 0;
                                if (KPRSessionCall(&ls, openFn, oa, 3, NULL, 0, 5000, &fdr, report, "sl.open_strapped")) {
                                    int32_t sfd = KPRRetInt32(fdr);
                                    if (sfd >= 0) {
                                        uint64_t ca[1] = { (uint64_t)sfd };
                                        uint64_t cr = 0;
                                        KPRSessionCall(&ls, closeFn, ca, 1, NULL, 0, 5000, &cr, report, "sl.close_strapped");
                                    }
                                }
                            }
                        }

                        NSString *syncSourcesTmp = [docsDir stringByAppendingPathComponent:@"kp6_sync_sources.tmp"];
                        NSString *syncStatusTmp = [docsDir stringByAppendingPathComponent:@"kp6_sync_status.tmp"];
                        unlink(syncSourcesTmp.fileSystemRepresentation);
                        unlink(syncStatusTmp.fileSystemRepresentation);
                        if (KPRPlantString(&ls, setjmpFn, pSrcSileo, "/var/jb/etc/apt/sources.list.d/sileo.sources", report, "sl.p_jsrc") &&
                            KPRPlantString(&ls, setjmpFn, pDstSileo, syncSourcesTmp.fileSystemRepresentation, report, "sl.p_lsrc")) {
                            uint64_t cpaS[4] = { pSrcSileo, pDstSileo, 0, kKSCopyfileData };
                            uint64_t rS = 0;
                            KPRSessionCall(&ls, copyfileFn, cpaS, 4, NULL, 0, 5000, &rS, report, "sl.pull_sources");
                            chmod(syncSourcesTmp.fileSystemRepresentation, 0644);
                        }
                        if (KPRPlantString(&ls, setjmpFn, pSrcSileo, "/var/jb/Library/dpkg/status", report, "sl.p_jstat") &&
                            KPRPlantString(&ls, setjmpFn, pDstSileo, syncStatusTmp.fileSystemRepresentation, report, "sl.p_lstat")) {
                            uint64_t cpaD[4] = { pSrcSileo, pDstSileo, 0, kKSCopyfileData };
                            uint64_t rD = 0;
                            KPRSessionCall(&ls, copyfileFn, cpaD, 4, NULL, 0, 5000, &rD, report, "sl.pull_status");
                            chmod(syncStatusTmp.fileSystemRepresentation, 0644);
                        }

                        if (lbuf && freeFn) {
                            uint64_t fa[1] = { lbuf };
                            uint64_t fr = 0;
                            KPRSessionCall(&ls, freeFn, fa, 1, NULL, 0, 5000, &fr, report, "sl.free_lbuf");
                            lbuf = 0;
                        }
                        ldRestored = KPRSessionStop(&ls, report, "sileo-ld");

                        NSData *syncedSourcesData = [NSData dataWithContentsOfFile:syncSourcesTmp];
                        NSData *syncedStatusData = [NSData dataWithContentsOfFile:syncStatusTmp];
                        unlink(syncSourcesTmp.fileSystemRepresentation);
                        unlink(syncStatusTmp.fileSystemRepresentation);
                        NSString *syncNote = [KPSileoLauncher syncStagingStateWithRootlessStaged:(cp1Ret == 0 || syRet == 0)
                                                                                     sourcesData:syncedSourcesData
                                                                                  dpkgStatusData:syncedStatusData];
                        [report appendFormat:@"Container sync: %@\n", syncNote];

                        char uiDesc[96], slDesc[96];
                        KSFormatWaitSummary(&uiRes, uiDesc, sizeof(uiDesc));
                        KSFormatWaitSummary(&sileoRes, slDesc, sizeof(slDesc));

                        [report appendFormat:@"\nEXECUTION PROBE:\n"
                          "  uicache: %s\n  uicache output: %@\n"
                          "  Sileo:   %s\n  Sileo output:   %@\n"
                          "  launchd restore clean=%d\n",
                         uiDesc, uiRes.childOutput.length ? uiRes.childOutput : @"(empty)",
                         slDesc, sileoRes.childOutput.length ? sileoRes.childOutput : @"(empty)",
                         ldRestored];

                        BOOL postCanOpen = NO;
                        NSString *postPath = nil;
                        BOOL postInstalled = KSQuerySileoWorkspace(&postCanOpen, &postPath);
                        [report appendFormat:@"Post-stage LaunchServices: installed=%d canOpenURL=%d path=%@\n",
                         postInstalled, postCanOpen, postPath ?: @"(none)"];

                        BOOL launched = NO;
                        if (postInstalled) {
                            launched = KSTryOpenSileoInWorkspace(report);
                        }

                        BOOL sileoRanClean = (sileoRes.called && sileoRes.spawnRet == 0 &&
                                              (sileoRes.stillRunning || (sileoRes.haveWait && WIFEXITED(sileoRes.waitStatus))));
                        BOOL embeddedLaunched = NO;
                        if (!launched && !sileoRanClean && sileoXOK == 0) {
                            embeddedLaunched = [KPSileoLauncher launchFromWindow:nil];
                            [report appendFormat:@"Embedded signed Sileo UI launcher: ok=%d (KexProofV6 CMS-signed TabBarController)\n",
                             embeddedLaunched];
                        }

                        if (launched || sileoRanClean) {
                            verdict = @"SILEO_LAUNCHED";
                            summary = launched ? @"Sileo registered & opened" : @"Sileo binary executed (pid valid)";
                        } else if (embeddedLaunched) {
                            verdict = @"SILEO_LAUNCHED";
                            summary = @"Embedded Sileo launched (/var/jb exec blocked by TXM)";
                        } else if (sileoXOK == 0) {
                            verdict = @"SILEO_STAGED_TXM_BLOCKED";
                            summary = [NSString stringWithFormat:@"/var/jb/Applications/Sileo.app staged; exec blocked (%s)", slDesc];
                            [report appendString:@"\nNEXT GATE: On 24A446, TXM EL2 (txm_4750c / txm_47dcc) rejects non-TrustCache "
                             "Mach-O binaries with tidOff==0 or without a valid CMS/profile signature chain (EBADEXEC=85).\n"];
                        } else {
                            verdict = @"SILEO_STAGE_INCOMPLETE";
                            summary = [NSString stringWithFormat:@"Stage failed (prebootW=%d cp=%d sym=%d)", prebootW, cp1Ret, syRet];
                        }
                    }
                } @finally {
                    if (ls.active) {
                        if (lbuf && freeFn) {
                            uint64_t fa[1] = { lbuf };
                            uint64_t fr = 0;
                            KPRSessionCall(&ls, freeFn, fa, 1, NULL, 0, 5000, &fr, report, "sl.free_finally");
                            lbuf = 0;
                        }
                        ldRestored = KPRSessionStop(&ls, report, "sileo-ld");
                    }
                }
            }
        }
    } @finally {
        [NSFileManager.defaultManager removeItemAtPath:stageDir error:nil];
        KPS3EndBulkSession(bulkActive, report);
    }

    self.lastRunPassed = [verdict isEqualToString:@"SILEO_LAUNCHED"];
    self.statusSummary = summary ?: @"Done";
    [report appendFormat:@"\nVERDICT: %@\n", verdict];
    return report;
}

@end
