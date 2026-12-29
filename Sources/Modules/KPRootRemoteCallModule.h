// Sources/Modules/KPRootRemoteCallModule.h
#import "KPTestModule.h"

#import <mach/mach.h>
#import <stdint.h>

NS_ASSUME_NONNULL_BEGIN

@interface KPRootRemoteCallModule : NSObject <KPTestModule>
@property (nonatomic, assign, readonly) BOOL lastRunPassed;
@property (nonatomic, copy, readonly) NSString *statusSummary;
@end

NS_ASSUME_NONNULL_END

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
    BOOL active;
} KPRSession;

void KPRSetROZoneBounds(uint64_t start, uint64_t end);
uint64_t KPRFnAddr(const char *name);
BOOL KPRIsPlausibleUserPtr(uint64_t v);
int32_t KPRRetInt32(uint64_t ret);
uint64_t KPRReadKObjPtr(uint64_t addr);
BOOL KPRRead32(uint64_t addr, uint32_t *out);
BOOL KPRReadBuf(uint64_t addr, void *out, size_t size);
uint64_t KPRThreadByPort(uint64_t selfTask, mach_port_t port);
uint64_t KPRTroForThread(uint64_t thread);
void KPRDeallocPort(mach_port_t port);
uint64_t KPRLocalSharedCacheSlide(void);
uint64_t KPRTargetFn(uint64_t localFn, int64_t adjust);
BOOL KPRLaunchdSessionStart(KPRSession *s, uint64_t launchdTask, uint64_t slide,
                            uint64_t selfTask, NSMutableString *report,
                            const char *tag, NSString * _Nullable *outVerdict,
                            NSString * _Nullable *outSummary);
BOOL KPRLaunchdWorkerSessionStart(KPRSession *ws, uint64_t launchdTask,
                                  uint64_t slide, uint64_t selfTask,
                                  int64_t fnAdjust, NSString *scratchDir,
                                  NSMutableString *report, const char *tag,
                                  NSString * _Nullable *outVerdict,
                                  NSString * _Nullable *outSummary);
BOOL KPRLaunchdWorkerSessionStop(KPRSession *ws, int64_t fnAdjust,
                                 NSMutableString *report, const char *tag);
BOOL KPRSessionCall(KPRSession *s, uint64_t fn, const uint64_t * _Nullable args,
                    int nargs, const uint64_t * _Nullable data19, int ndata,
                    int timeoutMs, uint64_t * _Nullable retOut,
                    NSMutableString *report, const char *label);
BOOL KPRSessionCallQuiet(KPRSession *s, uint64_t fn, const uint64_t * _Nullable args,
                         int nargs, const uint64_t * _Nullable data19, int ndata,
                         uint64_t * _Nullable retOut);
BOOL KPRPlantStringQuiet(KPRSession *s, uint64_t setjmpFn, uint64_t dstAddr,
                         const char * _Nullable str);
BOOL KPRSessionCallSvc(KPRSession *s, uint64_t svcRetGadget, uint64_t sysno,
                       const uint64_t * _Nullable args, int nargs,
                       int timeoutMs, uint64_t * _Nullable retOut,
                       uint64_t * _Nullable cpsrOut,
                       NSMutableString *report, const char *label);
BOOL KPRSessionStop(KPRSession *s, NSMutableString *report, const char *tag);
BOOL KPRPlantBytes(KPRSession *s, uint64_t setjmpFn, uint64_t dstAddr,
                   const void *bytes, size_t len,
                   NSMutableString *report, const char *label);
BOOL KPRPlantString(KPRSession *s, uint64_t setjmpFn, uint64_t dstAddr,
                    const char *str, NSMutableString *report,
                    const char *label);
typedef struct {
    BOOL called;
    int32_t spawnRet;
    pid_t childPid;
    BOOL haveWait;
    BOOL stillRunning;
    int32_t waitStatus;
    NSString * _Nullable childOutput;
} KPRSpawnResult;

BOOL KPRReadRemoteU32ViaFile(KPRSession *s, uint64_t openFn, uint64_t writeFn,
                             uint64_t closeFn, uint64_t remoteValAddr,
                             uint64_t remotePathAddr, NSString *localPath,
                             uint32_t *outVal, NSMutableString *report,
                             const char *label);
BOOL KPRLaunchdSpawnAndCapture(KPRSession *s, int64_t fnAdjust,
                               uint64_t workBase, uint64_t pathAddr,
                               const uint64_t * _Nullable extraArgs, int nExtraArgs,
                               NSString *scratchDir, NSString *tag,
                               int maxWaitMs, BOOL killIfStillRunning,
                               KPRSpawnResult *outResult,
                               NSMutableString *report);
BOOL KPRLaunchdSpawnAndCaptureHooks(KPRSession *s, int64_t fnAdjust,
                                    uint64_t workBase, uint64_t pathAddr,
                                    const uint64_t * _Nullable extraArgs, int nExtraArgs,
                                    NSString *scratchDir, NSString *tag,
                                    int maxWaitMs, BOOL killIfStillRunning,
                                    void (^ _Nullable preSpawn)(void),
                                    void (^ _Nullable postSpawn)(void),
                                    KPRSpawnResult *outResult,
                                    NSMutableString *report,
                                    int launchType);
