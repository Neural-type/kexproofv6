// Sources/Modules/KPStage3BoundaryProbeModule.m
#import "KPStage3BoundaryProbeModule.h"
#import "KPStage3KernelHelpers.h"

#import <UIKit/UIKit.h>

@interface KPStage3BoundaryProbeModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPStage3BoundaryProbeModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage3.branch_b.rozone_creds";
        _title = @"SPTM RO-Zone & Creds Audit (KRW)";
        _subtitle = @"Branch B read-only check: self + launchd proc_ro, ucred and RO-zone";
        _icon = @"lock.doc";
        _section = KPTestSectionStage3BranchB;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Stage 3 SPTM RO-Zone & Creds Audit (Read-Only KRW) ===\n"];

    NSString *machine = KPS3SysctlString("hw.machine");
    NSString *build = KPS3SysctlString("kern.osversion");
    [report appendFormat:@"Device: %@ / %@ | pid=%d uid=%d euid=%d\n",
     machine, build, getpid(), getuid(), geteuid()];

    if (![machine isEqualToString:@"iPhone16,1"] || ![build isEqualToString:@"24A446"]) {
        [report appendString:@"SKIP: Offset table is pinned to iPhone16,1 / 24A446.\nVERDICT: TARGET_MISMATCH\n"];
        return report;
    }
    if (!krw_is_ready()) {
        [report appendString:@"BLOCKED: KRW is not initialized. Tap 'Terminus KRW' first.\nVERDICT: KRW_NOT_READY\n"];
        return report;
    }

    KRWInfo info = krw_info();
    uint64_t slide = info.kernelSlide;
    [report appendFormat:@"KRW active: base=0x%llx slide=0x%llx\n",
     (unsigned long long)info.kernelBase, (unsigned long long)slide];

    BOOL bulkActive = KPS3BeginBulkSession(report);
    [report appendFormat:@"Read transport: %@\n",
     bulkActive ? @"bulk_ack_cache (16B)" : @"sealed_read (ANE)"];

    @try {
        uint64_t roStart = 0, roEnd = 0;
        KPRead64(KP24A446ROZoneBoundsUnslid + slide, &roStart);
        KPRead64(KP24A446ROZoneBoundsUnslid + 8 + slide, &roEnd);
        [report appendFormat:@"RO-zone bounds: [0x%016llx .. 0x%016llx)\n",
         (unsigned long long)roStart, (unsigned long long)roEnd];

        uint64_t kernproc = 0, allprocHead = 0;
        KPRead64(KP24A446KernprocUnslid + slide, &kernproc);
        KPRead64(KP24A446AllprocUnslid + slide, &allprocHead);
        [report appendFormat:@"kernproc=0x%016llx allproc_head=0x%016llx\n",
         (unsigned long long)kernproc, (unsigned long long)allprocHead];

        uint64_t selfProc = KPFindSelfProc24A446(slide, report);
        if (!selfProc) {
            [report appendString:@"WARN: Could not locate self proc via pid_hash.\nVERDICT: SELF_PROC_NOT_FOUND\n"];
            return report;
        }

        BOOL (^auditProcCreds)(NSString *, uint64_t, uint32_t *) = ^BOOL(NSString *label, uint64_t procAddr, uint32_t *uidOut) {
            [report appendFormat:@"%@ proc = 0x%016llx\n", label, (unsigned long long)procAddr];
            uint64_t rawProcRO = 0;
            if (!KPRead64(procAddr + KP24A446ProcROOffset, &rawProcRO)) {
                [report appendFormat:@"ERROR: Failed reading %@ proc->p_proc_ro.\n", label];
                return NO;
            }
            uint64_t procRO = KPStripKernelPtr39(rawProcRO);
            BOOL procROInZone = (roStart && roEnd && procRO >= roStart && procRO < roEnd);
            [report appendFormat:@"  proc_ro = 0x%016llx (raw=0x%016llx) in_rozone=%@\n",
             (unsigned long long)procRO, (unsigned long long)rawProcRO, procROInZone ? @"YES" : @"NO"];
            if (!KPIsKernelPtr39(procRO)) return NO;

            uint64_t backProc = 0, prTask = 0, rawUcred = 0;
            KPRead64(procRO + KP24A446ProcROProcOffset, &backProc);
            KPRead64(procRO + KP24A446ProcROTaskOffset, &prTask);
            KPRead64(procRO + KP24A446ProcROUcredOffset, &rawUcred);
            uint64_t ucred = KPStripKernelPtr39(rawUcred);
            BOOL ucredInZone = (roStart && roEnd && ucred >= roStart && ucred < roEnd);
            [report appendFormat:@"  pr_proc=0x%016llx (match=%@) pr_task=0x%016llx\n",
             (unsigned long long)KPStripKernelPtr39(backProc),
             (KPStripKernelPtr39(backProc) == procAddr) ? @"YES" : @"NO",
             (unsigned long long)KPStripKernelPtr39(prTask)];
            [report appendFormat:@"  ucred   = 0x%016llx (raw=0x%016llx) in_rozone=%@\n",
             (unsigned long long)ucred, (unsigned long long)rawUcred, ucredInZone ? @"YES" : @"NO"];

            if (!KPIsKernelPtr39(ucred)) return NO;
            uint64_t rawUcredRW = 0, rawLabel = 0;
            uint32_t crUid = UINT32_MAX, crRuid = 0, crSvuid = 0, crNg = 0, crRgid = 0, crSvgid = 0, crFlags = 0;
            KPRead64(ucred + KP24A446UcredCrRwOffset, &rawUcredRW);
            KPRead32(ucred + KP24A446UcredPosixOffset + 0x00, &crUid);
            KPRead32(ucred + KP24A446UcredPosixOffset + 0x04, &crRuid);
            KPRead32(ucred + KP24A446UcredPosixOffset + 0x08, &crSvuid);
            KPRead32(ucred + KP24A446UcredPosixOffset + 0x0c, &crNg);
            KPRead32(ucred + KP24A446UcredPosixOffset + 0x50, &crRgid);
            KPRead32(ucred + KP24A446UcredPosixOffset + 0x54, &crSvgid);
            KPRead32(ucred + KP24A446UcredPosixOffset + 0x5c, &crFlags);
            KPRead64(ucred + KP24A446UcredLabelOffset, &rawLabel);

            [report appendFormat:@"  posix_cred: uid=%u ruid=%u svuid=%u ngroups=%u rgid=%u svgid=%u flags=0x%x\n",
             crUid, crRuid, crSvuid, crNg, crRgid, crSvgid, crFlags];
            [report appendFormat:@"  cr_label (PAC raw)=0x%016llx\n", (unsigned long long)rawLabel];

            uint64_t ucredRW = KPStripKernelPtr39(rawUcredRW);
            BOOL rwInZone = (roStart && roEnd && ucredRW >= roStart && ucredRW < roEnd);
            [report appendFormat:@"  ucred_rw = 0x%016llx (raw=0x%016llx) in_rozone=%@\n",
             (unsigned long long)ucredRW, (unsigned long long)rawUcredRW, rwInZone ? @"YES" : @"NO"];
            if (KPIsKernelPtr39(ucredRW)) {
                uint64_t crwRef = 0, crwCred = 0;
                KPRead64(ucredRW + KP24A446UcredRWRefOffset, &crwRef);
                KPRead64(ucredRW + KP24A446UcredRWCredOffset, &crwCred);
                [report appendFormat:@"  crw_ref=0x%llx crw_cred=0x%016llx (match_ucred=%@)\n",
                 (unsigned long long)crwRef,
                 (unsigned long long)KPStripKernelPtr39(crwCred),
                 (KPStripKernelPtr39(crwCred) == ucred) ? @"YES" : @"NO"];
            }
            if (uidOut) *uidOut = crUid;
            return YES;
        };

        uint32_t selfUid = UINT32_MAX;
        BOOL selfOK = auditProcCreds(@"self", selfProc, &selfUid);

        uint32_t launchdUid = UINT32_MAX;
        BOOL launchdOK = NO;
        uint64_t launchdProc = KPS3FindProcByPid24A446(1, slide, report);
        if (launchdProc) {
            launchdOK = auditProcCreds(@"launchd(pid=1)", launchdProc, &launchdUid);
        }

        BOOL ok = selfOK && launchdOK && (launchdUid == 0);
        [report appendFormat:@"\nVERDICT: %@\n",
         ok ? @"ROZONE_BOUNDARY_CONFIRMED" : (selfOK ? @"PARTIAL_AUDIT" : @"READ_FAIL")];
    } @finally {
        KPS3EndBulkSession(bulkActive, report);
    }
    return report;
}

@end
