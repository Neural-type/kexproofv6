// Sources/Modules/KPStage3IOMFBDisplayModule.m
#import "KPStage3IOMFBDisplayModule.h"
#import "KPSoftSymbols.h"

#import <UIKit/UIKit.h>
#import <unistd.h>

@interface KPStage3IOMFBDisplayModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPStage3IOMFBDisplayModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage3.branch_a.iomfb";
        _title = @"IOMobileFramebuffer Audit";
        _subtitle = @"Branch A §2.1: ucType=0 lifecycle, properties, mapMemory & selectors";
        _icon = @"display";
        _section = KPTestSectionStage3BranchA;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Stage 3 Branch A: IOMobileFramebuffer ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n", UIDevice.currentDevice.systemVersion, getuid()];

    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (!io->ready) {
        [report appendString:@"IOKit unavailable\nVERDICT: IOKIT_UNAVAILABLE\n"];
        return report;
    }

    CFMutableDictionaryRef match = io->matching("IOMobileFramebuffer");
    kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
    if (!svc) {
        [report appendString:@"IOMobileFramebuffer service not found\nVERDICT: IOMFB_NOT_FOUND\n"];
        return report;
    }

    if (io->createCFProperties) {
        CFMutableDictionaryRef props = NULL;
        if (io->createCFProperties(svc, &props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
            NSDictionary *dict = CFBridgingRelease(props);
            NSArray *keys = [dict.allKeys sortedArrayUsingSelector:@selector(compare:)];
            [report appendFormat:@"IOMFB properties (%lu): [%@]\n",
             (unsigned long)keys.count, [keys componentsJoinedByString:@", "]];
        }
    }

    for (uint32_t t = 0; t <= 2; t++) {
        kp_io_connect_t conn = 0;
        kern_return_t okr = io->serviceOpen(svc, mach_task_self(), t, &conn);
        [report appendFormat:@"open(type=%u): kr=0x%x conn=0x%x\n", t, okr, conn];
        if (okr == KERN_SUCCESS && conn) {
            if (io->mapMemory && io->unmapMemory) {
                NSMutableArray<NSString *> *maps = [NSMutableArray array];
                for (uint32_t mt = 0; mt <= 4; mt++) {
                    mach_vm_address_t addr = 0;
                    mach_vm_size_t sz = 0;
                    kern_return_t mkr = io->mapMemory(conn, mt, mach_task_self(), &addr, &sz, 1);
                    if (mkr != (kern_return_t)0xe00002c2 && mkr != (kern_return_t)0xe00002c7) {
                        [maps addObject:[NSString stringWithFormat:@"t%u=0x%x(0x%llx)", mt, (unsigned)mkr, (unsigned long long)sz]];
                    }
                    if (mkr == KERN_SUCCESS && addr) {
                        io->unmapMemory(conn, mt, mach_task_self(), addr);
                    }
                }
                [report appendFormat:@"  mapMemory: [%@]\n", maps.count ? [maps componentsJoinedByString:@", "] : @"none"];
            }
            if (io->callMethod) {
                NSMutableArray<NSString *> *hits = [NSMutableArray array];
                for (uint32_t sel = 0; sel < 96 && hits.count < 32; sel++) {
                    uint64_t outSc[8] = {0};
                    uint32_t outCnt = 8;
                    kern_return_t kr = io->callMethod(conn, sel, NULL, 0, NULL, 0, outSc, &outCnt, NULL, NULL);
                    if (kr != (kern_return_t)0xe00002c7) {
                        [hits addObject:[NSString stringWithFormat:@"%u:0x%x(oc=%u)", sel, (unsigned)kr, outCnt]];
                    }
                }
                [report appendFormat:@"  selectors(0-arg, non-0x2c7): [%@]\n",
                 hits.count ? [hits componentsJoinedByString:@", "] : @"none"];
            }
            io->serviceClose(conn);
        }
    }

    io->objectRelease(svc);
    [report appendString:@"\nVERDICT: IOMFB_AUDITED\n"];
    return report;
}

@end
