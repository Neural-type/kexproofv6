// Sources/Modules/KPStage3IOKitSweepModule.m
#import "KPStage3IOKitSweepModule.h"
#import "KPSoftSymbols.h"

#import <UIKit/UIKit.h>
#import <unistd.h>

@interface KPStage3IOKitSweepModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPStage3IOKitSweepModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage3.branch_a.iokit_sweep";
        _title = @"IOGPU / AGX / HID ucType Sweep";
        _subtitle = @"Branch A §2.1: ucType 0..16 sweep across GPU, HID, ANE, Scaler, JPEG";
        _icon = @"slider.horizontal.3";
        _section = KPTestSectionStage3BranchA;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Stage 3 Branch A: IOKit ucType Sweep (0..16) ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n\n", UIDevice.currentDevice.systemVersion, getuid()];

    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (!io->ready) {
        [report appendString:@"IOKit unavailable\nVERDICT: IOKIT_UNAVAILABLE\n"];
        return report;
    }

    const char *services[] = {
        "IOGPU",
        "AGXAccelerator",
        "IOHIDEventService",
        "H11ANEIn",
        "AppleM2ScalerCSCDriver",
        "AppleJPEGDriver",
        "AppleAVE2Driver",
        "IOSurfaceRoot",
        "IOMobileFramebuffer",
    };

    int openedClients = 0;
    size_t count = sizeof(services) / sizeof(services[0]);
    for (size_t i = 0; i < count; i++) {
        CFMutableDictionaryRef match = io->matching(services[i]);
        kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
        if (!svc) {
            [report appendFormat:@"  %-24s NOT_FOUND\n", services[i]];
            continue;
        }
        NSString *ucClass = @"";
        if (io->createCFProperty) {
            CFTypeRef prop = io->createCFProperty(svc, CFSTR("IOUserClientClass"), kCFAllocatorDefault, 0);
            if (prop) {
                if (CFGetTypeID(prop) == CFStringGetTypeID()) {
                    ucClass = [NSString stringWithFormat:@" uc=%@", (__bridge NSString *)prop];
                }
                CFRelease(prop);
            }
        }
        NSMutableArray<NSString *> *okTypes = [NSMutableArray array];
        NSMutableArray<NSString *> *altErrs = [NSMutableArray array];
        kern_return_t baseKr = KERN_FAILURE;
        for (uint32_t t = 0; t <= 16; t++) {
            kp_io_connect_t conn = 0;
            kern_return_t kr = io->serviceOpen(svc, mach_task_self(), t, &conn);
            if (t == 0) baseKr = kr;
            if (kr == KERN_SUCCESS && conn) {
                openedClients++;
                [okTypes addObject:[NSString stringWithFormat:@"t=%u(0x%x)", t, conn]];
                io->serviceClose(conn);
            } else if (t > 0 && kr != baseKr) {
                [altErrs addObject:[NSString stringWithFormat:@"t=%u:0x%x", t, (unsigned)kr]];
            }
        }
        if (okTypes.count) {
            [report appendFormat:@"  %-24s OPEN_OK [%@]%@\n",
             services[i], [okTypes componentsJoinedByString:@","], ucClass];
        } else {
            [report appendFormat:@"  %-24s base=0x%x alt=[%@]%@\n",
             services[i], (unsigned)baseKr, [altErrs componentsJoinedByString:@","], ucClass];
        }
        io->objectRelease(svc);
    }

    [report appendFormat:@"\nSummary: opened_uc_types=%d\nVERDICT: UCTYPE_SWEEP_COMPLETE\n", openedClients];
    return report;
}

@end
