// Sources/Modules/KPStage3IOSurfaceRaceModule.m
#import "KPStage3IOSurfaceRaceModule.h"
#import "KPSoftSymbols.h"

#import <UIKit/UIKit.h>
#import <IOSurface/IOSurfaceRef.h>
#import <mach/mach.h>
#import <unistd.h>

@interface KPStage3IOSurfaceRaceModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPStage3IOSurfaceRaceModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage3.branch_a.iosurface";
        _title = @"IOSurfaceRoot Lock & Selector Audit";
        _subtitle = @"Branch A §2.1: ucType=0 open, lock/useCount, async notify & selectors 0..60";
        _icon = @"rectangle.3.group";
        _section = KPTestSectionStage3BranchA;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Stage 3 Branch A: IOSurfaceRoot Surface ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n", UIDevice.currentDevice.systemVersion, getuid()];

    NSDictionary *props = @{
        (__bridge NSString *)kIOSurfaceWidth: @64,
        (__bridge NSString *)kIOSurfaceHeight: @64,
        (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
    };
    IOSurfaceRef surface = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surface) {
        [report appendString:@"IOSurfaceCreate failed\nVERDICT: IOSURFACE_FAIL\n"];
        return report;
    }

    uint32_t sid = IOSurfaceGetID(surface);
    size_t allocSize = IOSurfaceGetAllocSize(surface);
    uint32_t seedRO = 0, seedRW = 0;
    kern_return_t lkRO = IOSurfaceLock(surface, kIOSurfaceLockReadOnly, &seedRO);
    kern_return_t ulkRO = (lkRO == KERN_SUCCESS) ? IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, &seedRO) : lkRO;
    kern_return_t lkRW = IOSurfaceLock(surface, 0, &seedRW);
    kern_return_t ulkRW = (lkRW == KERN_SUCCESS) ? IOSurfaceUnlock(surface, 0, &seedRW) : lkRW;

    int32_t uc0 = IOSurfaceGetUseCount(surface);
    IOSurfaceIncrementUseCount(surface);
    int32_t uc1 = IOSurfaceGetUseCount(surface);
    IOSurfaceDecrementUseCount(surface);
    int32_t uc2 = IOSurfaceGetUseCount(surface);

    mach_port_t surfPort = IOSurfaceCreateMachPort(surface);
    IOSurfaceRef fromPort = (surfPort != MACH_PORT_NULL) ? IOSurfaceLookupFromMachPort(surfPort) : NULL;
    uint32_t portSid = fromPort ? IOSurfaceGetID(fromPort) : 0;
    if (fromPort) CFRelease(fromPort);
    if (surfPort != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), surfPort);

    [report appendFormat:@"Surface id=%u alloc=%zu lockRO=0x%x/0x%x lockRW=0x%x/0x%x useCount=%d->%d->%d portSid=%u\n",
     sid, allocSize, lkRO, ulkRO, lkRW, ulkRW, uc0, uc1, uc2, portSid];

    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (io->ready && io->callMethod) {
        CFMutableDictionaryRef match = io->matching("IOSurfaceRoot");
        kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
        if (svc) {
            kp_io_connect_t conn = 0;
            kern_return_t okr = io->serviceOpen(svc, mach_task_self(), 0, &conn);
            [report appendFormat:@"IOSurfaceRoot open(ucType=0) kr=0x%x conn=0x%x\n", okr, conn];
            if (okr == KERN_SUCCESS && conn) {
                // Lookup surface onto UserClient (sel=4)
                uint64_t luIn = (uint64_t)sid;
                uint8_t *luOut = (uint8_t *)calloc(1, 0xc68);
                size_t luSz = 0xc68;
                kern_return_t luKr = luOut ? io->callMethod(conn, 4, &luIn, 1, NULL, 0, NULL, NULL, luOut, &luSz) : KERN_NO_SPACE;
                if (luOut) free(luOut);
                [report appendFormat:@"  lookup_surface sel=4 kr=0x%x outSz=%zu\n", luKr, luSz];

                // Probe valid selectors 0..60 (safe 1-scalar sid check)
                NSMutableArray<NSString *> *selHits = [NSMutableArray array];
                for (uint32_t sel = 0; sel <= 60; sel++) {
                    if (sel == 1 || sel == 2) continue; // skip create/release selectors during sweep
                    uint64_t outSc[4] = {0};
                    uint32_t outCnt = 4;
                    kern_return_t kr = io->callMethod(conn, sel, &luIn, 1, NULL, 0, outSc, &outCnt, NULL, NULL);
                    if (kr != (kern_return_t)0xe00002c7 && kr != (kern_return_t)0xe00002c2) {
                        [selHits addObject:[NSString stringWithFormat:@"%u:0x%x", sel, (unsigned)kr]];
                    }
                }
                [report appendFormat:@"  sel[0..60] non-unsupported/badarg (1-sc): [%@]\n",
                 selHits.count ? [selHits componentsJoinedByString:@", "] : @"none"];

                // Async notify registration / removal check (sel=17 / sel=18)
                if (io->callAsyncStructMethod || io->callAsyncMethod) {
                    mach_port_t wake = MACH_PORT_NULL;
                    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &wake) == KERN_SUCCESS &&
                        mach_port_insert_right(mach_task_self(), wake, wake, MACH_MSG_TYPE_MAKE_SEND) == KERN_SUCCESS) {
                        uint64_t ref[2] = { 0x4b50360000000001ULL, 0 };
                        uint64_t nIn[3] = { 0x1122334455667788ULL, (uint64_t)sid, 1ULL };
                        kern_return_t addKr = io->callAsyncStructMethod ?
                            io->callAsyncStructMethod(conn, 17, wake, ref, 2, nIn, sizeof(nIn), NULL, NULL) :
                            io->callAsyncMethod(conn, 17, wake, ref, 2, NULL, 0, nIn, sizeof(nIn), NULL, NULL, NULL, NULL);
                        kern_return_t remKr = io->callMethod(conn, 18, NULL, 0, nIn, sizeof(nIn), NULL, NULL, NULL, NULL);
                        [report appendFormat:@"  async notify sel=17 add=0x%x sel=18 rem=0x%x\n", addKr, remKr];
                        mach_port_mod_refs(mach_task_self(), wake, MACH_PORT_RIGHT_SEND, -1);
                        mach_port_mod_refs(mach_task_self(), wake, MACH_PORT_RIGHT_RECEIVE, -1);
                    } else if (wake != MACH_PORT_NULL) {
                        mach_port_mod_refs(mach_task_self(), wake, MACH_PORT_RIGHT_RECEIVE, -1);
                    }
                }
                io->serviceClose(conn);
            }
            io->objectRelease(svc);
        }
    }

    CFRelease(surface);
    [report appendString:@"\nVERDICT: IOSURFACE_AUDITED\n"];
    return report;
}

@end
