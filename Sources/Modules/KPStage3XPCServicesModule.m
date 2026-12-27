// Sources/Modules/KPStage3XPCServicesModule.m
#import "KPStage3XPCServicesModule.h"
#import "KPSoftSymbols.h"

#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <string.h>
#import <unistd.h>

#if __has_include(<xpc/xpc.h>)
#import <xpc/xpc.h>
#else
typedef void *xpc_object_t;
typedef void *xpc_type_t;
typedef xpc_object_t xpc_connection_t;
#endif

typedef xpc_connection_t (*KPXPCConnCreateFn)(const char *name, dispatch_queue_t targetq, uint64_t flags);
typedef void (*KPXPCConnSetHandlerFn)(xpc_connection_t conn, void (^handler)(xpc_object_t event));
typedef void (*KPXPCConnResumeFn)(xpc_connection_t conn);
typedef void (*KPXPCConnCancelFn)(xpc_connection_t conn);
typedef void (*KPXPCSendWithReplyFn)(xpc_connection_t conn, xpc_object_t msg, dispatch_queue_t q, void (^handler)(xpc_object_t reply));
typedef xpc_object_t (*KPXPCDictCreateFn)(const char *const *keys, const void *values, size_t count);
typedef void (*KPXPCDictSetStringFn)(xpc_object_t dict, const char *key, const char *val);
typedef void (*KPXPCDictSetInt64Fn)(xpc_object_t dict, const char *key, int64_t val);
typedef xpc_type_t (*KPXPCGetTypeFn)(xpc_object_t obj);
typedef const char *(*KPXPCTypeGetNameFn)(xpc_type_t type);
typedef char *(*KPXPCCopyDescFn)(xpc_object_t obj);

@interface KPStage3XPCServicesModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPStage3XPCServicesModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage3.branch_a.xpc_sb0";
        _title = @"XPC Reachable Services (sb=0)";
        _subtitle = @"Branch A §2.2: containermanagerd, mediaplaybackd & revisiond";
        _icon = @"antenna.radiowaves.left.and.right";
        _section = KPTestSectionStage3BranchA;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Stage 3 Branch A: XPC Services (sb=0) ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n\n", UIDevice.currentDevice.systemVersion, getuid()];

    KPXPCConnCreateFn fnCreate = (KPXPCConnCreateFn)dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
    KPXPCConnSetHandlerFn fnSetHandler = (KPXPCConnSetHandlerFn)dlsym(RTLD_DEFAULT, "xpc_connection_set_event_handler");
    KPXPCConnResumeFn fnResume = (KPXPCConnResumeFn)dlsym(RTLD_DEFAULT, "xpc_connection_resume");
    KPXPCConnCancelFn fnCancel = (KPXPCConnCancelFn)dlsym(RTLD_DEFAULT, "xpc_connection_cancel");
    KPXPCSendWithReplyFn fnSend = (KPXPCSendWithReplyFn)dlsym(RTLD_DEFAULT, "xpc_connection_send_message_with_reply");
    KPXPCDictCreateFn fnDict = (KPXPCDictCreateFn)dlsym(RTLD_DEFAULT, "xpc_dictionary_create");
    KPXPCDictSetStringFn fnSetStr = (KPXPCDictSetStringFn)dlsym(RTLD_DEFAULT, "xpc_dictionary_set_string");
    KPXPCDictSetInt64Fn fnSetInt = (KPXPCDictSetInt64Fn)dlsym(RTLD_DEFAULT, "xpc_dictionary_set_int64");
    KPXPCGetTypeFn fnType = (KPXPCGetTypeFn)dlsym(RTLD_DEFAULT, "xpc_get_type");
    KPXPCTypeGetNameFn fnTypeName = (KPXPCTypeGetNameFn)dlsym(RTLD_DEFAULT, "xpc_type_get_name");
    KPXPCCopyDescFn fnDesc = (KPXPCCopyDescFn)dlsym(RTLD_DEFAULT, "xpc_copy_description");

    if (!fnCreate || !fnSetHandler || !fnResume || !fnCancel || !fnSend || !fnDict || !fnType || !fnTypeName) {
        [report appendString:@"XPC symbols unavailable\nVERDICT: XPC_UNAVAILABLE\n"];
        return report;
    }

    NSString *(^probe)(const char *, xpc_object_t) = ^NSString *(const char *name, xpc_object_t msg) {
        xpc_connection_t conn = fnCreate(name, NULL, 0);
        if (!conn) return @"conn=NULL";
        __block NSString *summary = @"TIMEOUT";
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        fnSetHandler(conn, ^(xpc_object_t ev) { (void)ev; });
        fnResume(conn);
        dispatch_queue_t q = dispatch_queue_create("com.stealth.kexproofv6.xpc", DISPATCH_QUEUE_SERIAL);
        fnSend(conn, msg, q, ^(xpc_object_t reply) {
            if (!reply) {
                summary = @"NULL_REPLY";
            } else {
                const char *t = fnTypeName(fnType(reply));
                char *d = fnDesc ? fnDesc(reply) : NULL;
                NSString *ds = d ? [NSString stringWithUTF8String:d] : @"";
                if (d) free(d);
                ds = [[ds stringByReplacingOccurrencesOfString:@"\n" withString:@" "]
                      stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
                if (ds.length > 220) ds = [[ds substringToIndex:220] stringByAppendingString:@"..."];
                summary = [NSString stringWithFormat:@"type=%s %@", t ?: "?", ds];
            }
            dispatch_semaphore_signal(sem);
        });
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
        fnCancel(conn);
        return summary;
    };

    const char *services[] = {
        "com.apple.containermanagerd",
        "com.apple.coremedia.mediaplaybackd.bytestream.xpc",
        "com.apple.revisiond",
        "com.apple.securityd",
        "com.apple.tccd",
    };
    for (size_t i = 0; i < sizeof(services) / sizeof(services[0]); i++) {
        int sb = KPSandboxCheckSoft("mach-lookup", 2, services[i]);
        xpc_object_t ping = fnDict(NULL, NULL, 0);
        if (fnSetStr) fnSetStr(ping, "kp_probe", "status");
        [report appendFormat:@"  %-50s sb=%d -> %@\n", services[i], sb, probe(services[i], ping)];
    }

    if (fnSetStr && fnSetInt) {
        xpc_object_t mcm = fnDict(NULL, NULL, 0);
        fnSetInt(mcm, "Command", 0);
        fnSetInt(mcm, "ContainerClass", 2);
        fnSetStr(mcm, "Identifier", NSBundle.mainBundle.bundleIdentifier.UTF8String ?: "com.stealth.kexproofv6");
        fnSetInt(mcm, "Flags", 0x100000000LL);
        [report appendFormat:@"\n  containermanagerd [QuerySelf] -> %@\n",
         probe("com.apple.containermanagerd", mcm)];

        xpc_object_t cm = fnDict(NULL, NULL, 0);
        fnSetStr(cm, "op", "ping");
        [report appendFormat:@"  mediaplaybackd [op=ping] -> %@\n",
         probe("com.apple.coremedia.mediaplaybackd.bytestream.xpc", cm)];
    }

    [report appendString:@"\nVERDICT: XPC_SERVICES_AUDITED\n"];
    return report;
}

@end
