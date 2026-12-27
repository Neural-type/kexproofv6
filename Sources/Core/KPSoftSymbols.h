// Sources/Core/KPSoftSymbols.h
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <unistd.h>

NS_ASSUME_NONNULL_BEGIN

typedef mach_port_t kp_io_object_t;
typedef kp_io_object_t kp_io_service_t;
typedef kp_io_object_t kp_io_connect_t;

typedef CFMutableDictionaryRef (*KPIOServiceMatchingFn)(const char *name);
typedef kp_io_service_t (*KPIOServiceGetMatchingServiceFn)(mach_port_t mainPort, CFDictionaryRef matching);
typedef kern_return_t (*KPIOServiceGetMatchingServicesFn)(mach_port_t mainPort, CFDictionaryRef matching, kp_io_object_t *existing);
typedef kern_return_t (*KPIOServiceOpenFn)(kp_io_service_t service, task_port_t owningTask, uint32_t type, kp_io_connect_t *connect);
typedef kern_return_t (*KPIOServiceCloseFn)(kp_io_connect_t connect);
typedef kern_return_t (*KPIOObjectReleaseFn)(kp_io_object_t object);
typedef CFStringRef _Nullable (*KPIOObjectCopyClassFn)(kp_io_object_t object);
typedef CFTypeRef (*KPIORegistryEntryCreateCFPropertyFn)(kp_io_object_t entry, CFStringRef key, CFAllocatorRef allocator, uint32_t options);
typedef kern_return_t (*KPIORegistryEntryCreateCFPropertiesFn)(kp_io_object_t entry, CFMutableDictionaryRef _Nullable * _Nonnull properties, CFAllocatorRef allocator, uint32_t options);
typedef kern_return_t (*KPIOConnectCallMethodFn)(kp_io_connect_t connection, uint32_t selector, const uint64_t * _Nullable input, uint32_t inputCnt, const void * _Nullable inputStruct, size_t inputStructCnt, uint64_t * _Nullable output, uint32_t * _Nullable outputCnt, void * _Nullable outputStruct, size_t * _Nullable outputStructCnt);
typedef kern_return_t (*KPIOConnectCallAsyncMethodFn)(kp_io_connect_t connection, uint32_t selector, mach_port_t wake_port, uint64_t *reference, uint32_t referenceCnt, const uint64_t * _Nullable input, uint32_t inputCnt, const void * _Nullable inputStruct, size_t inputStructCnt, uint64_t * _Nullable output, uint32_t * _Nullable outputCnt, void * _Nullable outputStruct, size_t * _Nullable outputStructCnt);
typedef kern_return_t (*KPIOConnectCallAsyncStructMethodFn)(kp_io_connect_t connection, uint32_t selector, mach_port_t wake_port, uint64_t *reference, uint32_t referenceCnt, const void * _Nullable inputStruct, size_t inputStructCnt, void * _Nullable outputStruct, size_t * _Nullable outputStructCnt);
typedef kern_return_t (*KPIOConnectMapMemoryFn)(kp_io_connect_t connect, uint32_t memoryType, task_port_t intoTask, mach_vm_address_t *atAddress, mach_vm_size_t *ofSize, uint32_t options);
typedef kern_return_t (*KPIOConnectUnmapMemoryFn)(kp_io_connect_t connect, uint32_t memoryType, task_port_t fromTask, mach_vm_address_t atAddress);
typedef kern_return_t (*KPIOConnectSetNotificationPortFn)(kp_io_connect_t connect, uint32_t type, mach_port_t port, uintptr_t reference);
typedef kern_return_t (*KPIOConnectTrap0Fn)(kp_io_connect_t connect, uint32_t index);
typedef kp_io_object_t (*KPIOIteratorNextFn)(kp_io_object_t iterator);

typedef struct {
    BOOL ready;
    KPIOServiceMatchingFn matching;
    KPIOServiceGetMatchingServiceFn getMatchingService;
    KPIOServiceGetMatchingServicesFn getMatchingServices;
    KPIOServiceOpenFn serviceOpen;
    KPIOServiceCloseFn serviceClose;
    KPIOObjectReleaseFn objectRelease;
    KPIOObjectCopyClassFn objectCopyClass;
    KPIORegistryEntryCreateCFPropertyFn createCFProperty;
    KPIORegistryEntryCreateCFPropertiesFn createCFProperties;
    KPIOConnectCallMethodFn callMethod;
    KPIOConnectCallAsyncMethodFn callAsyncMethod;
    KPIOConnectCallAsyncStructMethodFn callAsyncStructMethod;
    KPIOConnectMapMemoryFn mapMemory;
    KPIOConnectUnmapMemoryFn unmapMemory;
    KPIOConnectSetNotificationPortFn setNotificationPort;
    KPIOConnectTrap0Fn connectTrap0;
    KPIOIteratorNextFn iteratorNext;
} KPIOKitAPI;

static inline const KPIOKitAPI *KPGetIOKitAPI(void) {
    static KPIOKitAPI api;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
        if (!h) return;
        api.matching = (KPIOServiceMatchingFn)dlsym(h, "IOServiceMatching");
        api.getMatchingService = (KPIOServiceGetMatchingServiceFn)dlsym(h, "IOServiceGetMatchingService");
        api.getMatchingServices = (KPIOServiceGetMatchingServicesFn)dlsym(h, "IOServiceGetMatchingServices");
        api.serviceOpen = (KPIOServiceOpenFn)dlsym(h, "IOServiceOpen");
        api.serviceClose = (KPIOServiceCloseFn)dlsym(h, "IOServiceClose");
        api.objectRelease = (KPIOObjectReleaseFn)dlsym(h, "IOObjectRelease");
        api.objectCopyClass = (KPIOObjectCopyClassFn)dlsym(h, "IOObjectCopyClass");
        api.createCFProperty = (KPIORegistryEntryCreateCFPropertyFn)dlsym(h, "IORegistryEntryCreateCFProperty");
        api.createCFProperties = (KPIORegistryEntryCreateCFPropertiesFn)dlsym(h, "IORegistryEntryCreateCFProperties");
        api.callMethod = (KPIOConnectCallMethodFn)dlsym(h, "IOConnectCallMethod");
        api.callAsyncMethod = (KPIOConnectCallAsyncMethodFn)dlsym(h, "IOConnectCallAsyncMethod");
        api.callAsyncStructMethod = (KPIOConnectCallAsyncStructMethodFn)dlsym(h, "IOConnectCallAsyncStructMethod");
        api.mapMemory = (KPIOConnectMapMemoryFn)dlsym(h, "IOConnectMapMemory64");
        if (!api.mapMemory) api.mapMemory = (KPIOConnectMapMemoryFn)dlsym(h, "IOConnectMapMemory");
        api.unmapMemory = (KPIOConnectUnmapMemoryFn)dlsym(h, "IOConnectUnmapMemory64");
        if (!api.unmapMemory) api.unmapMemory = (KPIOConnectUnmapMemoryFn)dlsym(h, "IOConnectUnmapMemory");
        api.setNotificationPort = (KPIOConnectSetNotificationPortFn)dlsym(h, "IOConnectSetNotificationPort");
        api.connectTrap0 = (KPIOConnectTrap0Fn)dlsym(h, "IOConnectTrap0");
        api.iteratorNext = (KPIOIteratorNextFn)dlsym(h, "IOIteratorNext");
        api.ready = (api.matching && api.getMatchingService && api.serviceOpen && api.serviceClose && api.objectRelease);
    });
    return &api;
}

static inline NSString * _Nullable KPCopyIOObjectClassName(const KPIOKitAPI *io, kp_io_object_t obj) {
    if (!io || !io->objectCopyClass || !obj) return nil;
    CFStringRef cls = io->objectCopyClass(obj);
    if (!cls) return nil;
    return CFBridgingRelease(cls);
}

typedef int (*KPSandboxCheckFn)(pid_t pid, const char *operation, int type, ...);

static inline int KPSandboxCheckSoft(const char *operation, int filterType, const char *arg) {
    static KPSandboxCheckFn fn;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_LAZY);
        if (!h) h = dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_LAZY);
        if (h) fn = (KPSandboxCheckFn)dlsym(h, "sandbox_check");
    });
    if (!fn) return -2;
    return fn(getpid(), operation, filterType, arg);
}

typedef CFTypeRef _Nullable (*KPSecTaskCreateFromSelfFn)(CFAllocatorRef _Nullable allocator);
typedef CFTypeRef _Nullable (*KPSecTaskCopyValueForEntitlementFn)(CFTypeRef task, CFStringRef entitlement, CFErrorRef _Nullable * _Nullable error);

static inline id _Nullable KPCopySelfEntitlementValue(NSString *key) {
    static KPSecTaskCreateFromSelfFn createFn;
    static KPSecTaskCopyValueForEntitlementFn copyFn;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
        if (h) {
            createFn = (KPSecTaskCreateFromSelfFn)dlsym(h, "SecTaskCreateFromSelf");
            copyFn = (KPSecTaskCopyValueForEntitlementFn)dlsym(h, "SecTaskCopyValueForEntitlement");
        }
    });
    if (!createFn || !copyFn) return nil;
    CFTypeRef task = createFn(kCFAllocatorDefault);
    if (!task) return nil;
    CFErrorRef err = NULL;
    CFTypeRef val = copyFn(task, (__bridge CFStringRef)key, &err);
    CFRelease(task);
    if (err) CFRelease(err);
    if (!val) return nil;
    return CFBridgingRelease(val);
}

NS_ASSUME_NONNULL_END
