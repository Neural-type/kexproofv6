// Sources/Modules/KPStage3VMCompressionModule.m
#import "KPStage3VMCompressionModule.h"

#import <UIKit/UIKit.h>
#import <compression.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <string.h>
#import <unistd.h>

typedef int (*KPCsopsFn)(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

@interface KPStage3VMCompressionModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPStage3VMCompressionModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"stage3.branch_a.vm_compression";
        _title = @"VM CoW, OOL & Compression Probe";
        _subtitle = @"Branch A §2.1: csops, vm_remap CoW, mach_msg OOL & libcompression";
        _icon = @"cpu";
        _section = KPTestSectionStage3BranchA;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV6 · Stage 3 Branch A: VM CoW / OOL / Compression ===\n"];
    [report appendFormat:@"iOS %@ uid=%d euid=%d\n", UIDevice.currentDevice.systemVersion, getuid(), geteuid()];

    KPCsopsFn csopsFn = (KPCsopsFn)dlsym(RTLD_DEFAULT, "csops");
    uint32_t csflags = 0;
    if (csopsFn && csopsFn(getpid(), 0, &csflags, sizeof(csflags)) == 0) {
        [report appendFormat:@"csops: 0x%08x (valid=%d get_task_allow=%d platform=%d)\n",
         csflags, (csflags & 1) != 0, (csflags & 4) != 0, (csflags & 0x04000000) != 0];
    } else {
        [report appendString:@"csops: unavailable\n"];
    }

    vm_address_t addr = 0;
    kern_return_t kr = vm_allocate(mach_task_self(), &addr, 16384, VM_FLAGS_ANYWHERE);
    if (kr == KERN_SUCCESS && addr) {
        memset((void *)addr, 0x5A, 16384);
        kern_return_t pkr = vm_protect(mach_task_self(), addr, 16384, FALSE, VM_PROT_READ);
        vm_address_t cowAlias = 0, shareAlias = 0;
        vm_prot_t cCur = 0, cMax = 0, sCur = 0, sMax = 0;
        kern_return_t ckr = vm_remap(mach_task_self(), &cowAlias, 16384, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), addr, TRUE, &cCur, &cMax, VM_INHERIT_COPY);
        kern_return_t skr = vm_remap(mach_task_self(), &shareAlias, 16384, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), addr, FALSE, &sCur, &sMax, VM_INHERIT_SHARE);
        [report appendFormat:@"vm_remap: prot_ro=0x%x cow=0x%x(%x/%x) share=0x%x(%x/%x)\n",
         pkr, ckr, cCur, cMax, skr, sCur, sMax];
        if (shareAlias) vm_deallocate(mach_task_self(), shareAlias, 16384);
        if (cowAlias) vm_deallocate(mach_task_self(), cowAlias, 16384);
        vm_deallocate(mach_task_self(), addr, 16384);
    } else {
        [report appendFormat:@"vm_allocate failed: 0x%x\n", kr];
    }

    // Mach OOL descriptor roundtrip
    mach_port_t oolPort = MACH_PORT_NULL;
    kern_return_t allocKr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &oolPort);
    if (allocKr == KERN_SUCCESS && oolPort != MACH_PORT_NULL) {
        mach_port_insert_right(mach_task_self(), oolPort, oolPort, MACH_MSG_TYPE_MAKE_SEND);
        uint8_t oolData[64];
        memset(oolData, 0xA5, sizeof(oolData));
        typedef struct {
            mach_msg_header_t hdr;
            mach_msg_body_t body;
            mach_msg_ool_descriptor_t ool;
        } KPOOLSendMsg;
        typedef struct {
            mach_msg_header_t hdr;
            mach_msg_body_t body;
            mach_msg_ool_descriptor_t ool;
            mach_msg_trailer_t trailer;
        } KPOOLRecvMsg;
        KPOOLSendMsg tx = {0};
        tx.hdr.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
        tx.hdr.msgh_size = sizeof(tx);
        tx.hdr.msgh_remote_port = oolPort;
        tx.hdr.msgh_id = 0x4b5036;
        tx.body.msgh_descriptor_count = 1;
        tx.ool.address = oolData;
        tx.ool.size = sizeof(oolData);
        tx.ool.deallocate = FALSE;
        tx.ool.copy = MACH_MSG_VIRTUAL_COPY;
        tx.ool.type = MACH_MSG_OOL_DESCRIPTOR;
        kern_return_t sendKr = mach_msg(&tx.hdr, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                                        sizeof(tx), 0, MACH_PORT_NULL, 50, MACH_PORT_NULL);
        KPOOLRecvMsg rx = {0};
        kern_return_t recvKr = (sendKr == KERN_SUCCESS) ?
            mach_msg(&rx.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                     0, sizeof(rx), oolPort, 50, MACH_PORT_NULL) : sendKr;
        if (recvKr == KERN_SUCCESS && rx.ool.address && rx.ool.size) {
            vm_deallocate(mach_task_self(), (vm_address_t)rx.ool.address, rx.ool.size);
        }
        [report appendFormat:@"mach_msg OOL: send=0x%x recv=0x%x size=%u\n", sendKr, recvKr, rx.ool.size];
        mach_port_mod_refs(mach_task_self(), oolPort, MACH_PORT_RIGHT_SEND, -1);
        mach_port_mod_refs(mach_task_self(), oolPort, MACH_PORT_RIGHT_RECEIVE, -1);
    }

    uint8_t src[512];
    for (size_t i = 0; i < sizeof(src); i++) src[i] = (uint8_t)(i & 0x1f);
    uint8_t enc[1024] = {0}, dec[512] = {0};
    size_t encLen = compression_encode_buffer(enc, sizeof(enc), src, sizeof(src), NULL, COMPRESSION_LZ4);
    size_t decLen = encLen ? compression_decode_buffer(dec, sizeof(dec), enc, encLen, NULL, COMPRESSION_LZ4) : 0;
    BOOL match = (decLen == sizeof(src) && memcmp(src, dec, sizeof(src)) == 0);
    [report appendFormat:@"libcompression LZ4: enc=%zu dec=%zu match=%@\n",
     encLen, decLen, match ? @"YES" : @"NO"];

    [report appendString:@"\nVERDICT: VM_COMPRESSION_AUDITED\n"];
    return report;
}

@end
