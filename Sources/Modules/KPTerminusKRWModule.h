// Sources/Modules/KPTerminusKRWModule.h
#import "KPTestModule.h"

NS_ASSUME_NONNULL_BEGIN

@interface KPTerminusKRWModule : NSObject <KPTestModule>
@property (nonatomic, assign, readonly) BOOL lastRunPassed;
@property (nonatomic, assign, readonly) uint64_t lastKernelBase;
@property (nonatomic, assign, readonly) uint64_t lastKernelSlide;
@end

NS_ASSUME_NONNULL_END
