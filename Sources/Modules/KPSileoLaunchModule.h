// Sources/Modules/KPSileoLaunchModule.h
#import "KPTestModule.h"

NS_ASSUME_NONNULL_BEGIN

@interface KPSileoLaunchModule : NSObject <KPTestModule>
@property (nonatomic, assign, readonly) BOOL lastRunPassed;
@property (nonatomic, copy, readonly) NSString *statusSummary;
@end

NS_ASSUME_NONNULL_END
