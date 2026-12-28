// Sources/Modules/KPJailbreakSpawnModule.h
#import "KPTestModule.h"

NS_ASSUME_NONNULL_BEGIN

@interface KPJailbreakSpawnModule : NSObject <KPTestModule>
@property (nonatomic, assign, readonly) BOOL lastRunPassed;
@property (nonatomic, copy, readonly) NSString *statusSummary;
@end

NS_ASSUME_NONNULL_END
