// Sources/Core/KPGoalPipelineView.h
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface KPGoalPipelineView : UIView
- (void)updateWithKRWReady:(BOOL)krwReady
               kernelSlide:(uint64_t)kernelSlide
                kernelBase:(uint64_t)kernelBase
                 rootReady:(BOOL)rootReady
                 jailbreak:(BOOL)jailbreakReady
                       uid:(uid_t)uid
                      euid:(uid_t)euid;
@end

NS_ASSUME_NONNULL_END
