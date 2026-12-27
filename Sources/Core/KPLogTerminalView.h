// Sources/Core/KPLogTerminalView.h
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface KPLogTerminalView : UITextView
- (void)appendLine:(NSString *)text;
- (void)appendRaw:(NSString *)text;
- (void)scrollToBottom;
@end

NS_ASSUME_NONNULL_END
