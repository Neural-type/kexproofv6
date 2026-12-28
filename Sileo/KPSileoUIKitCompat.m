// Sileo/KPSileoUIKitCompat.m
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>

static BOOL kp_noopBoolGetter(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return NO;
}

static void kp_noopBoolSetter(id self, SEL _cmd, BOOL value) {
    (void)self;
    (void)_cmd;
    (void)value;
}

static CGFloat kp_noopFloatGetter(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 1.0;
}

static void kp_noopFloatSetter(id self, SEL _cmd, CGFloat value) {
    (void)self;
    (void)_cmd;
    (void)value;
}

static id kp_noopObjGetter(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return nil;
}

static id kp_noopObjArgGetter(id self, SEL _cmd, id arg) {
    (void)self;
    (void)_cmd;
    (void)arg;
    return nil;
}

static void kp_noopObjSetter(id self, SEL _cmd, id value) {
    (void)self;
    (void)_cmd;
    (void)value;
}

static void kp_noopLongSetter(id self, SEL _cmd, long long value) {
    (void)self;
    (void)_cmd;
    (void)value;
}

static void kp_ensureMethod(Class cls, SEL sel, IMP imp, const char *types) {
    if (!cls || !sel) return;
    if (!class_respondsToSelector(cls, sel)) {
        class_addMethod(cls, sel, imp, types);
    }
}

static UIView *kp_findBadgeSubview(UIView *root) {
    if (!root) return nil;
    for (UIView *sub in root.subviews) {
        NSString *clsName = NSStringFromClass([sub class]);
        if ([clsName containsString:@"Badge"]) {
            return sub;
        }
        UIView *nested = kp_findBadgeSubview(sub);
        if (nested) return nested;
    }
    return nil;
}

UIView * _Nullable KPSileoTabBarBadgeView(UITabBarItem * _Nullable item);

UIView * _Nullable KPSileoTabBarBadgeView(UITabBarItem * _Nullable item) {
    if (!item) return nil;
    SEL viewSel = NSSelectorFromString(@"view");
    if (![item respondsToSelector:viewSel]) return nil;
    UIView *itemView = nil;
    @try {
        id raw = ((id (*)(id, SEL))objc_msgSend)(item, viewSel);
        if ([raw isKindOfClass:[UIView class]]) {
            itemView = (UIView *)raw;
        }
    } @catch (NSException *exception) {
        (void)exception;
        return nil;
    }
    if (!itemView) return nil;
    @try {
        id badge = [itemView valueForKey:@"_badge"];
        if ([badge isKindOfClass:[UIView class]]) {
            return (UIView *)badge;
        }
    } @catch (NSException *exception) {
        (void)exception;
    }
    return kp_findBadgeSubview(itemView);
}

__attribute__((constructor))
static void KPSileoUIKitCompatInit(void) {
    kp_ensureMethod([UIView class], NSSelectorFromString(@"_hidesShadow"),
                    (IMP)kp_noopBoolGetter, "B@:");
    kp_ensureMethod([UIView class], NSSelectorFromString(@"_setHidesShadow:"),
                    (IMP)kp_noopBoolSetter, "v@:B");
    kp_ensureMethod([UINavigationBar class], NSSelectorFromString(@"_backgroundOpacity"),
                    (IMP)kp_noopFloatGetter, "d@:");
    kp_ensureMethod([UINavigationBar class], NSSelectorFromString(@"_setBackgroundOpacity:"),
                    (IMP)kp_noopFloatSetter, "v@:d");
    kp_ensureMethod([UITabBar class], NSSelectorFromString(@"_blurEnabled"),
                    (IMP)kp_noopBoolGetter, "B@:");
    kp_ensureMethod([UITabBar class], NSSelectorFromString(@"_setBlurEnabled:"),
                    (IMP)kp_noopBoolSetter, "v@:B");
    kp_ensureMethod([UITabBarItem class], NSSelectorFromString(@"_setInternalTitle:"),
                    (IMP)kp_noopObjSetter, "v@:@");
    kp_ensureMethod([UITabBarItem class], NSSelectorFromString(@"view"),
                    (IMP)kp_noopObjGetter, "@@:");
    kp_ensureMethod([UIPickerView class], NSSelectorFromString(@"_textColor"),
                    (IMP)kp_noopObjGetter, "@@:");
    kp_ensureMethod([UIPickerView class], NSSelectorFromString(@"_setTextColor:"),
                    (IMP)kp_noopObjSetter, "v@:@");
    kp_ensureMethod([UIApplication class], NSSelectorFromString(@"_setForcedUserInterfaceLayoutDirection:"),
                    (IMP)kp_noopLongSetter, "v@:q");
    kp_ensureMethod([UITableView class], NSSelectorFromString(@"allowsFooterViewsToFloat"),
                    (IMP)kp_noopBoolGetter, "B@:");
    kp_ensureMethod(object_getClass([UIImage class]), NSSelectorFromString(@"kitImageNamed:"),
                    (IMP)kp_noopObjArgGetter, "@@:@");
}
