// Sileo/KPSileoUIKitCompat.m
#import <UIKit/UIKit.h>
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

static void kp_noopObjSetter(id self, SEL _cmd, id value) {
    (void)self;
    (void)_cmd;
    (void)value;
}

static void kp_ensureMethod(Class cls, SEL sel, IMP imp, const char *types) {
    if (!cls || !sel) return;
    if (![cls instancesRespondToSelector:sel]) {
        class_addMethod(cls, sel, imp, types);
    }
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
}
