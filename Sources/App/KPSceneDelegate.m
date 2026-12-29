// Sources/App/KPSceneDelegate.m
#import "KPSceneDelegate.h"
#import "KPViewController.h"

@implementation KPSceneDelegate

- (void)scene:(UIScene *)scene
willConnectToSession:(UISceneSession *)session
      options:(UISceneConnectionOptions *)options {
    (void)session;
    if (![scene isKindOfClass:UIWindowScene.class]) return;

    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    KPViewController *workbench = [[KPViewController alloc] init];
    UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:workbench];
    navigation.navigationBar.prefersLargeTitles = YES;

    UINavigationBarAppearance *appearance = [[UINavigationBarAppearance alloc] init];
    [appearance configureWithDefaultBackground];
    navigation.navigationBar.standardAppearance = appearance;
    navigation.navigationBar.scrollEdgeAppearance = appearance;
    navigation.navigationBar.compactAppearance = appearance;

    self.window.tintColor = UIColor.systemIndigoColor;
    self.window.rootViewController = navigation;
    [self.window makeKeyAndVisible];

    (void)options;
}

@end
