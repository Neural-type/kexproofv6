// Sources/App/KPViewController.m
#import "KPViewController.h"
#import "KPDeviceInfoModule.h"
#import "KPGoalPipelineView.h"
#import "KPRootRemoteCallModule.h"
#import "KPJailbreakSpawnModule.h"
#import "KPSileoLaunchModule.h"
#import "KPLog.h"
#import "KPLogTerminalView.h"
#import "KPLogViewController.h"
#import "KPReportStore.h"
#import "KPSoftSymbols.h"
#import "KPStage3BoundaryProbeModule.h"
#import "KPStage3IOKitSweepModule.h"
#import "KPStage3IOMFBDisplayModule.h"
#import "KPStage3IOSurfaceRaceModule.h"
#import "KPStage3PAPTCarrierModule.h"
#import "KPStage3RemoteCallProbeModule.h"
#import "KPStage3VMCompressionModule.h"
#import "KPStage3XPCServicesModule.h"
#import "KPStatusView.h"
#import "KPTerminusKRWModule.h"
#import "KPTestCell.h"
#import "KPTestModule.h"
#import "krw.h"
#import "target_profile.h"

#import <sys/sysctl.h>
#import <unistd.h>

@interface KPViewController () <UITableViewDataSource, UITableViewDelegate>
@property (nonatomic, strong) UITableView *tableView;
@property (nonatomic, strong) UIView *headerView;
@property (nonatomic, strong) KPGoalPipelineView *pipelineView;
@property (nonatomic, strong) KPStatusView *statusView;
@property (nonatomic, strong) KPLogTerminalView *terminal;
@property (nonatomic, strong) UIButton *krwButton;
@property (nonatomic, strong) UIButton *rootButton;
@property (nonatomic, strong) UIButton *spawnButton;
@property (nonatomic, strong) UIButton *sileoButton;
@property (nonatomic, strong) KPTerminusKRWModule *krwModule;
@property (nonatomic, strong) KPRootRemoteCallModule *rootModule;
@property (nonatomic, strong) KPJailbreakSpawnModule *spawnModule;
@property (nonatomic, strong) KPSileoLaunchModule *sileoModule;
@property (nonatomic, copy) NSArray<id<KPTestModule>> *modules;
@property (nonatomic, copy) NSArray<NSArray<id<KPTestModule>> *> *groupedModules;
@property (nonatomic, copy) NSArray<NSNumber *> *activeSections;
@property (nonatomic, copy, nullable) NSString *runningModuleID;
@property (nonatomic, assign) BOOL jobRunning;
@property (nonatomic, strong) dispatch_queue_t workQueue;
@end

@implementation KPViewController

static NSString *KPVCSysctlString(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) return @"?";
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) return @"?";
    return [NSString stringWithUTF8String:data.bytes] ?: @"?";
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"KexProofV6";
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAlways;
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"square.and.arrow.up"]
        style:UIBarButtonItemStylePlain
        target:self
        action:@selector(shareTapped:)];

    self.workQueue = dispatch_queue_create("com.stealth.kexproofv6.work", DISPATCH_QUEUE_SERIAL);
    [self configureModules];
    [self configureHeader];
    [self configureTable];
    [self refreshPipelineAndButton];

    BOOL hadUnfinished = NO;
    NSString *prevSummary = [KPLog.shared recoverPreviousSessionSummaryWithUnfinishedOut:&hadUnfinished];
    NSString *version = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"6.0.0";
    NSString *machine = KPVCSysctlString("hw.machine");
    NSString *build = KPVCSysctlString("kern.osversion");
    [KPLog.shared appendFormat:@"=== KexProofV6 %@ @ %@ ===", version, [NSDate date]];
    [KPLog.shared appendFormat:@"Target: %@ / %@ (iOS %@) | Profile: %@",
     machine, build, UIDevice.currentDevice.systemVersion,
     KRWTargetProfileName(KRWTargetProfileFind(machine, build))];
    [KPLog.shared append:@"Pipeline: KRW (Terminus) -> Root -> Jailbreak. Tap 'KRW (Terminus)' first."];
    if (prevSummary.length) {
        [KPLog.shared append:prevSummary];
        if (hadUnfinished) {
            [self.statusView updateWithState:KPStatusStateError
                                       title:@"Prev Run Interrupted"
                                      detail:@"Recovered pre-reboot breadcrumb/tail into log."];
        }
    }
    [self scheduleAutoRunFromArguments];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (!KPLog.shared.onAppend && self.terminal) {
        self.terminal.text = KPLog.shared.transcript;
        __weak typeof(self) weakSelf = self;
        KPLog.shared.onAppend = ^(NSString *text) {
            [weakSelf.terminal appendRaw:text];
        };
        [self.terminal scrollToBottom];
    }
}

- (void)configureModules {
    self.krwModule = [[KPTerminusKRWModule alloc] init];
    self.rootModule = [[KPRootRemoteCallModule alloc] init];
    self.spawnModule = [[KPJailbreakSpawnModule alloc] init];
    self.sileoModule = [[KPSileoLaunchModule alloc] init];
    NSArray<id<KPTestModule>> *tableModules = @[
        self.rootModule,
        self.spawnModule,
        self.sileoModule,
        [[KPTXMWindowBugModule alloc] init],
        [[KPStage3BoundaryProbeModule alloc] init],
        [[KPStage3PAPTCarrierModule alloc] init],
        [[KPStage3RemoteCallProbeModule alloc] init],
        [[KPStage3IOSurfaceRaceModule alloc] init],
        [[KPStage3IOMFBDisplayModule alloc] init],
        [[KPStage3IOKitSweepModule alloc] init],
        [[KPStage3VMCompressionModule alloc] init],
        [[KPStage3XPCServicesModule alloc] init],
        [[KPDeviceInfoModule alloc] init],
    ];
    self.modules = [@[self.krwModule] arrayByAddingObjectsFromArray:tableModules];

    self.activeSections = @[
        @(KPTestSectionRoot),
        @(KPTestSectionStage3BranchB),
        @(KPTestSectionStage3BranchA),
        @(KPTestSectionDevice),
    ];

    NSMutableArray<NSArray<id<KPTestModule>> *> *groups = [NSMutableArray array];
    for (NSNumber *secNum in self.activeSections) {
        KPTestSection sec = (KPTestSection)secNum.integerValue;
        NSMutableArray<id<KPTestModule>> *bucket = [NSMutableArray array];
        for (id<KPTestModule> module in tableModules) {
            if (module.section == sec) [bucket addObject:module];
        }
        [groups addObject:bucket];
    }
    self.groupedModules = groups;
}

- (void)configureHeader {
    self.headerView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 390, 810)];

    NSString *version = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"6.0.0";
    NSString *machine = KPVCSysctlString("hw.machine");
    NSString *build = KPVCSysctlString("kern.osversion");
    const KRWTargetProfile *profile = KRWTargetProfileFind(machine, build);

    UILabel *versionLabel = [[UILabel alloc] init];
    versionLabel.text = [NSString stringWithFormat:@"KexProofV6 · %@ · %@", version, KRWTargetProfileName(profile)];
    versionLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    versionLabel.textColor = UIColor.labelColor;

    UILabel *targetLabel = [[UILabel alloc] init];
    targetLabel.text = @"Stage 1 KRW → Stage 2 Root (launchd RemoteCall) · 24A446";
    targetLabel.numberOfLines = 0;
    targetLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightRegular];
    targetLabel.textColor = UIColor.secondaryLabelColor;

    self.pipelineView = [[KPGoalPipelineView alloc] init];

    self.statusView = [[KPStatusView alloc] init];
    [self.statusView updateWithState:KPStatusStateIdle
                               title:@"Ready"
                              detail:@"Tap 'KRW (Terminus)' for kernel R/W, then 'Root (launchd RemoteCall)' for Root."];

    self.krwButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.krwButton.translatesAutoresizingMaskIntoConstraints = NO;
    UIButtonConfiguration *configuration = [UIButtonConfiguration filledButtonConfiguration];
    configuration.title = @"KRW (Terminus)";
    configuration.image = [UIImage systemImageNamed:@"bolt.shield.fill"];
    configuration.imagePadding = 8;
    configuration.baseBackgroundColor = UIColor.systemIndigoColor;
    configuration.baseForegroundColor = UIColor.whiteColor;
    configuration.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    configuration.contentInsets = NSDirectionalEdgeInsetsMake(12, 20, 12, 20);
    self.krwButton.configuration = configuration;
    [self.krwButton addTarget:self action:@selector(krwButtonTapped) forControlEvents:UIControlEventTouchUpInside];

    self.rootButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.rootButton.translatesAutoresizingMaskIntoConstraints = NO;
    UIButtonConfiguration *rootConfiguration = [UIButtonConfiguration filledButtonConfiguration];
    rootConfiguration.title = @"Root (launchd RemoteCall)";
    rootConfiguration.image = [UIImage systemImageNamed:@"lock.open.fill"];
    rootConfiguration.imagePadding = 8;
    rootConfiguration.baseBackgroundColor = UIColor.systemOrangeColor;
    rootConfiguration.baseForegroundColor = UIColor.whiteColor;
    rootConfiguration.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    rootConfiguration.contentInsets = NSDirectionalEdgeInsetsMake(12, 20, 12, 20);
    self.rootButton.configuration = rootConfiguration;
    [self.rootButton addTarget:self action:@selector(rootButtonTapped) forControlEvents:UIControlEventTouchUpInside];

    self.spawnButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.spawnButton.translatesAutoresizingMaskIntoConstraints = NO;
    UIButtonConfiguration *spawnConfiguration = [UIButtonConfiguration filledButtonConfiguration];
    spawnConfiguration.title = @"Root Spawn & Sileo Probe";
    spawnConfiguration.image = [UIImage systemImageNamed:@"hammer.fill"];
    spawnConfiguration.imagePadding = 8;
    spawnConfiguration.baseBackgroundColor = UIColor.systemPurpleColor;
    spawnConfiguration.baseForegroundColor = UIColor.whiteColor;
    spawnConfiguration.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    spawnConfiguration.contentInsets = NSDirectionalEdgeInsetsMake(12, 20, 12, 20);
    self.spawnButton.configuration = spawnConfiguration;
    [self.spawnButton addTarget:self action:@selector(spawnButtonTapped) forControlEvents:UIControlEventTouchUpInside];

    self.sileoButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.sileoButton.translatesAutoresizingMaskIntoConstraints = NO;
    UIButtonConfiguration *sileoConfiguration = [UIButtonConfiguration filledButtonConfiguration];
    sileoConfiguration.title = @"Stage & Launch Sileo";
    sileoConfiguration.image = [UIImage systemImageNamed:@"shippingbox.fill"];
    sileoConfiguration.imagePadding = 8;
    sileoConfiguration.baseBackgroundColor = UIColor.systemTealColor;
    sileoConfiguration.baseForegroundColor = UIColor.whiteColor;
    sileoConfiguration.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    sileoConfiguration.contentInsets = NSDirectionalEdgeInsetsMake(12, 20, 12, 20);
    self.sileoButton.configuration = sileoConfiguration;
    [self.sileoButton addTarget:self action:@selector(sileoButtonTapped) forControlEvents:UIControlEventTouchUpInside];

    self.terminal = [[KPLogTerminalView alloc] initWithFrame:CGRectZero];
    [self.terminal.heightAnchor constraintGreaterThanOrEqualToConstant:210].active = YES;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[
        versionLabel, targetLabel, self.pipelineView, self.statusView, self.krwButton, self.rootButton, self.spawnButton, self.sileoButton, self.terminal
    ]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    [stack setCustomSpacing:12 afterView:targetLabel];
    [stack setCustomSpacing:12 afterView:self.pipelineView];
    [stack setCustomSpacing:12 afterView:self.statusView];
    [stack setCustomSpacing:14 afterView:self.krwButton];
    [stack setCustomSpacing:14 afterView:self.rootButton];
    [stack setCustomSpacing:14 afterView:self.spawnButton];
    [stack setCustomSpacing:14 afterView:self.sileoButton];
    [self.headerView addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:self.headerView.topAnchor constant:8],
        [stack.leadingAnchor constraintEqualToAnchor:self.headerView.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:self.headerView.trailingAnchor constant:-20],
        [stack.bottomAnchor constraintEqualToAnchor:self.headerView.bottomAnchor constant:-18],
        [self.krwButton.heightAnchor constraintEqualToConstant:50],
        [self.rootButton.heightAnchor constraintEqualToConstant:50],
        [self.spawnButton.heightAnchor constraintEqualToConstant:50],
        [self.sileoButton.heightAnchor constraintEqualToConstant:50]
    ]];
}

- (void)configureTable {
    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    self.tableView.translatesAutoresizingMaskIntoConstraints = NO;
    self.tableView.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 72;
    self.tableView.tableHeaderView = self.headerView;
    [self.tableView registerClass:KPTestCell.class forCellReuseIdentifier:@"KPTestCell"];
    [self.view addSubview:self.tableView];
    [NSLayoutConstraint activateConstraints:@[
        [self.tableView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [self.tableView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.tableView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.tableView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor]
    ]];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat width = self.tableView.bounds.size.width;
    if (width <= 0) return;
    CGSize fitting = [self.headerView systemLayoutSizeFittingSize:CGSizeMake(width, UILayoutFittingCompressedSize.height)
                                    withHorizontalFittingPriority:UILayoutPriorityRequired
                                          verticalFittingPriority:UILayoutPriorityFittingSizeLevel];
    CGFloat height = ceil(fitting.height);
    if (ABS(CGRectGetWidth(self.headerView.frame) - width) > 0.5 ||
        ABS(CGRectGetHeight(self.headerView.frame) - height) > 0.5) {
        self.headerView.frame = CGRectMake(0, 0, width, height);
        self.tableView.tableHeaderView = self.headerView;
    }
}

- (void)refreshPipelineAndButton {
    BOOL krwLive = krw_is_ready();
    BOOL krwDone = krwLive || self.krwModule.lastRunPassed;
    KRWInfo info = krwLive ? krw_info() : (KRWInfo){0};
    uint64_t base = info.kernelBase ?: self.krwModule.lastKernelBase;
    uint64_t slide = info.kernelSlide ?: self.krwModule.lastKernelSlide;

    uid_t uid = getuid();
    uid_t euid = geteuid();
    BOOL rootDone = (uid == 0 && euid == 0) || self.rootModule.lastRunPassed;
    BOOL hasPlatform = (KPCopySelfEntitlementValue(@"platform-application") != nil);
    BOOL jbDone = rootDone && hasPlatform;

    [self.pipelineView updateWithKRWReady:krwDone
                              kernelSlide:slide
                               kernelBase:base
                                rootReady:rootDone
                                jailbreak:jbDone
                                      uid:uid
                                     euid:euid];

    UIButtonConfiguration *cfg = self.krwButton.configuration ?: [UIButtonConfiguration filledButtonConfiguration];
    if (self.jobRunning) {
        BOOL runningKRW = [self.runningModuleID isEqualToString:self.krwModule.identifier];
        cfg.title = runningKRW ? @"Running KRW (Terminus)…" : @"Probe Running…";
        cfg.image = nil;
        cfg.showsActivityIndicator = YES;
        cfg.baseBackgroundColor = UIColor.systemIndigoColor;
    } else if (krwLive) {
        cfg.title = @"KRW Ready · Re-verify Probe";
        cfg.image = [UIImage systemImageNamed:@"checkmark.shield.fill"];
        cfg.showsActivityIndicator = NO;
        cfg.baseBackgroundColor = UIColor.systemGreenColor;
    } else if (self.krwModule.lastRunPassed) {
        cfg.title = @"KRW Verified (Run Again)";
        cfg.image = [UIImage systemImageNamed:@"checkmark.shield.fill"];
        cfg.showsActivityIndicator = NO;
        cfg.baseBackgroundColor = UIColor.systemGreenColor;
    } else {
        cfg.title = @"KRW (Terminus)";
        cfg.image = [UIImage systemImageNamed:@"bolt.shield.fill"];
        cfg.showsActivityIndicator = NO;
        cfg.baseBackgroundColor = UIColor.systemIndigoColor;
    }
    self.krwButton.configuration = cfg;
    self.krwButton.enabled = !self.jobRunning;

    UIButtonConfiguration *rcfg = self.rootButton.configuration ?: [UIButtonConfiguration filledButtonConfiguration];
    if (self.jobRunning) {
        BOOL runningRoot = [self.runningModuleID isEqualToString:self.rootModule.identifier];
        rcfg.title = runningRoot ? @"Running Root RemoteCall…" : @"Root Pipeline Running…";
        rcfg.image = nil;
        rcfg.showsActivityIndicator = YES;
        rcfg.baseBackgroundColor = UIColor.systemOrangeColor;
    } else if (self.rootModule.lastRunPassed) {
        rcfg.title = @"Root Proven · Run Again";
        rcfg.image = [UIImage systemImageNamed:@"checkmark.shield.fill"];
        rcfg.showsActivityIndicator = NO;
        rcfg.baseBackgroundColor = UIColor.systemGreenColor;
    } else {
        rcfg.title = @"Root (launchd RemoteCall)";
        rcfg.image = [UIImage systemImageNamed:@"lock.open.fill"];
        rcfg.showsActivityIndicator = NO;
        rcfg.baseBackgroundColor = UIColor.systemOrangeColor;
    }
    self.rootButton.configuration = rcfg;
    self.rootButton.enabled = !self.jobRunning;

    UIButtonConfiguration *scfg = self.spawnButton.configuration ?: [UIButtonConfiguration filledButtonConfiguration];
    if (self.jobRunning) {
        BOOL runningSpawn = [self.runningModuleID isEqualToString:self.spawnModule.identifier];
        scfg.title = runningSpawn ? @"Running Root Spawn Probe…" : @"Pipeline Running…";
        scfg.image = nil;
        scfg.showsActivityIndicator = YES;
        scfg.baseBackgroundColor = UIColor.systemPurpleColor;
    } else if (self.spawnModule.lastRunPassed) {
        scfg.title = @"Root Spawn Proven · Run Again";
        scfg.image = [UIImage systemImageNamed:@"checkmark.shield.fill"];
        scfg.showsActivityIndicator = NO;
        scfg.baseBackgroundColor = UIColor.systemGreenColor;
    } else {
        scfg.title = @"Root Spawn & Sileo Probe";
        scfg.image = [UIImage systemImageNamed:@"hammer.fill"];
        scfg.showsActivityIndicator = NO;
        scfg.baseBackgroundColor = UIColor.systemPurpleColor;
    }
    self.spawnButton.configuration = scfg;
    self.spawnButton.enabled = !self.jobRunning;

    UIButtonConfiguration *slcfg = self.sileoButton.configuration ?: [UIButtonConfiguration filledButtonConfiguration];
    if (self.jobRunning) {
        BOOL runningSileo = [self.runningModuleID isEqualToString:self.sileoModule.identifier];
        slcfg.title = runningSileo ? @"Staging & Launching Sileo…" : @"Pipeline Running…";
        slcfg.image = nil;
        slcfg.showsActivityIndicator = YES;
        slcfg.baseBackgroundColor = UIColor.systemTealColor;
    } else if (self.sileoModule.lastRunPassed) {
        slcfg.title = @"Sileo Launched · Run Again";
        slcfg.image = [UIImage systemImageNamed:@"checkmark.shield.fill"];
        slcfg.showsActivityIndicator = NO;
        slcfg.baseBackgroundColor = UIColor.systemGreenColor;
    } else {
        slcfg.title = @"Stage & Launch Sileo";
        slcfg.image = [UIImage systemImageNamed:@"shippingbox.fill"];
        slcfg.showsActivityIndicator = NO;
        slcfg.baseBackgroundColor = UIColor.systemTealColor;
    }
    self.sileoButton.configuration = slcfg;
    self.sileoButton.enabled = !self.jobRunning;
}

- (void)krwButtonTapped {
    if (self.jobRunning) return;
    [self startModules:@[self.krwModule]];
}

- (void)rootButtonTapped {
    if (self.jobRunning) return;
    if (krw_is_ready()) {
        [self startModules:@[self.rootModule]];
    } else {
        [self startModules:@[self.krwModule, self.rootModule]];
    }
}

- (void)spawnButtonTapped {
    if (self.jobRunning) return;
    if (krw_is_ready()) {
        [self startModules:@[self.spawnModule]];
    } else {
        [self startModules:@[self.krwModule, self.spawnModule]];
    }
}

- (void)sileoButtonTapped {
    if (self.jobRunning) return;
    if (krw_is_ready()) {
        [self startModules:@[self.sileoModule]];
    } else {
        [self startModules:@[self.krwModule, self.sileoModule]];
    }
}

- (void)scheduleAutoRunFromArguments {
    NSMutableArray<NSString *> *wanted = [NSMutableArray array];
    BOOL runAll = NO;
    for (NSString *arg in NSProcessInfo.processInfo.arguments) {
        if ([arg hasPrefix:@"--run="]) {
            [wanted addObject:[arg substringFromIndex:6]];
        } else if ([arg isEqualToString:@"--run-all"]) {
            runAll = YES;
        }
    }
    if (!wanted.count && !runAll) return;

    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        NSMutableArray<id<KPTestModule>> *queue = [NSMutableArray array];
        if (runAll) {
            for (id<KPTestModule> module in self.modules) {
                BOOL excl = [module respondsToSelector:@selector(excludedFromRunAll)] && module.excludedFromRunAll;
                if (!excl) [queue addObject:module];
            }
        } else {
            for (NSString *identifier in wanted) {
                for (id<KPTestModule> module in self.modules) {
                    if ([module.identifier isEqualToString:identifier] && ![queue containsObject:module]) {
                        [queue addObject:module];
                    }
                }
            }
        }
        if (queue.count) {
            [self startModules:queue];
        }
    });
}

- (void)startModules:(NSArray<id<KPTestModule>> *)modules {
    if (self.jobRunning || !modules.count) return;
    self.jobRunning = YES;
    self.runningModuleID = modules.firstObject.identifier;
    [self.statusView updateWithState:KPStatusStateRunning
                               title:@"Running"
                              detail:modules.count == 1 ? modules.firstObject.title : @"Stage 3 probe sweep"];
    [self refreshPipelineAndButton];
    [self.tableView reloadData];

    NSArray<id<KPTestModule>> *queue = [modules copy];
    NSMutableArray<NSString *> *failures = [NSMutableArray array];
    dispatch_async(self.workQueue, ^{
        for (id<KPTestModule> module in queue) {
            [KPLog.shared clearBreadcrumb];
            dispatch_async(dispatch_get_main_queue(), ^{
                self.runningModuleID = module.identifier;
                [self.statusView updateWithState:KPStatusStateRunning
                                           title:@"Running"
                                          detail:module.title];
                [self refreshPipelineAndButton];
                [self.tableView reloadData];
            });
            @try {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"module:%@:start", module.identifier]];
                NSString *report = nil;
                @try {
                    report = [module runReport];
                } @catch (NSException *exception) {
                    [KPLog.shared appendFormat:@"EXCEPTION in module %@: %@", module.identifier, exception.reason];
                    report = [NSString stringWithFormat:@"VERDICT: EXCEPTION (%@)", exception.reason];
                }
                if (!report.length) {
                    [NSException raise:@"KPEmptyReport" format:@"%@ returned empty", module.identifier];
                }
                [KPLog.shared appendFormat:@"\n=== %@ [%@] ===\n%@", module.title, module.identifier, report];
                if ([report containsString:@"VERDICT: KRW_INIT_FAIL"] ||
                    [report containsString:@"VERDICT: KRW_PROBE_FAIL"] ||
                    [report containsString:@"VERDICT: KRW_UNSUPPORTED_TARGET"] ||
                    [report containsString:@"VERDICT: KRW_CLEANUP_FAIL"]) {
                    [failures addObject:[NSString stringWithFormat:@"%@ failed", module.title]];
                }
                NSError *saveError = nil;
                NSURL *savedURL = [KPReportStore saveReport:report identifier:module.identifier error:&saveError];
                if (savedURL) {
                    [KPLog.shared appendFormat:@"Report saved: %@", savedURL.lastPathComponent];
                } else {
                    [failures addObject:[NSString stringWithFormat:@"%@: %@", module.title, saveError.localizedDescription]];
                }
            } @catch (NSException *exception) {
                NSString *reason = exception.reason ?: exception.name;
                [failures addObject:[NSString stringWithFormat:@"%@: %@", module.title, reason]];
                [KPLog.shared appendFormat:@"Module %@ failed: %@", module.identifier, reason];
            }
        }
        [KPLog.shared clearBreadcrumb];
        BOOL ranRoot = [queue containsObject:self.rootModule];
        BOOL ranSpawn = [queue containsObject:self.spawnModule];
        BOOL ranSileo = [queue containsObject:self.sileoModule];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.jobRunning = NO;
            self.runningModuleID = nil;
            if (ranSileo && self.sileoModule.lastRunPassed) {
                [self.statusView updateWithState:KPStatusStateSuccess
                                           title:@"Sileo Launched"
                                          detail:self.sileoModule.statusSummary];
            } else if (ranSileo) {
                [self.statusView updateWithState:KPStatusStateIdle
                                           title:@"Sileo Stage Result"
                                          detail:self.sileoModule.statusSummary];
            } else if (ranSpawn && self.spawnModule.lastRunPassed) {
                [self.statusView updateWithState:KPStatusStateSuccess
                                           title:@"Root Spawn Proven (uid=0)"
                                          detail:self.spawnModule.statusSummary];
            } else if (ranSpawn) {
                [self.statusView updateWithState:KPStatusStateIdle
                                           title:@"Root Spawn Probe Result"
                                          detail:self.spawnModule.statusSummary];
            } else if (ranRoot && !self.rootModule.lastRunPassed) {
                [self.statusView updateWithState:KPStatusStateError
                                           title:@"Root Not Proven"
                                          detail:self.rootModule.statusSummary];
            } else if (ranRoot && !failures.count) {
                [self.statusView updateWithState:KPStatusStateSuccess
                                           title:@"Root Ready (launchd)"
                                          detail:self.rootModule.statusSummary];
            } else if (failures.count) {
                [self.statusView updateWithState:KPStatusStateError
                                           title:@"Completed with errors"
                                          detail:failures.firstObject];
            } else if (queue.count == 1 && queue.firstObject == self.krwModule) {
                [self.statusView updateWithState:KPStatusStateSuccess
                                           title:@"KRW Ready"
                                          detail:[NSString stringWithFormat:@"base=0x%llx slide=0x%llx",
                                                  (unsigned long long)self.krwModule.lastKernelBase,
                                                  (unsigned long long)self.krwModule.lastKernelSlide]];
            } else {
                [self.statusView updateWithState:KPStatusStateSuccess
                                           title:@"Complete"
                                          detail:[NSString stringWithFormat:@"%lu report(s) saved", (unsigned long)queue.count]];
            }
            [self refreshPipelineAndButton];
            [self.tableView reloadData];
        });
    });
}

#pragma mark - Table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void)tableView;
    return self.groupedModules.count + 1;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    return section < (NSInteger)self.groupedModules.count ? self.groupedModules[(NSUInteger)section].count : 2;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    (void)tableView;
    if (section >= (NSInteger)self.groupedModules.count || section >= (NSInteger)self.activeSections.count) return @"Logs";
    switch ((KPTestSection)self.activeSections[(NSUInteger)section].integerValue) {
        case KPTestSectionKRW:
            return @"Stage 1 · Kernel R/W (Terminus)";
        case KPTestSectionRoot:
            return @"Stage 2 · Root RemoteCall (24A446)";
        case KPTestSectionStage3BranchB:
            return @"Stage 3 · Branch B (KRW Read Diagnostics)";
        case KPTestSectionStage3BranchA:
            return @"Stage 3 · Branch A (Surface Probes)";
        case KPTestSectionDevice:
            return @"Device & Profile";
        default:
            return @"Diagnostics";
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void)tableView;
    if (section < 0 || section >= (NSInteger)self.groupedModules.count || section >= (NSInteger)self.activeSections.count) return nil;
    KPTestSection sec = (KPTestSection)self.activeSections[(NSUInteger)section].integerValue;
    if (sec == KPTestSectionRoot) {
        return @"Self-test gated RemoteCall into launchd (pid 1, uid 0). Restores thread state and task_exc_guard; retains exception port with a failure-chain server.";
    }
    if (sec == KPTestSectionStage3BranchB) {
        return @"Read-only kernel inspections via active Terminus KRW (24A446).";
    }
    if (sec == KPTestSectionStage3BranchA) {
        return @"Stage 3 Branch A candidate probes from stage3_24a446_roadmap.md.";
    }
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    KPTestCell *cell = [tableView dequeueReusableCellWithIdentifier:@"KPTestCell" forIndexPath:indexPath];
    if (indexPath.section == (NSInteger)self.groupedModules.count) {
        if (indexPath.row == 0) {
            [cell configureWithTitle:@"Full Session Log"
                            subtitle:@"Live terminal transcript"
                                icon:@"doc.plaintext"
                           showsPlay:NO];
        } else {
            [cell configureWithTitle:@"Export Report"
                            subtitle:@"Share transcript and saved reports"
                                icon:@"square.and.arrow.up"
                           showsPlay:NO];
        }
        [cell setRunning:NO];
        [cell setModuleEnabled:YES];
        return cell;
    }

    id<KPTestModule> module = self.groupedModules[(NSUInteger)indexPath.section][(NSUInteger)indexPath.row];
    [cell configureWithTitle:module.title subtitle:module.subtitle icon:module.icon showsPlay:YES];
    BOOL running = self.jobRunning && [self.runningModuleID isEqualToString:module.identifier];
    [cell setRunning:running];
    [cell setModuleEnabled:!self.jobRunning];
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == (NSInteger)self.groupedModules.count) {
        if (indexPath.row == 0) {
            KPLogViewController *logs = [[KPLogViewController alloc] init];
            [self.navigationController pushViewController:logs animated:YES];
        } else {
            [self shareTapped:tableView];
        }
        return;
    }
    if (self.jobRunning) return;
    id<KPTestModule> module = self.groupedModules[(NSUInteger)indexPath.section][(NSUInteger)indexPath.row];
    [self startModules:@[module]];
}

- (void)shareTapped:(id)sender {
    NSError *error = nil;
    NSURL *URL = [KPReportStore createShareURLWithError:&error];
    if (!URL) {
        [self.statusView updateWithState:KPStatusStateError title:@"Export Failed" detail:error.localizedDescription];
        return;
    }
    UIActivityViewController *activity = [[UIActivityViewController alloc] initWithActivityItems:@[URL]
                                                                           applicationActivities:nil];
    if ([sender isKindOfClass:UIBarButtonItem.class]) {
        activity.popoverPresentationController.barButtonItem = sender;
    } else {
        activity.popoverPresentationController.sourceView = self.tableView;
        activity.popoverPresentationController.sourceRect = self.tableView.bounds;
    }
    [self presentViewController:activity animated:YES completion:nil];
}

@end
