// Sources/Core/KPGoalPipelineView.m
#import "KPGoalPipelineView.h"

@interface KPGoalPipelineView ()
@property (nonatomic, strong) UILabel *krwBadge;
@property (nonatomic, strong) UILabel *rootBadge;
@property (nonatomic, strong) UILabel *jbBadge;
@property (nonatomic, strong) UILabel *detailLabel;
@end

@implementation KPGoalPipelineView

static UILabel *KPCreateStepBadge(void) {
    UILabel *label = [[UILabel alloc] init];
    label.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightSemibold];
    label.textAlignment = NSTextAlignmentCenter;
    label.numberOfLines = 2;
    label.layer.cornerRadius = 10;
    label.layer.cornerCurve = kCACornerCurveContinuous;
    label.layer.masksToBounds = YES;
    label.layer.borderWidth = 1;
    return label;
}

static UILabel *KPCreateArrowLabel(void) {
    UILabel *arrow = [[UILabel alloc] init];
    arrow.text = @"→";
    arrow.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    arrow.textColor = UIColor.tertiaryLabelColor;
    arrow.textAlignment = NSTextAlignmentCenter;
    [arrow setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [arrow setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    return arrow;
}

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
        self.layer.cornerRadius = 14;
        self.layer.cornerCurve = kCACornerCurveContinuous;

        UILabel *heading = [[UILabel alloc] init];
        heading.text = @"TARGET PIPELINE";
        heading.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
        heading.textColor = UIColor.secondaryLabelColor;

        _krwBadge = KPCreateStepBadge();
        _rootBadge = KPCreateStepBadge();
        _jbBadge = KPCreateStepBadge();

        UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[
            _krwBadge, KPCreateArrowLabel(), _rootBadge, KPCreateArrowLabel(), _jbBadge
        ]];
        row.axis = UILayoutConstraintAxisHorizontal;
        row.alignment = UIStackViewAlignmentFill;
        row.distribution = UIStackViewDistributionFill;
        row.spacing = 6;

        _detailLabel = [[UILabel alloc] init];
        _detailLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
        _detailLabel.textColor = UIColor.secondaryLabelColor;
        _detailLabel.numberOfLines = 0;

        UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[heading, row, _detailLabel]];
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        stack.axis = UILayoutConstraintAxisVertical;
        stack.spacing = 8;
        [self addSubview:stack];

        [NSLayoutConstraint activateConstraints:@[
            [_krwBadge.heightAnchor constraintGreaterThanOrEqualToConstant:40],
            [_rootBadge.heightAnchor constraintGreaterThanOrEqualToConstant:40],
            [_jbBadge.heightAnchor constraintGreaterThanOrEqualToConstant:40],
            [_krwBadge.widthAnchor constraintEqualToAnchor:_rootBadge.widthAnchor],
            [_rootBadge.widthAnchor constraintEqualToAnchor:_jbBadge.widthAnchor],
            [stack.topAnchor constraintEqualToAnchor:self.topAnchor constant:12],
            [stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:14],
            [stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-14],
            [stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-12]
        ]];
    }
    return self;
}

static void KPApplyBadgeStyle(UILabel *badge, NSString *name, BOOL ready) {
    badge.text = [NSString stringWithFormat:@"%@\n(%@)", name, ready ? @"Готово" : @"Не готово"];
    if (ready) {
        badge.backgroundColor = [UIColor.systemGreenColor colorWithAlphaComponent:0.16];
        badge.textColor = UIColor.systemGreenColor;
        badge.layer.borderColor = [UIColor.systemGreenColor colorWithAlphaComponent:0.45].CGColor;
    } else {
        badge.backgroundColor = UIColor.tertiarySystemFillColor;
        badge.textColor = UIColor.secondaryLabelColor;
        badge.layer.borderColor = UIColor.separatorColor.CGColor;
    }
}

- (void)updateWithKRWReady:(BOOL)krwReady
               kernelSlide:(uint64_t)kernelSlide
                kernelBase:(uint64_t)kernelBase
                 rootReady:(BOOL)rootReady
                 jailbreak:(BOOL)jailbreakReady
                       uid:(uid_t)uid
                      euid:(uid_t)euid {
    KPApplyBadgeStyle(self.krwBadge, @"KRW", krwReady);
    KPApplyBadgeStyle(self.rootBadge, @"Root", rootReady);
    KPApplyBadgeStyle(self.jbBadge, @"Jailbreak", jailbreakReady);

    if (krwReady && kernelBase) {
        self.detailLabel.text = [NSString stringWithFormat:
            @"uid=%d euid=%d | base=0x%llx slide=0x%llx",
            (int)uid, (int)euid,
            (unsigned long long)kernelBase,
            (unsigned long long)kernelSlide];
    } else {
        self.detailLabel.text = [NSString stringWithFormat:
            @"uid=%d euid=%d | KRW: tap button below to initialize Terminus",
            (int)uid, (int)euid];
    }
}

@end
