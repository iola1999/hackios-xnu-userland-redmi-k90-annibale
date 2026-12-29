#!/usr/bin/env python3
"""Host checks for OwnGoal install progress (GET_JB_PROGRESS + elapsed timer)."""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"

PRELUDE = r'''
#import <Foundation/Foundation.h>
#include <assert.h>

typedef void (^AnnibaleJBProgressCompletion)(NSInteger step, NSInteger total, BOOL done, NSString *errorMessage);

static NSString *stubResponse;
static NSString *stubError;
static NSString *lastCommand;
static int lastTimeout;

@interface AnnibaleSettingsClient : NSObject
+ (NSString *)request:(NSString *)command timeout:(int)seconds errorOut:(NSString **)errOut;
@end
@implementation AnnibaleSettingsClient
+ (NSString *)request:(NSString *)command timeout:(int)seconds errorOut:(NSString **)errOut
{
    lastCommand = [command copy];
    lastTimeout = seconds;
    if (errOut != NULL) *errOut = stubError;
    return stubResponse;
}
@end

@interface AnnibaleSettingsClient (JBProgress)
- (void)fetchJBProgressWithCompletion:(AnnibaleJBProgressCompletion)completion;
@end
'''

HARNESS = r'''
static void waitMain(BOOL *flag)
{
    NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:5];
    while (!*flag && limit.timeIntervalSinceNow > 0) {
        [[NSRunLoop mainRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    }
    assert(*flag);
}

static void check(NSString *response, NSString *error, NSInteger expStep, NSInteger expTotal, BOOL expDone, BOOL expectError)
{
    stubResponse = response;
    stubError = error;
    lastCommand = nil;
    lastTimeout = 0;
    __block BOOL done = NO;
    __block NSInteger step = -1, total = -1;
    __block BOOL reportedDone = YES;
    __block NSString *message = nil;
    [[AnnibaleSettingsClient new] fetchJBProgressWithCompletion:^(NSInteger s, NSInteger t, BOOL d, NSString *m) {
        assert([NSThread isMainThread]);
        step = s; total = t; reportedDone = d; message = m; done = YES;
    }];
    waitMain(&done);
    assert([lastCommand isEqual:@"GET_JB_PROGRESS"] && lastTimeout == 2);
    assert(step == expStep && total == expTotal && reportedDone == expDone);
    if (expectError) assert(message.length > 0);
    else assert(message == nil);
    if (expectError) {
        assert(step == 0 && total == 0 && !reportedDone);
    }
}

int main(void)
{
    @autoreleasepool {
        check(@"OK step=3 total=12 done=0\n", nil, 3, 12, NO, NO);
        check(@"OK step=0 total=0 done=0\n", nil, 0, 0, NO, NO);
        check(@"OK step=12 total=12 done=1\n", nil, 12, 12, YES, NO);
        check(@"ERR 2 unknown_command\n", nil, 0, 0, NO, YES);
        check(@"OK step=x total=12 done=0\n", nil, 0, 0, NO, YES);
        check(@"OK step=13 total=12 done=0\n", nil, 0, 0, NO, YES);
        check(@"OK step=1 total=3 done=2\n", nil, 0, 0, NO, YES);
        check(@"OK step=1 total=3\n", nil, 0, 0, NO, YES);
        check(@"OK step=-1 total=3 done=0\n", nil, 0, 0, NO, YES);
        check(@"OK step=1 total=3 done=0 extra=1\n", nil, 1, 3, NO, NO);
        check(nil, @"未连接到控制服务 (2)", 0, 0, NO, YES);
        check(@"garbage", nil, 0, 0, NO, YES);
    }
    return 0;
}
'''


def main() -> int:
    if sys.platform != "darwin":
        print("SKIP: requires Foundation")
        return 0
    source = (APPS / "control_app_jb_vc.m").read_text()
    begin = source.index("/* ANN_JB_PROGRESS_CLIENT_BEGIN */")
    end = source.index("/* ANN_JB_PROGRESS_CLIENT_END */")
    code = source[begin:end]
    assert "GET_JB_PROGRESS" in code and "timeout:2" in code
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        (temp / "test.m").write_text(PRELUDE + code + HARNESS)
        subprocess.run(["clang", "-fobjc-arc", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        "-framework", "Foundation", str(temp / "test.m"), "-o", str(temp / "test")], check=True)
        subprocess.run([str(temp / "test")], check=True)

    # UI wiring without compiling UIKit on the host.
    assert "[self startOwnGoalProgress];" in source
    install = source[source.index("- (void)installOwnGoal"):source.index("- (void)chooseIrisinLayout")]
    assert "[self startOwnGoalProgress];" in install
    finish = source[source.index("- (void)finishInstallation"):source.index("- (NSString *)ownGoalActivityText")]
    assert "[self stopOwnGoalTimer];" in finish
    disappear = source[source.index("- (void)viewDidDisappear"):source.index("- (void)setActivity:")]
    assert "[self stopOwnGoalTimer];" in disappear
    start = source[source.index("- (void)startOwnGoalProgress"):source.index("- (void)openManager")]
    assert "scheduledTimerWithTimeInterval:1.0 repeats:YES block:" in start
    assert "[timer invalidate];" in start
    assert "__weak typeof(self) weakSelf = self;" in start
    assert "fetchJBProgressWithCompletion" in source
    assert 'NSLocalizedString(@"已用时 %@ · 步骤 %ld/%ld", nil)' in source
    assert 'NSLocalizedString(@"已用时 %@ · 正在逐文件解包，请勿退出或重试", nil)' in source
    assert "cfg.secondaryTextProperties.numberOfLines = 0;" in source

    en = (APPS / "control_l10n/en.lproj/Localizable.strings").read_text()
    assert '"已用时 %@ · 步骤 %ld/%ld" = "Elapsed %@ · Step %ld/%ld";' in en
    assert '"已用时 %@ · 正在逐文件解包，请勿退出或重试" = "Elapsed %@ · Unpacking files, do not exit or retry";' in en
    print("PASS: GET_JB_PROGRESS parsing and OwnGoal progress timer wiring")
    return 0


if __name__ == "__main__":
    sys.exit(main())
