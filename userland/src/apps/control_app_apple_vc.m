/*
 * control_app_apple_vc.m - Apple Account & App Store page for AnnibaleControl.app.
 * Shows compatibility package state, enables the three background services and
 * imports, inspects, or erases FairPlay authorization. Authorization bytes are
 * never logged; only sanitized failure reasons reach the UI.
 */
#import "control_app_client.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

/* Implemented in control_app_download.inc (jb_vc translation unit). */
@interface AnnibalePackageDownload : NSObject <NSURLSessionDataDelegate>
- (instancetype)initForAppleAuth;
- (void)startWithProgress:(void (^)(NSString *, NSUInteger))progress
               completion:(void (^)(BOOL, NSString *))completion;
- (void)cancel;
@end
NSDictionary *AnnAppleAuthPackage(void);
BOOL AnnRemoveAppleAuthDownload(void);
void AnnAppleAuthRefreshLatest(void (^completion)(BOOL ok));
BOOL AnnWriteAppleAuthManifest(void);

/* ANN_APPLE_AUTH_CLIENT_BEGIN */
@implementation AnnibaleAppleAuthState
- (instancetype)init
{
	self = [super init];
	if (self != nil) _version = @"";
	return self;
}
@end

@implementation AnnibaleFairPlayStatus
@end

static NSString *AnnAppleAuthVersionText(id value)
{
	if (![value isKindOfClass:NSString.class]) return nil;
	NSString *version = value;
	if (version.length == 0 || version.length > 64) return nil;
	NSCharacterSet *invalid = [NSCharacterSet characterSetWithCharactersInString:
	    @"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.+~-"].invertedSet;
	if ([version rangeOfCharacterFromSet:invalid].location != NSNotFound) return nil;
	return version;
}

static BOOL AnnAppleAuthResponseOK(NSString *resp)
{
	return resp != nil && ([resp isEqualToString:@"OK"] || [resp hasPrefix:@"OK\n"] || [resp hasPrefix:@"OK "]);
}

static NSDictionary<NSString *, NSString *> *AnnAppleAuthResponseFields(NSString *resp)
{
	if (![resp isKindOfClass:NSString.class] || ![resp hasPrefix:@"OK "]) return nil;
	NSRange nl = [resp rangeOfString:@"\n"];
	NSString *line = nl.location == NSNotFound ? [resp substringFromIndex:3]
	    : [resp substringWithRange:NSMakeRange(3, nl.location - 3)];
	NSMutableDictionary<NSString *, NSString *> *fields = [NSMutableDictionary dictionary];
	for (NSString *token in [line componentsSeparatedByString:@" "]) {
		NSRange eq = [token rangeOfString:@"="];
		if (eq.location == NSNotFound || eq.location == 0) continue;
		fields[[token substringToIndex:eq.location]] = [token substringFromIndex:eq.location + 1];
	}
	return fields;
}

static NSString *AnnAppleAuthFailureMessage(NSString *resp, NSString *err, NSString *fallback)
{
	if (resp.length == 0) return err ?: fallback;
	if ([resp containsString:@"unknown_command"] || [resp containsString:@" unsupported\n"])
		return NSLocalizedString(@"请更新固件后再使用此功能。", nil);
	if ([resp containsString:@"package_busy"]) return NSLocalizedString(@"另一项维护操作正在进行，请稍后重试。", nil);
	if ([resp containsString:@"directory_busy"] || [resp containsString:@"directory_failed"])
		return NSLocalizedString(@"目录正在使用或位置已变化。请刷新后确认目录状态。", nil);
	if ([resp containsString:@"safemode_active"]) return NSLocalizedString(@"请在正常启动后重试。", nil);
	if ([resp containsString:@"permission_denied"]) return NSLocalizedString(@"控制服务无法确认请求来自本应用。", nil);
	if ([resp containsString:@"stage=10"]) return NSLocalizedString(@"可用空间不足，请腾出空间后重试。", nil);
	if ([resp containsString:@"stage=11"] || [resp containsString:@"jb_conflict"])
		return NSLocalizedString(@"目标目录已被占用，原有内容已保留。", nil);
	if ([resp containsString:@"stage=12"]) return NSLocalizedString(@"下载文件未通过校验，请重新下载。", nil);
	if ([resp containsString:@"stage=13"]) return NSLocalizedString(@"软件包的用户数据库初始化失败。", nil);
	if ([resp containsString:@"stage=14"]) return NSLocalizedString(@"软件包管理器注册失败，请检查应用安装服务。", nil);
	if ([resp containsString:@"package_activation_failed"]) return NSLocalizedString(@"文件已安装，开启失败。请检查目录状态。", nil);
	if ([resp containsString:@"jb_not_enabled"]) return NSLocalizedString(@"请先开启无根环境。", nil);
	if ([resp containsString:@"unsupported_layout"] || [resp containsString:@"roothide"])
		return NSLocalizedString(@"兼容包仅支持 Rootless 布局。", nil);
	return fallback;
}

static NSURLSessionConfiguration *AnnFairPlayConfiguration(void)
{
	NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
	cfg.HTTPCookieStorage = nil;
	cfg.HTTPShouldSetCookies = NO;
	cfg.URLCredentialStorage = nil;
	cfg.URLCache = nil;
	cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
	cfg.timeoutIntervalForRequest = 6;
	cfg.timeoutIntervalForResource = 10;
	return cfg;
}

static NSURL *AnnFairPlayURL(NSString *path, NSString *query)
{
	NSURLComponents *components = [NSURLComponents componentsWithString:@"http://127.0.0.1:6968"];
	components.path = path;
	components.query = query;
	return components.URL;
}

static NSString *AnnFairPlayTransportFailure(NSError *error)
{
	if (error.code == NSURLErrorTimedOut) return NSLocalizedString(@"请求超时。", nil);
	return NSLocalizedString(@"无法连接 fairplayd，请先启用该后台服务。", nil);
}

@implementation AnnibaleAppleAuthClient

+ (void)fetchStateWithCompletion:(AnnibaleAppleAuthStateCompletion)completion
{
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		NSString *err = nil;
		NSString *resp = [AnnibaleSettingsClient request:@"GET_APPLE_AUTH" timeout:5 errorOut:&err];
		AnnibaleAppleAuthState *state = nil;
		NSString *failure = nil;
		NSDictionary<NSString *, NSString *> *fields = AnnAppleAuthResponseFields(resp);
		NSString *installed = fields[@"installed"];
		if ([installed isEqualToString:@"0"] || [installed isEqualToString:@"1"]) {
			NSString *version = AnnAppleAuthVersionText(fields[@"version"]) ?: @"";
			BOOL isInstalled = [installed isEqualToString:@"1"];
			if (!isInstalled || version.length > 0) {
				state = [[AnnibaleAppleAuthState alloc] init];
				state.installed = isInstalled;
				state.version = isInstalled ? version : @"";
			}
		}
		if (state == nil) {
			if ([resp containsString:@"unknown_command"]) failure = NSLocalizedString(@"请更新固件后再使用此功能。", nil);
			else if (resp.length == 0) failure = err ?: NSLocalizedString(@"控制服务返回异常响应", nil);
			else failure = NSLocalizedString(@"控制服务返回异常响应", nil);
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(state, failure);
			});
		}
	});
}

+ (void)installWithCompletion:(AnnibaleActionCompletion)completion
{
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		NSString *err = nil;
		/* Installing expands the package inside the rootless store; allow more than the default timeout. */
		NSString *resp = [AnnibaleSettingsClient request:@"INSTALL_APPLE_AUTH" timeout:300 errorOut:&err];
		NSDictionary<NSString *, NSString *> *fields = AnnAppleAuthResponseFields(resp);
		BOOL ok = AnnAppleAuthVersionText(fields[@"version"]) != nil;
		NSString *msg = ok ? nil : AnnAppleAuthFailureMessage(resp, err,
		    NSLocalizedString(@"安装未完成，请检查可用空间和固件版本。", nil));
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	});
}

+ (void)removeWithCompletion:(AnnibaleActionCompletion)completion
{
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		NSString *err = nil;
		NSString *resp = [AnnibaleSettingsClient request:@"REMOVE_APPLE_AUTH" timeout:120 errorOut:&err];
		BOOL ok = AnnAppleAuthResponseOK(resp);
		NSString *msg = ok ? nil : AnnAppleAuthFailureMessage(resp, err,
		    NSLocalizedString(@"卸载未完成，请检查无根环境状态。", nil));
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	});
}

+ (void)fetchFairPlayStatusWithCompletion:(AnnibaleFairPlayStatusCompletion)completion
{
	NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:AnnFairPlayURL(@"/v1/fairplay/status", nil)];
	request.HTTPMethod = @"GET";
	[request setValue:@"no-store" forHTTPHeaderField:@"Cache-Control"];
	NSURLSession *session = [NSURLSession sessionWithConfiguration:AnnFairPlayConfiguration()];
	[[session dataTaskWithRequest:request completionHandler:^(NSData *responseData, NSURLResponse *response, NSError *error) {
		AnnibaleFairPlayStatus *status = nil;
		NSString *failure = nil;
		NSInteger code = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : 0;
		if (error != nil) {
			failure = AnnFairPlayTransportFailure(error);
		} else if (code != 200 || responseData == nil) {
			failure = [NSString stringWithFormat:NSLocalizedString(@"FairPlay 服务返回异常响应（HTTP %ld）。", nil), (long)code];
		} else {
			id json = [NSJSONSerialization JSONObjectWithData:responseData options:0 error:nil];
			NSNumber *ok = [json isKindOfClass:NSDictionary.class] ? json[@"ok"] : nil;
			NSNumber *available = [json isKindOfClass:NSDictionary.class] ? json[@"available"] : nil;
			NSNumber *authorization = [json isKindOfClass:NSDictionary.class] ? json[@"authorization"] : nil;
			NSNumber *credentials = [json isKindOfClass:NSDictionary.class] ? json[@"credentials"] : nil;
			if (![ok isKindOfClass:NSNumber.class] || !ok.boolValue ||
			    ![available isKindOfClass:NSNumber.class] || ![authorization isKindOfClass:NSNumber.class] ||
			    ![credentials isKindOfClass:NSNumber.class] || credentials.longLongValue < 0 ||
			    credentials.longLongValue > 65536) {
				failure = NSLocalizedString(@"FairPlay 服务返回异常响应。", nil);
			} else {
				status = [[AnnibaleFairPlayStatus alloc] init];
				status.available = available.boolValue;
				status.authorized = authorization.boolValue;
				status.credentials = (NSUInteger)credentials.unsignedLongLongValue;
			}
		}
		[session finishTasksAndInvalidate];
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(status, failure);
			});
		}
	}] resume];
}

+ (void)importFairPlayData:(NSData *)data completion:(AnnibaleActionCompletion)completion
{
	if (data.length == 0 || data.length > 2 * 1024 * 1024) {
		if (completion != nil) {
			completion(NO, NO, NO, NSLocalizedString(@"授权文件需为 16 字节 credential 或不超过 2 MB 的 .fpauth 文件。", nil));
		}
		return;
	}
	NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:AnnFairPlayURL(@"/v1/fairplay/import", @"replace=1")];
	request.HTTPMethod = @"POST";
	request.HTTPBody = data;
	[request setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
	[request setValue:@"no-store" forHTTPHeaderField:@"Cache-Control"];
	NSURLSession *session = [NSURLSession sessionWithConfiguration:AnnFairPlayConfiguration()];
	[[session dataTaskWithRequest:request completionHandler:^(NSData *responseData, NSURLResponse *response, NSError *error) {
		/* The authorization bytes are never logged or echoed back. */
		NSInteger code = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : 0;
		BOOL ok = NO;
		NSString *msg = nil;
		if (error != nil) {
			msg = AnnFairPlayTransportFailure(error);
		} else if (code == 200) {
			id json = [NSJSONSerialization JSONObjectWithData:responseData ?: NSData.data options:0 error:nil];
			id flag = [json isKindOfClass:NSDictionary.class] ? json[@"ok"] : nil;
			ok = [flag isKindOfClass:NSNumber.class] && [flag boolValue];
			if (!ok) msg = NSLocalizedString(@"FairPlay 服务返回异常响应。", nil);
		} else if (code == 400) {
			msg = NSLocalizedString(@"授权文件格式无效，无法导入。", nil);
		} else if (code == 415) {
			msg = NSLocalizedString(@"请求被服务拒绝。", nil);
		} else if (code == 0) {
			msg = NSLocalizedString(@"无法连接 fairplayd，请先启用该后台服务。", nil);
		} else {
			msg = [NSString stringWithFormat:NSLocalizedString(@"导入失败（HTTP %ld）。", nil), (long)code];
		}
		[session finishTasksAndInvalidate];
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	}] resume];
}

+ (void)eraseFairPlayWithCompletion:(AnnibaleActionCompletion)completion
{
	NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:AnnFairPlayURL(@"/v1/fairplay/erase", nil)];
	request.HTTPMethod = @"POST";
	request.HTTPBody = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
	[request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
	[request setValue:@"no-store" forHTTPHeaderField:@"Cache-Control"];
	NSURLSession *session = [NSURLSession sessionWithConfiguration:AnnFairPlayConfiguration()];
	[[session dataTaskWithRequest:request completionHandler:^(NSData *responseData, NSURLResponse *response, NSError *error) {
		NSInteger code = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : 0;
		BOOL ok = NO;
		NSString *msg = nil;
		if (error != nil) {
			msg = AnnFairPlayTransportFailure(error);
		} else if (code == 200) {
			id json = [NSJSONSerialization JSONObjectWithData:responseData ?: NSData.data options:0 error:nil];
			id flag = [json isKindOfClass:NSDictionary.class] ? json[@"ok"] : nil;
			ok = [flag isKindOfClass:NSNumber.class] && [flag boolValue];
			if (!ok) msg = NSLocalizedString(@"FairPlay 服务返回异常响应。", nil);
		} else if (code == 400 || code == 415) {
			msg = NSLocalizedString(@"请求被服务拒绝。", nil);
		} else if (code == 0) {
			msg = NSLocalizedString(@"无法连接 fairplayd，请先启用该后台服务。", nil);
		} else {
			msg = [NSString stringWithFormat:NSLocalizedString(@"清除失败（HTTP %ld）。", nil), (long)code];
		}
		[session finishTasksAndInvalidate];
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	}] resume];
}

@end
/* ANN_APPLE_AUTH_CLIENT_END */

/* Service program basenames published by the compatibility package. */
static NSString *const AnnAppleServiceBasenames[3] = {
	@"idroid-anisetted",
	@"idroid-nacd",
	@"idroid-fairplayd",
};

enum {
	AnnAppleSectionStatus = 0,
	AnnAppleSectionPackage = 1,
	AnnAppleSectionServices = 2,
	AnnAppleSectionFairPlay = 3,
};

#pragma mark - Apple Account & App Store View Controller

@interface AnnibaleAppleAuthViewController () <UIDocumentPickerDelegate>
@end

@implementation AnnibaleAppleAuthViewController {
	AnnibaleSafeModeState *_sm;
	AnnibaleJBState *_jb;
	NSArray<AnnibaleJBDaemonEntry *> *_daemons;
	AnnibaleAppleAuthState *_authState;
	NSString *_authError;
	AnnibaleFairPlayStatus *_fairPlay;
	NSString *_fairPlayError;
	AnnibalePackageDownload *_download;
	NSString *_progressText;
	NSString *_activity;
	BOOL _ready;
	BOOL _refreshing;
	BOOL _fairPlayBusy;
}

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = NSLocalizedString(@"Apple 账户与 App Store", nil);
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
	self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
	    initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(reloadState)];
	_sm = [AnnibaleSettingsClient sharedClient].safeModeState;
	_jb = [AnnibaleSettingsClient sharedClient].jbState;
	_daemons = @[];
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self reloadState];
}

- (void)viewDidDisappear:(BOOL)animated
{
	[super viewDidDisappear:animated];
	[_download cancel];
}

- (BOOL)isBusy
{
	return _download != nil || _activity != nil || _fairPlayBusy;
}

- (void)updateChrome
{
	self.navigationItem.rightBarButtonItem.enabled = !_refreshing && ![self isBusy];
}

- (BOOL)rootlessReady
{
	return _ready && _jb.jbLinked && _jb.jbEnabled && !_sm.active && _jb.layout == 2;
}

- (void)showAlertTitle:(NSString *)title message:(nullable NSString *)msg
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:title message:msg
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)reloadState
{
	if (_refreshing || [self isBusy]) return;
	_refreshing = YES;
	[self updateChrome];
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	__weak typeof(self) weakSelf = self;
	[client refreshExtendedStateWithCompletion:^(BOOL ok) {
		typeof(self) owner = weakSelf;
		if (!owner) return;
		owner->_ready = ok;
		owner->_sm = client.safeModeState;
		owner->_jb = client.jbState;
		void (^loadApple)(void) = ^{
			AnnAppleAuthRefreshLatest(^(__unused BOOL latestOk) {
				[AnnibaleAppleAuthClient fetchStateWithCompletion:^(AnnibaleAppleAuthState *state, NSString *error) {
					typeof(self) owner2 = weakSelf;
					if (!owner2) return;
					owner2->_authState = state;
					owner2->_authError = error;
					[AnnibaleAppleAuthClient fetchFairPlayStatusWithCompletion:^(AnnibaleFairPlayStatus *status, NSString *statusError) {
						typeof(self) owner3 = weakSelf;
						if (!owner3) return;
						owner3->_fairPlay = status;
						owner3->_fairPlayError = statusError;
						owner3->_refreshing = NO;
						[owner3 updateChrome];
						[owner3.tableView reloadData];
					}];
				}];
			});
		};
		if (ok && owner->_jb.jbLinked) {
			[client fetchJBDaemonsWithCompletion:^(NSArray<AnnibaleJBDaemonEntry *> *entries, __unused NSString *err) {
				typeof(self) owner2 = weakSelf;
				if (!owner2) return;
				owner2->_daemons = entries ?: @[];
				loadApple();
			}];
		} else {
			owner->_daemons = @[];
			loadApple();
		}
	}];
}

- (void)reloadFairPlayOnly
{
	[AnnibaleAppleAuthClient fetchFairPlayStatusWithCompletion:^(AnnibaleFairPlayStatus *status, NSString *error) {
		self->_fairPlay = status;
		self->_fairPlayError = error;
		[self updateChrome];
		[self.tableView reloadData];
	}];
}

- (AnnibaleJBDaemonEntry *)serviceEntryForBasename:(NSString *)basename
{
	for (AnnibaleJBDaemonEntry *entry in _daemons) {
		if ([entry.program.lastPathComponent isEqualToString:basename]) return entry;
	}
	return nil;
}

- (NSString *)installTitleForManifest:(nullable NSDictionary *)manifest
{
	if (_authState.installed) {
		if (manifest != nil && ![_authState.version isEqualToString:manifest[@"version"]])
			return NSLocalizedString(@"更新兼容包", nil);
		return NSLocalizedString(@"重新安装兼容包", nil);
	}
	return NSLocalizedString(@"下载并安装兼容包", nil);
}

- (void)packageActionTapped
{
	if (_download != nil) {
		[_download cancel];
		self.navigationItem.rightBarButtonItem.enabled = NO;
		return;
	}
	if ([self isBusy] || _refreshing) return;
	NSDictionary *manifest = AnnAppleAuthPackage();
	if (manifest == nil) {
		[self showAlertTitle:NSLocalizedString(@"无法获取最新兼容包", nil)
		             message:NSLocalizedString(@"无法获取最新兼容包信息。请检查网络后刷新重试。", nil)];
		return;
	}
	if (![self rootlessReady]) {
		[self showAlertTitle:NSLocalizedString(@"不满足开启条件", nil)
		             message:NSLocalizedString(@"请先在「无根环境与插件管理」中开启无根环境后重试。", nil)];
		return;
	}
	NSString *message = [NSString stringWithFormat:NSLocalizedString(@"将从 GitHub 的 iola1999/hackios-redmi-k90-iauth 发布页下载版本 %@（%.2f MB）。下载后校验文件大小与 SHA-256，再安装到无根环境。", nil),
	    manifest[@"version"], [manifest[@"size"] doubleValue] / 1e6];
	UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"确认安装兼容包？", nil)
	    message:message preferredStyle:UIAlertControllerStyleAlert];
	[alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:nil]];
	[alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"下载并安装", nil) style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
		[self startTransfer];
	}]];
	[self presentViewController:alert animated:YES completion:nil];
}

- (void)startTransfer
{
	if ([self isBusy] || _refreshing) return;
	_download = [[AnnibalePackageDownload alloc] initForAppleAuth];
	_progressText = NSLocalizedString(@"正在检查已有下载…", nil);
	[self updateChrome];
	[self.tableView reloadData];
	__weak typeof(self) weakSelf = self;
	[_download startWithProgress:^(NSString *name, NSUInteger pct) {
		typeof(self) owner = weakSelf;
		if (!owner) return;
		owner->_progressText = [NSString stringWithFormat:@"%@ · %lu%%", name, (unsigned long)pct];
		NSIndexPath *row = [NSIndexPath indexPathForRow:0 inSection:AnnAppleSectionPackage];
		[owner.tableView reloadRowsAtIndexPaths:@[row] withRowAnimation:UITableViewRowAnimationNone];
	} completion:^(BOOL ok, NSString *failure) {
		typeof(self) owner = weakSelf;
		if (!owner) return;
		owner->_download = nil;
		owner->_progressText = nil;
		if (ok && owner.view.window) {
			[owner installVerifiedPackage];
			return;
		}
		[owner updateChrome];
		[owner.tableView reloadData];
		if (failure && owner.view.window) {
			[owner showAlertTitle:NSLocalizedString(@"下载未完成", nil) message:failure];
		}
	}];
}

- (void)installVerifiedPackage
{
	NSString *version = AnnAppleAuthPackage()[@"version"] ?: @"";
	if (!AnnWriteAppleAuthManifest()) {
		[self showAlertTitle:NSLocalizedString(@"安装失败", nil)
		             message:NSLocalizedString(@"无法保存已校验的文件。请检查设备的可用空间。", nil)];
		return;
	}
	_activity = NSLocalizedString(@"正在安装兼容包…", nil);
	[self updateChrome];
	[self.tableView reloadData];
	__weak typeof(self) weakSelf = self;
	[AnnibaleAppleAuthClient installWithCompletion:^(BOOL ok, __unused BOOL applied, __unused BOOL reboot, NSString *msg) {
		typeof(self) owner = weakSelf;
		if (!owner) return;
		owner->_activity = nil;
		if (ok) {
			(void)AnnRemoveAppleAuthDownload();
		}
		[owner updateChrome];
		[owner.tableView reloadData];
		[owner reloadState];
		if (!owner.view.window) return;
		if (ok) {
			[owner showAlertTitle:NSLocalizedString(@"兼容包已安装", nil)
			                message:[NSString stringWithFormat:NSLocalizedString(@"已安装版本 %@。", nil), version]];
		} else {
			[owner showAlertTitle:NSLocalizedString(@"安装失败", nil)
			                message:msg ?: NSLocalizedString(@"安装未完成，请检查可用空间和固件版本。", nil)];
		}
	}];
}

- (void)confirmUninstall
{
	if ([self isBusy] || _refreshing || !_authState.installed) return;
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"卸载兼容包？", nil)
	    message:NSLocalizedString(@"将停止 Apple 账户相关的后台服务并移除兼容包安装的文件。无根环境、插件与已导入的授权会保留。", nil)
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:nil]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"确认卸载", nil) style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
		self->_activity = NSLocalizedString(@"正在卸载兼容包…", nil);
		[self updateChrome];
		[self.tableView reloadData];
		__weak typeof(self) weakSelf = self;
		[AnnibaleAppleAuthClient removeWithCompletion:^(BOOL ok, __unused BOOL applied, __unused BOOL reboot, NSString *msg) {
			typeof(self) owner = weakSelf;
			if (!owner) return;
			owner->_activity = nil;
			[owner updateChrome];
			[owner.tableView reloadData];
			[owner reloadState];
			if (!owner.view.window) return;
			if (ok) {
				[owner showAlertTitle:NSLocalizedString(@"兼容包已卸载", nil) message:NSLocalizedString(@"兼容包文件已移除。", nil)];
			} else {
				[owner showAlertTitle:NSLocalizedString(@"卸载失败", nil)
				                message:msg ?: NSLocalizedString(@"卸载未完成，请检查无根环境状态。", nil)];
			}
		}];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (NSString *)daemonErrorText:(nullable NSString *)msg
{
	if ([msg containsString:@"jb_not_enabled"]) return NSLocalizedString(@"请先开启无根环境。", nil);
	if ([msg containsString:@"safemode_active"]) return NSLocalizedString(@"请先退出安全模式。", nil);
	if ([msg containsString:@"daemon_toggle_failed"])
		return NSLocalizedString(@"无法更新后台服务状态，请刷新后重试。", nil);
	NSString *trimmed = [msg stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
	if (trimmed.length == 0 || [trimmed hasPrefix:@"ERR"]) return NSLocalizedString(@"请刷新后重试。", nil);
	return trimmed;
}

- (void)daemonSwitchChanged:(UISwitch *)sw
{
	NSInteger idx = sw.tag;
	if (idx < 0 || idx >= 3) return;
	AnnibaleJBDaemonEntry *d = [self serviceEntryForBasename:AnnAppleServiceBasenames[idx]];
	if (d == nil) {
		sw.on = NO;
		return;
	}
	BOOL target = sw.isOn;
	if (!target) {
		[[AnnibaleSettingsClient sharedClient] setJBDaemonLabel:d.label enabled:NO
		    completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self reloadState];
			if (!ok) [self showAlertTitle:NSLocalizedString(@"停用失败", nil) message:[self daemonErrorText:msg]];
		}];
		return;
	}
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:NSLocalizedString(@"启用后台服务「%@」？", nil), d.label]
	    message:[NSString stringWithFormat:NSLocalizedString(@"将立即运行 %@ 并在正常启动时随无根环境拉起；进入安全模式或停用无根环境时会自动跳过并停止。", nil), d.program]
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:^(__unused UIAlertAction *a) {
		sw.on = NO;
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"确认启用", nil) style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] setJBDaemonLabel:d.label enabled:YES
		    completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self reloadState];
			if (!ok) [self showAlertTitle:NSLocalizedString(@"启用失败", nil) message:[self daemonErrorText:msg]];
		}];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)showFairPlayUnavailable
{
	[self showAlertTitle:NSLocalizedString(@"FairPlay 服务未运行", nil)
	             message:NSLocalizedString(@"请先启用 idroid-fairplayd 后台服务并确认其正在运行。", nil)];
}

- (void)importActionTapped
{
	if ([self isBusy] || _refreshing) return;
	if (_fairPlay == nil) {
		[self showFairPlayUnavailable];
		return;
	}
	NSMutableArray<UTType *> *types = [NSMutableArray array];
	UTType *fpauth = [UTType typeWithFilenameExtension:@"fpauth"];
	if (fpauth != nil) [types addObject:fpauth];
	[types addObject:UTTypeData];
	UIDocumentPickerViewController *picker =
	    [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:NO];
	picker.delegate = self;
	picker.allowsMultipleSelection = NO;
	[self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(__unused UIDocumentPickerViewController *)controller
    didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls
{
	NSURL *url = urls.firstObject;
	if (url == nil || [self isBusy]) return;
	_fairPlayBusy = YES;
	[self updateChrome];
	[self.tableView reloadData];
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		NSData *bytes = nil;
		NSString *failure = nil;
		BOOL scoped = [url startAccessingSecurityScopedResource];
		NSDictionary<NSFileAttributeKey, id> *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:url.path error:nil];
		if (attrs == nil || ![attrs[NSFileType] isEqual:NSFileTypeRegular]) {
			failure = NSLocalizedString(@"请选择有效的授权文件。", nil);
		} else {
			NSNumber *size = attrs[NSFileSize];
			if (![size isKindOfClass:NSNumber.class] || size.unsignedLongLongValue == 0 ||
			    size.unsignedLongLongValue > 2 * 1024 * 1024) {
				failure = NSLocalizedString(@"授权文件需为 16 字节 credential 或不超过 2 MB 的 .fpauth 文件。", nil);
			} else {
				bytes = [NSData dataWithContentsOfURL:url options:0 error:nil];
				if (bytes.length == 0 || bytes.length > 2 * 1024 * 1024) {
					bytes = nil;
					failure = NSLocalizedString(@"无法读取授权文件。", nil);
				}
			}
		}
		if (scoped) [url stopAccessingSecurityScopedResource];
		dispatch_async(dispatch_get_main_queue(), ^{
			if (failure != nil || bytes == nil) {
				self->_fairPlayBusy = NO;
				[self updateChrome];
				[self.tableView reloadData];
				[self showAlertTitle:NSLocalizedString(@"无法导入授权", nil)
				             message:failure ?: NSLocalizedString(@"无法读取授权文件。", nil)];
				return;
			}
			[AnnibaleAppleAuthClient importFairPlayData:bytes completion:^(BOOL ok, __unused BOOL applied, __unused BOOL reboot, NSString *msg) {
				self->_fairPlayBusy = NO;
				[self updateChrome];
				[self.tableView reloadData];
				[self reloadFairPlayOnly];
				if (!self.view.window) return;
				if (ok) {
					[self showAlertTitle:NSLocalizedString(@"授权已导入", nil)
					             message:NSLocalizedString(@"重新下载或安装目标应用后再启动。", nil)];
				} else {
					[self showAlertTitle:NSLocalizedString(@"导入失败", nil)
					             message:msg ?: NSLocalizedString(@"授权文件无法导入。", nil)];
				}
			}];
		});
	});
}

- (void)documentPickerWasCancelled:(__unused UIDocumentPickerViewController *)controller
{
}

- (void)confirmEraseFairPlay
{
	if ([self isBusy] || _refreshing) return;
	if (_fairPlay == nil) {
		[self showFairPlayUnavailable];
		return;
	}
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"清除 FairPlay 授权？", nil)
	    message:NSLocalizedString(@"将删除已导入的授权文件与设备凭据，并清理尚未完成的解密工作文件。已安装的应用不受影响。", nil)
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:nil]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"清除授权", nil) style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
		self->_fairPlayBusy = YES;
		[self updateChrome];
		[self.tableView reloadData];
		[AnnibaleAppleAuthClient eraseFairPlayWithCompletion:^(BOOL ok, __unused BOOL applied, __unused BOOL reboot, NSString *msg) {
			self->_fairPlayBusy = NO;
			[self updateChrome];
			[self.tableView reloadData];
			[self reloadFairPlayOnly];
			if (!self.view.window) return;
			if (ok) {
				[self showAlertTitle:NSLocalizedString(@"授权已清除", nil) message:nil];
			} else {
				[self showAlertTitle:NSLocalizedString(@"清除失败", nil)
				             message:msg ?: NSLocalizedString(@"授权未清除，请稍后重试。", nil)];
			}
		}];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	return 4;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	switch (section) {
	case AnnAppleSectionStatus: return NSLocalizedString(@"当前状态", nil);
	case AnnAppleSectionPackage: return NSLocalizedString(@"兼容包", nil);
	case AnnAppleSectionServices: return NSLocalizedString(@"后台服务", nil);
	default: return NSLocalizedString(@"FairPlay 授权", nil);
	}
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	if (section == AnnAppleSectionStatus) {
		if (!_ready) return nil;
		if ([self rootlessReady] && _jb.injectorInstalled && _jb.tweaksEffective) return nil;
		return NSLocalizedString(@"Apple 账户与 App Store 需要无根环境、ElleKit 与插件注入。请先在「无根环境与插件管理」中完成准备。", nil);
	}
	if (section == AnnAppleSectionPackage) {
		return NSLocalizedString(@"兼容包从固定发布地址下载，安装前校验文件大小与 SHA-256。", nil);
	}
	if (section == AnnAppleSectionServices) {
		return NSLocalizedString(@"启用兼容包的服务后，前往系统「设置」登录 Apple ID，按提示输入密码和双重认证验证码。首次登录会下载账户组件，需要网络连接。之后可打开 App Store 搜索并获取应用。", nil);
	}
	return NSLocalizedString(@"支持从同一 Apple ID 的 Apple Silicon Mac 导出的 .fpauth 授权文件，或从已越狱 iPhone 导出的 16 字节 credential。授权只保存在本机，不会写入日志。", nil);
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	switch (section) {
	case AnnAppleSectionStatus: return 4;
	case AnnAppleSectionPackage: return 2;
	case AnnAppleSectionServices: return 3;
	default: return 6;
	}
}

- (UITableViewCell *)statusCellWithText:(NSString *)text secondary:(nullable NSString *)secondary
{
	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
	cell.selectionStyle = UITableViewCellSelectionStyleNone;
	UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
	cfg.text = text;
	cfg.secondaryText = secondary;
	cfg.secondaryTextProperties.numberOfLines = 0;
	cell.contentConfiguration = cfg;
	return cell;
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	if (indexPath.section == AnnAppleSectionStatus) {
		NSString *title = nil;
		NSString *secondary = nil;
		if (indexPath.row == 0) {
			title = NSLocalizedString(@"兼容包", nil);
			if (_authState != nil) {
				if (_authState.installed && _authState.version.length > 0)
					secondary = [NSString stringWithFormat:NSLocalizedString(@"已安装版本 %@", nil), _authState.version];
				else if (_authState.installed) secondary = NSLocalizedString(@"已安装", nil);
				else secondary = NSLocalizedString(@"未安装", nil);
			} else if (_authError.length > 0) {
				secondary = NSLocalizedString(@"状态不可用", nil);
			} else {
				secondary = NSLocalizedString(@"正在读取…", nil);
			}
		} else if (indexPath.row == 1) {
			title = NSLocalizedString(@"无根环境", nil);
			if (!_ready) secondary = NSLocalizedString(@"请刷新以获取当前状态。", nil);
			else if (_jb.prefixInUse) secondary = NSLocalizedString(@"目录已占用", nil);
			else if (!_jb.jbPresent) secondary = NSLocalizedString(@"未安装", nil);
			else if (!_jb.jbLinked) secondary = NSLocalizedString(@"非 Rootless 布局", nil);
			else if (_jb.layout != 2) secondary = NSLocalizedString(@"需使用 Irisin Rootless 布局", nil);
			else if (!_jb.jbEnabled) secondary = NSLocalizedString(@"已安装，未启用", nil);
			else secondary = NSLocalizedString(@"已就绪", nil);
		} else if (indexPath.row == 2) {
			title = NSLocalizedString(@"插件注入", nil);
			if (!_ready) secondary = NSLocalizedString(@"请刷新以获取当前状态。", nil);
			else if (_jb.tweaksEffective) secondary = NSLocalizedString(@"已开启", nil);
			else if (_jb.tweaksEnabled) secondary = NSLocalizedString(@"已开启，尚未生效", nil);
			else secondary = NSLocalizedString(@"已关闭", nil);
		} else {
			title = @"ElleKit";
			if (!_ready) secondary = NSLocalizedString(@"请刷新以获取当前状态。", nil);
			else secondary = _jb.injectorInstalled ? NSLocalizedString(@"已就绪", nil) : NSLocalizedString(@"未安装", nil);
		}
		return [self statusCellWithText:title secondary:secondary];
	}

	if (indexPath.section == AnnAppleSectionPackage) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cfg.secondaryTextProperties.numberOfLines = 0;
		if (indexPath.row == 0) {
			NSDictionary *manifest = AnnAppleAuthPackage();
			if (_download != nil) {
				cfg.text = NSLocalizedString(@"取消下载", nil);
				cfg.textProperties.color = UIColor.systemRedColor;
				cfg.secondaryText = _progressText ?: NSLocalizedString(@"正在检查已有下载…", nil);
				cell.userInteractionEnabled = YES;
			} else if (_activity != nil) {
				cfg.text = _activity;
				cfg.textProperties.color = UIColor.tertiaryLabelColor;
				cell.userInteractionEnabled = NO;
			} else if (!_ready || _refreshing) {
				cfg.text = [self installTitleForManifest:manifest];
				cfg.secondaryText = NSLocalizedString(@"请刷新以获取当前状态。", nil);
				cfg.textProperties.color = UIColor.tertiaryLabelColor;
				cell.userInteractionEnabled = NO;
			} else if (manifest == nil) {
				cfg.text = [self installTitleForManifest:nil];
				cfg.secondaryText = NSLocalizedString(@"无法获取最新兼容包信息", nil);
				cfg.textProperties.color = UIColor.tertiaryLabelColor;
				cell.userInteractionEnabled = NO;
			} else if (![self rootlessReady]) {
				cfg.text = [self installTitleForManifest:manifest];
				cfg.secondaryText = NSLocalizedString(@"请先开启无根环境。", nil);
				cfg.textProperties.color = UIColor.tertiaryLabelColor;
				cell.userInteractionEnabled = NO;
			} else {
				cfg.text = [self installTitleForManifest:manifest];
				cfg.secondaryText = [NSString stringWithFormat:NSLocalizedString(@"版本 %@ · %.1f MB", nil),
				    manifest[@"version"], [manifest[@"size"] doubleValue] / 1e6];
				BOOL enabled = ![self isBusy];
				cfg.textProperties.color = enabled ? UIColor.systemBlueColor : UIColor.tertiaryLabelColor;
				cell.userInteractionEnabled = enabled;
			}
		} else {
			BOOL enabled = _ready && !_refreshing && ![self isBusy] && _authState.installed;
			cfg.text = NSLocalizedString(@"卸载兼容包", nil);
			cfg.textProperties.color = enabled ? UIColor.systemRedColor : UIColor.tertiaryLabelColor;
			cell.userInteractionEnabled = enabled;
		}
		cell.contentConfiguration = cfg;
		return cell;
	}

	if (indexPath.section == AnnAppleSectionServices) {
		NSArray<NSString *> *titles = @[
			NSLocalizedString(@"Anisette 认证服务", nil),
			NSLocalizedString(@"NAC 签名服务", nil),
			NSLocalizedString(@"FairPlay 解密服务", nil),
		];
		NSString *basename = AnnAppleServiceBasenames[indexPath.row];
		AnnibaleJBDaemonEntry *entry = [self serviceEntryForBasename:basename];
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = titles[(NSUInteger)indexPath.row];
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cfg.secondaryTextProperties.numberOfLines = 0;
		if (!_ready) {
			cfg.secondaryText = basename;
		} else if (entry == nil) {
			cfg.secondaryText = [NSString stringWithFormat:@"%@ · %@", basename, NSLocalizedString(@"未发现服务", nil)];
		} else {
			NSString *stateText = nil;
			if (!entry.enabled) stateText = NSLocalizedString(@"未启用", nil);
			else if (entry.running) stateText = [NSString stringWithFormat:NSLocalizedString(@"运行中 (PID %d)", nil), entry.pid];
			else stateText = NSLocalizedString(@"已启用，未运行", nil);
			cfg.secondaryText = [NSString stringWithFormat:@"%@ · %@", basename, stateText];
		}
		cell.contentConfiguration = cfg;
		UISwitch *sw = [[UISwitch alloc] init];
		sw.tag = indexPath.row;
		sw.on = entry.enabled;
		sw.enabled = _ready && !_refreshing && ![self isBusy] && entry != nil &&
		    (!_sm.active || entry.enabled) && (_jb.jbEnabled || entry.enabled);
		[sw addTarget:self action:@selector(daemonSwitchChanged:) forControlEvents:UIControlEventValueChanged];
		cell.accessoryView = sw;
		return cell;
	}

	NSInteger row = indexPath.row;
	if (row <= 3) {
		NSString *title = nil;
		NSString *secondary = nil;
		if (row == 0) {
			title = NSLocalizedString(@"FairPlay 服务", nil);
			if (_fairPlay != nil) secondary = NSLocalizedString(@"运行中", nil);
			else if (_fairPlayError.length > 0) secondary = _fairPlayError;
			else secondary = NSLocalizedString(@"正在读取…", nil);
		} else if (row == 1) {
			title = NSLocalizedString(@"解密可用性", nil);
			secondary = _fairPlay != nil ? (_fairPlay.available ? NSLocalizedString(@"可用", nil) : NSLocalizedString(@"不可用", nil)) : @"—";
		} else if (row == 2) {
			title = NSLocalizedString(@"授权文件", nil);
			secondary = _fairPlay != nil ? (_fairPlay.authorized ? NSLocalizedString(@"已导入", nil) : NSLocalizedString(@"未导入", nil)) : @"—";
		} else {
			title = NSLocalizedString(@"设备凭据", nil);
			secondary = _fairPlay != nil ? [NSString stringWithFormat:@"%lu", (unsigned long)_fairPlay.credentials] : @"—";
		}
		return [self statusCellWithText:title secondary:secondary];
	}

	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
	UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
	if (row == 4) {
		if (_fairPlayBusy) {
			cfg.text = NSLocalizedString(@"正在导入授权…", nil);
			cfg.textProperties.color = UIColor.tertiaryLabelColor;
			cell.userInteractionEnabled = NO;
		} else {
			cfg.text = NSLocalizedString(@"导入 FairPlay 授权文件", nil);
			BOOL enabled = _ready && !_refreshing && ![self isBusy];
			cfg.textProperties.color = enabled ? UIColor.systemBlueColor : UIColor.tertiaryLabelColor;
			cell.userInteractionEnabled = enabled;
		}
	} else {
		cfg.text = NSLocalizedString(@"清除 FairPlay 授权", nil);
		BOOL enabled = _ready && !_refreshing && ![self isBusy];
		cfg.textProperties.color = enabled ? UIColor.systemRedColor : UIColor.tertiaryLabelColor;
		cell.userInteractionEnabled = enabled;
	}
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section == AnnAppleSectionPackage) {
		if (indexPath.row == 0) [self packageActionTapped];
		else [self confirmUninstall];
	} else if (indexPath.section == AnnAppleSectionFairPlay) {
		if (indexPath.row == 4) [self importActionTapped];
		else if (indexPath.row == 5) [self confirmEraseFairPlay];
	}
}

@end
