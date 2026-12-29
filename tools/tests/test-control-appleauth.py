#!/usr/bin/env python3
"""Host tests for the K90 control Apple Account page.

Covers:
1. appleauth.json validation and the fixed package download/cancel/verify flow
   (stage permissions, SHA-256, reuse, corrupt-file refresh) using a generated
   fixture manifest; no production digest is hardcoded.
2. GET_APPLE_AUTH / INSTALL_APPLE_AUTH / REMOVE_APPLE_AUTH response parsing and
   sanitized error mapping via a stub settings client.
3. fairplayd loopback client: status/import/erase requests, short timeouts,
   sanitized failure reasons, and 2 MB input limit.
4. Static contracts: ATS local networking, control_app_apple_vc.m registered in
   compile_targets.py, and no authorization content logging.
"""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "userland/src"
APPS = SRC / "apps"

PRELUDE = r'''
#import <Foundation/Foundation.h>
#include <assert.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

enum Scenario { good, badHash, overrun, interrupted, rejected, badRedirect };
static enum Scenario scenario;
static int requests;
static NSData *manifestPayload;
static NSString *const LatestManifestURL = @"https://github.com/iola1999/hackios-redmi-k90-iauth/releases/latest/download/appleauth.json";
void AnnAppleAuthRefreshLatest(void (^completion)(BOOL ok));

static NSString *FixtureURL(void)
{
    return @"https://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v0.7.0-k90.3/com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb";
}

@interface AuthDownloadProtocol : NSURLProtocol
@end
'''

HARNESS = r'''
@implementation AuthDownloadProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request { (void)request; return YES; }
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)startLoading
{
    NSURLRequest *request = self.request;
    NSString *url = request.URL.absoluteString;
    assert([request.HTTPMethod isEqual:@"GET"] && !request.HTTPBody);
    assert(![request valueForHTTPHeaderField:@"Authorization"] && ![request valueForHTTPHeaderField:@"Cookie"]);
    if ([url isEqual:LatestManifestURL]) {
        NSInteger status = manifestPayload.length > 0 ? 200 : 404;
        NSHTTPURLResponse *res = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:status
            HTTPVersion:@"HTTP/1.1" headerFields:@{}];
        [self.client URLProtocol:self didReceiveResponse:res cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        if (manifestPayload.length > 0) [self.client URLProtocol:self didLoadData:manifestPayload];
        [self.client URLProtocolDidFinishLoading:self];
        return;
    }
    requests++;
    if ([url isEqual:FixtureURL()]) {
        NSString *next = scenario == badRedirect ? @"https://other.invalid/file" : @"https://release-assets.githubusercontent.com/example";
        NSHTTPURLResponse *response = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:302
            HTTPVersion:@"HTTP/1.1" headerFields:@{@"Location":next}];
        [self.client URLProtocol:self wasRedirectedToRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:next]]
            redirectResponse:response];
        return;
    }
    assert([url isEqual:@"https://release-assets.githubusercontent.com/example"]);
    NSMutableData *chunk = [NSMutableData dataWithLength:8192];
    memset(chunk.mutableBytes, scenario == badHash ? 'X' : 'Q', chunk.length);
    NSInteger status = scenario == rejected ? 404 : 200;
    NSHTTPURLResponse *res = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:status
        HTTPVersion:@"HTTP/1.1" headerFields:@{}];
    [self.client URLProtocol:self didReceiveResponse:res cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [self.client URLProtocol:self didLoadData:chunk];
    if (scenario == interrupted) return;
    [self.client URLProtocol:self didLoadData:chunk];
    if (scenario == overrun) [self.client URLProtocol:self didLoadData:chunk];
    [self.client URLProtocolDidFinishLoading:self];
}
- (void)stopLoading {}
@end

static void writeManifest(NSData *data)
{
    manifestPayload = [data copy];
    __block BOOL done = NO;
    AnnAppleAuthRefreshLatest(^(__unused BOOL ok) { done = YES; });
    NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:5];
    while (!done && limit.timeIntervalSinceNow > 0) {
        [[NSRunLoop mainRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    }
    assert(done);
}

static void writeManifestDictionary(NSDictionary *dict)
{
    writeManifest([NSJSONSerialization dataWithJSONObject:dict options:0 error:nil]);
}

static void run(enum Scenario test, BOOL expected)
{
    scenario = test;
    AnnibalePackageDownload *transfer = [[AnnibalePackageDownload alloc] initForAppleAuth];
    __block BOOL done = NO;
    __block NSUInteger last = 0;
    [transfer startWithProgress:^(NSString *label, NSUInteger pct) {
        assert([label isEqual:@"Apple 账户兼容包"]);
        assert([NSThread isMainThread] && pct >= last && pct <= 100);
        last = pct;
        if (pct && test == interrupted) [transfer cancel];
    } completion:^(BOOL ok, NSString *message) {
        assert([NSThread isMainThread] && !done && ok == expected);
        if (test == interrupted) assert(message == nil && last > 0 && last < 100);
        else if (!ok) assert(message.length > 0);
        else assert(message == nil);
        done = YES;
    }];
    NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:5];
    while (!done && limit.timeIntervalSinceNow > 0) {
        [[NSRunLoop mainRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    }
    assert(done);
    int fd = AnnOpenStage(NO);
    if (fd >= 0) {
        assert(faccessat(fd, AnnStagePartial, F_OK, 0) != 0);
        close(fd);
    }
}

static void expectInvalid(NSMutableDictionary *manifest)
{
    writeManifestDictionary(manifest);
    assert(AnnAppleAuthPackage() == nil);
}

int main(void)
{
    @autoreleasepool {
        NSString *path = [[[NSBundle mainBundle] resourcePath] stringByAppendingPathComponent:@"appleauth.json"];
        NSData *baseline = [NSData dataWithContentsOfFile:path];
        assert(baseline != nil);
        NSDictionary *valid = [NSJSONSerialization JSONObjectWithData:baseline options:0 error:nil];
        writeManifest(baseline);
        NSDictionary *pkg = AnnAppleAuthPackage();
        assert(pkg != nil && [pkg[@"version"] isEqual:@"0.7.0-k90.3"]);
        assert([pkg[@"name"] isEqual:@"appleauth.deb"]);
        assert([pkg[@"url"] isEqual:@"https://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v0.7.0-k90.3/com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb"]);

        NSArray<NSDictionary<NSString *, id> *> *mutations = @[
            @{@"package": @"com.other"},
            @{@"architecture": @"iphoneos-arm64e"},
            @{@"name": @"com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64e.deb"},
            @{@"version": @"0.7.0 k90"},
            @{@"version": @""},
            @{@"version": @"v0.7.0"},
            @{@"url": @"http://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v0.7.0-k90.3/com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb"},
            @{@"url": @"https://example.invalid/iola1999/hackios-redmi-k90-iauth/releases/download/v0.7.0-k90.3/com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb"},
            @{@"url": @"https://github.com/iola1999/other/releases/download/v0.7.0-k90.3/com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb"},
            @{@"url": @"https://user@github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v0.7.0-k90.3/com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb"},
            @{@"size": @0},
            @{@"size": @(300 * 1024 * 1024)},
            @{@"size": @"16384"},
            @{@"sha256": @"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
            @{@"sha256": @"not-a-digest"},
        ];
        for (NSDictionary<NSString *, id> *change in mutations) {
            NSMutableDictionary *manifest = [valid mutableCopy];
            [manifest addEntriesFromDictionary:change];
            expectInvalid(manifest);
        }
        for (NSString *key in @[@"version", @"package", @"architecture", @"name", @"url", @"size", @"sha256"]) {
            NSMutableDictionary *missingKey = [valid mutableCopy];
            [missingKey removeObjectForKey:key];
            expectInvalid(missingKey);
        }
        writeManifest([@"[]" dataUsingEncoding:NSUTF8StringEncoding]);
        assert(AnnAppleAuthPackage() == nil);

        /* Missing manifest: no download may be attempted. */
        writeManifest(nil);
        assert(AnnAppleAuthPackage() == nil);
        int before = requests;
        run(good, NO);
        assert(requests == before);

        /* Invalid manifest (unparseable) also never downloads. */
        writeManifest([@"{not json" dataUsingEncoding:NSUTF8StringEncoding]);
        assert(AnnAppleAuthPackage() == nil);
        before = requests;
        run(good, NO);
        assert(requests == before);

        writeManifest(baseline);
        assert(AnnAppleAuthPackage() != nil);
        assert(AnnClearDownloads());

        run(badRedirect, NO);
        assert(requests == 1);
        run(badHash, NO);
        assert(requests == 3);
        run(rejected, NO);
        assert(requests == 5);
        run(overrun, NO);
        assert(requests == 7);
        run(interrupted, NO);
        assert(requests == 9);

        int dir = AnnOpenStage(NO);
        assert(dir >= 0);
        assert(faccessat(dir, "appleauth.deb", F_OK, 0) != 0);

        run(good, YES);
        assert(requests == 11);
        struct stat st;
        assert(fstatat(dir, "appleauth.deb", &st, AT_SYMLINK_NOFOLLOW) == 0);
        assert(S_ISREG(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077));
        assert(st.st_size == 16384);
        int file = openat(dir, "appleauth.deb", O_RDONLY | O_NOFOLLOW);
        assert(file >= 0);
        uint8_t data[16384];
        assert(read(file, data, sizeof(data)) == (ssize_t)sizeof(data));
        close(file);
        for (size_t i = 0; i < sizeof(data); i++) assert(data[i] == 'Q');

        /* A verified staged file is reused without another request. */
        run(good, YES);
        assert(requests == 11);

        /* A corrupted staged file is downloaded again and repaired. */
        file = openat(dir, "appleauth.deb", O_RDWR | O_NOFOLLOW);
        assert(file >= 0 && write(file, "Z", 1) == 1);
        close(file);
        run(good, YES);
        assert(requests == 13);
        file = openat(dir, "appleauth.deb", O_RDONLY | O_NOFOLLOW);
        assert(file >= 0 && read(file, data, 1) == 1 && data[0] == 'Q');
        close(file);

        assert(AnnClearDownloads());
        assert(faccessat(dir, "appleauth.deb", F_OK, 0) != 0);
        close(dir);
    }
    return 0;
}
'''


CLIENT_PRELUDE = r'''
#import <Foundation/Foundation.h>
#include <assert.h>

@interface AnnibaleAppleAuthState : NSObject
@property (nonatomic, assign) BOOL installed;
@property (nonatomic, copy) NSString *version;
@end
@interface AnnibaleFairPlayStatus : NSObject
@property (nonatomic, assign) BOOL available;
@property (nonatomic, assign) BOOL authorized;
@property (nonatomic, assign) NSUInteger credentials;
@end
typedef void (^AnnibaleActionCompletion)(BOOL ok, BOOL appliedNow, BOOL needsReboot, NSString *message);
typedef void (^AnnibaleAppleAuthStateCompletion)(AnnibaleAppleAuthState *state, NSString *errorMessage);
typedef void (^AnnibaleFairPlayStatusCompletion)(AnnibaleFairPlayStatus *status, NSString *errorMessage);

@interface AnnibaleAppleAuthClient : NSObject
+ (void)fetchStateWithCompletion:(AnnibaleAppleAuthStateCompletion)completion;
+ (void)installWithCompletion:(AnnibaleActionCompletion)completion;
+ (void)removeWithCompletion:(AnnibaleActionCompletion)completion;
+ (void)fetchFairPlayStatusWithCompletion:(AnnibaleFairPlayStatusCompletion)completion;
+ (void)importFairPlayData:(NSData *)data completion:(AnnibaleActionCompletion)completion;
+ (void)eraseFairPlayWithCompletion:(AnnibaleActionCompletion)completion;
@end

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

@interface FairPlayProtocol : NSURLProtocol
@end
enum FairPlayScenario { fpStatusOK, fpStatusUnavailable, fpStatusBadJSON, fpStatus500,
    fpImportOK, fpImport400, fpImport415, fpImport500, fpEraseOK, fpErase500,
    fpTimeout, fpOffline };
static enum FairPlayScenario fpScenario;
static int fpRequests;
static NSData *fpLastBody;
static NSString *fpLastContentType;
'''


CLIENT_HARNESS = r'''
static NSData *BodyOfRequest(NSURLRequest *req)
{
    if (req.HTTPBody != nil) return req.HTTPBody;
    NSInputStream *stream = req.HTTPBodyStream;
    if (stream == nil) return nil;
    NSMutableData *body = [NSMutableData data];
    uint8_t buf[256];
    [stream open];
    while ([stream hasBytesAvailable]) {
        NSInteger n = [stream read:buf maxLength:sizeof(buf)];
        if (n <= 0) break;
        [body appendBytes:buf length:(NSUInteger)n];
    }
    [stream close];
    return body;
}

@implementation FairPlayProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request { (void)request; return YES; }
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)finishStatus:(NSInteger)code body:(NSString *)body
{
    NSData *data = [body dataUsingEncoding:NSUTF8StringEncoding];
    NSHTTPURLResponse *res = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:code
        HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type":@"application/json"}];
    [self.client URLProtocol:self didReceiveResponse:res cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [self.client URLProtocol:self didLoadData:data];
    [self.client URLProtocolDidFinishLoading:self];
}
- (void)startLoading
{
    NSURLRequest *req = self.request;
    fpRequests++;
    assert(req.URL.port.intValue == 6968 && [req.URL.host isEqual:@"127.0.0.1"]);
    if (fpScenario == fpTimeout || fpScenario == fpOffline) {
        NSInteger code = fpScenario == fpTimeout ? NSURLErrorTimedOut : NSURLErrorCannotConnectToHost;
        [self.client URLProtocol:self didFailWithError:[NSError errorWithDomain:NSURLErrorDomain code:code userInfo:nil]];
        return;
    }
    if ([req.URL.path isEqual:@"/v1/fairplay/status"]) {
        assert([req.HTTPMethod isEqual:@"GET"] && !req.HTTPBody);
        if (fpScenario == fpStatusOK) [self finishStatus:200 body:@"{\"ok\":true,\"available\":true,\"authorization\":true,\"authorization_file\":true,\"credentials\":2}"];
        else if (fpScenario == fpStatusUnavailable) [self finishStatus:200 body:@"{\"ok\":true,\"available\":false,\"authorization\":false,\"credentials\":0}"];
        else if (fpScenario == fpStatusBadJSON) [self finishStatus:200 body:@"not json"];
        else [self finishStatus:500 body:@"{}"];
        return;
    }
    if ([req.URL.path isEqual:@"/v1/fairplay/import"]) {
        assert([req.HTTPMethod isEqual:@"POST"]);
        assert([req.URL.query isEqual:@"replace=1"]);
        fpLastContentType = [req valueForHTTPHeaderField:@"Content-Type"];
        fpLastBody = BodyOfRequest(req);
        assert([fpLastContentType isEqual:@"application/octet-stream"]);
        if (fpScenario == fpImportOK) [self finishStatus:200 body:@"{\"ok\":true,\"kind\":\"credential\"}"];
        else if (fpScenario == fpImport400) [self finishStatus:400 body:@"{\"ok\":false,\"error\":\"invalid authorization size\"}"];
        else if (fpScenario == fpImport415) [self finishStatus:415 body:@"{\"ok\":false,\"error\":\"unsupported media type\"}"];
        else [self finishStatus:500 body:@"{}"];
        return;
    }
    assert([req.URL.path isEqual:@"/v1/fairplay/erase"]);
    assert([req.HTTPMethod isEqual:@"POST"]);
    fpLastContentType = [req valueForHTTPHeaderField:@"Content-Type"];
    fpLastBody = BodyOfRequest(req);
    assert([fpLastContentType isEqual:@"application/json"]);
    assert([fpLastBody isEqual:[@"{}" dataUsingEncoding:NSUTF8StringEncoding]]);
    if (fpScenario == fpEraseOK) [self finishStatus:200 body:@"{\"ok\":true,\"removed\":1}"];
    else [self finishStatus:500 body:@"{}"];
}
- (void)stopLoading {}
@end

static void waitMain(BOOL *flag)
{
    NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:5];
    while (!*flag && limit.timeIntervalSinceNow > 0) {
        [[NSRunLoop mainRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    }
    assert(*flag);
}

static void resetStub(NSString *response, NSString *error)
{
    stubResponse = response;
    stubError = error;
    lastCommand = nil;
    lastTimeout = 0;
}

int main(void)
{
    @autoreleasepool {
        /* GET_APPLE_AUTH parsing */
        __block AnnibaleAppleAuthState *state = nil;
        __block NSString *message = @"sentinel";
        __block BOOL done = NO;
        resetStub(@"OK installed=0 version=\n", nil);
        [AnnibaleAppleAuthClient fetchStateWithCompletion:^(AnnibaleAppleAuthState *s, NSString *e) {
            assert([NSThread isMainThread]); state = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert([lastCommand isEqual:@"GET_APPLE_AUTH"] && lastTimeout == 5);
        assert(state != nil && !state.installed && [state.version isEqual:@""] && message == nil);

        done = NO;
        resetStub(@"OK installed=1 version=0.7.0-k90.3\n", nil);
        [AnnibaleAppleAuthClient fetchStateWithCompletion:^(AnnibaleAppleAuthState *s, NSString *e) {
            state = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(state.installed && [state.version isEqual:@"0.7.0-k90.3"] && message == nil);

        done = NO;
        resetStub(@"ERR 2 unknown_command\n", nil);
        [AnnibaleAppleAuthClient fetchStateWithCompletion:^(AnnibaleAppleAuthState *s, NSString *e) {
            state = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(state == nil && [message isEqual:@"请更新固件后再使用此功能。"]);

        done = NO;
        resetStub(@"OK installed=1 version=\n", nil);
        [AnnibaleAppleAuthClient fetchStateWithCompletion:^(AnnibaleAppleAuthState *s, NSString *e) {
            state = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(state == nil && [message isEqual:@"控制服务返回异常响应"]);

        done = NO;
        resetStub(nil, @"未连接到控制服务 (2)");
        [AnnibaleAppleAuthClient fetchStateWithCompletion:^(AnnibaleAppleAuthState *s, NSString *e) {
            state = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(state == nil && [message isEqual:@"未连接到控制服务 (2)"]);

        /* INSTALL_APPLE_AUTH */
        __block BOOL ok = NO;
        done = NO;
        resetStub(@"OK version=0.7.0-k90.3\n", nil);
        [AnnibaleAppleAuthClient installWithCompletion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            assert([NSThread isMainThread] && a == o && !r); ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(ok && message == nil && [lastCommand isEqual:@"INSTALL_APPLE_AUTH"] && lastTimeout == 300);

        NSArray<NSArray<NSString *> *> *installErrors = @[
            @[@"ERR 16 package_busy\n", @"另一项维护操作正在进行，请稍后重试。"],
            @[@"ERR 22 jb_not_enabled\n", @"请先开启无根环境。"],
            @[@"ERR 2 unsupported_layout\n", @"兼容包仅支持 Rootless 布局。"],
            @[@"ERR 13 permission_denied\n", @"控制服务无法确认请求来自本应用。"],
            @[@"ERR 28 stage=10\n", @"可用空间不足，请腾出空间后重试。"],
            @[@"ERR 95 unsupported\n", @"请更新固件后再使用此功能。"],
            @[@"ERR 1 unrecognized\n", @"安装未完成，请检查可用空间和固件版本。"],
        ];
        for (NSArray<NSString *> *row in installErrors) {
            done = NO;
            resetStub(row[0], nil);
            [AnnibaleAppleAuthClient installWithCompletion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
                ok = o; message = m; done = YES;
            }];
            waitMain(&done);
            assert(!ok && [message isEqual:row[1]]);
        }
        done = NO;
        resetStub(@"OK\n", nil);
        [AnnibaleAppleAuthClient installWithCompletion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(!ok && [message isEqual:@"安装未完成，请检查可用空间和固件版本。"]);

        /* REMOVE_APPLE_AUTH */
        done = NO;
        resetStub(@"OK\n", nil);
        [AnnibaleAppleAuthClient removeWithCompletion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(ok && message == nil && [lastCommand isEqual:@"REMOVE_APPLE_AUTH"] && lastTimeout == 120);

        done = NO;
        resetStub(@"ERR 16 package_busy\n", nil);
        [AnnibaleAppleAuthClient removeWithCompletion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(!ok && [message isEqual:@"另一项维护操作正在进行，请稍后重试。"]);

        /* fairplayd status */
        __block AnnibaleFairPlayStatus *fp = nil;
        done = NO;
        fpScenario = fpStatusOK;
        [AnnibaleAppleAuthClient fetchFairPlayStatusWithCompletion:^(AnnibaleFairPlayStatus *s, NSString *e) {
            assert([NSThread isMainThread]); fp = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(fp != nil && fp.available && fp.authorized && fp.credentials == 2 && message == nil);

        done = NO;
        fpScenario = fpStatusUnavailable;
        [AnnibaleAppleAuthClient fetchFairPlayStatusWithCompletion:^(AnnibaleFairPlayStatus *s, NSString *e) {
            fp = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(fp != nil && !fp.available && !fp.authorized && fp.credentials == 0 && message == nil);

        done = NO;
        fpScenario = fpStatusBadJSON;
        [AnnibaleAppleAuthClient fetchFairPlayStatusWithCompletion:^(AnnibaleFairPlayStatus *s, NSString *e) {
            fp = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(fp == nil && [message isEqual:@"FairPlay 服务返回异常响应。"]);

        done = NO;
        fpScenario = fpStatus500;
        [AnnibaleAppleAuthClient fetchFairPlayStatusWithCompletion:^(AnnibaleFairPlayStatus *s, NSString *e) {
            fp = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(fp == nil && [message isEqual:@"FairPlay 服务返回异常响应（HTTP 500）。"]);

        done = NO;
        fpScenario = fpTimeout;
        [AnnibaleAppleAuthClient fetchFairPlayStatusWithCompletion:^(AnnibaleFairPlayStatus *s, NSString *e) {
            fp = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(fp == nil && [message isEqual:@"请求超时。"]);

        done = NO;
        fpScenario = fpOffline;
        [AnnibaleAppleAuthClient fetchFairPlayStatusWithCompletion:^(AnnibaleFairPlayStatus *s, NSString *e) {
            fp = s; message = e; done = YES;
        }];
        waitMain(&done);
        assert(fp == nil && [message isEqual:@"无法连接 fairplayd，请先启用该后台服务。"]);

        /* import: 16-byte credential */
        NSData *credential = [NSData dataWithBytes:"0123456789abcdef" length:16];
        done = NO;
        fpScenario = fpImportOK;
        fpLastBody = nil;
        [AnnibaleAppleAuthClient importFairPlayData:credential completion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(ok && message == nil);
        assert([fpLastBody isEqual:credential] && [fpLastContentType isEqual:@"application/octet-stream"]);

        done = NO;
        fpScenario = fpImport400;
        [AnnibaleAppleAuthClient importFairPlayData:credential completion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(!ok && [message isEqual:@"授权文件格式无效，无法导入。"]);

        done = NO;
        fpScenario = fpImport415;
        [AnnibaleAppleAuthClient importFairPlayData:credential completion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(!ok && [message isEqual:@"请求被服务拒绝。"]);

        done = NO;
        fpScenario = fpImport500;
        [AnnibaleAppleAuthClient importFairPlayData:credential completion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(!ok && [message isEqual:@"导入失败（HTTP 500）。"]);

        done = NO;
        fpScenario = fpOffline;
        [AnnibaleAppleAuthClient importFairPlayData:credential completion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(!ok && [message isEqual:@"无法连接 fairplayd，请先启用该后台服务。"]);

        int before = fpRequests;
        NSMutableData *tooLarge = [NSMutableData dataWithLength:2 * 1024 * 1024 + 1];
        [AnnibaleAppleAuthClient importFairPlayData:tooLarge completion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        assert(!ok && [message isEqual:@"授权文件需为 16 字节 credential 或不超过 2 MB 的 .fpauth 文件。"]);
        /* Oversize input is rejected synchronously without creating a request. */
        assert(fpRequests == before);

        /* erase */
        done = NO;
        fpScenario = fpEraseOK;
        fpLastBody = nil;
        [AnnibaleAppleAuthClient eraseFairPlayWithCompletion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(ok && message == nil && [fpLastContentType isEqual:@"application/json"]);
        assert([fpLastBody isEqual:[@"{}" dataUsingEncoding:NSUTF8StringEncoding]]);

        done = NO;
        fpScenario = fpErase500;
        [AnnibaleAppleAuthClient eraseFairPlayWithCompletion:^(BOOL o, __unused BOOL a, __unused BOOL r, NSString *m) {
            ok = o; message = m; done = YES;
        }];
        waitMain(&done);
        assert(!ok && [message isEqual:@"清除失败（HTTP 500）。"]);
    }
    return 0;
}
'''


def test_download() -> None:
    if sys.platform != "darwin":
        print("SKIP: download test requires Foundation/CommonCrypto")
        return
    payload = b"Q" * 16384
    manifest = {
        "version": "0.7.0-k90.3",
        "package": "com.annibale.appleauth",
        "architecture": "iphoneos-arm64",
        "name": "com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb",
        "url": "https://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v0.7.0-k90.3/com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb",
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        (temp / "appleauth.json").write_text(json.dumps(manifest))
        code = (APPS / "control_app_download.inc").read_text()
        code = code.replace("/private/var/tmp/annibale-jb-stage", str(temp / "stage"))
        code = code.replace("AnnStageOwner = 501;", f"AnnStageOwner = {os.getuid()};")
        code = code.replace("cfg.URLCredentialStorage = nil;",
                            "cfg.protocolClasses = @[AuthDownloadProtocol.class]; cfg.URLCredentialStorage = nil;")
        assert "cfg.protocolClasses" in code and str(temp / "stage") in code
        (temp / "test.m").write_text(PRELUDE + code + HARNESS)
        subprocess.run(["clang", "-fobjc-arc", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        "-framework", "Foundation", str(temp / "test.m"), "-o", str(temp / "test")], check=True)
        subprocess.run([str(temp / "test")], check=True)
    print("PASS: appleauth manifest validation, staged download, size/SHA-256 checks, cancel and reuse")


def test_client() -> None:
    if sys.platform != "darwin":
        print("SKIP: client test requires Foundation")
        return
    source = (APPS / "control_app_apple_vc.m").read_text()
    begin = source.index("/* ANN_APPLE_AUTH_CLIENT_BEGIN */")
    end = source.index("/* ANN_APPLE_AUTH_CLIENT_END */")
    client = source[begin:end]
    assert "cfg.protocolClasses" not in client
    client = client.replace("cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;",
                            "cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;\n\tcfg.protocolClasses = @[FairPlayProtocol.class];")
    assert "cfg.protocolClasses = @[FairPlayProtocol.class];" in client
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        (temp / "client.m").write_text(CLIENT_PRELUDE + client + CLIENT_HARNESS)
        subprocess.run(["clang", "-fobjc-arc", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        "-framework", "Foundation", str(temp / "client.m"), "-o", str(temp / "client")], check=True)
        subprocess.run([str(temp / "client")], check=True)
    print("PASS: Apple Auth RPC parsing, sanitized errors and fairplayd status/import/erase client")


def test_static_contracts() -> None:
    plist = plistlib.loads((APPS / "control_app.plist").read_bytes())
    ats = plist.get("NSAppTransportSecurity") or {}
    assert ats.get("NSAllowsLocalNetworking") is True, "fairplayd loopback HTTP needs NSAllowsLocalNetworking"
    assert "NSAllowsArbitraryLoads" not in ats, "local networking only"

    targets = (ROOT / "userland/compile_targets.py").read_text()
    start = targets.index('"name": "annibale_control"')
    end = targets.index("},", start)
    block = targets[start:end]
    assert '"src/apps/control_app_apple_vc.m"' in block
    assert '"src/apps/control_app_jb_vc.m"' in block

    apple = (APPS / "control_app_apple_vc.m").read_text()
    assert "NSLog" not in apple and "printf(" not in apple
    assert apple.count('@"http://127.0.0.1:6968"') == 1
    assert 'AnnFairPlayURL(@"/v1/fairplay/status", nil)' in apple
    assert 'AnnFairPlayURL(@"/v1/fairplay/import", @"replace=1")' in apple
    assert 'AnnFairPlayURL(@"/v1/fairplay/erase", nil)' in apple
    assert 'request.HTTPBody = data;' in apple
    assert 'cfg.timeoutIntervalForRequest = 6;' in apple and 'cfg.timeoutIntervalForResource = 10;' in apple
    assert "idroid-anisetted" in apple and "idroid-nacd" in apple and "idroid-fairplayd" in apple
    assert "initForOpeningContentTypes:types asCopy:NO" in apple
    assert "startAccessingSecurityScopedResource" in apple

    main = (APPS / "control_app_main.m").read_text()
    assert '@"Apple 账户与 App Store"' in main
    assert "[[AnnibaleAppleAuthViewController alloc] init]" in main
    assert "if (ls == 1) return 7;" in main

    inc = (APPS / "control_app_irisin.inc").read_text()
    assert "_rootless = YES;" in inc
    assert 'NSLocalizedString(@"Rootless（推荐）", nil)' in inc
    assert 'BOOL rootless = index.row == 0;' in inc

    en = (APPS / "control_l10n/en.lproj/Localizable.strings").read_text()
    for removed in ("RootHide（推荐）", "适合明确要求 Rootless 的软件包。", "默认 RootHide"):
        assert removed not in en and removed not in inc and removed not in main
    print("PASS: ATS, compile target, UI entry, Rootless default and no-logging static contracts")


def main() -> int:
    test_download()
    test_client()
    test_static_contracts()
    print("PASS: control Apple Account tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
