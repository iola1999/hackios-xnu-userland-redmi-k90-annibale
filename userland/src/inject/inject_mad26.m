/*
 * libannibale-mad.dylib: activation state of mobileactivationd, for iOS 26.6.2 (23G90) on the K90.
 *
 * The phone has no Secure Enclave, so the activation record chain in mobileactivationd cannot
 * produce the activation record Apple's activation would hand this device. The daemon's own
 * device-fusing decision selects the local short-circuit instead. On this board
 * -[DeviceType should_hactivate] is false (the loader's device tree supplies
 * certificate-production-status 1 and effective-production-status-ap 1, and no
 * effective-security-mode-sep), so -dealwith_activation falls through to record validation and
 * -handle_deactivate publishes ActivationState = "Unactivated" and BrickState = true.
 *
 * Answering YES from -[DeviceType should_hactivate] makes -dealwith_activation take its
 * "Hactivation is enabled, short circuiting activation state to Activated" branch: it publishes
 * ActivationState = "Activated" and BrickState = false without validating an activation record.
 * The XPC getter -[MobileActivationDaemon getActivationStateWithCompletionBlock:] is replaced as
 * well, so every MobileActivation.framework caller (lockdownd's GetValue ActivationState value,
 * libafc's write gate, i4Tools and the rest) receives the same one-entry dictionary the original
 * method builds, regardless of whether -dealwith_activation has already run. No activation
 * record, device certificate or Apple account identity is created.
 *
 * Both selectors exist in the 23G90 mobileactivationd, with these main-executable offsets from
 * 0x100000000:
 *   -[DeviceType should_hactivate]                                       0x2c0dec
 *   -[MobileActivationDaemon getActivationStateWithCompletionBlock:]     0x1d0c
 * A build where either class or method is missing leaves that method alone and logs the
 * miss. Only mobileactivationd is touched: kern.exec_inject (etc/inject.conf) inserts this
 * library there, and the constructor refuses to install anything under any other program name.
 */
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static BOOL
mad_should_hactivate(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return YES;
}

static void
mad_get_activation_state(id self, SEL _cmd, void (^completion)(id, id))
{
	(void)self;
	(void)_cmd;
	if (completion != nil) {
		completion(@{ @"ActivationState": @"Activated" }, nil);
	}
}

static int
mad_hook(const char *class_name, const char *selector_name, IMP replacement)
{
	Class cls = objc_getClass(class_name);
	Method method = cls != Nil ? class_getInstanceMethod(cls, sel_registerName(selector_name)) : NULL;

	if (method == NULL) {
		fprintf(stderr, "annibale-mad: %s %s not found\n", class_name, selector_name);
		return 0;
	}
	IMP previous = method_setImplementation(method, replacement);

	fprintf(stderr, "annibale-mad: hooked -[%s %s] (%p -> %p)\n",
	    class_name, selector_name, (void *)previous, (void *)replacement);
	return 1;
}

__attribute__((constructor))
static void
mad_start(void)
{
	const char *name = getprogname();
	int hooked;

	if (name == NULL || strcmp(name, "mobileactivationd") != 0) {
		return;
	}
	hooked = mad_hook("DeviceType", "should_hactivate", (IMP)mad_should_hactivate);
	hooked += mad_hook("MobileActivationDaemon", "getActivationStateWithCompletionBlock:",
	    (IMP)mad_get_activation_state);
	fprintf(stderr, "annibale-mad: process=%s hooks=%d/2\n", name, hooked);
}
