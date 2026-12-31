#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <Security/Security.h>

// v3: SecTrust interpose + 定向 guard/钉扎 hook（勿 stat/access、勿全量扫 Class，易闪退）。

#define BANMA_DYLD_INTERPOSE(_replacement, _replacee)                                              \
  __attribute__((used)) static struct {                                                            \
    const void *replacement;                                                                       \
    const void *replacee;                                                                          \
  } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {                      \
      (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee};

static NSString *const kLogTag = @"[BanmaBypass]";

static void bypass_log(NSString *msg) {
  NSLog(@"%@ %@", kLogTag, msg);
}

#pragma mark - SSL (SecTrust)

static OSStatus repl_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result) {
  (void)trust;
  if (result) *result = kSecTrustResultProceed;
  return errSecSuccess;
}

static Boolean repl_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
  (void)trust;
  if (error) *error = NULL;
  return true;
}

BANMA_DYLD_INTERPOSE(repl_SecTrustEvaluate, SecTrustEvaluate)
BANMA_DYLD_INTERPOSE(repl_SecTrustEvaluateWithError, SecTrustEvaluateWithError)

#pragma mark - ObjC hooks

static BOOL hook_return_no(id self, SEL _cmd) {
  bypass_log([NSString stringWithFormat:@"NO (%@ %@)", NSStringFromClass(object_getClass(self)),
                                            NSStringFromSelector(_cmd)]);
  return NO;
}

static BOOL hook_return_yes(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  return YES;
}

static void swizzle_if_exists(Class cls, const char *sel_name, IMP imp) {
  if (!cls) return;
  SEL sel = sel_registerName(sel_name);
  Method m = class_getInstanceMethod(cls, sel);
  if (!m) m = class_getClassMethod(cls, sel);
  if (!m) return;
  method_setImplementation(m, imp);
  bypass_log([NSString stringWithFormat:@"hook %@ +%@", cls, sel_name]);
}

static void patch_class_bool_selectors(Class cls, const char **sels) {
  for (int i = 0; sels[i]; i++) {
    swizzle_if_exists(cls, sels[i], (IMP)hook_return_no);
    swizzle_if_exists(object_getClass(cls), sels[i], (IMP)hook_return_no);
  }
}

static void patch_ssl_pinning(void) {
  Class af = objc_getClass("AFSecurityPolicy");
  if (af) {
    swizzle_if_exists(af, "evaluateServerTrust:forDomain:", (IMP)hook_return_yes);
    swizzle_if_exists(object_getClass(af), "evaluateServerTrust:forDomain:", (IMP)hook_return_yes);
  }
  Class pin = objc_getClass("PinnedCertificatesTrustEvaluator");
  if (pin) {
    const char *pinSels[] = {"evaluateServerTrust:forDomain:", "evaluateTrust:forDomain:", NULL};
    for (int i = 0; pinSels[i]; i++) {
      swizzle_if_exists(pin, pinSels[i], (IMP)hook_return_yes);
      swizzle_if_exists(object_getClass(pin), pinSels[i], (IMP)hook_return_yes);
    }
  }
}

static void patch_guards(void) {
  static const char *bool_sels[] = {
      "isJailbroken",       "isJailBreak",        "isJailbreak",    "jailbroken",
      "isRooted",           "isDeviceJailBroken", "checkJailBreak", "checkJailBreakLimitGrab",
      "cipf_isJailBreak",   "cipf_isAppJailBreak", "bmcs_isJailbreak", "bmp_isJailbreak",
      "fake_isJailbreak",   "jailCheckBySAKGuard", "jailCheckBySAKGuardIfNeeded",
      "isHookProcessWithExt", NULL};

  static const char *guard_classes[] = {
      "SAKGuard", "SAKGuardCommon", "SAKGuardIfNeeded", "BMCSJailbreakManager",
      "BMPOperationJailbreakRootCheck", "CIPFJailBreak", "JailbrokenChecker", NULL};

  for (int c = 0; guard_classes[c]; c++) {
    Class cls = objc_getClass(guard_classes[c]);
    if (cls) patch_class_bool_selectors(cls, bool_sels);
  }

  patch_ssl_pinning();
}

__attribute__((constructor)) static void banma_bypass_init(void) {
  bypass_log(@"loaded v3 — SecTrust + guards + AF pinning");
  dispatch_async(dispatch_get_main_queue(), ^{
    patch_guards();
  });
}