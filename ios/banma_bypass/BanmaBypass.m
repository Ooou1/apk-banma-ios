#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <Security/Security.h>

// 仅 SSL 钉扎 + 延迟、窄范围 SAKGuard hook。勿 interpose stat/access（易启动闪退）。

#define BANMA_DYLD_INTERPOSE(_replacement, _replacee)                                              \
  __attribute__((used)) static struct {                                                            \
    const void *replacement;                                                                         \
    const void *replacee;                                                                            \
  } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {                        \
      (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee};

static NSString *const kLogTag = @"[BanmaBypass]";

static void bypass_log(NSString *msg) {
  NSLog(@"%@ %@", kLogTag, msg);
}

#pragma mark - SSL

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

#pragma mark - 窄范围 guard（勿扫全量 Class）

static BOOL hook_no(id self, SEL _cmd) {
  (void)self;
  bypass_log([NSString stringWithFormat:@"guard -> NO (%@)", NSStringFromSelector(_cmd)]);
  return NO;
}

static void patch_sakguard_once(void) {
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    const char *targets[] = {"SAKGuardCommon", "SAKGuardIfNeeded", NULL};
    const char *sels[] = {"isJailbroken", "isJailBreak", "isJailbreak", NULL};
    for (int t = 0; targets[t]; t++) {
      Class cls = objc_getClass(targets[t]);
      if (!cls) continue;
      for (int s = 0; sels[s]; s++) {
        SEL sel = sel_registerName(sels[s]);
        Method m = class_getInstanceMethod(cls, sel);
        if (!m) m = class_getClassMethod(cls, sel);
        if (m) method_setImplementation(m, (IMP)hook_no);
      }
    }
  });
}

__attribute__((constructor)) static void banma_bypass_init(void) {
  bypass_log(@"loaded v2 — SSL interpose only at first; SAKGuard delay");
  dispatch_after(
      dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
      dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        patch_sakguard_once();
      });
}