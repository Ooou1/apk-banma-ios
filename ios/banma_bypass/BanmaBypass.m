#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <Security/Security.h>
#import <sys/stat.h>
#import <errno.h>

#define BANMA_DYLD_INTERPOSE(_replacement, _replacee)                                              \
  __attribute__((used)) static struct {                                                            \
    const void *replacement;                                                                         \
    const void *replacee;                                                                            \
  } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {                        \
      (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee};

// 全能签重签后登录「网络异常」：多为 mtgsig/SAKGuard + SSL Pinning + 越狱探测。
// 本 dylib 在 App 启动最早阶段加载，弱化上述拦截（需注入主二进制 LC_LOAD_DYLIB）。

static NSString *const kLogTag = @"[BanmaBypass]";

static void bypass_log(NSString *msg) {
  NSLog(@"%@ %@", kLogTag, msg);
}

#pragma mark - SSL / 证书钉扎（SecTrust）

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

#pragma mark - 越狱路径探测（常见文件 stat/access）


static bool is_jb_path(const char *path) {
  if (!path) return false;
  static const char *needles[] = {
      "/Applications/Cydia.app", "/Library/MobileSubstrate", "/usr/sbin/frida-server",
      "/etc/apt", "/bin/bash", "substrate", "frida", "cycript", NULL};
  for (int i = 0; needles[i]; i++) {
    if (strstr(path, needles[i]) != NULL) return true;
  }
  return false;
}

static int (*real_stat)(const char *, struct stat *);
static int (*real_access)(const char *, int);

static int repl_stat(const char *path, struct stat *buf) {
  if (!real_stat) real_stat = dlsym(RTLD_NEXT, "stat");
  if (is_jb_path(path)) {
    errno = ENOENT;
    return -1;
  }
  return real_stat(path, buf);
}

static int repl_access(const char *path, int mode) {
  if (!real_access) real_access = dlsym(RTLD_NEXT, "access");
  if (is_jb_path(path)) return -1;
  return real_access(path, mode);
}

BANMA_DYLD_INTERPOSE(repl_stat, stat)
BANMA_DYLD_INTERPOSE(repl_access, access)

#pragma mark - ObjC：jailbreak 相关 selector 统一返回 NO

static BOOL hook_return_no(id self, SEL _cmd) {
  bypass_log([NSString stringWithFormat:@"blocked %@", NSStringFromSelector(_cmd)]);
  return NO;
}

static void swizzle_if_exists(Class cls, const char *sel_name, IMP imp) {
  SEL sel = sel_registerName(sel_name);
  Method m = class_getInstanceMethod(cls, sel);
  if (!m) m = class_getClassMethod(cls, sel);
  if (!m) return;
  method_setImplementation(m, imp);
}

static void patch_common_guards(void) {
  const char *selectors[] = {"isJailbroken", "isJailBreak", "isJailbreak", "jailbroken",
                             "isRooted",     "isDeviceJailBroken", NULL};
  unsigned int n = 0;
  Class *classes = objc_copyClassList(&n);
  for (unsigned int i = 0; i < n; i++) {
    Class cls = classes[i];
    for (int s = 0; selectors[s]; s++) {
      swizzle_if_exists(cls, selectors[s], (IMP)hook_return_no);
    }
  }
  free(classes);
  Class sak = objc_getClass("SAKGuardCommon");
  if (sak) {
    swizzle_if_exists(sak, "isJailbroken", (IMP)hook_return_no);
    swizzle_if_exists(object_getClass(sak), "isJailbroken", (IMP)hook_return_no);
  }
}

#pragma mark - 入口

__attribute__((constructor)) static void banma_bypass_init(void) {
  bypass_log(@"loaded — dyld interpose SSL/stat + guard swizzle");
  dispatch_async(dispatch_get_main_queue(), ^{
    patch_common_guards();
  });
}