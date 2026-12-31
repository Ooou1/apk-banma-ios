#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#import <objc/runtime.h>
#import <netdb.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <CommonCrypto/CommonCrypto.h>

// ==================== 与 8899 /verify enc=1 对称解密（NG_PRO_99887766_KEY） ====================
static NSString * const kDataSecret = @"NG_PRO_99887766_KEY";

static NSDictionary *AGDecryptVerifyPayload(NSString *b64, NSError **outError) {
    if (!b64.length) {
        if (outError) *outError = [NSError errorWithDomain:@"AdGuard" code:-1 userInfo:@{NSLocalizedDescriptionKey: @"无 data 字段"}];
        return nil;
    }
    NSData *raw = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
    if (raw.length < 9) {
        if (outError) *outError = [NSError errorWithDomain:@"AdGuard" code:-2 userInfo:@{NSLocalizedDescriptionKey: @"data 长度异常"}];
        return nil;
    }
    NSData *salt = [raw subdataWithRange:NSMakeRange(0, 8)];
    NSData *cipher = [raw subdataWithRange:NSMakeRange(8, raw.length - 8)];
    NSMutableData *plain = [NSMutableData dataWithLength:cipher.length];
    NSData *secret = [kDataSecret dataUsingEncoding:NSUTF8StringEncoding];

    NSUInteger pos = 0;
    uint32_t blockIdx = 0;
    while (pos < cipher.length) {
        uint8_t md[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256_CTX ctx;
        CC_SHA256_Init(&ctx);
        CC_SHA256_Update(&ctx, secret.bytes, secret.length);
        CC_SHA256_Update(&ctx, salt.bytes, salt.length);
        uint8_t be[4] = { (uint8_t)(blockIdx >> 24), (uint8_t)(blockIdx >> 16), (uint8_t)(blockIdx >> 8), (uint8_t)blockIdx };
        CC_SHA256_Update(&ctx, be, 4);
        CC_SHA256_Final(md, &ctx);
        for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH && pos < cipher.length; i++, pos++) {
            uint8_t c = ((const uint8_t *)cipher.bytes)[pos];
            uint8_t p = c ^ md[i];
            ((uint8_t *)plain.mutableBytes)[pos] = p;
        }
        blockIdx++;
    }
    id obj = [NSJSONSerialization JSONObjectWithData:plain options:0 error:outError];
    return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

// ==================== 内置精简版 Fishhook ====================
struct rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

typedef struct mach_header_64 mach_header_t;
typedef struct segment_command_64 segment_command_t;
typedef struct section_64 section_t;
typedef struct nlist_64 nlist_t;
#define LC_SEGMENT_ARCH_DEPENDENT LC_SEGMENT_64

#ifndef SEG_DATA_CONST
#define SEG_DATA_CONST "__DATA_CONST"
#endif
#ifndef S_LAZY_SYMBOL_POINTERS
#define S_LAZY_SYMBOL_POINTERS 0x7
#endif
#ifndef S_NON_LAZY_SYMBOL_POINTERS
#define S_NON_LAZY_SYMBOL_POINTERS 0x8
#endif

struct rebindings_entry {
    struct rebinding *rebindings;
    size_t rebindings_nel;
    struct rebindings_entry *next;
};

static struct rebindings_entry *_rebindings_head;

static int prepend_rebindings(struct rebindings_entry **rebindings_head, struct rebinding rebindings[], size_t nel) {
    struct rebindings_entry *new_entry = (struct rebindings_entry *)malloc(sizeof(struct rebindings_entry));
    if (!new_entry) return -1;
    new_entry->rebindings = (struct rebinding *)malloc(sizeof(struct rebinding) * nel);
    if (!new_entry->rebindings) { free(new_entry); return -1; }
    memcpy(new_entry->rebindings, rebindings, sizeof(struct rebinding) * nel);
    new_entry->rebindings_nel = nel;
    new_entry->next = *rebindings_head;
    *rebindings_head = new_entry;
    return 0;
}

static void perform_rebinding_with_section(struct rebindings_entry *rebindings, section_t *section, intptr_t slide, nlist_t *symtab, char *strtab, uint32_t *indirect_symtab) {
    uint32_t *indirect_symbol_indices = indirect_symtab + section->reserved1;
    void **indirect_bindings = (void **)((uintptr_t)slide + section->addr);
    for (uint i = 0; i < section->size / sizeof(void *); i++) {
        uint32_t symtab_index = indirect_symbol_indices[i];
        if (symtab_index == INDIRECT_SYMBOL_ABS || symtab_index == INDIRECT_SYMBOL_LOCAL || symtab_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
        uint32_t strtab_offset = symtab[symtab_index].n_un.n_strx;
        char *symbol_name = strtab + strtab_offset;
        bool symbol_name_longer_than_1 = symbol_name[0] && symbol_name[1];
        struct rebindings_entry *cur = rebindings;
        while (cur) {
            for (uint j = 0; j < cur->rebindings_nel; j++) {
                if (symbol_name_longer_than_1 && strcmp(&symbol_name[1], cur->rebindings[j].name) == 0) {
                    if (cur->rebindings[j].replaced != NULL && indirect_bindings[i] != cur->rebindings[j].replacement) {
                        *(cur->rebindings[j].replaced) = indirect_bindings[i];
                    }
                    indirect_bindings[i] = cur->rebindings[j].replacement;
                    goto symbol_loop;
                }
            }
            cur = cur->next;
        }
    symbol_loop:;
    }
}

static void rebind_symbols_for_image(struct rebindings_entry *rebindings, const struct mach_header *header, intptr_t slide) {
    Dl_info info;
    if (dladdr(header, &info) == 0) return;
    segment_command_t *cur_seg_cmd;
    segment_command_t *linkedit_segment = NULL;
    struct symtab_command* symtab_cmd = NULL;
    struct dysymtab_command* dysymtab_cmd = NULL;
    uintptr_t cur = (uintptr_t)header + sizeof(mach_header_t);
    for (uint i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (segment_command_t *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_ARCH_DEPENDENT) {
            if (strcmp(cur_seg_cmd->segname, SEG_LINKEDIT) == 0) linkedit_segment = cur_seg_cmd;
        } else if (cur_seg_cmd->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command*)cur_seg_cmd;
        } else if (cur_seg_cmd->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command*)cur_seg_cmd;
        }
    }
    if (!symtab_cmd || !dysymtab_cmd || !linkedit_segment || !dysymtab_cmd->nindirectsyms) return;
    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_segment->vmaddr - linkedit_segment->fileoff;
    nlist_t *symtab = (nlist_t *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);
    cur = (uintptr_t)header + sizeof(mach_header_t);
    for (uint i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (segment_command_t *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_ARCH_DEPENDENT) {
            if (strcmp(cur_seg_cmd->segname, SEG_DATA) != 0 && strcmp(cur_seg_cmd->segname, SEG_DATA_CONST) != 0) continue;
            for (uint j = 0; j < cur_seg_cmd->nsects; j++) {
                section_t *sect = (section_t *)(cur + sizeof(segment_command_t)) + j;
                if ((sect->flags & SECTION_TYPE) == S_LAZY_SYMBOL_POINTERS || (sect->flags & SECTION_TYPE) == S_NON_LAZY_SYMBOL_POINTERS) {
                    perform_rebinding_with_section(rebindings, sect, slide, symtab, strtab, indirect_symtab);
                }
            }
        }
    }
}

static void _rebind_symbols_for_image(const struct mach_header *header, intptr_t slide) {
    rebind_symbols_for_image(_rebindings_head, header, slide);
}

int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel) {
    int retval = prepend_rebindings(&_rebindings_head, rebindings, rebindings_nel);
    if (retval < 0) return retval;
    if (!_rebindings_head->next) {
        _dyld_register_func_for_add_image(_rebind_symbols_for_image);
    } else {
        uint32_t c = _dyld_image_count();
        for (uint32_t i = 0; i < c; i++) {
            _rebind_symbols_for_image(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
    }
    return retval;
}

// 仅对主程序 Mach-O 做 fishhook（勿全量 _dyld_image，巨魔/早期注入易闪退）
static void rebind_symbols_main_executable(struct rebinding rebindings[], size_t nel) {
    struct rebindings_entry *entry = NULL;
    if (prepend_rebindings(&entry, rebindings, nel) < 0 || !entry) return;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, ".app/") && !strstr(name, ".framework/")) {
            rebind_symbols_for_image(entry, _dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
            break;
        }
    }
    free(entry->rebindings);
    free(entry);
}

// dyld interpose：只影响加载链，不扫全系统镜像（与 BanmaBypass 同思路）
#define ADG_DYLD_INTERPOSE(_replacement, _replacee)                                               \
    __attribute__((used)) static struct {                                                         \
        const void *replacement;                                                                  \
        const void *replacee;                                                                     \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {                   \
        (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };

// ==================== 1. 底层文件隐藏 (对抗重签名检测) ====================

static int (*orig_open)(const char *path, int oflag, ...);
static int (*orig_access)(const char *path, int amode);

static void adg_resolve_orig_open(void) {
    if (!orig_open) orig_open = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
}

static void adg_resolve_orig_access(void) {
    if (!orig_access) orig_access = (int (*)(const char *, int))dlsym(RTLD_NEXT, "access");
}

int my_open(const char *path, int oflag, ...) {
    if (path && strstr(path, "embedded.mobileprovision")) {
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    adg_resolve_orig_open();
    if (!orig_open) return -1;
    if (oflag & O_CREAT) {
        va_list args;
        va_start(args, oflag);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
        return orig_open(path, oflag, mode);
    }
    return orig_open(path, oflag);
}

int my_access(const char *path, int amode) {
    if (path && strstr(path, "embedded.mobileprovision")) {
        errno = ENOENT;
        return -1;
    }
    adg_resolve_orig_access();
    if (!orig_access) return -1;
    return orig_access(path, amode);
}

ADG_DYLD_INTERPOSE(my_open, open)
ADG_DYLD_INTERPOSE(my_access, access)

// ==================== 2. 云端配置与卡密管理 ====================

static NSString * const kServerVerifyURL = @"http://47.95.119.39:8899/verify";
static NSString * const kSavedLicenseKey = @"AdGuard_Saved_License_Key";

static NSString * const kSavedPolicyKey = @"AdGuard_Server_Policy_JSON";

static NSString *AGNormalizeIPToken(NSString *token) {
    if (!token.length) return @"";
    NSRange slash = [token rangeOfString:@"/"];
    if (slash.location != NSNotFound) {
        return [[token substringToIndex:slash.location] lowercaseString];
    }
    return [token lowercaseString];
}

@interface AdGuardManager : NSObject
@property (nonatomic, assign) BOOL isAuthorized;
@property (nonatomic, assign) BOOL isInterceptionEnabled;
@property (nonatomic, copy) NSArray<NSString *> *blockedDomains;
@property (nonatomic, copy) NSArray<NSString *> *blockedIPs;
@property (nonatomic, copy) NSArray<NSString *> *blockedUrlSubstrings;
@property (nonatomic, copy) NSArray<NSString *> *allowDomains;
@property (nonatomic, copy) NSArray<NSString *> *allowIPs;
+ (instancetype)sharedManager;
- (BOOL)shouldBlockHost:(NSString *)host;
- (BOOL)shouldBlockURLString:(NSString *)urlStr;
- (void)applyServerPolicyFromDict:(NSDictionary *)dict;
- (void)clearServerPolicy;
- (void)verifyKey:(NSString *)key completion:(void(^)(BOOL success, NSString *message))completion;
@end

@implementation AdGuardManager

+ (instancetype)sharedManager {
    static AdGuardManager *manager = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        manager = [[self alloc] init];
        manager.isAuthorized = NO;
        manager.isInterceptionEnabled = NO;
        [manager clearServerPolicy];

        NSData *cached = [[NSUserDefaults standardUserDefaults] dataForKey:kSavedPolicyKey];
        if (cached.length) {
            id obj = [NSJSONSerialization JSONObjectWithData:cached options:0 error:nil];
            if ([obj isKindOfClass:[NSDictionary class]]) {
                [manager applyServerPolicyFromDict:obj];
            }
        }
    });
    return manager;
}

- (void)clearServerPolicy {
    self.blockedDomains = @[];
    self.blockedIPs = @[];
    self.blockedUrlSubstrings = @[];
    self.allowDomains = @[];
    self.allowIPs = @[];
}

- (void)applyServerPolicyFromDict:(NSDictionary *)dict {
    if (![dict isKindOfClass:[NSDictionary class]]) {
        [self clearServerPolicy];
        return;
    }

    NSMutableArray<NSString *> *hosts = [NSMutableArray array];
    NSMutableArray<NSString *> *urlSubs = [NSMutableArray array];
    if ([dict[@"domains"] isKindOfClass:[NSArray class]]) {
        for (id item in dict[@"domains"]) {
            if (![item isKindOfClass:[NSString class]]) continue;
            NSString *s = [(NSString *)item lowercaseString];
            if (!s.length) continue;
            if ([s containsString:@"/"]) {
                [urlSubs addObject:s];
            } else {
                [hosts addObject:s];
            }
        }
    }
    if ([dict[@"paths"] isKindOfClass:[NSArray class]]) {
        for (id item in dict[@"paths"]) {
            if ([item isKindOfClass:[NSString class]] && [(NSString *)item length]) {
                [urlSubs addObject:[(NSString *)item lowercaseString]];
            }
        }
    }

    NSMutableArray<NSString *> *ips = [NSMutableArray array];
    if ([dict[@"ips"] isKindOfClass:[NSArray class]]) {
        for (id item in dict[@"ips"]) {
            if ([item isKindOfClass:[NSString class]]) {
                NSString *ip = AGNormalizeIPToken((NSString *)item);
                if (ip.length) [ips addObject:ip];
            }
        }
    }

    NSMutableArray<NSString *> *allowHosts = [NSMutableArray array];
    if ([dict[@"w_domains"] isKindOfClass:[NSArray class]]) {
        for (id item in dict[@"w_domains"]) {
            if ([item isKindOfClass:[NSString class]] && [(NSString *)item length]) {
                [allowHosts addObject:[(NSString *)item lowercaseString]];
            }
        }
    }

    NSMutableArray<NSString *> *allowIps = [NSMutableArray array];
    if ([dict[@"w_ips"] isKindOfClass:[NSArray class]]) {
        for (id item in dict[@"w_ips"]) {
            if ([item isKindOfClass:[NSString class]]) {
                NSString *ip = AGNormalizeIPToken((NSString *)item);
                if (ip.length) [allowIps addObject:ip];
            }
        }
    }

    self.blockedDomains = [hosts copy];
    self.blockedUrlSubstrings = [urlSubs copy];
    self.blockedIPs = [ips copy];
    self.allowDomains = [allowHosts copy];
    self.allowIPs = [allowIps copy];

    NSData *blob = [NSJSONSerialization dataWithJSONObject:@{
        @"domains": self.blockedDomains ?: @[],
        @"ips": self.blockedIPs ?: @[],
        @"paths": self.blockedUrlSubstrings ?: @[],
        @"w_domains": self.allowDomains ?: @[],
        @"w_ips": self.allowIPs ?: @[]
    } options:0 error:nil];
    if (blob) {
        [[NSUserDefaults standardUserDefaults] setObject:blob forKey:kSavedPolicyKey];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
}

- (BOOL)isAllowlistedHost:(NSString *)host {
    if (!host.length) return NO;
    NSString *lowerHost = [host lowercaseString];
    for (NSString *ip in self.allowIPs) {
        if ([lowerHost isEqualToString:ip]) return YES;
    }
    for (NSString *d in self.allowDomains) {
        if ([lowerHost isEqualToString:d] || [lowerHost hasSuffix:[@"." stringByAppendingString:d]]) return YES;
    }
    return NO;
}

- (BOOL)shouldBlockHost:(NSString *)host {
    if (!self.isAuthorized || !self.isInterceptionEnabled || !host.length) return NO;
    NSString *lowerHost = [host lowercaseString];
    if ([self isAllowlistedHost:lowerHost]) return NO;

    for (NSString *domain in self.blockedDomains) {
        NSString *d = [domain lowercaseString];
        if ([lowerHost isEqualToString:d] || [lowerHost hasSuffix:[@"." stringByAppendingString:d]]) return YES;
    }
    NSString *norm = AGNormalizeIPToken(lowerHost);
    for (NSString *ip in self.blockedIPs) {
        if ([norm isEqualToString:ip]) return YES;
    }
    return NO;
}

- (BOOL)shouldBlockURLString:(NSString *)urlStr {
    if (!self.isAuthorized || !self.isInterceptionEnabled || !urlStr.length) return NO;
    NSString *lowerURL = [urlStr lowercaseString];

    NSURL *url = [NSURL URLWithString:urlStr];
    if (url.host.length) {
        if ([self isAllowlistedHost:url.host]) return NO;
        if ([self shouldBlockHost:url.host]) return YES;
    }

    for (NSString *sub in self.blockedUrlSubstrings) {
        if ([lowerURL containsString:sub]) return YES;
    }
    return NO;
}

- (void)verifyKey:(NSString *)key completion:(void(^)(BOOL success, NSString *message))completion {
    NSString *trim = [[key stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString];
    if (trim.length != 10) {
        if (completion) completion(NO, @"请输入10位数卡密");
        return;
    }

    NSString *udid = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
    if (!udid.length) udid = @"unknown_device";

    NSCharacterSet *allowed = [NSCharacterSet URLQueryAllowedCharacterSet];
    NSString *encodedKey = [trim stringByAddingPercentEncodingWithAllowedCharacters:allowed];
    NSString *encodedUdid = [udid stringByAddingPercentEncodingWithAllowedCharacters:allowed];
    NSString *urlString = [NSString stringWithFormat:@"%@?key=%@&udid=%@&enc=1", kServerVerifyURL, encodedKey, encodedUdid];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlString]];
    req.HTTPMethod = @"GET";
    req.timeoutInterval = 8.0;

    NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    config.timeoutIntervalForRequest = 8.0;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:config];

    NSURLSessionDataTask *task = [session dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error || !data) {
                if (completion) completion(NO, @"连接授权服务器失败，请检查网络");
                return;
            }

            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if (![json isKindOfClass:[NSDictionary class]]) {
                if (completion) completion(NO, @"服务器返回数据异常");
                return;
            }

            NSInteger code = [json[@"code"] integerValue];
            if (code != 200) {
                NSString *msg = json[@"msg"] ?: @"验证失败";
                self.isAuthorized = NO;
                self.isInterceptionEnabled = NO;
                [[NSUserDefaults standardUserDefaults] removeObjectForKey:kSavedLicenseKey];
                [[NSUserDefaults standardUserDefaults] removeObjectForKey:kSavedPolicyKey];
                [self clearServerPolicy];
                if (completion) completion(NO, msg);
                return;
            }

            NSDictionary *policy = json;
            if ([json[@"data"] isKindOfClass:[NSString class]]) {
                NSError *decErr = nil;
                NSDictionary *inner = AGDecryptVerifyPayload(json[@"data"], &decErr);
                if (!inner) {
                    if (completion) completion(NO, decErr.localizedDescription ?: @"解密授权数据失败");
                    return;
                }
                policy = inner;
            }

            self.isAuthorized = YES;
            self.isInterceptionEnabled = NO;
            [[NSUserDefaults standardUserDefaults] setObject:trim forKey:kSavedLicenseKey];
            [self applyServerPolicyFromDict:policy];

            NSString *msg = policy[@"msg"] ?: json[@"msg"] ?: @"激活成功";
            if (completion) completion(YES, msg);
        });
    }];
    [task resume];
}

@end

// ==================== 3. 网络层拦截 ====================

@interface AdBlockURLProtocol : NSURLProtocol
@end

@implementation AdBlockURLProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    return [[AdGuardManager sharedManager] shouldBlockURLString:request.URL.absoluteString];
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)startLoading {
    NSError *error = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorNotConnectedToInternet userInfo:nil];
    [self.client URLProtocol:self didFailWithError:error];
}
- (void)stopLoading {}
@end

@implementation NSURLSessionConfiguration (AdGuardHook)
+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Method orig = class_getInstanceMethod(self, @selector(protocolClasses));
        Method swiz = class_getInstanceMethod(self, @selector(adg_protocolClasses));
        if (orig && swiz) method_exchangeImplementations(orig, swiz);
    });
}
- (NSArray *)adg_protocolClasses {
    NSMutableArray *p = [NSMutableArray arrayWithArray:[self adg_protocolClasses]];
    if (![p containsObject:[AdBlockURLProtocol class]]) [p insertObject:[AdBlockURLProtocol class] atIndex:0];
    return p;
}
@end

static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int (*orig_connect)(int, const struct sockaddr *, socklen_t);

static void adg_resolve_orig_getaddrinfo(void) {
    if (!orig_getaddrinfo) orig_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))dlsym(RTLD_NEXT, "getaddrinfo");
}

static void adg_resolve_orig_connect(void) {
    if (!orig_connect) orig_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "connect");
}

int my_getaddrinfo(const char *hostname, const char *servname, const struct addrinfo *hints, struct addrinfo **res) {
    if (hostname && [[AdGuardManager sharedManager] shouldBlockHost:[NSString stringWithUTF8String:hostname]]) {
        return EAI_FAIL;
    }
    adg_resolve_orig_getaddrinfo();
    if (!orig_getaddrinfo) return EAI_FAIL;
    return orig_getaddrinfo(hostname, servname, hints, res);
}

int my_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && [AdGuardManager sharedManager].isInterceptionEnabled && [AdGuardManager sharedManager].isAuthorized) {
        char ipStr[INET6_ADDRSTRLEN] = {0};
        if (addr->sa_family == AF_INET) {
            inet_ntop(AF_INET, &(((struct sockaddr_in *)addr)->sin_addr), ipStr, INET_ADDRSTRLEN);
        } else if (addr->sa_family == AF_INET6) {
            inet_ntop(AF_INET6, &(((struct sockaddr_in6 *)addr)->sin6_addr), ipStr, INET6_ADDRSTRLEN);
        }
        if (strlen(ipStr) > 0 && [[AdGuardManager sharedManager] shouldBlockHost:[NSString stringWithUTF8String:ipStr]]) {
            errno = ECONNREFUSED;
            return -1;
        }
    }
    adg_resolve_orig_connect();
    if (!orig_connect) { errno = ENOTCONN; return -1; }
    return orig_connect(sockfd, addr, addrlen);
}

static void adg_install_network_hooks(void) {
    struct rebinding netHooks[] = {
        {"getaddrinfo", (void *)my_getaddrinfo, (void **)&orig_getaddrinfo},
        {"connect", (void *)my_connect, (void **)&orig_connect}
    };
    rebind_symbols_main_executable(netHooks, 2);
}

// ==================== 4. 业务 Hook 与防篡改绕过 ====================

static void (*orig_doExec)(id, SEL, id, id, id, id);
static void hook_doExec(id self, SEL _cmd, id info, id successBlock, id failureBlock, id progressBlock) {
    if (info && [AdGuardManager sharedManager].isAuthorized && [AdGuardManager sharedManager].isInterceptionEnabled) {
        NSString *urlStr = nil;
        if ([info respondsToSelector:@selector(url)]) {
            id urlObj = [info performSelector:@selector(url)];
            if ([urlObj isKindOfClass:[NSString class]]) urlStr = urlObj;
            else if ([urlObj respondsToSelector:@selector(absoluteString)]) urlStr = [urlObj absoluteString];
        }
        if (!urlStr && [info respondsToSelector:@selector(path)]) urlStr = [info performSelector:@selector(path)];
        if (urlStr && [[AdGuardManager sharedManager] shouldBlockURLString:urlStr]) return;
    }
    orig_doExec(self, _cmd, info, successBlock, failureBlock, progressBlock);
}

static long long (*orig_getAutoDispatch)(id, SEL);
static long long hook_getAutoDispatch(id self, SEL _cmd) {
    if ([AdGuardManager sharedManager].isAuthorized && [AdGuardManager sharedManager].isInterceptionEnabled) return 0;
    return orig_getAutoDispatch(self, _cmd);
}

static long long (*orig_getAutoTake)(id, SEL);
static long long hook_getAutoTake(id self, SEL _cmd) {
    if ([AdGuardManager sharedManager].isAuthorized && [AdGuardManager sharedManager].isInterceptionEnabled) return 0;
    return orig_getAutoTake(self, _cmd);
}

static void (*orig_showConfirmPush)(id, SEL, id);
static void hook_showConfirmPush(id self, SEL _cmd, id msg) {
    if ([AdGuardManager sharedManager].isAuthorized && [AdGuardManager sharedManager].isInterceptionEnabled) return;
    orig_showConfirmPush(self, _cmd, msg);
}

static void (*orig_reportLocation)(id, SEL);
static void hook_reportLocation(id self, SEL _cmd) {
    if ([AdGuardManager sharedManager].isAuthorized && [AdGuardManager sharedManager].isInterceptionEnabled) return;
    orig_reportLocation(self, _cmd);
}

static void (*orig_reportToV3)(id, SEL);
static void hook_reportToV3(id self, SEL _cmd) {
    if ([AdGuardManager sharedManager].isAuthorized && [AdGuardManager sharedManager].isInterceptionEnabled) return;
    orig_reportToV3(self, _cmd);
}

static BOOL isBanmaHooked = NO;

static void setupBanmaSpecificHooks(void) {
    if (isBanmaHooked) return;

    Class apiReqCls = objc_getClass("BMPApiRequest");
    if (apiReqCls && !orig_doExec) {
        Method m = class_getInstanceMethod(apiReqCls, NSSelectorFromString(@"doExec:success:failure:progress:"));
        if (m) {
            orig_doExec = (void *)method_getImplementation(m);
            method_setImplementation(m, (IMP)hook_doExec);
        }
    }

    Class grabMgrCls = objc_getClass("BMCSGrabOrderSettingManager");
    if (grabMgrCls) {
        Method m1 = class_getInstanceMethod(grabMgrCls, NSSelectorFromString(@"getAutoDispatchModelStatus"));
        if (m1 && !orig_getAutoDispatch) {
            orig_getAutoDispatch = (void *)method_getImplementation(m1);
            method_setImplementation(m1, (IMP)hook_getAutoDispatch);
        }
        Method m2 = class_getInstanceMethod(grabMgrCls, NSSelectorFromString(@"getAutoTakeOrderStatus"));
        if (m2 && !orig_getAutoTake) {
            orig_getAutoTake = (void *)method_getImplementation(m2);
            method_setImplementation(m2, (IMP)hook_getAutoTake);
        }
        Method m3 = class_getInstanceMethod(grabMgrCls, NSSelectorFromString(@"showConfirmViewWithPushMessage:"));
        if (m3 && !orig_showConfirmPush) {
            orig_showConfirmPush = (void *)method_getImplementation(m3);
            method_setImplementation(m3, (IMP)hook_showConfirmPush);
        }
    }

    Class locModelCls = objc_getClass("BMCSLocationModel");
    if (locModelCls && !orig_reportLocation) {
        Method m = class_getInstanceMethod(locModelCls, NSSelectorFromString(@"reportLocation"));
        if (m) {
            orig_reportLocation = (void *)method_getImplementation(m);
            method_setImplementation(m, (IMP)hook_reportLocation);
        }
    }

    Class mrdLocCls = objc_getClass("MRDLocationCollectionService");
    if (mrdLocCls && !orig_reportToV3) {
        Method m = class_getInstanceMethod(mrdLocCls, NSSelectorFromString(@"reportToV3"));
        if (m) {
            orig_reportToV3 = (void *)method_getImplementation(m);
            method_setImplementation(m, (IMP)hook_reportToV3);
        }
    }

    Class prefsCls = objc_getClass("BMCSWaybillAppPrefs");
    if (prefsCls) {
        Method m = class_getInstanceMethod(prefsCls, NSSelectorFromString(@"jailBreakLimitGrabWaybill"));
        if (m) {
            method_setImplementation(m, imp_implementationWithBlock(^long long(id self) { return 0; }));
        }
    }

    if (orig_doExec != NULL || orig_getAutoDispatch != NULL) isBanmaHooked = YES;
}

// ==================== 5. 悬浮窗 UI ====================

@interface FloatingSwitchView : UIButton
+ (instancetype)sharedButton;
+ (void)setupUIAndGestures;
- (void)updateButtonAppearance;
@end

@implementation FloatingSwitchView

+ (instancetype)sharedButton {
    static FloatingSwitchView *btn = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        btn = [FloatingSwitchView buttonWithType:UIButtonTypeCustom];
        btn.frame = CGRectMake(20, 150, 105, 38);
        btn.layer.cornerRadius = 19;
        btn.layer.masksToBounds = YES;
        btn.titleLabel.font = [UIFont boldSystemFontOfSize:13];
        [btn updateButtonAppearance];
        [btn addTarget:btn action:@selector(onButtonTap) forControlEvents:UIControlEventTouchUpInside];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:btn action:@selector(handlePan:)];
        [btn addGestureRecognizer:pan];

        UILongPressGestureRecognizer *longPressBtn = [[UILongPressGestureRecognizer alloc] initWithTarget:btn action:@selector(showLicenseAlert)];
        longPressBtn.minimumPressDuration = 1.2;
        [btn addGestureRecognizer:longPressBtn];
    });
    return btn;
}

+ (void)setupUIAndGestures {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIWindow *targetWindow = [self getKeyWindow];
        if (!targetWindow) return;

        FloatingSwitchView *btn = [self sharedButton];
        [targetWindow addSubview:btn];

        UILongPressGestureRecognizer *threeFingerGesture = [[UILongPressGestureRecognizer alloc] initWithTarget:btn action:@selector(handleThreeFingerLongPress:)];
        threeFingerGesture.numberOfTouchesRequired = 3;
        threeFingerGesture.minimumPressDuration = 0.8;
        [targetWindow addGestureRecognizer:threeFingerGesture];

        NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedLicenseKey];
        if (savedKey.length == 10) {
            [btn setTitle:@"云端同步中.." forState:UIControlStateNormal];
            [[AdGuardManager sharedManager] verifyKey:savedKey completion:^(BOOL success, NSString *message) {
                [btn updateButtonAppearance];
                if (!success) [btn showAlertWithTitle:@"授权提醒" message:message];
            }];
        }
    });
}

+ (UIWindow *)getKeyWindow {
    UIApplication *app = [UIApplication performSelector:@selector(sharedApplication)];
    if (!app) return nil;
    UIWindow *targetWindow = nil;
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in app.connectedScenes) {
            if (scene.activationState != UISceneActivationStateForegroundActive) continue;
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w.isKeyWindow) return w;
                if (!targetWindow) targetWindow = w;
            }
        }
    }
    if (!targetWindow) {
        for (UIWindow *w in app.windows) {
            if (w.isKeyWindow) { targetWindow = w; break; }
        }
    }
    if (!targetWindow) targetWindow = app.windows.firstObject;
    return targetWindow;
}

- (void)handleThreeFingerLongPress:(UILongPressGestureRecognizer *)gesture {
    if (gesture.state == UIGestureRecognizerStateBegan) {
        self.hidden = !self.hidden;
        UIImpactFeedbackGenerator *feedback = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleMedium];
        [feedback impactOccurred];
    }
}

- (void)onButtonTap {
    AdGuardManager *mgr = [AdGuardManager sharedManager];
    if (!mgr.isAuthorized) {
        [self showLicenseAlert];
    } else {
        mgr.isInterceptionEnabled = !mgr.isInterceptionEnabled;
        [self updateButtonAppearance];
    }
}

- (void)showLicenseAlert {
    UIViewController *topVC = [self topViewController];
    if (!topVC) return;

    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"卡密激活"
                                                                   message:@"请输入10位授权卡密拉取云端规则\n(三指长按屏幕任意处可隐藏悬浮窗)"
                                                            preferredStyle:UIAlertControllerStyleAlert];

    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = @"请输入10位数卡密";
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
        textField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
        NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedLicenseKey];
        if (savedKey) textField.text = savedKey;
    }];

    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"验证并开启" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        NSString *inputKey = alert.textFields.firstObject.text;
        [self setTitle:@"验证中..." forState:UIControlStateNormal];
        [[AdGuardManager sharedManager] verifyKey:inputKey completion:^(BOOL success, NSString *message) {
            [self updateButtonAppearance];
            [self showAlertWithTitle:success ? @"激活成功" : @"激活失败" message:message];
        }];
    }]];

    [topVC presentViewController:alert animated:YES completion:nil];
}

- (void)showAlertWithTitle:(NSString *)title message:(NSString *)msg {
    UIViewController *topVC = [self topViewController];
    if (!topVC) return;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"确定" style:UIAlertActionStyleDefault handler:nil]];
    [topVC presentViewController:alert animated:YES completion:nil];
}

- (UIViewController *)topViewController {
    UIWindow *window = [FloatingSwitchView getKeyWindow];
    UIViewController *topVC = window.rootViewController;
    while (topVC.presentedViewController) topVC = topVC.presentedViewController;
    return topVC;
}

- (void)updateButtonAppearance {
    AdGuardManager *mgr = [AdGuardManager sharedManager];
    if (!mgr.isAuthorized) {
        self.backgroundColor = [UIColor colorWithRed:0.95 green:0.5 blue:0.1 alpha:0.9];
        [self setTitle:@"点击激活卡密" forState:UIControlStateNormal];
    } else if (mgr.isInterceptionEnabled) {
        self.backgroundColor = [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:0.85];
        [self setTitle:@"拦截: 开启" forState:UIControlStateNormal];
    } else {
        self.backgroundColor = [UIColor colorWithRed:0.1 green:0.7 blue:0.3 alpha:0.85];
        [self setTitle:@"拦截: 关闭" forState:UIControlStateNormal];
    }
}

- (void)handlePan:(UIPanGestureRecognizer *)rec {
    CGPoint t = [rec translationInView:self.superview];
    self.center = CGPointMake(self.center.x + t.x, self.center.y + t.y);
    [rec setTranslation:CGPointZero inView:self.superview];
}
@end

// ==================== 6. 入口函数 ====================

static void adg_bootstrap(void) {
    [NSURLProtocol registerClass:[AdBlockURLProtocol class]];
    adg_install_network_hooks();
    setupBanmaSpecificHooks();
    [FloatingSwitchView setupUIAndGestures];
}

__attribute__((constructor)) static void initialize_AdGuardDylib(void) {
    // 巨魔/TrollStore 极早加载：禁止在 constructor 里全量 fishhook / 碰 UIApplication
    dispatch_async(dispatch_get_main_queue(), ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            adg_bootstrap();
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            setupBanmaSpecificHooks();
        });
    });
}