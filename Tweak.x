// NoTGUpdate
// Telegram shows its blocking "Telegram Update" screen only when the server's
// answer to help.getAppUpdate parses as help.appUpdate. We redirect the
// help.appUpdate parser to the help.noAppUpdate parser (same Swift signature:
// (BufferReader) -> Api.help.AppUpdate?), so the app always sees "no update".

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdint.h>
#include <substrate.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

#define SYM_PARSE_APP "$s11TelegramApi0B0O4helpO9AppUpdateO09parse_appE0yAGSgAA12BufferReaderCFZ"
#define SYM_PARSE_NO  "$s11TelegramApi0B0O4helpO9AppUpdateO08parse_nodE0yAGSgAA12BufferReaderCFZ"

static void *ntu_strip(void *p) {
#if __has_feature(ptrauth_calls)
    return ptrauth_strip(p, ptrauth_key_asia);
#else
    return p;
#endif
}

// The exported parse_appUpdate is a thin wrapper:
//   ... mov x8, sp ; bl <real parser> ; ... bl <outlined copy> ; ... ret
// Telegram's TL dispatch table calls <real parser> directly, so that is the
// function we must hook. Return NULL unless the wrapper matches this shape.
static void *ntu_inner_parser(void *wrapper) {
    const uint32_t *ins = (const uint32_t *)ntu_strip(wrapper);
    int retAt = -1;
    for (int i = 0; i < 32; i++) {
        if (ins[i] == 0xD65F03C0u) { retAt = i; break; } // ret
    }
    if (retAt < 0) return NULL; // not a small wrapper
    for (int i = 1; i < retAt; i++) {
        uint32_t w = ins[i];
        if ((w & 0xFC000000u) == 0x94000000u) {          // first bl
            if (ins[i - 1] != 0x910003E8u) return NULL;  // mov x8, sp (indirect result)
            int32_t imm = (int32_t)(w & 0x03FFFFFFu);
            if (imm & 0x02000000) imm |= (int32_t)0xFC000000;
            return (void *)((const uint8_t *)&ins[i] + (int64_t)imm * 4);
        }
    }
    return NULL;
}

// Login: auth.sendCode answers 406 UPDATE_APP_TO_LOGIN to clients the server
// considers too old. The version it sees is MTApiEnvironment.appVersion
// ("10.12 (28784) "), sent in initConnection. Report a newer version there;
// the API layer is left untouched so the protocol stays correct.
#define NTU_SPOOF_VERSION @"13.5"

%hook MTApiEnvironment
- (NSString *)appVersion {
    NSString *orig = %orig;
    if (![orig isKindOfClass:[NSString class]] || orig.length == 0) return orig;
    NSRange sp = [orig rangeOfString:@" "];
    NSString *rest = sp.location == NSNotFound ? @"" : [orig substringFromIndex:sp.location];
    return [NTU_SPOOF_VERSION stringByAppendingString:rest];
}
%end

%ctor {
    %init;
    void *app = dlsym(RTLD_DEFAULT, SYM_PARSE_APP);
    void *no  = dlsym(RTLD_DEFAULT, SYM_PARSE_NO);
    if (!app || !no) {
        NSLog(@"[NoTGUpdate] symbols not found (app=%p no=%p), doing nothing", app, no);
        return;
    }
    void *inner = ntu_inner_parser(app);
    if (inner) {
        MSHookFunction(inner, no, NULL);
        NSLog(@"[NoTGUpdate] hooked inner help.appUpdate parser %p", inner);
    } else {
        NSLog(@"[NoTGUpdate] wrapper shape not recognised, hooking exported parser only");
    }
    MSHookFunction(ntu_strip(app), no, NULL);
}
