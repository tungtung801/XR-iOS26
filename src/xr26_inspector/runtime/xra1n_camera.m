/*
 * xra1n_camera.m (/usr/lib/xrcam.dylib) - weak-loaded into /usr/libexec/cameracaptured
 *
 * 1) BWAudioSourceNode start: fallback when no audio input device is routable
 *    (err 561145203 / '!res' or -12986): keeps external Bluetooth/USB mics working
 *    natively while allowing camera preview/photo/video/live-photo to start cleanly
 *    with silent audio via BWAudioSourceNode's built-in _silenceTimer / _generateSilenceIfNeeded.
 *
 * 2) ADNetworkProvider SelfieNet fallback: maps missing iOS 26 SelfieNet/SelfieNetQuality
 *    requests to ARCylon (ARCylon-H11) so Portrait/MonocularDepth initializes cleanly on A12.
 */
#import <Foundation/Foundation.h>
#import <CoreMedia/CoreMedia.h>
#include <AudioToolbox/AudioToolbox.h>
#include <dlfcn.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <math.h>
#include <string.h>
#include <syslog.h>

static BOOL (*gOrigAudioStart)(id self, SEL _cmd, NSError **outErr) = NULL;
static id (*gOrigProviderForNetwork)(Class cls, SEL _cmd, NSString *network,
                                     NSDictionary *layouts, NSUInteger engine,
                                     BOOL makeRunnable) = NULL;

static Ivar gIvarAudioSession = NULL;
static Ivar gIvarGenQueue = NULL;
static Ivar gIvarSilenceTimer = NULL;
static Ivar gIvarClock = NULL;
static Ivar gIvarStreamStarted = NULL;
static Ivar gIvarEndOfDataSent = NULL;
static Ivar gIvarSilenceDisabled = NULL;
static Ivar gIvarAURenderCount = NULL;
static Ivar gIvarSilenceGenCount = NULL;
static Ivar gIvarCurrentSilenceBuf = NULL;
static Ivar gIvarAUOutputFmt = NULL;
static bool gIvarsReady = false;
static char gGeneratorQueueKey;
_Static_assert(0x18 + sizeof(CMTime) <= 0x48, "Silence buffer timestamp exceeds field");

// These private fields must be validated before using the known V59 layout.
// A different size is not evidence that the new layout is compatible.
static bool ivar_has_size(Class cls, Ivar ivar, size_t expected) {
    if (!ivar || class_getInstanceVariable(cls, ivar_getName(ivar)) != ivar) return false;
    const char *encoding = ivar_getTypeEncoding(ivar);
    if (!encoding) return false;
    NSUInteger size = 0;
    @try {
        NSGetSizeAndAlignment(encoding, &size, NULL);
    } @catch (NSException *exception) {
        (void)exception;
        return false;
    }
    ptrdiff_t offset = ivar_getOffset(ivar);
    size_t instanceSize = class_getInstanceSize(cls);
    return size == expected && offset >= 0 && (size_t)offset <= instanceSize &&
           expected <= instanceSize - (size_t)offset;
}

static bool object_ivar(Class cls, Ivar ivar) {
    const char *encoding = ivar ? ivar_getTypeEncoding(ivar) : NULL;
    return encoding && encoding[0] == '@' && ivar_has_size(cls, ivar, sizeof(void *));
}

static bool bw_layout_matches(Class cls) {
    return object_ivar(cls, gIvarGenQueue) &&
           object_ivar(cls, gIvarSilenceTimer) &&
           (!gIvarAudioSession || object_ivar(cls, gIvarAudioSession)) &&
           ivar_has_size(cls, gIvarClock, sizeof(CMClockRef)) &&
           ivar_has_size(cls, gIvarAUOutputFmt, sizeof(CMFormatDescriptionRef)) &&
           ivar_has_size(cls, gIvarStreamStarted, 1) &&
           ivar_has_size(cls, gIvarEndOfDataSent, 1) &&
           ivar_has_size(cls, gIvarSilenceDisabled, 1) &&
           ivar_has_size(cls, gIvarAURenderCount, sizeof(uint64_t)) &&
           ivar_has_size(cls, gIvarSilenceGenCount, sizeof(uint64_t)) &&
           ivar_has_size(cls, gIvarCurrentSilenceBuf, 0x48);
}

static void init_bw_ivars(Class cls) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gIvarAudioSession     = class_getInstanceVariable(cls, "_audioSession");
        gIvarGenQueue         = class_getInstanceVariable(cls, "_generateSamplesDispatchQueue");
        gIvarSilenceTimer     = class_getInstanceVariable(cls, "_silenceTimer");
        gIvarClock            = class_getInstanceVariable(cls, "_clock");
        gIvarStreamStarted    = class_getInstanceVariable(cls, "_streamStarted");
        gIvarEndOfDataSent    = class_getInstanceVariable(cls, "_endOfDataMarkerSent");
        gIvarSilenceDisabled  = class_getInstanceVariable(cls, "_silenceFramesFillingDisabled");
        gIvarAURenderCount    = class_getInstanceVariable(cls, "_auRenderCount");
        gIvarSilenceGenCount  = class_getInstanceVariable(cls, "_silenceFramesGeneratedSinceLastAURenderProc");
        gIvarCurrentSilenceBuf= class_getInstanceVariable(cls, "_currentSilenceBuffer");
        gIvarAUOutputFmt      = class_getInstanceVariable(cls, "_auOutputFormatDescription");

        gIvarsReady = (gIvarGenQueue && gIvarSilenceTimer && gIvarClock &&
                       gIvarStreamStarted && gIvarEndOfDataSent && gIvarSilenceDisabled &&
                       gIvarAURenderCount && gIvarSilenceGenCount &&
                       gIvarCurrentSilenceBuf && gIvarAUOutputFmt);
        if (!gIvarsReady) {
            syslog(LOG_ERR, "xrcam: BWAudioSourceNode ivar lookup incomplete (ready=%d)", gIvarsReady);
        }
    });
}

static inline uint8_t *ivar_ptr(id obj, Ivar iv) {
    return ((uint8_t *)(__bridge void *)obj) + ivar_getOffset(iv);
}

static BOOL xr_audioSourceNode_start(id self, SEL _cmd, NSError **outErr) {
    NSError *localErr = nil;
    BOOL ok = gOrigAudioStart(self, _cmd, &localErr);
    if (ok) {
        if (outErr) *outErr = localErr;
        return YES;
    }

    NSInteger code = localErr ? localErr.code : 0;
    if (code != 561145203 && code != -12986) {
        if (outErr) *outErr = localErr;
        return NO;
    }

    init_bw_ivars([self class]);
    if (!gIvarsReady || !bw_layout_matches(object_getClass(self))) {
        syslog(LOG_ERR, "xrcam: silent-audio fallback declined (private layout mismatch)");
        if (outErr) *outErr = localErr;
        return NO;
    }

    dispatch_queue_t genQ = (dispatch_queue_t)object_getIvar(self, gIvarGenQueue);
    SEL genSel = sel_registerName("_generateSilenceIfNeeded");
    SEL liveSel = sel_registerName("makeOutputsLiveIfNeeded");
    if (!genQ || ![self respondsToSelector:genSel] || ![self respondsToSelector:liveSel]) {
        syslog(LOG_ERR, "xrcam: silent-audio fallback declined (missing queue or method)");
        if (outErr) *outErr = localErr;
        return NO;
    }
    // Refuse to synchronously dispatch from a queue bearing our own marker.
    // This handles same-queue/reentrant calls, not every possible queue cycle.
    dispatch_queue_set_specific(genQ, &gGeneratorQueueKey, &gGeneratorQueueKey, NULL);
    if (dispatch_get_specific(&gGeneratorQueueKey)) {
        syslog(LOG_ERR, "xrcam: silent-audio fallback declined (generator queue reentry)");
        if (outErr) *outErr = localErr;
        return NO;
    }

    // Ensure _auOutputFormatDescription exists; if missing, call _updatePullFormatDescription
    // with _audioSession temporarily nilled so it uses the safe default audio format.
    CMFormatDescriptionRef fmt = *(CMFormatDescriptionRef *)ivar_ptr(self, gIvarAUOutputFmt);
    if (!fmt) {
        id savedSession = gIvarAudioSession ? object_getIvar(self, gIvarAudioSession) : nil;
        if (gIvarAudioSession && savedSession) {
            object_setIvar(self, gIvarAudioSession, nil);
        }
        SEL updSel = sel_registerName("_updatePullFormatDescription");
        if ([self respondsToSelector:updSel]) {
            ((int (*)(id, SEL))objc_msgSend)(self, updSel);
        }
        if (gIvarAudioSession && savedSession) {
            object_setIvar(self, gIvarAudioSession, savedSession);
        }
        fmt = *(CMFormatDescriptionRef *)ivar_ptr(self, gIvarAUOutputFmt);
    }

    double sampleRate = 48000.0;
    if (fmt) {
        const AudioStreamBasicDescription *asbd = CMAudioFormatDescriptionGetStreamBasicDescription(fmt);
        if (asbd && isfinite(asbd->mSampleRate) &&
            asbd->mSampleRate >= 10.0 && asbd->mSampleRate <= INT32_MAX) {
            sampleRate = asbd->mSampleRate;
        }
    }

    CMClockRef clk = *(CMClockRef *)ivar_ptr(self, gIvarClock);
    __weak id weakSelf = self;
    __block BOOL prepared = NO;
    dispatch_sync(genQ, ^{
        id strongSelf = weakSelf;
        if (!strongSelf) return;

        // Allocate the replacement before changing state or cancelling the
        // previous timer. An allocation failure must keep the original error.
        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, genQ);
        if (!timer) return;

        dispatch_source_set_event_handler(timer, ^{
            id s = weakSelf;
            if (s && [s respondsToSelector:genSel]) {
                ((void (*)(id, SEL))objc_msgSend)(s, genSel);
            }
        });
        dispatch_source_set_timer(timer,
                                  dispatch_time(DISPATCH_TIME_NOW, 100000000ULL),
                                  DISPATCH_TIME_FOREVER, 0);

        *ivar_ptr(strongSelf, gIvarSilenceDisabled) = 0;
        *ivar_ptr(strongSelf, gIvarEndOfDataSent) = 0;
        memset(ivar_ptr(strongSelf, gIvarAURenderCount), 0, sizeof(uint64_t));
        memset(ivar_ptr(strongSelf, gIvarSilenceGenCount), 0, sizeof(uint64_t));

        uint8_t *silBuf = ivar_ptr(strongSelf, gIvarCurrentSilenceBuf);
        memset(silBuf, 0, 0x48);
        CMTime now = clk ? CMClockGetTime(clk) : kCMTimeZero;
        int32_t ts = (int32_t)sampleRate;
        CMTime scaled = CMTimeConvertScale(now, ts, kCMTimeRoundingMethod_Default);
        CMTime nextPts = CMTimeAdd(scaled, CMTimeMake(ts / 10, ts));
        memcpy(silBuf + 0x18, &nextPts, sizeof(nextPts));

        dispatch_source_t oldTimer = (dispatch_source_t)object_getIvar(strongSelf, gIvarSilenceTimer);
        if (oldTimer) dispatch_source_cancel(oldTimer);
        object_setIvar(strongSelf, gIvarSilenceTimer, (id)timer);
        dispatch_resume(timer);
        prepared = YES;
    });
    if (!prepared) {
        syslog(LOG_ERR, "xrcam: silent-audio fallback declined (timer setup failed)");
        if (outErr) *outErr = localErr;
        return NO;
    }

    *ivar_ptr(self, gIvarStreamStarted) = 1;
    ((void (*)(id, SEL))objc_msgSend)(self, liveSel);

    if (outErr) *outErr = nil;
    syslog(LOG_NOTICE, "xrcam: BWAudioSourceNode started in silent-audio fallback (orig err=%ld)", (long)code);
    return YES;
}

static id xr_providerForNetwork(Class cls, SEL _cmd, NSString *network,
                                NSDictionary *layouts, NSUInteger engine,
                                BOOL makeRunnable) {
    id res = gOrigProviderForNetwork(cls, _cmd, network, layouts, engine, makeRunnable);
    if (!res && network &&
        ([network isEqualToString:@"SelfieNet"] || [network isEqualToString:@"SelfieNetQuality"])) {
        res = gOrigProviderForNetwork(cls, _cmd, @"ARCylon", layouts, engine, makeRunnable);
        syslog(res ? LOG_NOTICE : LOG_ERR, "xrcam: AppleDepth fallback %s -> ARCylon result=%s",
               network.UTF8String, res ? "provider-returned" : "unavailable");
    }
    return res;
}

__attribute__((constructor))
static void xrcam_init(void) {
    const char *prog = getprogname();
    if (!prog || strcmp(prog, "cameracaptured") != 0) return;

    Class bwAudioCls = objc_getClass("BWAudioSourceNode");
    if (bwAudioCls) {
        Method m = class_getInstanceMethod(bwAudioCls, sel_registerName("start:"));
        if (m) {
            gOrigAudioStart = (BOOL (*)(id, SEL, NSError **))method_getImplementation(m);
            method_setImplementation(m, (IMP)xr_audioSourceNode_start);
            syslog(LOG_NOTICE, "xrcam: hooked -[BWAudioSourceNode start:]");
        }
    } else {
        syslog(LOG_ERR, "xrcam: BWAudioSourceNode class missing");
    }

    if (!objc_getClass("ADNetworkProvider")) {
        dlopen("/System/Library/PrivateFrameworks/AppleDepth.framework/AppleDepth", RTLD_LAZY | RTLD_LOCAL);
    }
    Class adNetCls = objc_getClass("ADNetworkProvider");
    if (adNetCls) {
        SEL sel = sel_registerName("providerForNetwork:requestedLayouts:espressoEngine:makeRunnable:");
        Method cm = class_getClassMethod(adNetCls, sel);
        if (cm) {
            gOrigProviderForNetwork = (id (*)(Class, SEL, NSString *, NSDictionary *, NSUInteger, BOOL))method_getImplementation(cm);
            method_setImplementation(cm, (IMP)xr_providerForNetwork);
            syslog(LOG_NOTICE, "xrcam: hooked +[ADNetworkProvider providerForNetwork:requestedLayouts:espressoEngine:makeRunnable:]");
        }
    } else {
        syslog(LOG_ERR, "xrcam: ADNetworkProvider class missing");
    }
}
