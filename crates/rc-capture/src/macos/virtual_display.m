#import <AppKit/NSWorkspace.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

static BOOL signature(Class cls, SEL sel, const char *result, unsigned count,
                      const char *const *args) {
    Method method = class_getInstanceMethod(cls, sel);
    if (!method || method_getNumberOfArguments(method) != count + 2) return NO;
    char type[128] = {0};
    method_getReturnType(method, type, sizeof(type));
    if (strcmp(type, result) != 0) return NO;
    for (unsigned i = 0; i < count; i++) {
        method_getArgumentType(method, i + 2, type, sizeof(type));
        if (strcmp(type, args[i]) != 0) return NO;
    }
    return YES;
}

#define CHECK(cls, sel, result, ...) \
    signature(cls, sel, @encode(result), \
        sizeof((const char *[]){__VA_ARGS__}) / sizeof(const char *), \
        (const char *[]){__VA_ARGS__})
#define SET(obj, sel, type, value) \
    ((void (*)(id, SEL, type))objc_msgSend)(obj, sel, value)

bool rc_mac_console_session(void) {
    CFDictionaryRef session = CGSessionCopyCurrentDictionary();
    if (!session) return false;
    bool ready = CFDictionaryGetValue(session, kCGSessionOnConsoleKey) == kCFBooleanTrue &&
                 CFDictionaryGetValue(session, kCGSessionLoginDoneKey) == kCFBooleanTrue;
    CFRelease(session);
    return ready;
}

bool rc_observe_mac_sleep(void (*changed)(bool)) {
    @try {
        NSNotificationCenter *center = NSWorkspace.sharedWorkspace.notificationCenter;
        id sleep = [center addObserverForName:NSWorkspaceWillSleepNotification object:nil queue:nil
                                   usingBlock:^(__unused NSNotification *notice) { changed(true); }];
        id wake = [center addObserverForName:NSWorkspaceDidWakeNotification object:nil queue:nil
                                  usingBlock:^(__unused NSNotification *notice) { changed(false); }];
        return sleep != nil && wake != nil;
    } @catch (NSException *exception) {
        return false;
    }
}

void *rc_create_virtual_display(CGDirectDisplayID *display_id) {
    @autoreleasepool {
        @try {
            Class descriptor_class = NSClassFromString(@"CGVirtualDisplayDescriptor");
            Class mode_class = NSClassFromString(@"CGVirtualDisplayMode");
            Class settings_class = NSClassFromString(@"CGVirtualDisplaySettings");
            Class display_class = NSClassFromString(@"CGVirtualDisplay");
            if (!descriptor_class || !mode_class || !settings_class || !display_class) return NULL;

            SEL queue = sel_registerName("setQueue:");
            if (!CHECK(descriptor_class, queue, void, @encode(id))) {
                queue = sel_registerName("setDispatchQueue:");
            }
            SEL serial = sel_registerName("setSerialNum:");
            SEL serial_number = sel_registerName("setSerialNumber:");
            BOOL has_serial = CHECK(descriptor_class, serial, void, @encode(unsigned));
            BOOL has_serial_number = CHECK(descriptor_class, serial_number, void, @encode(unsigned));
            SEL with_descriptor = sel_registerName("initWithDescriptor:");
            SEL with_mode = sel_registerName("initWithWidth:height:refreshRate:");
            SEL apply = sel_registerName("applySettings:");
            SEL identifier = sel_registerName("displayID");
            if (!CHECK(descriptor_class, queue, void, @encode(id)) ||
                (!has_serial && !has_serial_number) ||
                !CHECK(descriptor_class, @selector(setName:), void, @encode(id)) ||
                !CHECK(descriptor_class, sel_registerName("setVendorID:"), void, @encode(unsigned)) ||
                !CHECK(descriptor_class, sel_registerName("setProductID:"), void, @encode(unsigned)) ||
                !CHECK(descriptor_class, sel_registerName("setMaxPixelsWide:"), void, @encode(unsigned)) ||
                !CHECK(descriptor_class, sel_registerName("setMaxPixelsHigh:"), void, @encode(unsigned)) ||
                !CHECK(descriptor_class, sel_registerName("setSizeInMillimeters:"), void, @encode(CGSize)) ||
                !CHECK(descriptor_class, sel_registerName("setRedPrimary:"), void, @encode(CGPoint)) ||
                !CHECK(descriptor_class, sel_registerName("setGreenPrimary:"), void, @encode(CGPoint)) ||
                !CHECK(descriptor_class, sel_registerName("setBluePrimary:"), void, @encode(CGPoint)) ||
                !CHECK(descriptor_class, sel_registerName("setWhitePoint:"), void, @encode(CGPoint)) ||
                !CHECK(settings_class, sel_registerName("setHiDPI:"), void, @encode(unsigned)) ||
                !CHECK(settings_class, sel_registerName("setModes:"), void, @encode(id)) ||
                !CHECK(mode_class, with_mode, id, @encode(unsigned), @encode(unsigned), @encode(double)) ||
                !CHECK(display_class, with_descriptor, id, @encode(id)) ||
                !CHECK(display_class, apply, BOOL, @encode(id)) ||
                !CHECK(display_class, identifier, unsigned)) return NULL;

            id descriptor = [[descriptor_class alloc] init];
            id settings = [[settings_class alloc] init];
            // Calling the typed IMP with ARC's init ownership convention avoids
            // leaking the allocation if the initializer returns nil.
            typedef id (*ModeInit)(__attribute__((ns_consumed)) id, SEL, unsigned,
                                   unsigned, double) __attribute__((ns_returns_retained));
            typedef id (*DisplayInit)(__attribute__((ns_consumed)) id, SEL, id)
                __attribute__((ns_returns_retained));
            ModeInit init_mode = (ModeInit)class_getMethodImplementation(mode_class, with_mode);
            DisplayInit init_display =
                (DisplayInit)class_getMethodImplementation(display_class, with_descriptor);
            id mode = init_mode([mode_class alloc], with_mode, 1920, 1080, 60.0);
            if (!descriptor || !settings || !mode) return NULL;

            SET(descriptor, queue, id, dispatch_get_main_queue());
            SET(descriptor, @selector(setName:), id, @"BesideDesk");
            unsigned value = 1 + arc4random_uniform(UINT32_MAX);
            if (has_serial) SET(descriptor, serial, unsigned, value);
            if (has_serial_number) SET(descriptor, serial_number, unsigned, value);
            SET(descriptor, sel_registerName("setVendorID:"), unsigned, 0x4244);
            SET(descriptor, sel_registerName("setProductID:"), unsigned, 1);
            SET(descriptor, sel_registerName("setMaxPixelsWide:"), unsigned, 1920);
            SET(descriptor, sel_registerName("setMaxPixelsHigh:"), unsigned, 1080);
            SET(descriptor, sel_registerName("setSizeInMillimeters:"), CGSize, CGSizeMake(508, 286));
            SET(descriptor, sel_registerName("setRedPrimary:"), CGPoint, CGPointMake(0.64, 0.33));
            SET(descriptor, sel_registerName("setGreenPrimary:"), CGPoint, CGPointMake(0.30, 0.60));
            SET(descriptor, sel_registerName("setBluePrimary:"), CGPoint, CGPointMake(0.15, 0.06));
            SET(descriptor, sel_registerName("setWhitePoint:"), CGPoint, CGPointMake(0.3127, 0.3290));
            SET(settings, sel_registerName("setHiDPI:"), unsigned, 0);
            SET(settings, sel_registerName("setModes:"), id, @[mode]);

            id display = init_display([display_class alloc], with_descriptor, descriptor);
            if (!display || !((BOOL (*)(id, SEL, id))objc_msgSend)(display, apply, settings)) return NULL;
            *display_id = ((unsigned (*)(id, SEL))objc_msgSend)(display, identifier);
            return *display_id ? (__bridge_retained void *)display : NULL;
        } @catch (NSException *exception) {
            return NULL;
        }
    }
}

void rc_release_virtual_display(void *display) {
    @autoreleasepool {
        @try {
            __attribute__((objc_precise_lifetime)) id owner = (__bridge_transfer id)display;
            (void)owner;
        } @catch (NSException *exception) {
        }
    }
}
