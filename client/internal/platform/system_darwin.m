//go:build !ios

#import <AppKit/AppKit.h>
#import <SystemConfiguration/SystemConfiguration.h>

char *wayspliceResolvers(const char *name) {
    @autoreleasepool {
        NSString *interface = [NSString stringWithUTF8String:name];
        NSArray *patterns = @[@"State:/Network/Service/[^/]+/IPv[46]",
                              @"State:/Network/Service/[^/]+/DNS",
                              @"Setup:/Network/Service/[^/]+/DNS"];
        NSDictionary *settings = (NSDictionary *)SCDynamicStoreCopyMultiple(NULL, NULL, (CFArrayRef)patterns);
        if (!settings) return NULL;
        NSMutableArray *servers = [NSMutableArray array];
        for (NSString *key in settings) {
            if (![key hasPrefix:@"State:"] || [key hasSuffix:@"/DNS"] ||
                ![settings[key][@"InterfaceName"] isEqualToString:interface]) continue;
            NSString *service = [[key componentsSeparatedByString:@"/"] objectAtIndex:3];
            for (NSString *domain in @[@"Setup", @"State"]) {
                NSString *dns = [NSString stringWithFormat:@"%@:/Network/Service/%@/DNS", domain, service];
                NSArray *addresses = settings[dns][@"ServerAddresses"];
                if (addresses.count) {
                    [servers addObjectsFromArray:addresses];
                    break;
                }
            }
        }
        [settings release];
        return strdup([[servers componentsJoinedByString:@" "] UTF8String]);
    }
}

void *wayspliceInstallDNS(int index, const char *servers, const char *search) {
    @autoreleasepool {
        SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("Waysplice"), NULL, NULL);
        if (!store) return NULL;
        NSString *key = [NSString stringWithFormat:@"State:/Network/Service/net.d7z.waysplice-%d/DNS", index];
        NSArray *addresses = [[NSString stringWithUTF8String:servers] componentsSeparatedByString:@","];
        NSArray *domains = *search ? [[NSString stringWithUTF8String:search] componentsSeparatedByString:@","] : @[];
        // configd derives search domains from supplemental matches. The empty
        // match also directs names outside the search list to the VPN resolver.
        NSDictionary *dns = @{
            @"ServerAddresses": addresses,
            @"SearchDomains": domains,
            @"SupplementalMatchDomains": [@[@""] arrayByAddingObjectsFromArray:domains],
            @"SearchOrder": @100000
        };
        if (!SCDynamicStoreAddTemporaryValue(store, (CFStringRef)key, (CFDictionaryRef)dns)) {
            CFRelease(store);
            return NULL;
        }
        return (void *)store;
    }
}

void wayspliceReleaseDNS(void *session) {
    CFRelease(session);
}

uint32_t wayspliceAccent(void) {
    @autoreleasepool {
        NSColor *color = [NSColor.controlAccentColor colorUsingColorSpace:NSColorSpace.sRGBColorSpace];
        if (!color) return 0;
        return 0xff000000 | ((uint32_t)round(color.redComponent * 255) << 16)
                          | ((uint32_t)round(color.greenComponent * 255) << 8)
                          | (uint32_t)round(color.blueComponent * 255);
    }
}
