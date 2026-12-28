#pragma once
#import <AppKit/AppKit.h>

void present_login(NSAlert *alert, void (^finish)(NSModalResponse));
void cancel_login(void);
