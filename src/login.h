#pragma once
#import <AppKit/AppKit.h>

void set_form_window(NSWindow *window);
void present_page(NSString *title, NSString *detail, NSView *body, NSView *focus, NSString *submit,
                  void (^finish)(BOOL));
void dismiss_page(NSView *body);
void cancel_login(void);
void page_title(NSView *body, NSString *title);
