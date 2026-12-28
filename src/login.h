#pragma once
#import <AppKit/AppKit.h>

void set_form_window(NSWindow *window);
void present_page(NSString *title, NSString *detail, NSView *body, NSView *focus, NSString *submit,
                  void (^finish)(BOOL));
void dismiss_page(NSView *body);
void cancel_login(void);
void page_title(NSView *body, NSString *title);

// An editor can hold the page open until background validation completes.
void present_editor(NSString *title, NSView *body, NSView *focus, BOOL (^submit)(void),
                    void (^cancel)(void));
void page_action(NSView *body, NSString *title);
void page_error(NSView *body, NSString *message);
void reveal_view(NSView *view);

void accept_page(NSView *body);
