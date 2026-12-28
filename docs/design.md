# Tunrook interface guide

Adapted for a native macOS utility from [jedeeai’s design checklist](https://x.com/jedeeai/status/2137436091401802083) and [Yasir Ahmad Noori’s dashboard walkthrough](https://x.com/yasirahmadnoori/status/2137165745285153208).

## What should stand out

- Start with the task. On the first screen, lead with file import and group manual setup by provider or protocol. With saved profiles, keep **Connect** beside each name. During a session, put the active profile first and offer **Inspect** and **Stop**.
- Keep the dashboard and inspector consistent. Show duration, received bytes and sent bytes in that order. Omit unavailable counters. Keep addresses separate from numbers that change every second.
- Use the system typeface for labels, medium or semibold for the main heading, and fixed-width digits for counters. Keep helper text readable. Use the rook and mint accent consistently. Reserve amber for attention and red for errors or destructive actions.
- Use a text label, check mark or switch position to convey state alongside color. Honor Reduce Motion and keep forms visible when an animation is interrupted.
- Use a 4-point spacing scale, usually 4, 8, 12, 16, 24 or 32 points. Keep related actions close. Start dashboard content 12 points from the edge and form content 16 points from the edge. Indent nested menu choices.
- Match the radius to the control. Use 5 points for compact actions, 6 for form rows and 8 for import. For nested surfaces subtract the inset from the outer radius. Reserve fully rounded shapes for dots and switches. Prefer spacing over repeated borders, shadows or nested cards.

## Visual review before release

Capture the rendered GPUI window and native AppKit forms with fictional profiles. Never publish real endpoints, account names, certificates or credentials. Check the following in the screenshots and repeat after fixes.

1. **Shape** — compare like controls and nested corners.
2. **Spacing** — check field labels, grouped actions and gaps between sections.
3. **Alignment** — follow the left edge, right-side actions and counter columns.
4. **Hierarchy** — identify the main action and the active profile at a glance.
5. **Decoration** — remove competing backgrounds, icon tiles and redundant dividers.
6. **Density** — inspect long names, narrow rows, empty lists and scrolling.
7. **Color** — verify secondary text, focus, selection, errors and non-color state cues.
8. **Window sizes** — try 340 × 185, 390 × 292 and a larger window such as 528 × 380 points. Check form expansion and restoration.
9. **Identity** — check the rook, terminology, icons and interaction patterns across the dashboard, menu bar and forms.
