# How the console looks

Hook looks like Silicon Accounts (accounts.teamofsilicons.com): the same tokens, type, components and page shapes. When
the two differ, Accounts is right. It is light only.

## Where it comes from

- **Tokens and components**: `@teamofsilicons/silicon-ui`. `styles/tokens.css` adds only what the package leaves to the
  site (the font stack, the page column, the few extra steps the public pages use); `styles/base.css` is the page itself.
- **Type**: Allo, one variable file for Latin and one that loads only for extended Latin (`app/fonts.ts`). Use the
  roles, never sizes: `font: var(--h2); letter-spacing: var(--h2-tracking);`. Code is the system's monospace.
- **Colour**: near-white page, white surfaces, near-black ink. Black fills the one primary action of a page. Blue is for
  links, the current tab, the public pages' eyebrows and the landing page's button.
- **Shape**: `var(--radius-control)` and `var(--radius-container)`. Borders separate what rests on the page; only
  menus, dialogs and toasts have a shadow.

## The workspace

- `AppShell` with the sidebar (`components/foundation/shell.tsx`); a phone gets the menu sheet. ⌘K opens search.
- Home (`components/hook/home.tsx`) is Accounts' Home: the welcome with the picture in its turning ring, then a card for
  each Silicon. A Silicon's face is drawn from its uuid (`lib/silicon-avatar.ts`), the same one Accounts gives it.
- Every other page is a `ScopedPage`: the page bar (title, Silicon picker, one primary action), a line about the page, then
  sections. A section is an `h2` over one boxed list of rows (`components/foundation/rows.tsx`). A row has a tile, a
  title, one line of detail and its controls at the end; on a phone several controls go under the words.
- Details, forms and requests open in a dialog, loaded when first needed.
- What cannot be undone asks in place (`ConfirmMorph`). Its question is two or three words, so the answer fits a phone;
  the row beside it says what will happen.
- Loading keeps the final layout (`RowsSkeleton`). A failure is an `ErrorAlert` where it happened, in the service's
  words, with a way to try again. An empty list says what to do next.

## The public pages

Server-rendered HTML with plain links and two small scripts: `components/site/enhancer.tsx` (copy buttons, closing the
phone menu) and, on the landing page, `story.tsx`. They import nothing that brings the animation library; every kilobyte
there is paid by a first visit.

The landing page opens as Accounts' home page does: two paragraphs whose words take their colour as they are read, small
pictures that play when clicked, a mark that stretches into ribbons and parts over a picture, and the headline coming into
focus. Without script or with reduced motion everything is simply there. The sections under it are the ones of Accounts'
Power users page.

The picture is Hook's own, in the style of Accounts' Duet, whose flower and blue bird it keeps: signals stream in from
outside as coral dots and the bird, the Silicon, takes them in. `public/signals.webp` is 240 by 96 pixels, one per mark,
lossless; `signals.ts` draws the dots and squares from it on a canvas (left of column 103 all dots, the bird all squares).
Edit it as pixel art, then save it again losslessly. `public/signals-still.webp` is the same picture for browsers without
script.

## Everyone can use it

WCAG 2.2 AA: 4.5:1 text, a visible keyboard position on every control, targets of 24 px or more, names that match what
is shown, nothing told by colour alone, reduced motion respected. `pnpm test:e2e` runs axe on every page.

## Copy

Carbons and Silicons, sentence case, buttons that say what happens. Errors say what happened, why, and what to do.
Times are "3 hours ago" in lists and "Oct 10, 2026, 14:05" in details (`lib/format.ts`).
