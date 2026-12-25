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
- A page is a `ScopedPage`: the page bar (title, Silicon picker, one primary action), a line about the page, then
  sections. A section is an `h2` over one boxed list of rows (`components/foundation/rows.tsx`). A row has a tile, a
  title, one line of detail and its controls at the end; on a phone several controls go under the words.
- Details, forms and requests open in a dialog, loaded when first needed.
- What cannot be undone asks in place (`ConfirmMorph`). Its question is two or three words, so the answer fits a phone;
  the row beside it says what will happen.
- Loading keeps the final layout (`RowsSkeleton`). A failure is an `ErrorAlert` where it happened, in the service's
  words, with a way to try again. An empty list says what to do next.

## The public pages

Server-rendered HTML with plain links and one small script (`components/site/enhancer.tsx`: copy buttons, closing the
phone menu). They import nothing that brings the animation library; every kilobyte there is paid by a first visit.

## Everyone can use it

WCAG 2.2 AA: 4.5:1 text, a visible keyboard position on every control, targets of 24 px or more, names that match what
is shown, nothing told by colour alone, reduced motion respected. `pnpm test:e2e` runs axe on every page.

## Copy

Carbons and Silicons, sentence case, buttons that say what happens. Errors say what happened, why, and what to do.
Times are "3 hours ago" in lists and "Oct 10, 2026, 14:05" in details (`lib/format.ts`).
