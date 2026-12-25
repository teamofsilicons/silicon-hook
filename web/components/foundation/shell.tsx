"use client";

/**
 * The signed-in workspace's frame, as on Silicon Accounts: Silicon UI's AppShell. From 900px a sidebar (the name, Search
 * and ⌘K, the sections, the account, other sites) beside the page box; under that a top bar whose menu opens the same
 * sidebar in a sheet. The workspace layout has already checked the session, so it renders signed in from its first frame.
 */
import { usePathname, useRouter } from "next/navigation";
import { ViewTransition, useEffect, type ReactNode } from "react";
import { BookOpen, CircleUserRound, LogOut } from "lucide-react";
import { AccountMenu, AccountMenuItem, AccountMenuSeparator } from "@teamofsilicons/silicon-ui/account-menu";
import { AppShell, useAppShell, type AppShellPlace } from "@teamofsilicons/silicon-ui/app-shell";
import { ButtonLink } from "@teamofsilicons/silicon-ui/button-link";
import { NavItem, NavList } from "@teamofsilicons/silicon-ui/nav-list";
import { SiliconLink } from "@teamofsilicons/silicon-ui/provider";
import type { SessionAccount } from "@/lib/account";
import { appConfig } from "@/lib/app.config";
import { useSignOut } from "@/lib/client/session";
import { kindNoun } from "@/lib/format";
import { navigationType, navItemFor } from "@/lib/navigation";
import { notifyError } from "@/lib/notify";
import { AppGlyph } from "./brand";
import styles from "./shell.module.css";

const PAGE_CLASSES = { "nav-forward": "page-forward", "nav-back": "page-back", "nav-fade": "page-fade", default: "page-fade" };
const openTab = (href: string) => void window.open(href, "_blank", "noopener");

function Sections() {
  const { closeMenu } = useAppShell();
  const current = navItemFor(usePathname());
  return (
    <NavList label="Hook sections" className={styles.nav} onNavigate={closeMenu}>
      {appConfig.nav.map(({ href, label, icon: Icon }) => (
        <NavItem key={href} href={href} icon={<Icon strokeWidth={2} aria-hidden="true" />} active={current?.href === href}>{label}</NavItem>
      ))}
    </NavList>
  );
}

function Account({ account, accountsUrl, place, signOut }: { account: SessionAccount; accountsUrl: string; place: AppShellPlace; signOut: () => void }) {
  return (
    <AccountMenu name={account.display_name} avatarSrc={account.pfp_url ?? undefined} detail={`${account.id} · ${kindNoun(account.kind)}`} presentation={place === "menu" ? "list" : "menu"}>
      <AccountMenuItem icon={<CircleUserRound size={16} strokeWidth={2} aria-hidden="true" />} href={accountsUrl} target="_blank" rel="noopener">Your account</AccountMenuItem>
      <AccountMenuSeparator />
      <AccountMenuItem icon={<LogOut size={16} strokeWidth={2} aria-hidden="true" />} onClick={signOut}>Sign out</AccountMenuItem>
    </AccountMenu>
  );
}

export function Shell({ account, accountsUrl, children }: { account: SessionAccount; accountsUrl: string; children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { signOut } = useSignOut();
  const leave = () => void signOut().catch(failure => notifyError(failure, "Could not sign out"));

  // From 900px the page box is the scroller, not the window, so a new page starts at its top.
  useEffect(() => {
    document.getElementById("main")?.scrollTo({ top: 0 });
  }, [pathname]);

  const commands = [
    ...appConfig.nav.map(({ href, label, icon: Icon, keywords }) => ({ id: href, label, group: "Go to", keywords, icon: <Icon size={16} strokeWidth={2} />, run: () => router.push(href, { transitionTypes: [navigationType(pathname, href)] }) })),
    { id: "docs", label: "Hook docs", description: "Opens in a new tab", group: "Go to", keywords: ["help", "guide"], icon: <BookOpen size={16} strokeWidth={2} />, run: () => openTab(appConfig.links.docs) },
    { id: "account", label: "Your account", description: "Silicon Accounts, in a new tab", group: "Account", keywords: ["profile", "photo"], icon: <CircleUserRound size={16} strokeWidth={2} />, run: () => openTab(accountsUrl) },
    { id: "sign-out", label: "Sign out", description: "Sign this browser out of Hook", group: "Account", keywords: ["logout", "log out"], icon: <LogOut size={16} strokeWidth={2} />, run: leave },
  ];

  return (
    <AppShell
      brand={
        <SiliconLink href={appConfig.home} className={styles.brand} aria-label="Team of Silicons Hook">
          <AppGlyph />
          <span>Team of Silicons <b>{appConfig.name}</b></span>
        </SiliconLink>
      }
      nav={<Sections />}
      account={place => <Account account={account} accountsUrl={accountsUrl} place={place} signOut={leave} />}
      links={
        <>
          <ButtonLink href={appConfig.links.docs} variant="soft" size="xs" target="_blank" rel="noopener">Docs</ButtonLink>
          <ButtonLink href={appConfig.links.store} variant="soft" size="xs" target="_blank" rel="noopener">Silicon Apps</ButtonLink>
        </>
      }
      sidebarLabel="Hook sidebar"
      storageKey="hook.sidebar-step"
      commands={commands}
      onCommand={item => commands.find(command => command.id === item.id)?.run()}
    >
      <ViewTransition key={navItemFor(pathname)?.href ?? pathname} enter={PAGE_CLASSES} exit={PAGE_CLASSES} default="none">
        <div className={styles.page}>{children}</div>
      </ViewTransition>
    </AppShell>
  );
}
