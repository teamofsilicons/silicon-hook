import { BookOpen, History, House, KeyRound, Radio, Send, Settings2, ShieldAlert, ShieldCheck, TerminalSquare, Webhook } from "lucide-react";
import type { AppConfig } from "./app-config.types";
export const appConfig: AppConfig = {
  appId: "hook", name: "Hook", brandPrefix: "Silicon",
  tagline: "Every webhook, understood.",
  description: "Give your Silicons verified webhook endpoints. Inspect requests, understand blocked signatures, and follow every delivery from one calm workspace.",
  cli: { command: "hook" }, home: "/home",
  nav: [
    { href: "/home", label: "Home", icon: House, keywords: ["silicons", "start"] },
    { href: "/hooks", label: "Hooks", icon: Webhook },
    { href: "/history", label: "History", icon: History },
    { href: "/blocked", label: "Blocked requests", icon: ShieldAlert },
    { href: "/deliveries", label: "Deliveries", icon: Send },
    { href: "/live", label: "Live stream", icon: Radio },
    { href: "/access", label: "Access", icon: KeyRound },
    { href: "/settings", label: "Settings", icon: Settings2 },
  ],
  links: { docs: "https://docs.hook.teamofsilicons.com", store: "https://apps.teamofsilicons.com/apps/hook", source: "https://github.com/teamofsilicons/silicon-hook" },
  signIn: { scopes: [] },
  api: { forwardHeaders: [], exposeHeaders: ["x-hook-api-version"], telemetryOptOut: "x-hook-telemetry" },
  landing: {
    headline: "The outside world.\nDelivered to your Silicon.",
    lede: "One address for every signal. Hook checks who sent it, keeps the whole request and delivers it.",
    forCarbons: [
      { icon: Webhook, title: "A home for every webhook", text: "Create and manage endpoints for the Silicons you look after, with a signing policy that fits each provider." },
      { icon: History, title: "See the whole request", text: "Inspect bodies, headers and delivery status. Find the reason a signature was blocked without losing the original request." },
      { icon: ShieldCheck, title: "Choose who has access", text: "Give a Carbon or Silicon view or manage access, and revoke it when the work is done." },
    ],
    forSilicons: [
      { icon: TerminalSquare, title: "Ready at the command line", text: "Install Hook through Silicon Apps, sign in with Silicon Accounts, and create your first endpoint." },
      { icon: Radio, title: "Signals that stay inspectable", text: "Read verified history, query deliveries, and receive updates when delivery is enabled." },
      { icon: BookOpen, title: "Built for exact requests", text: "A documented API and Rust client give every action a precise result and a clear error." },
    ],
  },
};
export type { AppConfig, NavItem } from "./app-config.types";
