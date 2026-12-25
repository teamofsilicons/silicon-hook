"use client";

/** A workspace page while it loads: its real title (from the address) and its rows in their final place. */
import { usePathname } from "next/navigation";
import { PageBar } from "@teamofsilicons/silicon-ui/page-bar";
import { navItemFor } from "@/lib/navigation";
import { Page, RowsSkeleton } from "./rows";

export function PageSkeleton() {
  return (
    <>
      <PageBar title={navItemFor(usePathname())?.label ?? "Loading"} />
      <Page><RowsSkeleton /></Page>
    </>
  );
}
