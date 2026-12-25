/** Any address the site does not know: a public page, in the landing page's frame. */
import type { Metadata } from "next";
import { Compass } from "lucide-react";
import { ButtonLink } from "@teamofsilicons/silicon-ui/button-link";
import { Problem } from "@/components/foundation/problem";
import { SiteFrame } from "@/components/site/frame";
import { appConfig } from "@/lib/app.config";
import { getSession } from "@/lib/server/rsc";

export const metadata: Metadata = { title: { absolute: `Not found · ${appConfig.name}` }, robots: { index: false, follow: true } };

export default async function NotFound() {
  const signedIn = (await getSession()) !== null;
  return (
    <SiteFrame signedIn={signedIn}>
      <Problem
        icon={<Compass size={20} strokeWidth={2} />}
        title="Nothing lives at this address"
        actions={
          <>
            <ButtonLink href={signedIn ? appConfig.home : "/"}>{signedIn ? "Open Hook" : "Go to the home page"}</ButtonLink>
            <ButtonLink href={appConfig.links.docs} variant="secondary">Read the docs</ButtonLink>
          </>
        }
      >
        Check the link, or start again from the home page.
      </Problem>
    </SiteFrame>
  );
}
