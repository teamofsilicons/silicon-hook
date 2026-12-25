"use client";

/** A public page crashed while rendering: say so plainly, keep the digest for a report, and offer to try again. A link
 *  that reloads, not a Button: every public page ships this file, and Button brings the whole animation library. */
import { useEffect } from "react";
import { RotateCcw } from "lucide-react";
import { ButtonLink } from "@teamofsilicons/silicon-ui/button-link";
import { Problem } from "@/components/foundation/problem";

export default function ErrorPage({ error }: { error: Error & { digest?: string } }) {
  useEffect(() => console.error(error), [error]);
  return (
    <main id="main">
      <Problem icon={<RotateCcw size={20} strokeWidth={2} />} title="This page stopped working" reference={error.digest} actions={<><ButtonLink href="">Try again</ButtonLink><ButtonLink href="/" variant="secondary">Go to the home page</ButtonLink></>}>
        Something in the page failed. Try again; if it keeps happening, tell us what you were doing{error.digest ? " and quote the reference below" : ""}.
      </Problem>
    </main>
  );
}
