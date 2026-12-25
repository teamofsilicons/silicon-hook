/** notFound() inside the workspace, said inside the shell. */
import { SearchX } from "lucide-react";
import { ButtonLink } from "@teamofsilicons/silicon-ui/button-link";
import { Problem } from "@/components/foundation/problem";
import { appConfig } from "@/lib/app.config";

export default function WorkspaceNotFound() {
  return (
    <Problem icon={<SearchX size={20} strokeWidth={2} />} title="This is not here" actions={<ButtonLink href={appConfig.home}>Back to Hooks</ButtonLink>}>
      It may have been deleted, or it was never shared with your account.
    </Problem>
  );
}
