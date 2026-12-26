import { SettingsPage } from "@/components/hook/settings";
import { requireSession } from "@/lib/server/rsc";
import { accountsOrigin } from "@/lib/server/site";

export default async function Page() {
  const { account } = await requireSession();
  return <SettingsPage account={account} accountsUrl={await accountsOrigin()} />;
}
