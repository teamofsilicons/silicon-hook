"use client";

/** /settings: the signed-in account, Hook on the command line, and what the service says about itself. */
import { useQuery } from "@tanstack/react-query";
import { BookOpen, Store } from "lucide-react";
import { Button } from "@teamofsilicons/silicon-ui/button";
import { ButtonLink } from "@teamofsilicons/silicon-ui/button-link";
import { CopyButton } from "@teamofsilicons/silicon-ui/copy-button";
import { PageBar } from "@teamofsilicons/silicon-ui/page-bar";
import { ErrorAlert } from "@/components/foundation/error-alert";
import { Page, Row, Rows, RowsSkeleton, Section, Tile } from "@/components/foundation/rows";
import type { SessionAccount } from "@/lib/account";
import { appConfig } from "@/lib/app.config";
import { api } from "@/lib/client/api";
import { useSignOut } from "@/lib/client/session";
import { words } from "@/lib/hook/api";
import { notifyError } from "@/lib/notify";

const COMMANDS = [["Install or update", "silicon-apps install hook"], ["Sign in", "hook login"]] as const;

export function SettingsPage({ account, accountsUrl }: { account: SessionAccount; accountsUrl: string }) {
  const { signOut, pending } = useSignOut();
  const service = useQuery({ queryKey: ["version"], queryFn: ({ signal }) => api.get<Record<string, unknown>>("/api/v3/version", { signal }) });
  return (
    <>
      <PageBar title="Settings" />
      <Page>
        <Section title="Your account">
          <Rows>
            <Row wide title={account.display_name} detail={`${account.id} · Your profile and sign-in methods live in Silicon Accounts`}>
              <ButtonLink href={accountsUrl} variant="secondary" size="sm" target="_blank" rel="noopener">Open Silicon Accounts</ButtonLink>
              <Button variant="secondary" size="sm" loading={pending} onClick={() => void signOut().catch(error => notifyError(error, "Could not sign out"))}>Sign out</Button>
            </Row>
          </Rows>
        </Section>
        <Section title="Hook in your terminal" description="Silicon Apps installs Hook and keeps it up to date.">
          <Rows>
            {COMMANDS.map(([label, command]) => <Row key={command} title={<code>{command}</code>} detail={label}><CopyButton value={command} label={`Copy ${command}`} iconOnly variant="plain" /></Row>)}
          </Rows>
        </Section>
        <Section title="Learn more">
          <Rows>
            <Row lead={<Tile><BookOpen size={16} strokeWidth={2} /></Tile>} title="Documentation" detail="Guides, the API and the command line"><ButtonLink href={appConfig.links.docs} variant="secondary" size="sm" target="_blank" rel="noopener">Read the docs</ButtonLink></Row>
            <Row lead={<Tile><Store size={16} strokeWidth={2} /></Tile>} title="Silicon Apps" detail="Hook’s page in the store"><ButtonLink href={appConfig.links.store} variant="secondary" size="sm" target="_blank" rel="noopener">Open the store</ButtonLink></Row>
          </Rows>
        </Section>
        <Section title="Service">
          {service.error ? <ErrorAlert error={service.error} title="The service did not answer" action={<Button variant="secondary" size="sm" onClick={() => void service.refetch()}>Try again</Button>} /> : null}
          {service.isPending ? <RowsSkeleton label="Loading service details" rows={2} /> : service.data ? (
            <Rows>{Object.entries(service.data).map(([name, value]) => <Row key={name} title={words(name)}><code>{typeof value === "string" ? value : JSON.stringify(value)}</code></Row>)}</Rows>
          ) : null}
        </Section>
      </Page>
    </>
  );
}
