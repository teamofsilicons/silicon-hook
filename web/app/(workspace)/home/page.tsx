import { Home } from "@/components/hook/home";
import { requireSession } from "@/lib/server/rsc";

export default async function HomePage() {
  return <Home account={(await requireSession()).account} />;
}
