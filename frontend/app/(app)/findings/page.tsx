"use client";
import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { ShieldAlert } from "lucide-react";
import { PageHeader } from "@/components/common";
import { FindingsTable } from "@/components/findings-table";

function Findings() {
  const sp = useSearchParams();
  const initial: Record<string, string> = {};
  ["severity", "status", "domain_id", "organization_id", "category", "classification"].forEach((k) => { const v = sp.get(k); if (v) initial[k] = v; });
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Vulnerability Management" icon={ShieldAlert}
        description="Triage every observation. Confirmed misconfigurations were observed directly; potential exposures and unverified indicators need the organization to verify them. Nothing here is proof of exploitability." />
      <FindingsTable key={sp.toString()} initial={initial} />
    </div>
  );
}
export default function Page() { return <Suspense><Findings /></Suspense>; }
