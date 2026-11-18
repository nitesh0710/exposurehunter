"use client";
import * as React from "react";
import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { Plug } from "lucide-react";
import { qs } from "@/lib/api";
import { useApi, useDebounced } from "@/lib/hooks";
import { timeAgo } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { DataTable } from "@/components/data-table";
import { ClassificationBadge, ConfidenceBadge, PageHeader } from "@/components/common";

const TYPES = ["rest", "graphql", "auth", "api_base", "api_documentation", "dev_or_staging", "internal_host"];

function ApiExposure() {
  const sp = useSearchParams();
  const [q, setQ] = React.useState(sp.get("q") || "");
  const [type, setType] = React.useState("");
  const [cls, setCls] = React.useState("");
  const [page, setPage] = React.useState(1);
  const dq = useDebounced(q);
  const { data, loading, error } = useApi<any>(`/endpoints${qs({ q: dq, endpoint_type: type, classification: cls, domain_id: sp.get("domain_id"), page, page_size: 50 })}`);
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="API Exposure" icon={Plug} description="API references found in public HTML and JavaScript. A reference is an observation, not a vulnerability: referenced hosts outside scope are never contacted, and no protected API is accessed." />
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={50} onPage={setPage}
        emptyTitle="No API references yet"
        toolbar={<>
          <Input value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} placeholder="Search endpoints…" className="max-w-xs" />
          <Select value={type} onChange={(v) => { setType(v); setPage(1); }} placeholder="All types" options={[{ value: "", label: "All types" }, ...TYPES.map((t) => ({ value: t, label: t.replace(/_/g, " ") }))]} />
          <Select value={cls} onChange={(v) => { setCls(v); setPage(1); }} placeholder="All classifications" options={[{ value: "", label: "All classifications" }, { value: "informational", label: "Informational" }, { value: "unverified_indicator", label: "Unverified indicator" }, { value: "potential_exposure", label: "Potential exposure" }]} />
        </>}
        columns={[
          { key: "value", header: "Reference", cell: (r: any) => <div className="max-w-md"><div className="break-all font-mono text-xs">{r.value}</div><div className="mt-0.5 truncate text-[11px] text-muted-foreground" title={r.context}>{r.context}</div></div> },
          { key: "type", header: "Type", cell: (r: any) => <Badge variant="secondary">{r.endpoint_type.replace(/_/g, " ")}</Badge> },
          { key: "cls", header: "Classification", cell: (r: any) => <ClassificationBadge c={r.classification} /> },
          { key: "conf", header: "Confidence", sortValue: (r: any) => r.confidence, cell: (r: any) => <ConfidenceBadge c={r.confidence} labelText={r.confidence_label} /> },
          { key: "host", header: "Host", cell: (r: any) => <span className="text-xs">{r.host || "relative"}{r.host && !r.in_scope_host && <span className="block text-[10px] text-muted-foreground">outside scope, not contacted</span>}</span> },
          { key: "src", header: "Found in", cell: (r: any) => <span className="block max-w-56 truncate font-mono text-[11px]" title={r.source_url}>{r.source_url.split("/").pop() || r.source_url}{r.line_number ? `:${r.line_number}` : ""}</span> },
          { key: "seen", header: "Last seen", cell: (r: any) => <span className="text-xs text-muted-foreground">{timeAgo(r.last_seen_at)}</span> },
        ]} />
    </div>
  );
}
export default function Page() { return <Suspense><ApiExposure /></Suspense>; }
