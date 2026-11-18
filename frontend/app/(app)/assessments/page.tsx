"use client";
import * as React from "react";
import { useRouter } from "next/navigation";
import { Activity } from "lucide-react";
import { qs } from "@/lib/api";
import { useApi, usePolling } from "@/lib/hooks";
import { fmtDate } from "@/lib/utils";
import { Select } from "@/components/ui/select";
import { DataTable } from "@/components/data-table";
import { PageHeader, StatusBadge } from "@/components/common";

export default function Assessments() {
  const router = useRouter();
  const [status, setStatus] = React.useState("");
  const [page, setPage] = React.useState(1);
  const { data, loading, error, reload } = useApi<any>(`/assessments${qs({ status, page, page_size: 25 })}`);
  const active = (data?.items || []).some((a: any) => ["queued", "running"].includes(a.status));
  usePolling(reload, 3000, active);
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Assessments" icon={Activity} description="Every scan run, with the scope snapshot it ran under. Start new assessments from Website Discovery." />
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={25} onPage={setPage}
        onRowClick={(r: any) => router.push(`/assessments/${r.id}`)} emptyTitle="No assessments yet"
        toolbar={<Select value={status} onChange={setStatus} placeholder="All statuses" options={[{ value: "", label: "All statuses" }, ...["queued", "running", "completed", "failed", "blocked"].map((s) => ({ value: s, label: s }))]} />}
        columns={[
          { key: "name", header: "Assessment", cell: (r: any) => <div><div className="font-medium">{r.name}</div><div className="text-xs text-muted-foreground">{r.organization_name} · {r.domains.join(", ")}</div></div> },
          { key: "status", header: "Status", cell: (r: any) => <StatusBadge s={r.status} /> },
          { key: "trigger", header: "Trigger", cell: (r: any) => <span className="text-xs">{r.trigger}</span> },
          { key: "methods", header: "Methods", cell: (r: any) => <span className="text-xs text-muted-foreground">{r.requested_methods.join(", ")}</span> },
          { key: "results", header: "Results", cell: (r: any) => r.summary?.findings !== undefined ? <span className="text-xs">{r.summary.new} new · {r.summary.secrets} secrets · {r.summary.requests} requests</span> : "—" },
          { key: "created", header: "Started", sortValue: (r: any) => r.created_at, cell: (r: any) => <span className="text-xs text-muted-foreground">{fmtDate(r.started_at || r.created_at, true)}</span> },
        ]} />
    </div>
  );
}
