"use client";
import * as React from "react";
import { useRouter } from "next/navigation";
import { Globe, Play, Plus } from "lucide-react";
import { useApi, useDebounced } from "@/lib/hooks";
import { qs } from "@/lib/api";
import { canEdit, useMe } from "@/lib/auth";
import { fmtDate, timeAgo } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { DataTable } from "@/components/data-table";
import { PageHeader, StatusBadge } from "@/components/common";
import { AddDomainsDialog, RunAssessmentDialog } from "@/components/scope-forms";

export default function DomainsPage() {
  const me = useMe();
  const router = useRouter();
  const [q, setQ] = React.useState("");
  const [status, setStatus] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [adding, setAdding] = React.useState(false);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [running, setRunning] = React.useState(false);
  const dq = useDebounced(q);
  const { data, loading, error, reload } = useApi<any>(`/domains${qs({ q: dq, status, page, page_size: 25 })}`);
  const rows = data?.items || [];
  const selectedRows = rows.filter((r: any) => selected.has(r.id));
  const sameOrg = new Set(selectedRows.map((r: any) => r.organization_id)).size === 1;

  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Website Discovery" icon={Globe}
        description="Authorized assessment scope. Every domain records who authorized it, the reference, the validity window and the permitted methods. Third-party domains found in links are never crawled."
        actions={canEdit(me) && (<>
          <Button variant="outline" disabled={!selectedRows.length || !sameOrg || selectedRows.some((r: any) => !r.scope_valid)} onClick={() => setRunning(true)}
            title={!sameOrg ? "Select domains of one organization" : undefined}><Play /> Run assessment ({selectedRows.length})</Button>
          <Button onClick={() => setAdding(true)}><Plus /> Add domains</Button>
        </>)} />
      <DataTable
        rows={rows} loading={loading} error={error} total={data?.total} page={page} pageSize={25} onPage={setPage}
        selectable={canEdit(me)} selected={selected} onSelect={setSelected}
        onRowClick={(r: any) => router.push(`/domains/${r.id}`)}
        emptyTitle="No domains in scope yet" emptyHint="Add the domains you are authorized to assess. Nothing is scanned until a domain is marked authorized."
        toolbar={<>
          <Input value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} placeholder="Filter domains…" className="max-w-xs" />
          <Select value={status} onChange={(v) => { setStatus(v); setPage(1); }} placeholder="All statuses"
            options={[{ value: "", label: "All statuses" }, ...["authorized", "pending", "expired", "revoked"].map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))]} />
        </>}
        columns={[
          { key: "domain", header: "Domain", sortValue: (r: any) => r.domain, cell: (r: any) => <div><div className="font-medium">{r.domain}{r.include_subdomains && <span className="ml-1 text-xs text-muted-foreground">+ subdomains</span>}</div><div className="text-xs text-muted-foreground">{r.organization_name}</div></div> },
          { key: "status", header: "Authorization", cell: (r: any) => <div className="flex flex-col gap-1"><StatusBadge s={r.authorization_status} />{!r.scope_valid && r.authorization_status === "authorized" && <span className="text-[11px] text-amber-300">{r.scope_problems[0]}</span>}</div> },
          { key: "basis", header: "Basis", cell: (r: any) => <span className="text-xs">{r.authorization_basis.replace(/_/g, " ")}</span> },
          { key: "valid", header: "Valid until", sortValue: (r: any) => r.expiration_date || "", cell: (r: any) => <span className="text-xs">{fmtDate(r.expiration_date)}</span> },
          { key: "methods", header: "Methods", cell: (r: any) => <span className="text-xs text-muted-foreground">{r.permitted_methods.map((m: string) => m.replace("_inspection", "").replace("_lookup", "").replace("passive_", "")).join(", ")}</span> },
          { key: "title", header: "Website title", cell: (r: any) => <span className="line-clamp-1 max-w-56 text-xs">{r.profile?.title || "—"}</span> },
          { key: "scanned", header: "Last scanned", sortValue: (r: any) => r.last_scanned_at || "", cell: (r: any) => <span className="text-xs text-muted-foreground">{timeAgo(r.last_scanned_at)}</span> },
        ]}
      />
      <AddDomainsDialog open={adding} onOpenChange={setAdding} onDone={reload} />
      <RunAssessmentDialog domains={selectedRows} open={running} onOpenChange={setRunning} onStarted={(a) => router.push(`/assessments/${a.id}`)} />
    </div>
  );
}
