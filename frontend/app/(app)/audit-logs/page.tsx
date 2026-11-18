"use client";
import * as React from "react";
import { ScrollText } from "lucide-react";
import { qs } from "@/lib/api";
import { useApi, useDebounced } from "@/lib/hooks";
import { isAdmin, useMe } from "@/lib/auth";
import { fmtDate } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { DataTable } from "@/components/data-table";
import { ErrorBox, PageHeader } from "@/components/common";

const PREFIXES = ["auth", "user", "scope", "assessment", "finding", "secret", "report", "prospect", "outreach", "monitoring", "rule", "organization"];

export default function AuditLogs() {
  const me = useMe();
  const [action, setAction] = React.useState("");
  const [user, setUser] = React.useState("");
  const [from, setFrom] = React.useState("");
  const [to, setTo] = React.useState("");
  const [page, setPage] = React.useState(1);
  const du = useDebounced(user);
  const { data, loading, error } = useApi<any>(isAdmin(me) ? `/audit-logs${qs({ action, user_email: du, date_from: from, date_to: to, page, page_size: 50 })}` : null);
  if (!isAdmin(me)) return <ErrorBox error="Audit logs are visible to administrators only." />;
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Audit Logs" icon={ScrollText} description="Every login, scope change, scan, triage decision, report, approval and message. Secret values are never written here." />
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={50} onPage={setPage}
        toolbar={<>
          <Select value={action} onChange={(v) => { setAction(v); setPage(1); }} placeholder="All actions" options={[{ value: "", label: "All actions" }, ...PREFIXES.map((p) => ({ value: p, label: p }))]} />
          <Input value={user} onChange={(e) => { setUser(e.target.value); setPage(1); }} placeholder="User email…" className="max-w-56" />
          <label className="flex items-center gap-1 text-xs text-muted-foreground">From <Input type="date" value={from} onChange={(e) => setFrom(e.target.value)} className="w-36" /></label>
          <label className="flex items-center gap-1 text-xs text-muted-foreground">To <Input type="date" value={to} onChange={(e) => setTo(e.target.value)} className="w-36" /></label>
        </>}
        columns={[
          { key: "time", header: "Time", cell: (a: any) => <span className="whitespace-nowrap text-xs">{fmtDate(a.created_at, true)}</span> },
          { key: "user", header: "User", cell: (a: any) => <span className="text-xs">{a.user_email || "system"}</span> },
          { key: "action", header: "Action", cell: (a: any) => <span className="font-mono text-xs">{a.action}</span> },
          { key: "entity", header: "Entity", cell: (a: any) => <span className="text-xs text-muted-foreground">{a.entity_type ? `${a.entity_type} ${a.entity_id?.slice(0, 8) || ""}` : "—"}</span> },
          { key: "details", header: "Details", cell: (a: any) => <span className="line-clamp-2 max-w-md font-mono text-[11px] text-muted-foreground">{JSON.stringify(a.details)}</span> },
          { key: "ip", header: "IP", cell: (a: any) => <span className="text-xs text-muted-foreground">{a.ip_address}</span> },
        ]} />
    </div>
  );
}
