"use client";
import * as React from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { api, qs } from "@/lib/api";
import { useApi, useDebounced } from "@/lib/hooks";
import { canEdit, useMe } from "@/lib/auth";
import { label, timeAgo } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { DataTable } from "@/components/data-table";
import { ClassificationBadge, ConfidenceBadge, SeverityBadge, StatusBadge } from "@/components/common";

export type FindingFilters = Record<string, string>;

export function FindingsTable({ initial = {}, lockCategories }: { initial?: FindingFilters; lockCategories?: string }) {
  const me = useMe();
  const router = useRouter();
  const [f, setF] = React.useState<FindingFilters>({ sort: "severity", ...initial });
  const [page, setPage] = React.useState(1);
  const [sel, setSel] = React.useState<Set<string>>(new Set());
  const dq = useDebounced(f.q || "");
  const { data: opts } = useApi<any>("/filters/options");
  const params = { ...f, q: dq, category: lockCategories || f.category, page, page_size: 25 };
  const { data, loading, error, reload } = useApi<any>(`/findings${qs(params)}`);
  const set = (k: string, v: string) => { setF((x) => ({ ...x, [k]: v })); setPage(1); };
  const all = (name: string, xs: string[] = [], lbl = (s: string) => label(s)) => [{ value: "", label: `All ${name}` }, ...xs.map((x) => ({ value: x, label: lbl(x) }))];

  async function bulk(status: string) {
    try {
      const r = await api("/findings/bulk-status", { body: { ids: [...sel], status } });
      toast.success(`Updated ${r.updated} finding(s)`);
      setSel(new Set());
      reload();
    } catch (e: any) { toast.error(e.message); }
  }

  return (
    <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={25} onPage={setPage}
      onRowClick={(r: any) => router.push(`/findings/${r.id}`)} selectable={canEdit(me)} selected={sel} onSelect={setSel}
      emptyTitle="No findings match these filters"
      toolbar={<div className="flex w-full flex-col gap-2">
        <div className="flex flex-wrap gap-2">
          <Input value={f.q || ""} onChange={(e) => set("q", e.target.value)} placeholder="Search title, URL, check…" className="max-w-xs" />
          <Select ariaLabel="Severity" value={f.severity || ""} onChange={(v) => set("severity", v)} placeholder="Severity" options={all("severities", opts?.severities)} className="min-w-32" />
          <Select ariaLabel="Classification" value={f.classification || ""} onChange={(v) => set("classification", v)} placeholder="Classification" options={all("classifications", opts?.classifications)} />
          <Select ariaLabel="Status" value={f.status || ""} onChange={(v) => set("status", v)} placeholder="Status" options={all("statuses", opts?.statuses)} className="min-w-32" />
          {!lockCategories && <Select ariaLabel="Category" value={f.category || ""} onChange={(v) => set("category", v)} placeholder="Category" options={all("categories", opts?.categories)} className="min-w-32" />}
          <Select ariaLabel="Minimum confidence" value={f.min_confidence || ""} onChange={(v) => set("min_confidence", v)} placeholder="Confidence"
            options={[{ value: "", label: "Any confidence" }, { value: "0.75", label: "High (≥75%)" }, { value: "0.5", label: "Medium+ (≥50%)" }]} className="min-w-32" />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select ariaLabel="Industry" value={f.industry || ""} onChange={(v) => set("industry", v)} placeholder="Industry" options={all("industries", opts?.industries, (x) => x)} />
          <Select ariaLabel="Country" value={f.country || ""} onChange={(v) => set("country", v)} placeholder="Country" options={all("countries", opts?.countries, (x) => x)} className="min-w-32" />
          <label className="flex items-center gap-1 text-xs text-muted-foreground">From <Input type="date" value={f.date_from || ""} onChange={(e) => set("date_from", e.target.value)} className="w-36" /></label>
          <label className="flex items-center gap-1 text-xs text-muted-foreground">To <Input type="date" value={f.date_to || ""} onChange={(e) => set("date_to", e.target.value)} className="w-36" /></label>
          <Select ariaLabel="Sort" value={f.sort || "severity"} onChange={(v) => set("sort", v)} options={[{ value: "severity", label: "Sort: severity" }, { value: "newest", label: "Sort: newest" }, { value: "confidence", label: "Sort: confidence" }, { value: "title", label: "Sort: title" }]} />
          {sel.size > 0 && (
            <div className="ml-auto flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted-foreground">{sel.size} selected:</span>
              {["in_review", "confirmed", "false_positive", "remediated", "accepted_risk"].map((s) => <Button key={s} size="sm" variant="outline" onClick={() => bulk(s)}>{label(s)}</Button>)}
            </div>
          )}
        </div>
      </div>}
      columns={[
        { key: "sev", header: "Severity", cell: (r: any) => <SeverityBadge s={r.severity} /> },
        { key: "title", header: "Finding", cell: (r: any) => <div className="max-w-lg"><div className="font-medium">{r.title}</div><div className="truncate text-xs text-muted-foreground">{r.domain} · {r.category}</div></div> },
        { key: "cls", header: "Classification", cell: (r: any) => <ClassificationBadge c={r.classification} /> },
        { key: "conf", header: "Confidence", cell: (r: any) => <ConfidenceBadge c={r.confidence} labelText={r.confidence_label} /> },
        { key: "status", header: "Status", cell: (r: any) => <StatusBadge s={r.status} /> },
        { key: "seen", header: "Last seen", cell: (r: any) => <span className="text-xs text-muted-foreground">{timeAgo(r.last_seen_at)}</span> },
      ]} />
  );
}
