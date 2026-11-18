"use client";
import * as React from "react";
import { useSearchParams } from "next/navigation";
import { Boxes } from "lucide-react";
import { Suspense } from "react";
import { qs } from "@/lib/api";
import { useApi, useDebounced } from "@/lib/hooks";
import { timeAgo } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { DataTable } from "@/components/data-table";
import { PageHeader } from "@/components/common";

const TYPES = ["page", "script", "robots", "sitemap", "security_txt", "api_doc", "subdomain_ref"];

function Assets() {
  const sp = useSearchParams();
  const [q, setQ] = React.useState("");
  const [type, setType] = React.useState("");
  const [page, setPage] = React.useState(1);
  const dq = useDebounced(q);
  const { data, loading, error } = useApi<any>(`/assets${qs({ q: dq, asset_type: type, domain_id: sp.get("domain_id"), page, page_size: 50 })}`);
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Asset Intelligence" icon={Boxes} description="Public resources retrieved from in-scope hosts, with content hashes and ETags used to avoid refetching unchanged files. Subdomain references are listed but not crawled unless in scope." />
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={50} onPage={setPage}
        emptyTitle="No assets yet" emptyHint="Run an assessment on an authorized domain."
        toolbar={<>
          <Input value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} placeholder="Filter by URL or title…" className="max-w-xs" />
          <Select value={type} onChange={(v) => { setType(v); setPage(1); }} placeholder="All types" options={[{ value: "", label: "All types" }, ...TYPES.map((t) => ({ value: t, label: t.replace("_", " ") }))]} />
        </>}
        columns={[
          { key: "url", header: "URL", cell: (r: any) => <div className="max-w-xl"><div className="truncate font-mono text-xs">{r.url}</div>{r.title && <div className="truncate text-xs text-muted-foreground">{r.title}</div>}</div> },
          { key: "type", header: "Type", cell: (r: any) => <Badge variant="secondary">{r.asset_type.replace("_", " ")}</Badge> },
          { key: "domain", header: "Domain", cell: (r: any) => <span className="text-xs">{r.domain}</span> },
          { key: "status", header: "HTTP", cell: (r: any) => <span className="text-xs tabular-nums">{r.status_code ?? "—"}</span> },
          { key: "size", header: "Size", sortValue: (r: any) => r.content_length || 0, cell: (r: any) => <span className="text-xs tabular-nums">{r.content_length ? `${(r.content_length / 1024).toFixed(1)} KB` : "—"}</span> },
          { key: "tech", header: "Technologies", cell: (r: any) => <div className="flex max-w-56 flex-wrap gap-1">{(r.technologies || []).slice(0, 5).map((t: string) => <Badge key={t} variant="outline">{t}</Badge>)}</div> },
          { key: "hash", header: "Hash / ETag", cell: (r: any) => <span className="font-mono text-[11px] text-muted-foreground">{r.content_hash?.slice(0, 10) || "—"}{r.etag ? ` · ${r.etag.slice(0, 14)}` : ""}</span> },
          { key: "scanned", header: "Scanned", cell: (r: any) => <span className="text-xs text-muted-foreground">{timeAgo(r.last_scanned_at)}</span> },
        ]} />
    </div>
  );
}
export default function Page() { return <Suspense><Assets /></Suspense>; }
