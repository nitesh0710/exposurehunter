"use client";
import * as React from "react";
import { ArrowDown, ArrowUp } from "lucide-react";
import { Card } from "@/components/ui/card";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { Empty, ErrorBox, Loading, Pagination } from "@/components/common";
import { cn } from "@/lib/utils";

export type Column<T> = {
  key: string;
  header: string;
  cell: (row: T) => React.ReactNode;
  className?: string;
  sortValue?: (row: T) => string | number;
};

/** Table over a server page. Sorting is client-side within the page unless `onSort` is given. */
export function DataTable<T extends { id?: string }>({
  columns, rows, loading, error, total, page, pageSize, onPage, onRowClick, emptyTitle = "Nothing here yet", emptyHint, toolbar,
  selectable, selected, onSelect,
}: {
  columns: Column<T>[];
  rows?: T[];
  loading?: boolean;
  error?: string;
  total?: number;
  page?: number;
  pageSize?: number;
  onPage?: (p: number) => void;
  onRowClick?: (row: T) => void;
  emptyTitle?: string;
  emptyHint?: string;
  toolbar?: React.ReactNode;
  selectable?: boolean;
  selected?: Set<string>;
  onSelect?: (ids: Set<string>) => void;
}) {
  const [sort, setSort] = React.useState<{ key: string; dir: 1 | -1 } | null>(null);
  const sorted = React.useMemo(() => {
    if (!rows || !sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    if (!col?.sortValue) return rows;
    return [...rows].sort((a, b) => {
      const x = col.sortValue!(a), y = col.sortValue!(b);
      return (x > y ? 1 : x < y ? -1 : 0) * sort.dir;
    });
  }, [rows, sort, columns]);
  const allIds = (rows || []).map((r) => r.id!).filter(Boolean);
  const allSelected = selectable && allIds.length > 0 && allIds.every((i) => selected?.has(i));

  return (
    <Card className="overflow-hidden">
      {toolbar && <div className="flex flex-wrap items-center gap-2 border-b p-3">{toolbar}</div>}
      <ErrorBox error={error} />
      {loading && !rows ? (
        <Loading />
      ) : !sorted || sorted.length === 0 ? (
        <Empty title={emptyTitle} hint={emptyHint} />
      ) : (
        <Table>
          <THead>
            <TR className="hover:bg-transparent">
              {selectable && (
                <TH className="w-8">
                  <input type="checkbox" aria-label="Select all" checked={!!allSelected}
                    onChange={(e) => onSelect?.(new Set(e.target.checked ? allIds : []))} />
                </TH>
              )}
              {columns.map((c) => (
                <TH key={c.key} className={cn(c.sortValue && "cursor-pointer select-none", c.className)}
                  onClick={() => c.sortValue && setSort((s) => (s?.key === c.key ? { key: c.key, dir: (s.dir * -1) as 1 | -1 } : { key: c.key, dir: 1 }))}>
                  <span className="inline-flex items-center gap-1">
                    {c.header}
                    {sort?.key === c.key && (sort.dir === 1 ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />)}
                  </span>
                </TH>
              ))}
            </TR>
          </THead>
          <TBody>
            {sorted.map((r, i) => (
              <TR key={r.id || i} className={cn(onRowClick && "cursor-pointer")} onClick={() => onRowClick?.(r)}>
                {selectable && (
                  <TD onClick={(e) => e.stopPropagation()}>
                    <input type="checkbox" aria-label="Select row" checked={!!selected?.has(r.id!)}
                      onChange={(e) => {
                        const n = new Set(selected);
                        e.target.checked ? n.add(r.id!) : n.delete(r.id!);
                        onSelect?.(n);
                      }} />
                  </TD>
                )}
                {columns.map((c) => (
                  <TD key={c.key} className={c.className}>{c.cell(r)}</TD>
                ))}
              </TR>
            ))}
          </TBody>
        </Table>
      )}
      {onPage && total !== undefined && page && pageSize && <Pagination page={page} pageSize={pageSize} total={total} onPage={onPage} />}
    </Card>
  );
}
