"use client";

import * as React from "react";

import Link from "next/link";

import { CheckIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { TaskDiscovery } from "@/lib/types";

const STATUSES = ["pending", "accepted", "rejected", "duplicate", "local"] as const;

function statusVariant(status: TaskDiscovery["status"]): "default" | "secondary" | "outline" | "destructive" {
  if (status === "accepted") return "default";
  if (status === "rejected") return "destructive";
  if (status === "pending") return "outline";
  return "secondary";
}

export function DiscoveriesTab({ taskId, isRoot }: { taskId: string; isRoot: boolean }) {
  const { t } = useLiveTranslation();
  const [items, setItems] = React.useState<TaskDiscovery[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<string | null>(null);

  const load = React.useCallback(() => {
    api
      .taskDiscoveries(taskId)
      .then((rows) => setItems(rows))
      .catch(() => {
        /* keep the last snapshot */
      })
      .finally(() => setLoading(false));
  }, [taskId]);

  React.useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [load]);

  const decide = async (event: TaskDiscovery, action: "accept" | "reject"): Promise<void> => {
    setBusy(event.id);
    try {
      const result = await api.decideTaskDiscovery(taskId, event.id, action);
      toast.success(
        action === "accept"
          ? t("taskDiscoveries.accepted", { id: result.owner_task_id ?? "" })
          : t("taskDiscoveries.rejected"),
      );
      load();
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const counts = React.useMemo(() => {
    const out = new Map<string, number>();
    for (const item of items) out.set(item.status, (out.get(item.status) ?? 0) + 1);
    return out;
  }, [items]);

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center gap-2">
          <CardTitle className="text-sm">{t("taskDiscoveries.title")}</CardTitle>
          <span className="text-muted-foreground text-xs">
            {t("taskDiscoveries.summary", {
              pending: counts.get("pending") ?? 0,
              accepted: counts.get("accepted") ?? 0,
              local: counts.get("local") ?? 0,
            })}
          </span>
          <div className="ml-auto flex flex-wrap gap-1">
            {STATUSES.map((status) =>
              counts.get(status) ? (
                <Badge key={status} variant={statusVariant(status)} className="text-[10px]">
                  {t(`taskDiscoveries.status_${status}`)} {counts.get(status)}
                </Badge>
              ) : null,
            )}
          </div>
        </CardHeader>
        <CardContent className="px-0">
          {loading ? (
            <div className="flex justify-center p-10">
              <Spinner />
            </div>
          ) : items.length === 0 ? (
            <p className="text-muted-foreground px-4 py-10 text-center text-sm">{t("taskDiscoveries.empty")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-muted/40 text-xs text-muted-foreground">
                  <tr>
                    <th className="px-4 py-2 text-left font-medium">{t("taskDiscoveries.target")}</th>
                    <th className="px-4 py-2 text-left font-medium">{t("taskDiscoveries.kind")}</th>
                    <th className="px-4 py-2 text-left font-medium">{t("taskDiscoveries.scope")}</th>
                    <th className="px-4 py-2 text-left font-medium">{t("taskDiscoveries.reporter")}</th>
                    <th className="px-4 py-2 text-left font-medium">{t("taskDiscoveries.status")}</th>
                    <th className="px-4 py-2 text-right font-medium">{t("taskDiscoveries.actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((event) => (
                    <tr key={event.id} className="border-t">
                      <td className="max-w-64 px-4 py-2">
                        <div className="truncate font-mono text-xs" title={event.target}>
                          {event.reachability === "internal" && !isRoot
                            ? event.target
                            : event.reachability === "internal"
                              ? t("taskDiscoveries.internalHidden")
                              : event.target}
                        </div>
                        {event.reason ? (
                          <div className="text-muted-foreground truncate text-[11px]" title={event.reason}>
                            {event.reason}
                          </div>
                        ) : null}
                      </td>
                      <td className="px-4 py-2 text-xs">
                        <Badge variant="outline">{t(`taskDiscoveries.kind_${event.target_kind}`)}</Badge>
                        <Badge variant={event.reachability === "internal" ? "secondary" : "outline"} className="ml-1">
                          {t(`taskDiscoveries.reachability_${event.reachability}`)}
                        </Badge>
                      </td>
                      <td className="px-4 py-2 text-xs">
                        {t(`taskDiscoveries.scope_${event.scope_verdict}`)}
                      </td>
                      <td className="px-4 py-2 text-xs">
                        {event.reporter_task_id ? (
                          <Link className="hover:underline" href={`/function/tasks/detail?id=${event.reporter_task_id}`}>
                            #{event.reporter_task_id}
                          </Link>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="px-4 py-2">
                        <Badge variant={statusVariant(event.status)}>
                          {t(`taskDiscoveries.status_${event.status}`)}
                        </Badge>
                        {event.owner_task_id ? (
                          <Link
                            className="text-muted-foreground ml-2 text-xs hover:underline"
                            href={`/function/tasks/detail?id=${event.owner_task_id}`}
                          >
                            #{event.owner_task_id}
                          </Link>
                        ) : null}
                      </td>
                      <td className="px-4 py-2 text-right">
                        {isRoot && event.status === "pending" ? (
                          <div className="inline-flex gap-1">
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={busy === event.id}
                              onClick={() => void decide(event, "accept")}
                            >
                              <CheckIcon /> {t("taskDiscoveries.accept")}
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={busy === event.id}
                              onClick={() => void decide(event, "reject")}
                            >
                              <XIcon /> {t("taskDiscoveries.reject")}
                            </Button>
                          </div>
                        ) : (
                          <span className="text-muted-foreground text-xs">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
      {!isRoot ? <p className="text-muted-foreground text-xs">{t("taskDiscoveries.childHint")}</p> : null}
    </div>
  );
}
