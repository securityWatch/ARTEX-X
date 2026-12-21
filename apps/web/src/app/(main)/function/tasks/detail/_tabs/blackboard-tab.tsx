"use client";

import * as React from "react";

import { Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { BlackboardEntry } from "@/lib/types";

function valueText(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function BlackboardTab({ taskId, isRoot }: { taskId: string; isRoot: boolean }) {
  const { t } = useLiveTranslation();
  const [entries, setEntries] = React.useState<BlackboardEntry[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [key, setKey] = React.useState("");
  const [value, setValue] = React.useState("{}");
  const [namespace, setNamespace] = React.useState("note");
  const [scope, setScope] = React.useState<"global" | "task">(isRoot ? "global" : "task");
  const [visibility, setVisibility] = React.useState<"tree" | "root_only" | "local">("tree");
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .taskBlackboard(taskId)
      .then(setEntries)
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

  const save = async (): Promise<void> => {
    if (key.trim() === "") {
      toast.error(t("taskBlackboard.keyRequired"));
      return;
    }
    let parsed: unknown = {};
    try {
      parsed = value.trim() === "" ? {} : JSON.parse(value);
    } catch {
      toast.error(t("taskBlackboard.invalidJson"));
      return;
    }
    setSaving(true);
    try {
      await api.writeTaskBlackboard(taskId, {
        key: key.trim(),
        value: parsed,
        namespace: namespace.trim() || "note",
        scope: isRoot ? scope : "task",
        visibility,
      });
      setKey("");
      setValue("{}");
      toast.success(t("taskBlackboard.saved"));
      load();
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const remove = async (entry: BlackboardEntry): Promise<void> => {
    try {
      await api.deleteTaskBlackboard(taskId, entry.id);
      load();
    } catch (error) {
      toast.error((error as Error).message);
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
      <Card className="overflow-hidden py-0">
        <CardHeader className="border-b">
          <CardTitle className="text-sm">{t("taskBlackboard.title")}</CardTitle>
          <p className="text-muted-foreground text-xs">{t("taskBlackboard.help")}</p>
        </CardHeader>
        <CardContent className="px-0">
          {loading ? (
            <div className="flex justify-center p-10">
              <Spinner />
            </div>
          ) : entries.length === 0 ? (
            <p className="text-muted-foreground px-4 py-10 text-center text-sm">{t("taskBlackboard.empty")}</p>
          ) : (
            <div className="divide-y">
              {entries.map((entry) => (
                <div key={entry.id} className="flex items-start gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-xs font-medium">{entry.namespace}/{entry.key}</span>
                      <Badge variant={entry.scope === "global" ? "default" : "secondary"}>
                        {t(`taskBlackboard.scope_${entry.scope}`)}
                      </Badge>
                      <Badge variant="outline">{t(`taskBlackboard.visibility_${entry.visibility}`)}</Badge>
                      <span className="text-muted-foreground text-[11px]">
                        {entry.task_name || `#${entry.task_id}`}
                      </span>
                    </div>
                    <pre className="bg-muted/40 mt-2 max-h-40 overflow-auto rounded p-2 font-mono text-xs whitespace-pre-wrap">
                      {valueText(entry.value)}
                    </pre>
                  </div>
                  <Button
                    size="icon-sm"
                    variant="ghost"
                    aria-label={t("taskBlackboard.delete")}
                    onClick={() => void remove(entry)}
                  >
                    <Trash2Icon />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card className="h-fit">
        <CardHeader>
          <CardTitle className="text-sm">{t("taskBlackboard.add")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="board-namespace">{t("taskBlackboard.namespace")}</Label>
            <Input
              id="board-namespace"
              value={namespace}
              onChange={(event) => setNamespace(event.target.value)}
              placeholder="note"
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="board-key">{t("taskBlackboard.key")}</Label>
            <Input id="board-key" value={key} onChange={(event) => setKey(event.target.value)} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="board-value">{t("taskBlackboard.value")}</Label>
            <Textarea
              id="board-value"
              value={value}
              onChange={(event) => setValue(event.target.value)}
              rows={5}
              className="font-mono text-xs"
            />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="grid gap-1.5">
              <Label>{t("taskBlackboard.scope")}</Label>
              <Select
                value={isRoot ? scope : "task"}
                onValueChange={(next) => setScope(next as "global" | "task")}
                disabled={!isRoot}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="global">{t("taskBlackboard.scope_global")}</SelectItem>
                  <SelectItem value="task">{t("taskBlackboard.scope_task")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1.5">
              <Label>{t("taskBlackboard.visibility")}</Label>
              <Select value={visibility} onValueChange={(next) => setVisibility(next as typeof visibility)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="tree">{t("taskBlackboard.visibility_tree")}</SelectItem>
                  <SelectItem value="root_only">{t("taskBlackboard.visibility_root_only")}</SelectItem>
                  <SelectItem value="local">{t("taskBlackboard.visibility_local")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <Button onClick={() => void save()} disabled={saving}>
            {saving ? <Spinner data-icon="inline-start" /> : null}
            {t("taskBlackboard.save")}
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
