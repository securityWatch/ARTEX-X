"use client";

import * as React from "react";

import Link from "next/link";

import {
  ChevronRightIcon,
  CircleDashedIcon,
  GlobeIcon,
  LayoutTemplateIcon,
  LockIcon,
  NetworkIcon,
  SearchIcon,
  ServerIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Spinner } from "@/components/ui/spinner";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { TaskTargetNode, TaskTargetsResult } from "@/lib/types";
import { cn } from "@/lib/utils";

interface TargetTreeNode extends TaskTargetNode {
  children: TargetTreeNode[];
  depth: number;
}

function kindIcon(kind: TaskTargetNode["kind"]): React.ReactNode {
  switch (kind) {
    case "root_domain":
    case "subdomain":
      return <GlobeIcon className="size-4 shrink-0" />;
    case "ip":
      return <NetworkIcon className="size-4 shrink-0" />;
    case "site":
      return <LayoutTemplateIcon className="size-4 shrink-0" />;
    case "service":
      return <ServerIcon className="size-4 shrink-0" />;
    default:
      return <CircleDashedIcon className="size-4 shrink-0" />;
  }
}

function buildTree(nodes: TaskTargetNode[]): TargetTreeNode[] {
  const byKey = new Map<string, TargetTreeNode>();
  for (const node of nodes) byKey.set(node.key, { ...node, children: [], depth: 0 });
  const roots: TargetTreeNode[] = [];
  for (const node of nodes) {
    const current = byKey.get(node.key);
    if (!current) continue;
    const parent = node.parent ? byKey.get(node.parent) : undefined;
    if (parent) parent.children.push(current);
    else roots.push(current);
  }
  const setDepth = (node: TargetTreeNode, depth: number): void => {
    node.depth = depth;
    for (const child of node.children) setDepth(child, depth + 1);
  };
  for (const root of roots) setDepth(root, 0);
  return roots;
}

function filterTree(nodes: TargetTreeNode[], keyword: string): TargetTreeNode[] {
  const kw = keyword.trim().toLowerCase();
  if (kw === "") return nodes;
  const walk = (node: TargetTreeNode): TargetTreeNode | null => {
    if (node.label.toLowerCase().includes(kw)) return node;
    const children = node.children.map(walk).filter((child): child is TargetTreeNode => child !== null);
    if (children.length === 0) return null;
    return { ...node, children };
  };
  return nodes.map(walk).filter((node): node is TargetTreeNode => node !== null);
}

function collectKeys(nodes: TargetTreeNode[], out = new Set<string>()): Set<string> {
  for (const node of nodes) {
    out.add(node.key);
    collectKeys(node.children, out);
  }
  return out;
}

export function TargetsTab({
  taskId,
  defaultIncludeDescendants,
}: {
  taskId: string;
  defaultIncludeDescendants: boolean;
}) {
  const { t } = useLiveTranslation();
  const [includeDescendants, setIncludeDescendants] = React.useState(defaultIncludeDescendants);
  const [data, setData] = React.useState<TaskTargetsResult | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [keyword, setKeyword] = React.useState("");
  const [expanded, setExpanded] = React.useState<Set<string>>(() => new Set());
  const [selected, setSelected] = React.useState<string | null>(null);

  React.useEffect(() => {
    setIncludeDescendants(defaultIncludeDescendants);
  }, [defaultIncludeDescendants, taskId]);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .taskTargets(taskId, includeDescendants)
      .then((next) => {
        if (!active) return;
        setData(next);
        setExpanded((prev) => new Set([...prev, ...next.targets.map((node) => node.key)]));
      })
      .catch(() => {
        if (active) setData(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [includeDescendants, taskId]);

  const tree = React.useMemo(() => buildTree(data?.targets ?? []), [data]);
  const visible = React.useMemo(() => filterTree(tree, keyword), [tree, keyword]);
  const visibleKeys = React.useMemo(() => collectKeys(visible), [visible]);
  const taskById = React.useMemo(() => new Map((data?.tasks ?? []).map((task) => [task.id, task])), [data]);
  const selectedNode = data?.targets.find((node) => node.key === selected) ?? null;

  const toggle = (key: string): void => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const renderRows = (nodes: TargetTreeNode[]): React.ReactNode[] =>
    nodes.flatMap((node) => {
      const rows: React.ReactNode[] = [
        <div
          key={node.key}
          role="button"
          tabIndex={0}
          onClick={() => setSelected(node.key)}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              setSelected(node.key);
            }
          }}
          className={cn(
            "flex w-full min-w-0 items-center gap-2 border-b px-3 py-2 text-left text-sm hover:bg-accent/40",
            selected === node.key && "bg-accent/60",
          )}
          style={{ paddingLeft: 12 + node.depth * 20 }}
        >
          <span className="text-muted-foreground inline-flex size-5 shrink-0 items-center justify-center">
            {node.children.length > 0 ? (
              <button
                type="button"
                onClick={(event) => {
                  event.stopPropagation();
                  toggle(node.key);
                }}
                aria-label={t("taskTargets.toggle")}
              >
                <ChevronRightIcon
                  className={cn("size-4 transition-transform", expanded.has(node.key) && "rotate-90")}
                />
              </button>
            ) : null}
          </span>
          <span className="text-muted-foreground shrink-0">{kindIcon(node.kind)}</span>
          <span className="min-w-0 flex-1 truncate font-medium">{node.label}</span>
          {node.visibility === "internal" ? (
            <Badge variant="outline" className="shrink-0 gap-1 text-[10px]">
              <LockIcon className="size-3" />
              {t("taskTargets.internal")}
            </Badge>
          ) : null}
          <span className="text-muted-foreground hidden shrink-0 text-xs tabular-nums sm:inline">
            {t("taskTargets.findingCount", { count: node.findings.total })}
          </span>
          <span className="text-muted-foreground hidden shrink-0 text-xs tabular-nums md:inline">
            {t("taskTargets.trafficCount", { count: node.traffic })}
          </span>
          <span className="flex shrink-0 items-center gap-1">
            {node.task_ids.slice(0, 2).map((id) => (
              <Badge key={id} variant="secondary" className="text-[10px]">
                #{id}
              </Badge>
            ))}
            {node.task_ids.length > 2 ? (
              <span className="text-muted-foreground text-[10px]">+{node.task_ids.length - 2}</span>
            ) : null}
          </span>
        </div>,
      ];
      if (expanded.has(node.key) && visibleKeys.has(node.key)) rows.push(...renderRows(node.children));
      return rows;
    });

  const content = (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
      <Card className="overflow-hidden py-0">
        <CardHeader className="border-b px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle className="text-sm">{t("taskTargets.title")}</CardTitle>
            <span className="text-muted-foreground text-xs tabular-nums">
              {t("taskTargets.summary", {
                targets: data?.totals.targets ?? 0,
                findings: data?.totals.findings ?? 0,
                traffic: data?.totals.traffic ?? 0,
              })}
            </span>
            <span className="ml-auto inline-flex items-center gap-2 text-xs">
              <Checkbox
                aria-label={t("taskTargets.includeDescendants")}
                checked={includeDescendants}
                onCheckedChange={(checked) => setIncludeDescendants(checked === true)}
              />
              {t("taskTargets.includeDescendants")}
            </span>
          </div>
          <InputGroup className="mt-2">
            <InputGroupInput
              value={keyword}
              onChange={(event) => setKeyword(event.target.value)}
              placeholder={t("taskTargets.search")}
            />
            <InputGroupAddon>
              <SearchIcon />
            </InputGroupAddon>
          </InputGroup>
        </CardHeader>
        <CardContent className="px-0">
          {loading ? (
            <div className="flex justify-center p-10">
              <Spinner />
            </div>
          ) : visible.length === 0 ? (
            <p className="text-muted-foreground px-4 py-10 text-center text-sm">{t("taskTargets.empty")}</p>
          ) : (
            <div className="max-h-[65vh] overflow-auto">{renderRows(visible)}</div>
          )}
        </CardContent>
      </Card>

      <Card className="h-fit">
        <CardHeader>
          <CardTitle className="text-sm">{t("taskTargets.detail")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 text-sm">
          {selectedNode ? (
            <>
              <div className="flex min-w-0 items-center gap-2">
                {kindIcon(selectedNode.kind)}
                <span className="truncate font-medium">{selectedNode.label}</span>
              </div>
              <div className="text-muted-foreground grid grid-cols-2 gap-2 text-xs">
                <span>{t("taskTargets.kind")}</span>
                <span className="text-foreground">{t(`taskTargets.kind_${selectedNode.kind}`)}</span>
                <span>{t("taskTargets.findings")}</span>
                <span className="text-foreground tabular-nums">{selectedNode.findings.total}</span>
                <span>{t("taskTargets.traffic")}</span>
                <span className="text-foreground tabular-nums">{selectedNode.traffic}</span>
                <span>{t("taskTargets.services")}</span>
                <span className="text-foreground tabular-nums">{selectedNode.services}</span>
                <span>{t("taskTargets.endpoints")}</span>
                <span className="text-foreground tabular-nums">{selectedNode.endpoints}</span>
              </div>
              <div className="flex flex-wrap gap-1">
                {selectedNode.task_ids.map((id) => (
                  <Button key={id} asChild size="sm" variant="outline">
                    <Link href={`/function/tasks/detail?id=${encodeURIComponent(id)}`}>
                      {taskById.get(id)?.name || `#${id}`}
                    </Link>
                  </Button>
                ))}
              </div>
            </>
          ) : (
            <p className="text-muted-foreground text-xs">{t("taskTargets.selectHint")}</p>
          )}
        </CardContent>
      </Card>
    </div>
  );

  return content;
}
