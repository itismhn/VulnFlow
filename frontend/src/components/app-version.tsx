import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

export function AppVersion({ className }: { className?: string }) {
  const { data: meta } = useQuery({
    queryKey: ["meta"],
    queryFn: () => api.get<{ version: string }>("/meta"),
    staleTime: 60_000,
  });

  if (!meta) return null;

  return (
    <p className={cn("text-xs text-ink-3", className)}>
      VulnFlow <span className="font-mono">v{meta.version}</span>
    </p>
  );
}
