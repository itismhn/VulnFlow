import { useQuery, useQueryClient } from "@tanstack/react-query";
import { DatabaseBackup } from "lucide-react";
import { Button, Card } from "@/components/ui/primitives";
import { ApiError, api } from "@/lib/api";
import type { RestoreStatus } from "@/lib/types";

/** Kept outside the authenticated layout so progress survives session revocation and reloads. */
export function RestorePage() {
  const qc = useQueryClient();
  const token = sessionStorage.getItem("restore-token");
  const { data, error } = useQuery({
    queryKey: ["restore-status", token],
    queryFn: () => api.post<RestoreStatus>("/backups/restore-status", { token }),
    enabled: !!token,
    refetchInterval: (q) => {
      if (q.state.error instanceof ApiError && q.state.error.status === 403) return false;
      return !q.state.data || q.state.data.state === "running" ? 1500 : false;
    },
    retry: false,
  });
  const leave = (path: string) => {
    sessionStorage.removeItem("restore-token");
    qc.clear();
    window.location.assign(path);
  };

  return (
    <main className="grid min-h-screen place-items-center bg-canvas p-4">
      <Card className="w-full max-w-xl space-y-4 p-6">
        <DatabaseBackup className="size-8 text-brand" />
        <h1 className="font-display text-xl font-semibold">Restore backup</h1>
        <div className="space-y-3 text-sm" role="status" aria-live="polite">
          <p className="font-medium">
            {data?.stage ?? (token ? "Checking restore progress…" : "No restore selected.")}
          </p>
          {data?.name && <p className="break-all font-mono text-xs text-ink-3">{data.name}</p>}
          {data?.state === "running" && (
            <p className="text-ink-2">
              VulnFlow is temporarily paused while the database and files are restored. This page can be
              reloaded to check progress.
            </p>
          )}
          {data?.safety_backup && (
            <p className="break-all text-ink-2">
              Safety backup saved: <span className="font-mono text-xs">{data.safety_backup}</span>
            </p>
          )}
          {data?.error && <p className="text-critical">{data.error}</p>}
          {error && <p className="text-critical">Could not check progress: {error.message}</p>}
          {data?.state === "done" && (
            <p className="text-ink-2">
              All sessions have ended. Sign in with an account and password from the restored backup.
            </p>
          )}
        </div>
        {data?.state === "done" && (
          <Button variant="primary" onClick={() => leave("/login")}>
            Sign in to restored VulnFlow
          </Button>
        )}
        {data?.state === "failed" && (
          <Button onClick={() => leave("/admin/settings")}>Return to backups</Button>
        )}
        {(!token || error) && <Button onClick={() => leave("/login")}>Return to sign in</Button>}
      </Card>
    </main>
  );
}
