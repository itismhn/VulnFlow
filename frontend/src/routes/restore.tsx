import { createFileRoute } from "@tanstack/react-router";
import { RestorePage } from "@/features/admin/restore-page";

export const Route = createFileRoute("/restore")({ component: RestorePage });
