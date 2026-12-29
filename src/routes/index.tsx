import { createFileRoute } from "@tanstack/react-router";
import { Desk } from "@/components/desk/shell";

export const Route = createFileRoute("/")({ component: Desk });
