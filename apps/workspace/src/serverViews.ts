// The lists of views of the Server and Workload places, apart from Server.tsx
// (Database diagram, once a Schema view, is a place of its own in the SQL
// workspace group; Server renders it with place="diagram")
// so the shell (sidebar, command palette) can name them without loading the
// Server chunk (lazy.tsx).
import type { IconName } from "./components";
import type { ServerKind } from "./session";

export const SERVER_VIEWS: { id: ServerKind; label: string; icon: IconName; group: string }[] = [
  { id: "health", label: "Health", icon: "health", group: "Overview" },
  { id: "innodb", label: "InnoDB", icon: "engine", group: "Overview" },
  { id: "errorlog", label: "Error log", icon: "errorlog", group: "Overview" },
  { id: "locks", label: "Locks", icon: "lock", group: "Contention" },
  { id: "indexes", label: "Indexes", icon: "index", group: "Schema" },
  { id: "tables", label: "Tables", icon: "table", group: "Schema" },
  { id: "config", label: "Parameters", icon: "configuration", group: "Setup" },
  { id: "instruments", label: "Instruments", icon: "instruments", group: "Setup" },
  { id: "maintenance", label: "Maintenance", icon: "maintenance", group: "Setup" },
  { id: "service", label: "Service", icon: "server", group: "Setup" },
  { id: "accounts", label: "Users and roles", icon: "users", group: "Security" },
];
export const WORKLOAD_VIEWS: { id: ServerKind; label: string; icon: IconName; group: string }[] = [
  { id: "top", label: "Top statements", icon: "statements", group: "Queries" },
  { id: "sessions", label: "Processlist", icon: "sessions", group: "Queries" },
  { id: "memory", label: "Memory", icon: "memory", group: "Resources" },
  { id: "waits", label: "Waits", icon: "waits", group: "Resources" },
  { id: "io", label: "I/O", icon: "io", group: "Resources" },
  { id: "host", label: "Host", icon: "server", group: "Host" },
  { id: "recordings", label: "Recordings", icon: "run", group: "Host" },
];
export const WORKLOAD_KINDS: ServerKind[] = ["top", "sessions", "memory", "waits", "io", "host", "recordings"];
/** Server inserts this only after the active connection is known to be
 * VillageSQL. Keeping it outside SERVER_VIEWS also keeps generic palette
 * navigation from offering a product-specific view on other connections. */
export const EXTENSIONS_VIEW = { id: "extensions" as const, label: "Extensions", icon: "extensions" as const, group: "Setup" };
export const ALL_SERVER_VIEWS = [...SERVER_VIEWS, EXTENSIONS_VIEW, ...WORKLOAD_VIEWS];
export const SERVER_GROUPS = ["Overview", "Contention", "Schema", "Setup", "Security"];
export const WORKLOAD_GROUPS = ["Queries", "Resources", "Host"];
