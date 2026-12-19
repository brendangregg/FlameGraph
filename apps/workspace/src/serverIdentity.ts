// Pure product formatting shared by the shell and lazy Server views.
// A VillageSQL codebase changes capabilities, never the SQL engine.
export function hasPerconaFeatures(flavor?: string | null, base?: string | null): boolean {
  return flavor === "percona" || (flavor === "villagesql" && base === "percona");
}

/** Null for another product; keep a prerelease label and drop a build SHA
 * only after that label. Name the codebase only when the server reported it. */
export function villageSQLLabel(version?: string | null, base?: string | null, product?: string | null): string | null {
  // Match oversized labels completely, but never retain a truncated label.
  const match = version?.match(/-villagesql-([0-9]+\.[0-9]+\.[0-9]+)(?:-([0-9A-Za-z.]{1,40})|-[0-9A-Za-z.]{41,})?(?:-[0-9a-f]{7,40})?(?=[ \t\r\n\f\v]|$)/i);
  let release = match?.[1];
  if (release && release.length > 48) release = undefined;
  const prerelease = match?.[2];
  if (release && prerelease && release.length + 1 + prerelease.length <= 48) release += `-${prerelease}`;
  if (!release && product !== "VillageSQL") return null;
  const upstream = version?.match(/^[ \t\r\n\f\v]*([0-9]+\.[0-9]+\.[0-9]+)/)?.[1] || "?";
  const name = `VillageSQL ${release || "?"}`;
  const codebase = base === "percona" ? "Percona Server " : base === "mysql" ? "MySQL " : "";
  return `${name} (${codebase}${upstream})`;
}

/** "AliSQL 8.0.44-3" for "8.0.44-3-alisql-dev" (or a build's "-alisql-dev-debug"); null for another product. Mirrors
 * server_info.alisql_version: a bounded shape, never raw server text. */
export function aliSQLLabel(version?: string | null, product?: string | null): string | null {
  const match = version && version.length <= 96
    ? version.match(/^[ \t\r\n\f\v]*(\d{1,3}\.\d{1,3}\.\d{1,3}(?:-\d{1,6})?)-alisql(?:-[0-9A-Za-z.]{1,40}){0,5}[ \t\r\n\f\v]*$/i)
    : null;
  if (!match && product !== "AliSQL") return null;
  return `AliSQL ${match?.[1] || "?"}`;
}

/** The label for a product whose version text must not be shown raw (VillageSQL, AliSQL), else null. */
export function namedProductLabel(version?: string | null, base?: string | null, product?: string | null): string | null {
  return villageSQLLabel(version, base, product) || aliSQLLabel(version, product);
}
