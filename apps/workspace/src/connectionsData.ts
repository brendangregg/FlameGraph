// ConnectionsData from saved metadata only: saved database connections, SSH
// connections and Remote management links. Pure; nothing here opens a session.
// Built the same way for Home > Connections and the Topology place's Cluster
// actions, so both show the same members, links and blockers.
import { profileGroups, type Profile } from "./api";
import { connectionTarget } from "./Connections";
import { sshTopologyName } from "./connectionsFilter";
import { cleanIdentity, serversOf } from "./connectionsIdentity";
import type { ConnectionsData } from "./connectionsModel";
import type { SshConnection } from "./filesApi";
import type { GaleraNodeLink, RemoteLink } from "./remoteApi";
import { targetLabel } from "./SshConnections";

export function buildConnectionsData(
  profiles: Profile[],
  ssh: SshConnection[],
  links: RemoteLink[],
  galeraNodes: GaleraNodeLink[],
): ConnectionsData {
  const groups = profileGroups(profiles);
  const known = groups.map((g) => g.name);
  const sshOf = (name: string) => ssh.filter((c) => (c.group || "").trim() === name).map((c) => c.id);
  return {
    databases: profiles.map((p) => ({
      id: p.id,
      name: p.name || connectionTarget(p),
      target: connectionTarget(p),
      type: p.type === "development" ? "development" : p.type === "production" ? "production" : null,
      read_only: p.read_only === true,
      topology: (p.group || "").trim(),
      identity: cleanIdentity(p.topology_identity),
    })),
    // An SSH record naming a topology that has no database member counts as in none.
    ssh: ssh.map((c) => ({
      id: c.id,
      name: c.name || targetLabel(c),
      target: targetLabel(c),
      auth: c.auth,
      topology: sshTopologyName(c.group, known),
      host: c.host,
    })),
    servers: serversOf(profiles, links, galeraNodes),
    topologies: groups.map((g) => ({
      name: g.name,
      type: g.type,
      read_only: g.read_only,
      profile_ids: g.profile_ids,
      ssh_ids: sshOf(g.name),
    })),
  };
}
