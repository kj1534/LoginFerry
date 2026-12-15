import type { ManagedNode } from "../lib/types";
import { withoutNodeGateways } from "../overview/magpieGroup";
import { connectionKey, nodeKey, type SnapshotState } from "./snapshotMerge";

export function serialQueue() {
  let tail = Promise.resolve();
  return <T>(task: () => Promise<T>) => {
    const result = tail.then(task);
    tail = result.then(() => undefined, () => undefined);
    return result;
  };
}

// A read can update every configuration except those changed since it started.
export function reconcileRoster(state: SnapshotState, fetched: ManagedNode[], start = state.configRevision) {
  const changed = (id: string) => start[id] !== state.configRevision[id];
  const current = new Map(state.nodes.map(node => [node.id, node]));
  const nodes: ManagedNode[] = [];
  for (const node of fetched) {
    const next = changed(node.id) ? current.get(node.id) : node;
    if (next) nodes.push(next);
    current.delete(node.id);
  }
  for (const node of current.values()) if (changed(node.id)) nodes.push(node);
  const next = { ...state, nodes, configRevision: { ...state.configRevision }, epochs: { ...state.epochs },
    snapshots: { ...state.snapshots }, lastOnlineSnapshots: { ...state.lastOnlineSnapshots },
    updatedAt: { ...state.updatedAt }, nodeErrors: { ...state.nodeErrors } };
  const before = new Map(state.nodes.map(node => [node.id, node]));
  const after = new Map(nodes.map(node => [node.id, node]));
  for (const id of new Set([...before.keys(), ...after.keys()])) {
    const a = before.get(id), b = after.get(id);
    if (a && b && nodeKey(a) === nodeKey(b)) continue;
    next.configRevision[id] = (state.configRevision[id] ?? 0) + 1;
    next.epochs[id] = (state.epochs[id] ?? 0) + 1;
    if (a && b && connectionKey(a) === connectionKey(b)) {
      const snapshot = next.snapshots[id];
      if (snapshot) next.snapshots[id] = { ...snapshot, node: b };
      continue;
    }
    delete next.snapshots[id];
    delete next.lastOnlineSnapshots[id];
    delete next.updatedAt[id];
    delete next.nodeErrors[id];
    next.fleetMagpieGateways = withoutNodeGateways(next.fleetMagpieGateways, id);
  }
  return next;
}
