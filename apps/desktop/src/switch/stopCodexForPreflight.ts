import { mapOutcomeError, mapRuntimeError, type UiError } from "../copy/errorCopy";
import { serviceCodex } from "../lib/api";
import type { NodeLock } from "../state/useNodeLock";

export async function stopCodexForPreflight(
  nodeId: string,
  expectedEndpoint: string,
  runWithLock: NodeLock["runWithLock"],
): Promise<UiError | null> {
  try {
    const outcome = await runWithLock("停止 Codex 进程", () =>
      serviceCodex({ node_id: nodeId, action: "stop", expected_endpoint: expectedEndpoint }),
    );
    if (!outcome.ok) return mapOutcomeError(outcome);
    if (outcome.data?.service.running === false) return null;
    return mapRuntimeError("未确认 Codex 已停止", "没能停止 Codex 进程");
  } catch (error) {
    return mapRuntimeError(error, "没能停止 Codex 进程");
  }
}
