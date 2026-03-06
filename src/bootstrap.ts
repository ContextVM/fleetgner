import type { Nip46ConnectionRepository } from "./db/repositories";
import { logger } from "./utils/logger";

export type Nip46Starter = {
  startConnection: (connectionId: string) => Promise<unknown>;
};

export async function restoreNip46Connections(
  nip46Connections: Nip46ConnectionRepository,
  gateway: Nip46Starter,
): Promise<void> {
  logger.info("nip46_restore_begin", {
    connectionCount: nip46Connections.list().length,
  });
  for (const connection of nip46Connections.list()) {
    try {
      await gateway.startConnection(connection.id);
      logger.info("nip46_restore_succeeded", {
        connectionId: connection.id,
      });
    } catch (error) {
      nip46Connections.incrementRestoreFailureCount(connection.id);
      logger.warn("nip46_restore_failed", {
        connectionId: connection.id,
        restoreFailureCount: connection.restore_failure_count + 1,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
}
