type LogLevel = "info" | "warn" | "error";

function write(
  level: LogLevel,
  message: string,
  fields?: Record<string, unknown>,
): void {
  const payload = {
    level,
    message,
    ...(fields ? { fields } : {}),
    ts: new Date().toISOString(),
  };

  const line = JSON.stringify(payload);
  if (level === "error") {
    console.error(line);
    return;
  }
  if (level === "warn") {
    console.warn(line);
    return;
  }
  console.log(line);
}

export const logger = {
  info(message: string, fields?: Record<string, unknown>): void {
    write("info", message, fields);
  },
  warn(message: string, fields?: Record<string, unknown>): void {
    write("warn", message, fields);
  },
  error(message: string, fields?: Record<string, unknown>): void {
    write("error", message, fields);
  },
};
