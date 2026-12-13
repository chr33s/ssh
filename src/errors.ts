export class SshError extends Error {
  readonly code?: number;

  constructor(message: string, code?: number) {
    super(message);
    this.name = "SshError";
    if (code !== undefined) {
      this.code = code;
    }
  }
}
