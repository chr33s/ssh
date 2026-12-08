export class SshError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SshError";
  }
}
