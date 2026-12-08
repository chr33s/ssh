/** What a transport installs after NEWKEYS. GCM and CTR both speak this. */
export interface PacketCipher {
  readonly tagLen: number;
  seal(payload: Uint8Array, seq: number): Promise<Uint8Array<ArrayBuffer>>;
  sealParts(
    parts: ReadonlyArray<Uint8Array>,
    payloadLen: number,
    seq: number,
  ): Promise<Uint8Array<ArrayBuffer>>;
  open(
    wire: Uint8Array,
    seq: number,
  ): Promise<{ payload: Uint8Array<ArrayBuffer>; total: number } | null>;
}
