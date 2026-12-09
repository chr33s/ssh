/** What a transport installs after NEWKEYS. GCM and CTR both speak this. */
export interface PacketCipher {
  readonly tagLen: number;
  /** Bytes needed before {@link PacketCipher.frameTotal} can read the packet length. */
  readonly headLen: number;
  /** Wire bytes of the packet starting at `wire[0]`; `wire` holds at least `headLen` bytes. */
  frameTotal(wire: Uint8Array): Promise<number>;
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
