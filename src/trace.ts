export type TraceEvent = {
  type: "packet";
  role: "client" | "server";
  dir: "in" | "out";
  msg: number;
  encrypted: boolean;
  seq: number;
  bytes: number;
};

export type TraceFn = (event: TraceEvent) => void;
