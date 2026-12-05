/**
 * Local type stub for `@aztec/zkvm` (leanVM-bake bindings/zkvm-js), transcribed from the PXE-bridge interface
 * contract v0. Delete once the package publishes its own types. One specifier for both builds: the package is expected
 * to select the napi build under the `node` export condition and the wasm build under `browser`.
 */
declare module '@aztec/zkvm' {
  /** A VM cell: an F128 element as an integer in [0, 2^128). */
  export type Cell = bigint;

  /** Answers host calls (hint_host) during execute. Synchronous; ABI 3 passes the asking phase. */
  export interface HostCallbacks {
    call(oracle: string, args: Cell[], replyLen: number, phase?: 'ACVM' | 'VM'): Cell[];
  }

  /** Witness streams not yet migrated to host calls, by stream name. */
  export type Streams = Record<string, Cell[][]> | Array<[string, Cell[][]]>;

  /** A loaded (compiled and cached) program. */
  export interface ProgramHandle {
    /** BLAKE3 program id (`zkvm_host::program_id`), 32 bytes. */
    readonly programId: Uint8Array;
  }

  export function loadProgram(
    source: string | Uint8Array,
    opts?: { minLog?: number; classed?: boolean },
  ): Promise<ProgramHandle>;
  export function execute(
    p: ProgramHandle,
    publicInput: [Cell, Cell],
    host: HostCallbacks | undefined,
    side?: Streams,
  ): { tape: Uint8Array; cycles: number };
  export function prove(
    p: ProgramHandle,
    tape: Uint8Array,
    opts?: { logInvRate?: number; zk?: boolean; sizeClass?: number | string; side?: Streams },
  ): Promise<Uint8Array>;
  export function parseWitness(witText: string): { side: Uint8Array; publicInput: [Cell, Cell] };
  export function verify(programId: Uint8Array, statement: Uint8Array, proof: Uint8Array): Promise<boolean>;
}
