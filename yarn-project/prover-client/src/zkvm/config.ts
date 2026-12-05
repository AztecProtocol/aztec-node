import type { ConfigMappingsType } from '@aztec-labs/foundation/config';

export type EpochProveConfig = {
  /** The path of the epoch prover executable. */
  epochProveBinPath?: string;
  /** The path of the leanVM aggregator executable (`leanvm-aggregator`). */
  leanVmAggregatorBinPath?: string;
  /** The leanVM program library the aggregator merges client proofs of (`agg.manifest`). */
  leanVmAggregatorLib?: string;
  /** Prover threads of the leanVM aggregator (0: one per physical core). */
  leanVmAggregatorThreads?: number;
};

export const epochProveConfigMappings: ConfigMappingsType<EpochProveConfig> = {
  epochProveBinPath: {
    env: 'EPOCH_PROVE_BIN_PATH',
    description:
      'The epoch prover executable. It is called as `<bin> prove <input file> <out dir>` and writes `proof` and `digest` to the out dir and a `steps=<n>` line to stdout.',
  },
  leanVmAggregatorBinPath: {
    env: 'LEANVM_AGGREGATOR_BIN_PATH',
    description:
      'The leanVM aggregator executable (leanvm-bake `leanvm-aggregator`). The agent keeps one `serve` process of it and sends it the LEANVM_MERGE jobs.',
  },
  leanVmAggregatorLib: {
    env: 'LEANVM_AGGREGATOR_LIB',
    description: "The leanVM program library (`agg.manifest`) the aggregator merges the epoch's client proofs under.",
  },
  leanVmAggregatorThreads: {
    env: 'LEANVM_AGGREGATOR_THREADS',
    description: 'Prover threads of the leanVM aggregator (0: one per physical core).',
    parseEnv: (val: string) => parseInt(val, 10),
    defaultValue: 0,
  },
};
