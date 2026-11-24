import type { ConfigMappingsType } from '@aztec-labs/foundation/config';

export type EpochProveConfig = {
  /** The path of the epoch prover executable. */
  epochProveBinPath?: string;
};

export const epochProveConfigMappings: ConfigMappingsType<EpochProveConfig> = {
  epochProveBinPath: {
    env: 'EPOCH_PROVE_BIN_PATH',
    description:
      'The epoch prover executable. It is called as `<bin> prove <input file> <out dir>` and writes `proof` and `digest` to the out dir and a `steps=<n>` line to stdout.',
  },
};
