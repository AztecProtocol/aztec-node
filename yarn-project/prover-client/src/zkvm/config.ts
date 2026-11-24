import type { ConfigMappingsType } from '@aztec-labs/foundation/config';

export type ZiskExecuteConfig = {
  /** The path of the ZisK ELF of the epoch program. */
  ziskEpochElf?: string;
  /** The path of the ziskemu executable. Defaults to `ziskemu` on the PATH. */
  ziskemuPath?: string;
};

export const ziskExecuteConfigMappings: ConfigMappingsType<ZiskExecuteConfig> = {
  ziskEpochElf: {
    env: 'ZISK_EPOCH_ELF',
    description:
      'The ZisK ELF of the epoch program. When set, epoch proving jobs run it in the ZisK emulator and return a fake proof.',
  },
  ziskemuPath: {
    env: 'ZISKEMU',
    description: 'The path of the ziskemu executable. Defaults to ziskemu on the PATH.',
  },
};
