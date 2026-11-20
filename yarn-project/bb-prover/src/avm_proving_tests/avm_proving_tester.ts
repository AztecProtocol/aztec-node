import { getEnv } from '@aztec-labs/foundation/config/env';
import { Timer } from '@aztec-labs/foundation/timer';
import {
  type MeasuredSimulatorFactory,
  PublicTxSimulationTester,
  SimpleContractDataSource,
  type TestEnqueuedCall,
  type TestExecutorMetrics,
  type TestPrivateInsertions,
} from '@aztec-labs/simulator/public/fixtures';
import { AvmSimulatorPool, MeasuredPublicTxSimulator } from '@aztec-labs/simulator/server';
import type { PublicTxResult } from '@aztec-labs/simulator/server';
import { AvmCircuitInputs, PublicSimulatorConfig } from '@aztec-labs/stdlib/avm';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import type { Gas } from '@aztec-labs/stdlib/gas';
import type { MerkleTreeWriteOperations } from '@aztec-labs/stdlib/interfaces/server';
import type { GlobalVariables } from '@aztec-labs/stdlib/tx';
import { NativeWorldStateService } from '@aztec-labs/world-state';
import { mkdirSync, writeFileSync } from 'fs';
import path from 'path';

const simulationConfig: PublicSimulatorConfig = PublicSimulatorConfig.from({
  skipFeeEnforcement: false,
  collectCallMetadata: true, // For results.
  collectDebugLogs: false,
  collectHints: true, // Part of the AVM inputs.
  collectPublicInputs: true, // Part of the AVM inputs.
  collectStatistics: false,
});

// Numbers the files of every tester in this process, so that their names give the order the
// transactions were simulated in.
let inputsWritten = 0;

/**
 * Simulates public transactions and, when DUMP_AVM_INPUTS_TO_DIR is set, writes each transaction's
 * AVM inputs (msgpack AvmCircuitInputs, the input of `bb avm_simulate` and of the Rust simulator)
 * to that directory as avm-circuit-inputs-<NNN>.bin, numbered in the order they are simulated.
 */
export class AvmProvingTester extends PublicTxSimulationTester {
  private readonly dumpDir = getEnv().DUMP_AVM_INPUTS_TO_DIR;

  constructor(
    contractDataSource: SimpleContractDataSource,
    merkleTrees: MerkleTreeWriteOperations,
    globals?: GlobalVariables,
    metrics?: TestExecutorMetrics,
    simulatorFactory?: MeasuredSimulatorFactory,
  ) {
    super(merkleTrees, contractDataSource, globals, metrics, simulatorFactory, simulationConfig);
  }

  static async new(
    worldStateService: NativeWorldStateService, // make sure to close this later
    globals?: GlobalVariables,
    metrics?: TestExecutorMetrics,
  ) {
    const contractDataSource = new SimpleContractDataSource();
    const merkleTrees = await worldStateService.fork();

    const avmSimulator = await AvmSimulatorPool.spawn({ wsdbIpcPath: worldStateService.getIpcPath() });
    const simulatorFactory: MeasuredSimulatorFactory = (mt, cdb, g, m, c) =>
      new MeasuredPublicTxSimulator(avmSimulator, g, cdb, mt.getRevision().forkId, m, c, undefined);

    const tester = new AvmProvingTester(contractDataSource, merkleTrees, globals, metrics, simulatorFactory);
    tester.avmSimulator = avmSimulator;
    return tester;
  }

  private writeInputs(avmCircuitInputs: AvmCircuitInputs) {
    if (!this.dumpDir) {
      return;
    }
    mkdirSync(this.dumpDir, { recursive: true });
    inputsWritten++;
    const file = path.join(this.dumpDir, `avm-circuit-inputs-${String(inputsWritten).padStart(3, '0')}.bin`);
    writeFileSync(file, avmCircuitInputs.serializeWithMessagePack());
    this.logger.debug(`Wrote the AVM inputs to ${file}`);
  }

  public async simulateAndWriteInputs(
    sender: AztecAddress,
    setupCalls: TestEnqueuedCall[],
    appCalls: TestEnqueuedCall[],
    teardownCall: TestEnqueuedCall | undefined,
    expectRevert: boolean | undefined,
    feePayer = sender,
    privateInsertions?: TestPrivateInsertions,
    txLabel: string = 'unlabeledTx',
    disableRevertCheck: boolean = false,
    gasLimits?: Gas,
  ): Promise<PublicTxResult> {
    const simTimer = new Timer();
    const simRes = await this.simulateTx(
      sender,
      setupCalls,
      appCalls,
      teardownCall,
      feePayer,
      privateInsertions,
      txLabel,
      gasLimits,
    );
    this.logger.info(`Simulation took ${simTimer.ms()} ms for tx ${txLabel}`);

    if (!disableRevertCheck) {
      expect(simRes.revertCode.isOK()).toBe(expectRevert ? false : true);
    }

    this.writeInputs(new AvmCircuitInputs(simRes.hints!, simRes.publicInputs!));

    return simRes;
  }

  public override async executeTxWithLabel(
    txLabel: string,
    sender: AztecAddress,
    setupCalls?: TestEnqueuedCall[],
    appCalls?: TestEnqueuedCall[],
    teardownCall?: TestEnqueuedCall,
    feePayer?: AztecAddress,
    privateInsertions?: TestPrivateInsertions,
    gasLimits?: Gas,
  ) {
    return await this.simulateAndWriteInputs(
      sender,
      setupCalls ?? [],
      appCalls ?? [],
      teardownCall,
      undefined,
      feePayer,
      privateInsertions,
      txLabel,
      true,
      gasLimits,
    );
  }

  public async simulateAppLogicAndWriteInputs(
    appCall: TestEnqueuedCall,
    expectRevert?: boolean,
    txLabel: string = 'unlabeledTx',
    gasLimits?: Gas,
  ) {
    await this.simulateAndWriteInputs(
      /*sender=*/ AztecAddress.fromNumberUnsafe(42),
      /*setupCalls=*/ [],
      [appCall],
      undefined,
      expectRevert,
      /*feePayer=*/ undefined,
      /*privateInsertions=*/ undefined,
      txLabel,
      /*disableRevertCheck=*/ false,
      gasLimits,
    );
  }
}
