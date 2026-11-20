import {
  CONTRACT_CLASS_LOG_HEADER_LENGTH,
  CONTRACT_CLASS_LOG_SIZE_IN_FIELDS,
  CONTRACT_CLASS_PUBLISHED_MAGIC_VALUE,
  MAX_CONTRACT_CLASS_LOGS_PER_TX,
  MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS,
} from '@aztec-labs/constants';
import { times, timesParallel } from '@aztec-labs/foundation/collection';
import { randomInt } from '@aztec-labs/foundation/crypto/random';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { ProtocolContractAddress } from '@aztec-labs/protocol-contracts';
import { bufferAsFields } from '@aztec-labs/stdlib/abi';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { computeContractClassId } from '@aztec-labs/stdlib/contract';
import { computeContractClassLogPayloadDigest } from '@aztec-labs/stdlib/hash';
import { LogHash, ScopedLogHash } from '@aztec-labs/stdlib/kernel';
import { ContractClassLog, ContractClassLogFields, PrivateLog } from '@aztec-labs/stdlib/logs';
import { mockTx } from '@aztec-labs/stdlib/testing';
import {
  HashedValues,
  TX_ERROR_CALLDATA_COUNT_MISMATCH,
  TX_ERROR_CALLDATA_COUNT_TOO_LARGE,
  TX_ERROR_CONTRACT_CLASS_LOGS,
  TX_ERROR_CONTRACT_CLASS_LOG_COUNT,
  TX_ERROR_CONTRACT_CLASS_LOG_LENGTH,
  TX_ERROR_CONTRACT_CLASS_LOG_PADDING,
  TX_ERROR_INCORRECT_CALLDATA,
  TX_ERROR_INCORRECT_CONTRACT_CLASS_ID,
  TX_ERROR_PRIVATE_LOG_PADDING,
  type Tx,
} from '@aztec-labs/stdlib/tx';
import { jest } from '@jest/globals';
import { Buffer } from 'buffer';

import { DataTxValidator } from './data_validator.js';

const mockTxs = (numTxs: number) =>
  timesParallel(numTxs, i =>
    mockTx(i, {
      numberOfNonRevertiblePublicCallRequests: 2,
      numberOfRevertiblePublicCallRequests: 2,
      hasPublicTeardownCallRequest: true,
    }),
  );

// Added separately to avoid slowing down test with large CC logs when not required.
// Without a given length, each log's is random, from the header's up to one below the log size, so that a test can make
// the length cover an extra field.
const mockTxsWithCCLog = (numTxs: number, emittedLength?: number) =>
  timesParallel(numTxs, async i => {
    const tx = await mockTx(i, {
      numberOfNonRevertiblePublicCallRequests: 2,
      numberOfRevertiblePublicCallRequests: 2,
      hasPublicTeardownCallRequest: true,
    });
    const emittedLengths = times(
      MAX_CONTRACT_CLASS_LOGS_PER_TX,
      () =>
        emittedLength ??
        CONTRACT_CLASS_LOG_HEADER_LENGTH +
          randomInt(CONTRACT_CLASS_LOG_SIZE_IN_FIELDS - CONTRACT_CLASS_LOG_HEADER_LENGTH),
    );
    const logs = times(MAX_CONTRACT_CLASS_LOGS_PER_TX, i => ContractClassLogFields.random(emittedLengths[i]));
    const logHashes = await Promise.all(
      logs.map(async (log, i) =>
        LogHash.from({
          value: await log.hash(emittedLengths[i]),
          length: emittedLengths[i],
        }).scope(await AztecAddress.random()),
      ),
    );
    tx.contractClassLogFields.push(...logs);
    logHashes.forEach((hash, i) => (tx.data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[i] = hash));
    await tx.recomputeHash();
    return tx;
  });

describe('TxDataValidator', () => {
  let validator: DataTxValidator;

  beforeEach(() => {
    validator = new DataTxValidator();
  });

  const expectValid = async (txs: Tx[]) => {
    for (const tx of txs) {
      await tx.recomputeHash();
      await expect(validator.validateTx(tx)).resolves.toEqual({ result: 'valid' });
    }
  };

  const expectInvalid = async (tx: Tx, reason: string) => {
    await tx.recomputeHash();
    await expect(validator.validateTx(tx)).resolves.toEqual({ result: 'invalid', reason: [reason] });
  };

  it('allows transactions with the correct data', async () => {
    const [tx] = await mockTxs(1);
    await expect(validator.validateTx(tx)).resolves.toEqual({ result: 'valid' });
    const [txWithLog] = await mockTxsWithCCLog(1);
    await expect(validator.validateTx(txWithLog)).resolves.toEqual({ result: 'valid' });
  });

  it('accept txs with exactly max calldata', async () => {
    const goodTx0Settings = {
      numberOfNonRevertiblePublicCallRequests: 1,
      numberOfRevertiblePublicCallRequests: 1,
      hasPublicTeardownCallRequest: false,
      publicCalldataSize: MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS / 2,
    };
    const goodTx0 = await mockTx(1, goodTx0Settings);

    await expectValid([goodTx0]);
  });

  it('rejects txs with too much calldata', async () => {
    const badTxSettings = [
      {
        numberOfNonRevertiblePublicCallRequests: 1,
        numberOfRevertiblePublicCallRequests: 1,
        hasPublicTeardownCallRequest: true,
        publicCalldataSize: MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS / 2,
      },
      {
        numberOfNonRevertiblePublicCallRequests: 0,
        numberOfRevertiblePublicCallRequests: 1,
        hasPublicTeardownCallRequest: false,
        publicCalldataSize: MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS + 1,
      },
    ];

    for (let i = 0; i < badTxSettings.length; i++) {
      const badTx = await mockTx(2, badTxSettings[i]);
      await expectInvalid(badTx, TX_ERROR_CALLDATA_COUNT_TOO_LARGE);
    }
  });

  it('rejects txs with mismatch calldata for non revertible public calls', async () => {
    const goodTxs = await mockTxs(3);
    const badTxs = await mockTxs(2);
    badTxs[0].data.forPublic!.nonRevertibleAccumulatedData.publicCallRequests[0].calldataHash = Fr.random();
    badTxs[1].publicFunctionCalldata[0].values[0] = Fr.random();

    await expectValid(goodTxs);

    await expectInvalid(badTxs[0], TX_ERROR_INCORRECT_CALLDATA);
    await expectInvalid(badTxs[1], TX_ERROR_INCORRECT_CALLDATA);
  });

  it('rejects txs with mismatch calldata for revertible public calls', async () => {
    const goodTxs = await mockTxs(3);
    const badTxs = await mockTxs(2);
    badTxs[0].data.forPublic!.revertibleAccumulatedData.publicCallRequests[0].calldataHash = Fr.random();
    badTxs[1].publicFunctionCalldata.at(-2)!.values[0] = Fr.random();

    await expectValid(goodTxs);

    await expectInvalid(badTxs[0], TX_ERROR_INCORRECT_CALLDATA);
    await expectInvalid(badTxs[1], TX_ERROR_INCORRECT_CALLDATA);
  });

  it('rejects txs with mismatch calldata for teardown call', async () => {
    const goodTxs = await mockTxs(3);
    const badTxs = await mockTxs(2);
    badTxs[0].data.forPublic!.publicTeardownCallRequest.calldataHash = Fr.random();
    badTxs[1].publicFunctionCalldata.at(-1)!.values[0] = Fr.random();

    await expectValid(goodTxs);

    await expectInvalid(badTxs[0], TX_ERROR_INCORRECT_CALLDATA);
    await expectInvalid(badTxs[1], TX_ERROR_INCORRECT_CALLDATA);
  });

  it('rejects txs with a public call that has no calldata entry', async () => {
    const goodTxs = await mockTxs(3);
    const [badTx] = await mockTxs(1);
    badTx.publicFunctionCalldata.pop();

    await expectValid(goodTxs);

    await expectInvalid(badTx, TX_ERROR_INCORRECT_CALLDATA);
  });

  it('rejects txs with more calldata entries than public calls use', async () => {
    const goodTxs = await mockTxs(3);
    const [badTx] = await mockTxs(1);
    badTx.publicFunctionCalldata.push(badTx.publicFunctionCalldata.at(-1)!);

    await expectValid(goodTxs);

    await expectInvalid(badTx, TX_ERROR_CALLDATA_COUNT_MISMATCH);
  });

  describe('calldata shared by several public calls', () => {
    /** Builds a tx whose non-revertible public calls all receive the same calldata, listed once per call. */
    const mockTxWithSharedCalldata = async (numCalls: number, calldataSize = 2) => {
      const tx = await mockTx(1, {
        numberOfNonRevertiblePublicCallRequests: numCalls,
        numberOfRevertiblePublicCallRequests: 0,
        hasPublicTeardownCallRequest: false,
        publicCalldataSize: calldataSize,
      });
      const shared = tx.publicFunctionCalldata[0];
      for (const request of tx.data.getNonRevertiblePublicCallRequests()) {
        request.calldataHash = shared.hash;
      }
      setCalldata(
        tx,
        times(numCalls, () => shared),
      );
      return { tx, shared };
    };

    const setCalldata = (tx: Tx, calldata: HashedValues[]) =>
      tx.publicFunctionCalldata.splice(0, tx.publicFunctionCalldata.length, ...calldata);

    it('accepts the shared calldata listed once per call', async () => {
      const { tx } = await mockTxWithSharedCalldata(2);
      await expectValid([tx]);
    });

    it('accepts the shared calldata listed once', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(2);
      setCalldata(tx, [shared]);
      await expectValid([tx]);
    });

    it('rejects an entry that no call uses in place of a copy of the shared calldata', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(2);
      setCalldata(tx, [new HashedValues([Fr.random(), Fr.random()], Fr.random()), shared]);
      await expectInvalid(tx, TX_ERROR_CALLDATA_COUNT_MISMATCH);
    });

    it('rejects a correctly hashed entry that no call uses', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(2);
      setCalldata(tx, [shared, await HashedValues.fromCalldata([Fr.random()])]);
      await expectInvalid(tx, TX_ERROR_CALLDATA_COUNT_MISMATCH);
    });

    it('rejects more copies of the shared calldata than calls that use it', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(2);
      setCalldata(tx, [shared, shared, shared]);
      await expectInvalid(tx, TX_ERROR_CALLDATA_COUNT_MISMATCH);
    });

    it('counts the shared calldata once per call against the limit', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(3, MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS / 2);
      setCalldata(tx, [shared, new HashedValues([], Fr.random()), new HashedValues([], Fr.random())]);
      await expectInvalid(tx, TX_ERROR_CALLDATA_COUNT_TOO_LARGE);
    });

    it('rejects a copy labeled with the shared hash but carrying other values, listed first', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(2);
      setCalldata(tx, [new HashedValues([], shared.hash), shared]);
      await expectInvalid(tx, TX_ERROR_INCORRECT_CALLDATA);
    });

    it('rejects a copy labeled with the shared hash but carrying other values, listed last', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(2);
      setCalldata(tx, [shared, new HashedValues([], shared.hash)]);
      await expectInvalid(tx, TX_ERROR_INCORRECT_CALLDATA);
    });

    it('limits the listed calldata even when a mislabeled copy makes the calls receive less', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(3, MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS / 2 + 1);
      setCalldata(tx, [shared, shared, new HashedValues([], shared.hash)]);
      await expectInvalid(tx, TX_ERROR_CALLDATA_COUNT_TOO_LARGE);
    });

    it('accepts one entry shared by non-revertible, revertible and teardown calls', async () => {
      const tx = await mockTx(1, {
        numberOfNonRevertiblePublicCallRequests: 1,
        numberOfRevertiblePublicCallRequests: 1,
        hasPublicTeardownCallRequest: true,
      });
      const shared = tx.publicFunctionCalldata[0];
      const requests = [
        ...tx.data.getNonRevertiblePublicCallRequests(),
        ...tx.data.getRevertiblePublicCallRequests(),
        tx.data.getTeardownPublicCallRequest()!,
      ];
      expect(requests).toHaveLength(3);
      for (const request of requests) {
        request.calldataHash = shared.hash;
      }
      setCalldata(tx, [shared]);
      await expectValid([tx]);
    });

    it('accepts shared calldata listed once that calls receive exactly up to the limit', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(2, MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS / 2);
      setCalldata(tx, [shared]);
      await expectValid([tx]);
    });

    it('rejects shared calldata listed once that calls receive beyond the limit', async () => {
      const { tx, shared } = await mockTxWithSharedCalldata(2, MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS / 2 + 1);
      setCalldata(tx, [shared]);
      await expectInvalid(tx, TX_ERROR_CALLDATA_COUNT_TOO_LARGE);
    });
  });

  it('accepts txs whose calldata entries are listed in any order', async () => {
    const [tx] = await mockTxs(1);
    tx.publicFunctionCalldata.reverse();
    await expectValid([tx]);
  });

  it('rejects txs with mismatch number of contract class logs', async () => {
    const goodTxs = await mockTxsWithCCLog(3);
    const badTxs = await mockTxsWithCCLog(2);
    // Missing log hashes/log.
    badTxs[0].data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[
      badTxs[0].contractClassLogFields.length - 1
    ] = ScopedLogHash.empty();
    badTxs[1].contractClassLogFields.pop();
    // Extra log hashes/log.
    // Can uncomment below if MAX_CONTRACT_CLASS_LOGS_PER_TX > 1 and we do not fill a tx's logs in mockTxsWithCCLog:
    // const extraLogHash = goodTxs[0].data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[0];
    // badTxs[2].data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[badTxs[2].contractClassLogs.length] = extraLogHash;
    // const extraLog = goodTxs[0].contractClassLogs[0];
    // badTxs[3].contractClassLogs.push(extraLog);

    await expectValid(goodTxs);

    await expectInvalid(badTxs[0], TX_ERROR_CONTRACT_CLASS_LOG_COUNT);
    await expectInvalid(badTxs[1], TX_ERROR_CONTRACT_CLASS_LOG_COUNT);
  });

  // Can uncomment below if MAX_CONTRACT_CLASS_LOGS_PER_TX > 1:
  // it('rejects txs with unsorted contract class logs', async () => {
  //   const goodTxs = await mockTxsWithCCLog(3);
  //   const badTxs = await mockTxsWithCCLog(2);
  //   // Unsorted logHash.
  //   badTxs[0].data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[1] = badTxs[0].data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[0];
  //   badTxs[0].data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[0] = ScopedLogHash.empty();
  //   // Unsorted log.
  //   badTxs[1].contractClassLogs[1] ? badTxs[1].contractClassLogs[1] =  badTxs[1].contractClassLogs[0] : badTxs[1].contractClassLogs.push(badTxs[1].contractClassLogs[0]);
  //   badTxs[1].contractClassLogs[0] = ContractClassLog.empty();

  //   await expectValid(goodTxs);

  //   await expectInvalid(badTxs[0], 'Incorrectly sorted contract class logs');
  //   await expectInvalid(badTxs[1], 'Incorrectly sorted contract class logs');
  // });

  describe('contract class log fields', () => {
    /** The fields of the tx's only contract class log and the kernel's log hash for it. */
    const getLog = (tx: Tx) => ({
      fields: tx.contractClassLogFields[0].fields,
      logHash: tx.data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[0].logHash,
    });

    it('accepts logs whose fields match the kernel log hashes and lengths', async () => {
      await expectValid(await mockTxsWithCCLog(3));
      await expectValid(await mockTxsWithCCLog(1, CONTRACT_CLASS_LOG_HEADER_LENGTH));
      await expectValid(await mockTxsWithCCLog(1, CONTRACT_CLASS_LOG_SIZE_IN_FIELDS));
    });

    it('rejects a changed payload field', async () => {
      const [tx] = await mockTxsWithCCLog(1, 100);
      const { fields, logHash } = getLog(tx);
      fields[logHash.length - 1] = fields[logHash.length - 1].add(Fr.ONE);
      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOGS);
    });

    it('rejects a changed header field', async () => {
      const [tx] = await mockTxsWithCCLog(1, 100);
      const { fields } = getLog(tx);
      fields[CONTRACT_CLASS_LOG_HEADER_LENGTH - 1] = fields[CONTRACT_CLASS_LOG_HEADER_LENGTH - 1].add(Fr.ONE);
      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOGS);
    });

    it('rejects a changed kernel hash', async () => {
      const [tx] = await mockTxsWithCCLog(1, 100);
      const { logHash } = getLog(tx);
      logHash.value = logHash.value.add(Fr.ONE);
      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOGS);
    });

    it('rejects a length that covers a trailing zero field', async () => {
      const [tx] = await mockTxsWithCCLog(1, 100);
      getLog(tx).logHash.length += 1;
      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOGS);
    });

    it('rejects a length that leaves out a non-zero field', async () => {
      const [tx] = await mockTxsWithCCLog(1, 100);
      getLog(tx).logHash.length -= 1;
      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOG_PADDING);
    });

    it('rejects non-zero fields after the length', async () => {
      const [tx] = await mockTxsWithCCLog(1, 100);
      const { fields, logHash } = getLog(tx);
      fields[CONTRACT_CLASS_LOG_SIZE_IN_FIELDS - 1] = Fr.ONE;
      // The hash covers only the first `length` fields, so it still matches.
      expect(logHash.value).toEqual(await tx.contractClassLogFields[0].hash(logHash.length));
      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOG_PADDING);
    });

    it('rejects a length shorter than the header', async () => {
      const [tx] = await mockTxsWithCCLog(1, CONTRACT_CLASS_LOG_HEADER_LENGTH - 1);
      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOG_LENGTH);
    });

    it('rejects a length longer than the log', async () => {
      const [tx] = await mockTxsWithCCLog(1, CONTRACT_CLASS_LOG_SIZE_IN_FIELDS);
      const { logHash } = getLog(tx);
      logHash.length += 1;
      logHash.value = await tx.contractClassLogFields[0].hash(logHash.length);
      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOG_LENGTH);
    });

    it('rejects a zero-length log', async () => {
      const [tx] = await mockTxs(1);
      const log = ContractClassLogFields.empty();
      tx.contractClassLogFields.push(log);
      tx.data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[0] = LogHash.from({
        value: await log.hash(0),
        length: 0,
      }).scope(await AztecAddress.random());

      await expectInvalid(tx, TX_ERROR_CONTRACT_CLASS_LOG_LENGTH);
    });
  });

  describe('private log padding', () => {
    // A log that emits 3 of its 16 fields, with non-zero values in the unpublished tail.
    const junkPaddedLog = () => {
      const log = PrivateLog.random();
      log.emittedLength = 3;
      return log;
    };

    const zeroPaddedLog = () => {
      const log = PrivateLog.random();
      log.emittedLength = 3;
      for (let i = log.emittedLength; i < log.fields.length; i++) {
        log.fields[i] = Fr.ZERO;
      }
      return log;
    };

    it('allows a private-only tx whose short logs are zero padded', async () => {
      const tx = await mockTx(1, {
        numberOfNonRevertiblePublicCallRequests: 0,
        numberOfRevertiblePublicCallRequests: 0,
      });
      tx.data.forRollup!.end.privateLogs[0] = zeroPaddedLog();
      await expectValid([tx]);
    });

    it('rejects a private-only tx with non-zero private log fields beyond the emitted length', async () => {
      const tx = await mockTx(1, {
        numberOfNonRevertiblePublicCallRequests: 0,
        numberOfRevertiblePublicCallRequests: 0,
      });
      tx.data.forRollup!.end.privateLogs[0] = junkPaddedLog();
      await expectInvalid(tx, TX_ERROR_PRIVATE_LOG_PADDING);
    });

    it('rejects a public tx with non-zero private log fields beyond the emitted length', async () => {
      const [nonRevertible, revertible] = await mockTxs(2);
      nonRevertible.data.forPublic!.nonRevertibleAccumulatedData.privateLogs[0] = junkPaddedLog();
      revertible.data.forPublic!.revertibleAccumulatedData.privateLogs[0] = junkPaddedLog();
      await expectInvalid(nonRevertible, TX_ERROR_PRIVATE_LOG_PADDING);
      await expectInvalid(revertible, TX_ERROR_PRIVATE_LOG_PADDING);
    });
  });

  describe('contract class id validation', () => {
    /**
     * Builds a ContractClassLog encoding a ContractClassPublishedEvent.
     * Layout: [magic, contractClassId, version, artifactHash, privateFunctionsRoot, ...payload]
     * @param opts.payload - The published payload. Defaults to the canonical packing of a small bytecode.
     * @param opts.contractClassId - The class id in the header. Defaults to the one derived from the payload's digest.
     */
    async function buildContractClassLog(opts?: { payload?: Fr[]; contractClassId?: Fr }): Promise<ContractClassLog> {
      const artifactHash = Fr.random();
      const privateFunctionsRoot = Fr.random();
      const payload = opts?.payload ?? bufferAsFields(Buffer.from('aabbccdd', 'hex'));

      const contractClassId =
        opts?.contractClassId ??
        (await computeContractClassId({
          artifactHash,
          privateFunctionsRoot,
          publicBytecodeCommitment: computeContractClassLogPayloadDigest(payload),
        }));

      const emittedFields = [
        new Fr(CONTRACT_CLASS_PUBLISHED_MAGIC_VALUE),
        contractClassId,
        new Fr(1), // version
        artifactHash,
        privateFunctionsRoot,
        ...payload,
      ];
      return new ContractClassLog(
        ProtocolContractAddress.ContractClassRegistry,
        ContractClassLogFields.fromEmittedFields(emittedFields),
        emittedFields.length,
      );
    }

    async function makeTxWithContractClassLog(seed: number, log: ContractClassLog) {
      const tx = await mockTx(seed, {
        numberOfNonRevertiblePublicCallRequests: 1,
        numberOfRevertiblePublicCallRequests: 0,
      });
      tx.contractClassLogFields.push(log.fields);
      tx.data.forPublic!.nonRevertibleAccumulatedData.contractClassLogsHashes[0] = LogHash.from({
        value: await log.hash(),
        length: log.emittedLength,
      }).scope(log.contractAddress);
      await tx.recomputeHash();
      return tx;
    }

    it('allows transactions with correct contract class ids', async () => {
      const tx = await makeTxWithContractClassLog(2, await buildContractClassLog());
      await expect(validator.validateTx(tx)).resolves.toEqual({ result: 'valid' });
    });

    it('allows a payload whose last packed field is zero', async () => {
      const payload = bufferAsFields(Buffer.concat([Buffer.from('aabbccdd', 'hex'), Buffer.alloc(31)]));
      expect(payload.at(-1)).toEqual(Fr.ZERO);
      const tx = await makeTxWithContractClassLog(3, await buildContractClassLog({ payload }));
      await expect(validator.validateTx(tx)).resolves.toEqual({ result: 'valid' });
    });

    it('rejects transactions with incorrect contract class ids', async () => {
      const tx = await makeTxWithContractClassLog(4, await buildContractClassLog({ contractClassId: Fr.random() }));
      await expect(validator.validateTx(tx)).resolves.toEqual({
        result: 'invalid',
        reason: [TX_ERROR_INCORRECT_CONTRACT_CLASS_ID],
      });
    });

    it('allows a payload that declares more bytes than it publishes, without allocating them', async () => {
      // The class id commits to the payload as published, whatever bytecode it decodes to.
      const overLargeByteLength = 16 * 1024 * 1024;
      const payload = [new Fr(overLargeByteLength), Fr.random()];
      const tx = await makeTxWithContractClassLog(5, await buildContractClassLog({ payload }));

      const allocSpy = jest.spyOn(Buffer, 'alloc');
      try {
        await expect(validator.validateTx(tx)).resolves.toEqual({ result: 'valid' });
        expect(allocSpy.mock.calls.some(([size]) => Number(size) >= overLargeByteLength)).toBe(false);
      } finally {
        allocSpy.mockRestore();
      }
    });
  });
});
