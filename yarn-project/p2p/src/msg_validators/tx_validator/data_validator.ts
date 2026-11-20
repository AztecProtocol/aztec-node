import {
  CONTRACT_CLASS_LOG_HEADER_LENGTH,
  CONTRACT_CLASS_LOG_SIZE_IN_FIELDS,
  MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS,
} from '@aztec-labs/constants';
import { type Logger, type LoggerBindings, createLogger } from '@aztec-labs/foundation/log';
import { ContractClassPublishedEvent } from '@aztec-labs/protocol-contracts/class-registry';
import { computeContractClassId } from '@aztec-labs/stdlib/contract';
import { computeCalldataHash } from '@aztec-labs/stdlib/hash';
import {
  TX_ERROR_CALLDATA_COUNT_MISMATCH,
  TX_ERROR_CALLDATA_COUNT_TOO_LARGE,
  TX_ERROR_CONTRACT_CLASS_LOGS,
  TX_ERROR_CONTRACT_CLASS_LOG_COUNT,
  TX_ERROR_CONTRACT_CLASS_LOG_LENGTH,
  TX_ERROR_CONTRACT_CLASS_LOG_PADDING,
  TX_ERROR_CONTRACT_CLASS_LOG_SORTING,
  TX_ERROR_INCORRECT_CALLDATA,
  TX_ERROR_INCORRECT_CONTRACT_CLASS_ID,
  TX_ERROR_INCORRECT_HASH,
  TX_ERROR_PRIVATE_LOG_PADDING,
  Tx,
  type TxValidationResult,
  type TxValidator,
} from '@aztec-labs/stdlib/tx';

export class DataTxValidator implements TxValidator<Tx> {
  public readonly identifier: symbol = Symbol('DataTxValidator');

  #log: Logger;

  constructor(bindings?: LoggerBindings) {
    this.#log = createLogger('p2p:tx_validator:tx_data', bindings);
  }

  async validateTx(tx: Tx): Promise<TxValidationResult> {
    const reason =
      (await this.#hasCorrectHash(tx)) ??
      (await this.#hasCorrectCalldata(tx)) ??
      (await this.#hasCorrectContractClassLogs(tx)) ??
      this.#hasZeroPaddedPrivateLogs(tx) ??
      (await this.#hasCorrectContractClassIds(tx));
    return reason ? { result: 'invalid', reason: [reason] } : { result: 'valid' };
  }

  async #hasCorrectHash(tx: Tx): Promise<string | undefined> {
    const expected = await Tx.computeTxHash(tx);
    if (!tx.getTxHash().equals(expected)) {
      const reason = TX_ERROR_INCORRECT_HASH;
      this.#log.verbose(
        `Rejecting tx ${tx.getTxHash().toString()}. Reason: ${reason}. Expected hash ${expected.toString()}. Got ${tx
          .getTxHash()
          .toString()}.`,
      );
      return reason;
    }
    return undefined;
  }

  /**
   * Checks the supplied public calldata entries against the calldata hashes of the public call requests. Every request
   * must have an entry, and every entry must hash to its own hash and be used by some request. Several requests may
   * share one entry, so a hash may appear at most as many times as requests use it. Both the calldata the calls receive
   * and the supplied entries are capped. All of this is checked before hashing any entry.
   */
  async #hasCorrectCalldata(tx: Tx): Promise<string | undefined> {
    const txHash = tx.getTxHash().toString();
    const calldataMap = tx.getCalldataMap();

    const requestCountByHash = new Map<string, number>();
    for (const [index, { request }] of tx.getPublicCallRequestsWithCalldata().entries()) {
      const hash = request.calldataHash.toString();
      if (!calldataMap.has(hash)) {
        const reason = TX_ERROR_INCORRECT_CALLDATA;
        this.#log.verbose(`Rejecting tx ${txHash}. Reason: ${reason}. Call request has no calldata entry.`, {
          txHash,
          callRequestIndex: index,
        });
        return reason;
      }
      requestCountByHash.set(hash, (requestCountByHash.get(hash) ?? 0) + 1);
    }

    // A wrongly labeled entry can make the calls receive less calldata than is supplied, so both totals are capped.
    const deliveredCount = tx.getDeliveredPublicCalldataCount();
    const suppliedCount = tx.getTotalPublicCalldataCount();
    if (
      deliveredCount > MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS ||
      suppliedCount > MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS
    ) {
      const reason = TX_ERROR_CALLDATA_COUNT_TOO_LARGE;
      this.#log.verbose(
        `Rejecting tx ${txHash}. Reason: ${reason}. Expected no greater than ${MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS} fields.`,
        { txHash, deliveredCount, suppliedCount },
      );
      return reason;
    }

    const entryCountByHash = new Map<string, number>();
    for (const [index, cd] of tx.publicFunctionCalldata.entries()) {
      const hash = cd.hash.toString();
      const entryCount = (entryCountByHash.get(hash) ?? 0) + 1;
      const requestCount = requestCountByHash.get(hash) ?? 0;
      if (entryCount > requestCount) {
        const reason = TX_ERROR_CALLDATA_COUNT_MISMATCH;
        this.#log.verbose(
          `Rejecting tx ${txHash}. Reason: ${reason}. Calldata entry is listed more times than call requests use it.`,
          { txHash, calldataIndex: index, requestCount },
        );
        return reason;
      }
      entryCountByHash.set(hash, entryCount);
    }

    for (const [index, cd] of tx.publicFunctionCalldata.entries()) {
      if (!(await computeCalldataHash(cd.values)).equals(cd.hash)) {
        const reason = TX_ERROR_INCORRECT_CALLDATA;
        this.#log.verbose(`Rejecting tx ${txHash}. Reason: ${reason}. Calldata entry does not match its hash.`, {
          txHash,
          calldataIndex: index,
        });
        return reason;
      }
    }

    return undefined;
  }

  async #hasCorrectContractClassLogs(tx: Tx): Promise<string | undefined> {
    const txHash = tx.getTxHash().toString();
    const contractClassLogsHashes = tx.data.getNonEmptyContractClassLogsHashes();
    if (contractClassLogsHashes.length !== tx.contractClassLogFields.length) {
      this.#log.verbose(
        `Rejecting tx ${txHash} because of mismatched number of contract class logs. Expected ${
          contractClassLogsHashes.length
        }. Got ${tx.contractClassLogFields.length}.`,
      );
      return TX_ERROR_CONTRACT_CLASS_LOG_COUNT;
    }

    // Only the first `length` fields of a log are published, and its hash covers exactly those. A length outside the
    // bounds the epoch proof accepts makes the tx unprovable; non-zero fields past it would be neither hashed nor
    // published.
    for (const [i, { logHash }] of contractClassLogsHashes.entries()) {
      if (logHash.length < CONTRACT_CLASS_LOG_HEADER_LENGTH || logHash.length > CONTRACT_CLASS_LOG_SIZE_IN_FIELDS) {
        this.#log.verbose(`Rejecting tx ${txHash} because of an out of bounds contract class log length.`, {
          txHash,
          logIndex: i,
          length: logHash.length,
        });
        return TX_ERROR_CONTRACT_CLASS_LOG_LENGTH;
      }
      if (!tx.contractClassLogFields[i].hasZeroPadding(logHash.length)) {
        this.#log.verbose(`Rejecting tx ${txHash} because of non-zero contract class log fields beyond its length.`, {
          txHash,
          logIndex: i,
          length: logHash.length,
        });
        return TX_ERROR_CONTRACT_CLASS_LOG_PADDING;
      }
    }

    const expectedHashes = await Promise.all(
      tx.contractClassLogFields.map((fields, i) => fields.hash(contractClassLogsHashes[i].logHash.length)),
    );
    for (const [i, { logHash }] of contractClassLogsHashes.entries()) {
      const hash = expectedHashes[i];
      if (logHash.value.equals(hash)) {
        continue;
      }
      const matchingLogIndex = expectedHashes.findIndex(h => logHash.value.equals(h));
      if (matchingLogIndex !== -1) {
        this.#log.verbose(
          `Rejecting tx ${txHash} because of mismatched contract class logs indices. Expected ${i} from the kernel's log hashes. Got ${matchingLogIndex} in the tx.`,
        );
        return TX_ERROR_CONTRACT_CLASS_LOG_SORTING;
      }
      this.#log.verbose(
        `Rejecting tx ${txHash} because of mismatched contract class logs. Expected hash ${logHash.value} from the kernels. Got ${hash} in the tx.`,
      );
      return TX_ERROR_CONTRACT_CLASS_LOGS;
    }

    return undefined;
  }

  // The protocol circuits require every private log to be zero beyond `emittedLength`, so a tx carrying one that is
  // not can never be included. Reject it here so a sequencer does not build a block it cannot prove. Every log is
  // checked, including empty ones.
  #hasZeroPaddedPrivateLogs(tx: Tx): string | undefined {
    const privateLogs = tx.data.getPrivateLogs();
    const badLogIndex = privateLogs.findIndex(log => !log.hasZeroPadding());
    if (badLogIndex !== -1) {
      const reason = TX_ERROR_PRIVATE_LOG_PADDING;
      this.#log.verbose(
        `Rejecting tx ${tx.getTxHash().toString()}. Reason: ${reason}. Private log index: ${badLogIndex}. Emitted length: ${
          privateLogs[badLogIndex].emittedLength
        }.`,
      );
      return reason;
    }
    return undefined;
  }

  async #hasCorrectContractClassIds(tx: Tx): Promise<string | undefined> {
    const events = ContractClassPublishedEvent.extractContractClassEvents(tx.getContractClassLogs());
    for (const event of events) {
      const computedClassId = await computeContractClassId(event.toContractClassPublicWithBytecodeCommitment());
      if (!computedClassId.equals(event.contractClassId)) {
        this.#log.warn(
          `Rejecting tx ${tx.getTxHash()}: contract class id mismatch. Claimed ${event.contractClassId}, computed ${computedClassId}`,
        );
        return TX_ERROR_INCORRECT_CONTRACT_CLASS_ID;
      }
    }
    return undefined;
  }
}
