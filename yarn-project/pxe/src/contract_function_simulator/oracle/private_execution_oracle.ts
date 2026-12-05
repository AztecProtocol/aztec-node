import { MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS, PRIVATE_CONTEXT_INPUTS_LENGTH } from '@aztec-labs/constants';
import { isPq1frSelected, pq1frIvpkHash } from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { createLogger } from '@aztec-labs/foundation/log';
import { allToCompletion } from '@aztec-labs/foundation/promise';
import { Timer } from '@aztec-labs/foundation/timer';
import { toACVMWitness } from '@aztec-labs/simulator/client';
import { STANDARD_POST_QUANTUM_PUBLIC_KEY_REGISTRY_ADDRESS } from '@aztec-labs/standard-contracts/post-quantum-public-key-registry/constants';
import {
  type FunctionAbi,
  type FunctionArtifact,
  FunctionSelector,
  type NoteSelector,
  countArgumentsSize,
} from '@aztec-labs/stdlib/abi';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { siloNullifier } from '@aztec-labs/stdlib/hash';
import { PrivateContextInputs } from '@aztec-labs/stdlib/kernel';
import { PostQuantumPublicKey, PqPublicKeys, computePq1frAddress } from '@aztec-labs/stdlib/keys';
import {
  ContractClassLog,
  ContractClassLogFields,
  MessagingSecret,
  OnchainDeliveryMode,
  type TaggingIndexRange,
  pq1frEncapsulate,
} from '@aztec-labs/stdlib/logs';
import { Note } from '@aztec-labs/stdlib/note';
import {
  CallContext,
  CountedContractClassLog,
  NoteAndSlot,
  PrivateCallExecutionResult,
  type PxeWarning,
  type TxContext,
} from '@aztec-labs/stdlib/tx';

import type { ResolveCustomRequest } from '../../hooks/resolve_custom_request.js';
import {
  type MessagingSecretStrategy,
  type ResolveMessagingSecretStrategy,
  defaultMessagingSecretStrategy,
} from '../../hooks/resolve_messaging_secret_strategy.js';
import { assertAllowedScope, isAllowedScope } from '../../storage/allowed_scopes.js';
import type { SenderTaggingStore } from '../../storage/tagging_store/sender_tagging_store.js';
import { syncSenderTaggingIndexes } from '../../tagging/index.js';
import type { ExecutionNoteCache } from '../execution_note_cache.js';
import { ExecutionTaggingIndexCache } from '../execution_tagging_index_cache.js';
import type { HashedValuesCache } from '../hashed_values_cache.js';
import { Option } from '../noir-structs/option.js';
import type { ResolvedMessagingSecretStrategy } from '../noir-structs/resolved_messaging_secret_strategy.js';
import type { IPrivateExecutionOracle } from './interfaces.js';
import { executePrivateFunction } from './private_execution.js';
import { UtilityExecutionOracle, type UtilityExecutionOracleArgs } from './utility_execution_oracle.js';

/** Args for PrivateExecutionOracle constructor. */
export type PrivateExecutionOracleArgs = UtilityExecutionOracleArgs & {
  argsHash: Fr;
  txContext: TxContext;
  protocolNullifier: Fr;
  executionCache: HashedValuesCache;
  noteCache: ExecutionNoteCache;
  taggingIndexCache: ExecutionTaggingIndexCache;
  senderTaggingStore: SenderTaggingStore;
  totalPublicCalldataCount?: number;
  sideEffectCounter?: number;
  senderForTags?: AztecAddress;
  /** Warnings for the whole tx, shared with nested calls and returned on the execution result. */
  warnings?: PxeWarning[];
  /** Refuse the pq1-fr random-secret fallback for an unregistered recipient. */
  requireRecipientRegistration?: boolean;
};

/**
 * The execution oracle for the private part of a transaction.
 */
export class PrivateExecutionOracle extends UtilityExecutionOracle implements IPrivateExecutionOracle {
  isPrivate = true as const;

  /**
   * New notes created during this execution.
   * It's possible that a note in this list has been nullified (in the same or other executions) and doesn't exist in
   * the ExecutionNoteCache and the final proof data. But we still include those notes in the execution result because
   * their commitments are still in the public inputs of this execution.
   * This information is only for references (currently used for tests), and is not used for any sort of constrains.
   * Users can also use this to get a clearer idea of what's happened during a simulation.
   */
  private newNotes: NoteAndSlot[] = [];
  private noteHashNullifierCounterMap: Map<number, number> = new Map();
  private contractClassLogs: CountedContractClassLog[] = [];
  private nestedExecutionResults: PrivateCallExecutionResult[] = [];

  private readonly argsHash: Fr;
  private readonly txContext: TxContext;
  private readonly protocolNullifier: Fr;
  private readonly executionCache: HashedValuesCache;
  declare protected readonly noteCache: ExecutionNoteCache;
  private readonly taggingIndexCache: ExecutionTaggingIndexCache;
  private readonly senderTaggingStore: SenderTaggingStore;
  private totalPublicCalldataCount: number;
  private readonly initialSideEffectCounter: number;
  /** Sender for tags passed in at oracle construction time. Returned by `getSenderForTags`. */
  private readonly defaultSenderForTags: AztecAddress | undefined;
  private readonly warnings: PxeWarning[];
  private readonly requireRecipientRegistration: boolean;

  constructor(args: PrivateExecutionOracleArgs) {
    super({
      ...args,
      log: args.log ?? createLogger('simulator:client_execution_context'),
    });
    this.argsHash = args.argsHash;
    this.txContext = args.txContext;
    this.protocolNullifier = args.protocolNullifier;
    this.executionCache = args.executionCache;
    this.taggingIndexCache = args.taggingIndexCache;
    this.warnings = args.warnings ?? [];
    this.requireRecipientRegistration = args.requireRecipientRegistration ?? false;
    this.senderTaggingStore = args.senderTaggingStore;
    this.totalPublicCalldataCount = args.totalPublicCalldataCount ?? 0;
    this.initialSideEffectCounter = args.sideEffectCounter ?? 0;
    this.defaultSenderForTags = args.senderForTags;
  }

  public getPrivateContextInputs(): PrivateContextInputs {
    return new PrivateContextInputs(
      this.callContext,
      this.anchorBlockHeader,
      this.txContext,
      this.initialSideEffectCounter,
      this.protocolNullifier,
    );
  }

  // We still need this function until we can get user-defined ordering of structs for fn arguments
  // TODO When that is sorted out on noir side, we can use instead the utilities in serialize.ts
  /**
   * Writes the function inputs to the initial witness.
   * @param abi - The function ABI.
   * @returns The initial witness.
   */
  public getInitialWitness(abi: FunctionAbi) {
    const argumentsSize = countArgumentsSize(abi);

    const args = this.executionCache.getPreimage(this.argsHash);

    if (args?.length !== argumentsSize) {
      throw new Error(`Invalid arguments size: expected ${argumentsSize}, got ${args?.length}`);
    }

    const privateContextInputsAsFields = this.getPrivateContextInputs().toFields();
    if (privateContextInputsAsFields.length !== PRIVATE_CONTEXT_INPUTS_LENGTH) {
      throw new Error('Invalid private context inputs size');
    }

    const fields = [...privateContextInputsAsFields, ...args];
    return toACVMWitness(0, fields);
  }

  /**
   * Get the data for the newly created notes.
   */
  public getNewNotes(): NoteAndSlot[] {
    return this.newNotes;
  }

  public getNoteHashNullifierCounterMap() {
    return this.noteHashNullifierCounterMap;
  }

  /**
   * Return the contract class logs emitted during this execution.
   */
  public getContractClassLogs() {
    return this.contractClassLogs;
  }

  /**
   * Returns the tagging index ranges that were used in this execution (and that need to be stored in the db).
   */
  public getUsedTaggingIndexRanges(): TaggingIndexRange[] {
    return this.taggingIndexCache.getUsedTaggingIndexRanges();
  }

  /**
   * Return the nested execution results during this execution.
   */
  public getNestedExecutionResults() {
    return this.nestedExecutionResults;
  }

  /**
   * Get the sender for tags.
   *
   * Returns the wallet-supplied default sender that onchain messages are delivered from when the contract sets no
   * sender override (`with_sender`), in either delivery mode, or `None` if no default was provided.
   */
  public getSenderForTags(): Promise<Option<AztecAddress>> {
    return Promise.resolve(this.defaultSenderForTags ? Option.some(this.defaultSenderForTags) : Option.none());
  }

  /**
   * Resolves a custom, caller-defined request via the {@link ResolveCustomRequest} hook, which produces the response
   * however it needs to. Throws when no hook is configured, since the request cannot be served.
   */
  public async resolveCustomRequest(kind: Fr, payload: Fr[]): Promise<Fr[]> {
    const hook: ResolveCustomRequest | undefined = this.hooks?.resolveCustomRequest;
    if (!hook) {
      throw new Error('Cannot serve a request: no resolveCustomRequest hook is configured');
    }
    const contractClassId = await this.#getCurrentContractClassId(this.contractAddress);
    return hook({ contractAddress: this.contractAddress, contractClassId, kind, payload });
  }

  /**
   * Resolves the messaging secret strategy for a message via the wallet's {@link ResolveMessagingSecretStrategy} hook,
   * or {@link defaultMessagingSecretStrategy} when no hook is configured. The contract receives a ready-to-use
   * {@link ResolvedMessagingSecretStrategy}.
   */
  public async resolveMessagingSecretStrategy(
    sender: AztecAddress,
    recipient: AztecAddress,
    deliveryMode: OnchainDeliveryMode,
  ): Promise<ResolvedMessagingSecretStrategy> {
    const strategy = await this.#chooseMessagingSecretStrategy(sender, recipient, deliveryMode);
    return this.#toResolvedMessagingSecretStrategy(strategy, sender, recipient, deliveryMode);
  }

  async #chooseMessagingSecretStrategy(
    sender: AztecAddress,
    recipient: AztecAddress,
    deliveryMode: OnchainDeliveryMode,
  ): Promise<MessagingSecretStrategy> {
    const recipientTskAvailable = isAllowedScope(recipient, this.scopes) && (await this.keyStore.hasAccount(recipient));

    const hook: ResolveMessagingSecretStrategy | undefined = this.hooks?.resolveMessagingSecretStrategy;
    if (!hook) {
      return defaultMessagingSecretStrategy({ recipientTskAvailable });
    }

    const contractClassId = await this.#getCurrentContractClassId(this.contractAddress);
    return hook({
      contractAddress: this.contractAddress,
      contractClassId,
      sender,
      recipient,
      deliveryMode,
      recipientTskAvailable,
    });
  }

  /**
   * Resolves the class id the given contract runs at this simulation's anchor block. The instance no longer carries
   * its class id (it is chain-derived), so it is resolved via the anchored contract data instead.
   */
  async #getCurrentContractClassId(address: AztecAddress): Promise<Fr> {
    const classId = await this.anchoredContractData.getCurrentClassId(address);
    if (classId === undefined) {
      throw new Error(`Cannot resolve the current contract class for ${address}`);
    }
    return classId;
  }

  /**
   * Resolves a wallet-provided {@link MessagingSecretStrategy} into either a handshake for the contract to establish or
   * a messaging secret ready to use.
   */
  async #toResolvedMessagingSecretStrategy(
    strategy: MessagingSecretStrategy,
    sender: AztecAddress,
    recipient: AztecAddress,
    deliveryMode: OnchainDeliveryMode,
  ): Promise<ResolvedMessagingSecretStrategy> {
    // PXE only performs the derivation; it does not reject a strategy that is unsound for the delivery mode (e.g. an
    // address-derived or arbitrary-secret strategy for constrained delivery). That soundness check belongs in the
    // Noir circuit, which constrains the resolved strategy against the delivery mode.
    switch (strategy.type) {
      case 'non-interactive-handshake':
      case 'interactive-handshake': {
        // Aztec's king-of-the-hill fallback in pq1-fr form: a recipient with no registered ML-KEM key cannot receive a
        // handshake, so unconstrained delivery uses a random secret nobody can discover instead of aborting the tx.
        // Constrained delivery keeps the handshake and fails in the circuit.
        if (
          isPq1frSelected() &&
          deliveryMode === OnchainDeliveryMode.UNCONSTRAINED &&
          !(await this.#getPq1frRegistration(recipient))
        ) {
          // The fallback trusts the node's view of the registry, so it is surfaced to the wallet or refused.
          if (this.requireRecipientRegistration) {
            throw new Error(
              `Recipient ${recipient} has no registered post-quantum public key at the anchor block: refusing the ` +
                `random-secret fallback (requireRecipientRegistration)`,
            );
          }
          this.logger.warn(`Recipient ${recipient} has no post-quantum public key: delivering with a random secret`);
          if (
            !this.warnings.some(w => w.contractAddress.equals(this.contractAddress) && w.recipient.equals(recipient))
          ) {
            this.warnings.push({
              kind: 'Pq1frRecipientUnregistered',
              contractAddress: this.contractAddress,
              recipient,
            });
          }
          return { type: 'unconstrained-secret', secret: Fr.random() };
        }
        return { type: strategy.type };
      }
      case 'address-derived': {
        const secret = await this.#computeAddressDerivedSecret(sender, recipient);
        if (secret === undefined) {
          // Callers must validate the recipient before reaching here, so an invalid one is unexpected. A pq1-fr sender
          // has an address-derived secret with itself only.
          throw new Error(
            (await this.keyStore.isPq1frAccount(sender))
              ? `Cannot derive an address-derived messaging secret from pq1-fr sender ${sender} to recipient ${recipient}: only a self-send has one`
              : `Cannot derive an address-derived messaging secret for invalid recipient ${recipient}`,
          );
        }
        return { type: 'unconstrained-secret', secret };
      }
      case 'recipient-tsk': {
        assertAllowedScope(recipient, this.scopes);
        if (await this.keyStore.isPq1frAccount(recipient)) {
          const tskApp = await this.keyStore.getPq1frAppSecretKey(recipient, this.contractAddress, 't');
          const messagingSecret = MessagingSecret.computeFromPq1frRecipientTskApp(
            tskApp,
            this.contractAddress,
            recipient,
            deliveryMode,
          );
          return { type: 'recipient-tsk', secret: messagingSecret.secret };
        }
        const recipientTsk = await this.keyStore.getMasterTaggingSecretKey(recipient);
        const messagingSecret = await MessagingSecret.computeFromRecipientTsk(
          recipientTsk,
          this.contractAddress,
          recipient,
          deliveryMode,
        );
        return { type: 'recipient-tsk', secret: messagingSecret.secret };
      }
      case 'arbitrary-secret': {
        // App-silo the raw arbitrary secret point here so wallets never replicate the derivation.
        const messagingSecret = await MessagingSecret.computeFromArbitrarySecret(
          strategy.secret,
          this.contractAddress,
          recipient,
        );
        return { type: 'unconstrained-secret', secret: messagingSecret.secret };
      }
    }
  }

  /**
   * Returns the sender-side address-derived messaging secret for `(sender, recipient)`.
   *
   * The caller obtains an index via {@link getNextTaggingIndex} and computes the final tag itself.
   * The only expected `None` case is an invalid recipient address; missing sender data fails while deriving.
   *
   * @param sender - The address sending the log
   * @param recipient - The address receiving the log
   * @returns The address-derived messaging secret, or `None` if the recipient is invalid.
   */
  public async getAddressDerivedMessagingSecret(sender: AztecAddress, recipient: AztecAddress): Promise<Option<Fr>> {
    const secret = await this.#computeAddressDerivedSecret(sender, recipient);

    if (secret === undefined) {
      this.logger.warn(`Computing a messaging secret for invalid recipient ${recipient} - returning no secret`, {
        contractAddress: this.contractAddress,
      });
      return Option.none();
    }

    return Option.some(secret);
  }

  /**
   * Derives the app-siloed, recipient-directional secret from the sender's and recipient's address keys via ECDH.
   * Returns undefined if the recipient is not a valid address.
   */
  async #computeAddressDerivedSecret(sender: AztecAddress, recipient: AztecAddress): Promise<Fr | undefined> {
    assertAllowedScope(sender, this.scopes);

    // A pq1-fr account has an address-derived secret with itself only (its address is a hash, not a point).
    if (await this.keyStore.isPq1frAccount(sender)) {
      if (!sender.equals(recipient)) {
        return undefined;
      }
      const tskApp = await this.keyStore.getPq1frAppSecretKey(sender, this.contractAddress, 't');
      return MessagingSecret.computePq1frSelf(tskApp, this.contractAddress, sender).secret;
    }

    const senderCompleteAddress = await this.getCompleteAddressOrFail(sender);
    const senderIvsk = await this.keyStore.getMasterIncomingViewingSecretKey(sender);
    const messagingSecret = await MessagingSecret.computeAddressDerived({
      localAddress: senderCompleteAddress,
      localIvsk: senderIvsk,
      externalAddress: recipient,
      app: this.contractAddress,
      recipient,
    });

    return messagingSecret?.secret;
  }

  /**
   * The sender side of a pq1-fr notes v1 handshake: ML-KEM-768.Encaps with fresh randomness to the post-quantum public
   * key `recipient` registered in the PostQuantumPublicKeyRegistry. Returns `[K_lo, K_hi, ct_0..ct_35]`.
   *
   * The key is used only if it is the one `recipient`'s address commits to: the registry publishes the rest of the
   * address preimage with it, and the address recomputed with `ivpk_m_hash = T253(SHA3-256(ek))` must be `recipient`.
   * This runs here rather than in the circuit (SHA3 of the 1184-byte key is too costly in-circuit), which suffices
   * because the circuit trusts the encapsulation oracle anyway (see aztec-nr `DeliveryMessagingSecret::constrain`).
   * @throws If `recipient` has not registered a post-quantum public key, or the registered key does not match its
   * address.
   */
  public async pq1frMlkemEncapsulate(recipient: AztecAddress): Promise<Fr[]> {
    const registration = await this.#getPq1frRegistration(recipient);
    if (!registration) {
      throw new Error(`Recipient ${recipient} has not registered a post-quantum public key`);
    }
    const { key, preimage } = registration;
    const [npkMHash, ovpkMHash, tpkMHash, mspkMHash, fbpkMHash, partialAddress] = preimage;
    const publicKeys = new PqPublicKeys(
      npkMHash,
      pq1frIvpkHash(key.toBuffer()),
      ovpkMHash,
      tpkMHash,
      mspkMHash,
      fbpkMHash,
    );
    if (!computePq1frAddress(await publicKeys.hash(), partialAddress).equals(recipient)) {
      throw new Error(
        `The post-quantum public key registered for ${recipient} does not match its address: refusing to encapsulate`,
      );
    }
    return pq1frEncapsulate(key);
  }

  /** Reads `recipient`'s registered key and address preimage through the registry's preauthorized utility function. */
  async #getPq1frRegistration(
    recipient: AztecAddress,
  ): Promise<{ key: PostQuantumPublicKey; preimage: Fr[] } | undefined> {
    const [isSome, ...rest] = await this.callUtilityFunction(
      STANDARD_POST_QUANTUM_PUBLIC_KEY_REGISTRY_ADDRESS,
      await FunctionSelector.fromSignature('get_post_quantum_public_key_and_address_preimage((Field))'),
      [recipient.toField()],
    );
    if (!isSome?.toBool()) {
      return undefined;
    }
    const n = PostQuantumPublicKey.SIZE_IN_FIELDS;
    return { key: PostQuantumPublicKey.fromFields(rest.slice(0, n)), preimage: rest.slice(n, n + 6) };
  }

  /**
   * Returns the next sender-side tagging index for a given secret and delivery mode.
   *
   * @param secret - The messaging secret to allocate an index for.
   * @param deliveryMode - The sender-side index namespace.
   * @returns The next index to use for this secret.
   */
  public async getNextTaggingIndex(secret: Fr, deliveryMode: OnchainDeliveryMode): Promise<number> {
    const messagingSecret = new MessagingSecret(secret, this.contractAddress, deliveryMode);
    const index = await this.#reserveNextIndexForSecret(messagingSecret);
    this.logger.debug(
      `Incrementing ${deliveryMode} tagging index for secret in contract ${this.contractAddress} to ${index}`,
    );
    return index;
  }

  /** Resolves the next index for a given messaging secret, syncing from chain if it is missing from the in-tx cache. */
  async #reserveNextIndexForSecret(secret: MessagingSecret): Promise<number> {
    const index = await this.#getIndexToUseForSecret(secret);
    this.taggingIndexCache.setLastUsedIndex(secret, index);
    return index;
  }

  async #getIndexToUseForSecret(secret: MessagingSecret): Promise<number> {
    // If we have the tagging index in the cache, we use it. If not we obtain it from the execution data provider.
    const lastUsedIndexInTx = this.taggingIndexCache.getLastUsedIndex(secret);

    if (lastUsedIndexInTx !== undefined) {
      return lastUsedIndexInTx + 1;
    } else {
      // This is a messaging secret we've not yet used in this tx, so first sync our store to make sure its indices
      // are up to date. We do this here because this store is not synced as part of the global sync because
      // that'd be wasteful as most messaging secrets are not used in each tx.
      const [{ finalized }, anchor] = await allToCompletion([
        this.l2TipsStore.getL2Tips(),
        this.anchorBlockHeader.toBlockParameter(),
      ]);
      await syncSenderTaggingIndexes(
        secret,
        this.aztecNode,
        this.senderTaggingStore,
        this.caches.siloedTags,
        finalized.block.number,
        anchor,
        this.changeSetId,
      );

      const lastUsedIndex = await this.senderTaggingStore.getLastUsedIndex(secret, this.changeSetId);
      // If lastUsedIndex is undefined, we've never used this secret, so start from 0
      // Otherwise, the next index to use is one past the last used index
      return lastUsedIndex === undefined ? 0 : lastUsedIndex + 1;
    }
  }

  /**
   * Store values in the execution cache.
   * @param values - Values to store.
   * @returns The hash of the values.
   */
  public setHashPreimage(values: Fr[], hash: Fr) {
    return this.executionCache.store(values, hash);
  }

  /**
   * Gets values from the execution cache.
   * @param hash - Hash of the values.
   * @returns The values.
   */
  public getHashPreimage(hash: Fr): Promise<Fr[]> {
    const preimage = this.executionCache.getPreimage(hash);
    if (!preimage) {
      throw new Error(`Preimage for hash ${hash.toString()} not found in cache`);
    }
    return Promise.resolve(preimage);
  }

  /**
   * Keep track of the new note created during execution.
   * It can be used in subsequent calls (or transactions when chaining txs is possible).
   * @param owner - The owner of the note.
   * @param storageSlot - The storage slot.
   * @param randomness - The randomness injected into the note.
   * @param noteTypeId - The type ID of the note.
   * @param noteItems - The items to be included in a Note.
   * @param noteHash - A hash of the new note.
   * @returns
   */
  public notifyCreatedNote(
    owner: AztecAddress,
    storageSlot: Fr,
    randomness: Fr,
    noteTypeId: NoteSelector,
    noteItems: Fr[],
    noteHash: Fr,
    counter: number,
  ) {
    this.logger.debug(`Notified of new note with inner hash ${noteHash}`, {
      contractAddress: this.callContext.contractAddress,
      storageSlot,
      randomness,
      noteTypeId,
      counter,
    });

    const note = new Note(noteItems);
    this.noteCache.addNewNote(
      {
        contractAddress: this.callContext.contractAddress,
        owner,
        storageSlot,
        randomness,
        noteNonce: Fr.ZERO, // Nonce cannot be known during private execution.
        note,
        siloedNullifier: undefined, // Siloed nullifier cannot be known for newly created note.
        noteHash,
        isPending: true, // This note has just been created and hence is not settled yet.
      },
      counter,
    );
    this.newNotes.push(NoteAndSlot.from({ note, storageSlot, randomness, noteTypeId }));
  }

  /**
   * Adding a siloed nullifier into the current set of all pending nullifiers created
   * within the current transaction/execution.
   * @param innerNullifier - The pending nullifier to add in the list (not yet siloed by contract address).
   * @param noteHash - A hash of the new note.
   */
  public async notifyNullifiedNote(innerNullifier: Fr, noteHash: Fr, counter: number) {
    const nullifiedNoteHashCounter = await this.noteCache.nullifyNote(
      this.callContext.contractAddress,
      innerNullifier,
      noteHash,
    );
    if (nullifiedNoteHashCounter !== undefined) {
      this.noteHashNullifierCounterMap.set(nullifiedNoteHashCounter, counter);
    }
  }

  /**
   * Adding a siloed nullifier into the current set of all pending nullifiers created
   * within the current transaction/execution.
   * @param innerNullifier - The pending nullifier to add in the list (not yet siloed by contract address).
   * @param noteHash - A hash of the new note.
   */
  public notifyCreatedNullifier(innerNullifier: Fr) {
    this.logger.debug(`Notified of new inner nullifier ${innerNullifier}`, { contractAddress: this.contractAddress });
    return this.noteCache.nullifierCreated(this.callContext.contractAddress, innerNullifier);
  }

  /**
   * Check if a nullifier has been emitted in the same transaction, i.e. if notifyCreatedNullifier has been
   * called for this inner nullifier from the contract with the specified address.
   * @param innerNullifier - The inner nullifier to check.
   * @param contractAddress - Address of the contract that emitted the nullifier.
   * @returns A boolean indicating whether the nullifier is pending or not.
   */
  public async isNullifierPending(innerNullifier: Fr, contractAddress: AztecAddress): Promise<boolean> {
    const siloedNullifier = await siloNullifier(contractAddress, innerNullifier);
    const isNullifierPending = this.noteCache.getNullifiers(contractAddress).has(siloedNullifier.toBigInt());
    return Promise.resolve(isNullifierPending);
  }

  /**
   * Emit a contract class log.
   * This fn exists because we only carry a poseidon hash through the kernels, and need to
   * keep the preimage in ts for later.
   * @param contractAddress - The address of the contract emitting the log.
   * @param message - The log fields, zero-padded to `CONTRACT_CLASS_LOG_SIZE_IN_FIELDS`.
   * @param length - How many of the fields are meaningful, trailing zeros excluded.
   * @param counter - The contract class log's counter.
   */
  public notifyCreatedContractClassLog(contractAddress: AztecAddress, message: Fr[], length: number, counter: number) {
    const log = ContractClassLog.from({
      contractAddress,
      fields: new ContractClassLogFields(message),
      emittedLength: length,
    });
    this.contractClassLogs.push(new CountedContractClassLog(log, counter));
    const text = log.toBuffer().toString('hex');
    this.logger.verbose(
      `Emitted log from ContractClassRegistry: "${text.length > 100 ? text.slice(0, 100) + '...' : text}"`,
    );
  }

  #checkValidStaticCall(childExecutionResult: PrivateCallExecutionResult) {
    if (
      childExecutionResult.publicInputs.noteHashes.claimedLength > 0 ||
      childExecutionResult.publicInputs.nullifiers.claimedLength > 0 ||
      childExecutionResult.publicInputs.l2ToL1Msgs.claimedLength > 0 ||
      childExecutionResult.publicInputs.privateLogs.claimedLength > 0 ||
      childExecutionResult.publicInputs.contractClassLogsHashes.claimedLength > 0
    ) {
      throw new Error(`Static call cannot update the state, emit L2->L1 messages or generate logs`);
    }
  }

  /**
   * Calls a private function as a nested execution.
   * @param targetContractAddress - The address of the contract to call.
   * @param functionSelector - The function selector of the function to call.
   * @param argsHash - The arguments hash to pass to the function.
   * @param sideEffectCounter - The side effect counter at the start of the call.
   * @param isStaticCall - Whether the call is a static call.
   * @returns The execution result.
   */
  async callPrivateFunction(
    targetContractAddress: AztecAddress,
    functionSelector: FunctionSelector,
    argsHash: Fr,
    sideEffectCounter: number,
    isStaticCall: boolean,
  ) {
    if (!this.simulator) {
      // In practice it is only when creating inline private contexts in a Noir test using TXE that we create an
      // instance of this class without a simulator.
      throw new Error('No simulator provided, cannot perform a nested private call');
    }

    const simulatorSetupTimer = new Timer();
    this.logger.debug(
      `Calling private function ${targetContractAddress}:${functionSelector} from ${this.callContext.contractAddress}`,
    );

    isStaticCall = isStaticCall || this.callContext.isStaticCall;

    await this.contractSyncService.ensureContractSynced({
      contract: targetContractAddress,
      functionToInvokeAfterSync: functionSelector,
      utilityExecutor: this.utilityExecutor,
      anchorBlockHeader: this.anchorBlockHeader,
      changeSetId: this.changeSetId,
      scopes: this.scopes,
      triggeredBy: { address: this.callContext.contractAddress, selector: this.callContext.functionSelector },
    });

    const targetArtifact = await this.anchoredContractData.getFunctionArtifactWithDebugMetadata(
      targetContractAddress,
      functionSelector,
    );
    if (!targetArtifact) {
      throw new Error(
        `Cannot call ${targetContractAddress}:${functionSelector}: the contract is not registered. ` +
          `Register it via wallet.registerContract(...).`,
      );
    }

    const derivedTxContext = this.txContext.clone();

    const derivedCallContext = await this.deriveCallContext(targetContractAddress, targetArtifact, isStaticCall);

    const privateExecutionOracle = new PrivateExecutionOracle({
      argsHash,
      txContext: derivedTxContext,
      protocolNullifier: this.protocolNullifier,
      callContext: derivedCallContext,
      anchorBlockHeader: this.anchorBlockHeader,
      utilityExecutor: this.utilityExecutor,
      authWitnesses: this.authWitnesses,
      capsules: this.capsules,
      executionCache: this.executionCache,
      noteCache: this.noteCache,
      taggingIndexCache: this.taggingIndexCache,
      warnings: this.warnings,
      requireRecipientRegistration: this.requireRecipientRegistration,
      anchoredContractData: this.anchoredContractData,
      noteStore: this.noteStore,
      keyStore: this.keyStore,
      addressStore: this.addressStore,
      aztecNode: this.aztecNode,
      senderTaggingStore: this.senderTaggingStore,
      recipientTaggingStore: this.recipientTaggingStore,
      messagingSecretSourcesStore: this.messagingSecretSourcesStore,
      caches: this.caches,
      capsuleService: this.capsuleService,
      factService: this.factService,
      privateEventStore: this.privateEventStore,
      txResolver: this.txResolver,
      contractSyncService: this.contractSyncService,
      changeSetId: this.changeSetId,
      totalPublicCalldataCount: this.totalPublicCalldataCount,
      sideEffectCounter,
      log: this.logger,
      scopes: this.scopes,
      senderForTags: this.defaultSenderForTags,
      simulator: this.simulator,
      hooks: this.hooks,
      l2TipsStore: this.l2TipsStore,
      transientArrayService: this.transientArrayService,
    });

    const setupTime = simulatorSetupTimer.ms();

    const childExecutionResult = await executePrivateFunction(
      this.simulator,
      privateExecutionOracle,
      targetArtifact,
      targetContractAddress,
      functionSelector,
    );

    // Propagate the nested call's calldata count so the parent sees its increments on subsequent enqueues.
    this.totalPublicCalldataCount = privateExecutionOracle.getTotalPublicCalldataCount();

    if (isStaticCall) {
      this.#checkValidStaticCall(childExecutionResult);
    }

    this.nestedExecutionResults.push(childExecutionResult);

    const publicInputs = childExecutionResult.publicInputs;

    // Add simulator overhead to this call
    if (childExecutionResult.profileResult) {
      childExecutionResult.profileResult.timings.witgen += setupTime;
    }

    return {
      endSideEffectCounter: publicInputs.endSideEffectCounter,
      returnsHash: publicInputs.returnsHash,
    };
  }

  /** Validates the calldata preimage exists in the cache and checks cumulative calldata size is within limits. */
  public assertValidPublicCalldata(calldataHash: Fr) {
    const calldata = this.executionCache.getPreimage(calldataHash);
    if (!calldata) {
      throw new Error('Calldata for public call not found in cache');
    }

    this.totalPublicCalldataCount += calldata.length;
    if (this.totalPublicCalldataCount > MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS) {
      throw new Error(`Too many total args to all enqueued public calls! (> ${MAX_FR_CALLDATA_TO_ALL_ENQUEUED_CALLS})`);
    }
    return Promise.resolve();
  }

  public getTotalPublicCalldataCount(): number {
    return this.totalPublicCalldataCount;
  }

  public notifyRevertiblePhaseStart(minRevertibleSideEffectCounter: number): Promise<void> {
    return this.noteCache.setMinRevertibleSideEffectCounter(minRevertibleSideEffectCounter);
  }

  public isExecutionInRevertiblePhase(sideEffectCounter: number): Promise<boolean> {
    return Promise.resolve(this.noteCache.isSideEffectCounterRevertible(sideEffectCounter));
  }

  /**
   * Derives the call context for a nested execution.
   * @param targetContractAddress - The address of the contract being called.
   * @param targetArtifact - The artifact of the function being called.
   * @param isStaticCall - Whether the call is a static call.
   * @returns The derived call context.
   */
  private async deriveCallContext(
    targetContractAddress: AztecAddress,
    targetArtifact: FunctionArtifact,
    isStaticCall = false,
  ) {
    return new CallContext(
      this.contractAddress,
      targetContractAddress,
      await FunctionSelector.fromNameAndParameters(targetArtifact.name, targetArtifact.parameters),
      isStaticCall,
    );
  }

  public getDebugFunctionName() {
    return this.anchoredContractData.getDebugFunctionName(this.contractAddress, this.callContext.functionSelector);
  }

  protected override get callerContext() {
    return this.callContext.isStaticCall ? 'private view' : 'private';
  }
}
