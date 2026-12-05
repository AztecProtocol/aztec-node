import {
  DEFAULT_FBPK_M_HASH,
  DEFAULT_IVPK_M_X,
  DEFAULT_IVPK_M_Y,
  DEFAULT_MSPK_M_HASH,
  DEFAULT_NPK_M_HASH,
  DEFAULT_OVPK_M_HASH,
  DEFAULT_TPK_M_HASH,
  DomainSeparator,
} from '@aztec-labs/constants';
import { poseidon2HashWithSeparator } from '@aztec-labs/foundation/crypto/poseidon';
import { isPq1frSelected, pq1frHash } from '@aztec-labs/foundation/crypto/pq1fr';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import { schemas } from '@aztec-labs/foundation/schemas';
import { BufferReader, FieldReader, serializeToBuffer } from '@aztec-labs/foundation/serialize';
import { bufferToHex, withoutHexPrefix } from '@aztec-labs/foundation/string';
import type { FieldsOf } from '@aztec-labs/foundation/types';
import { Buffer } from 'buffer';
import { z } from 'zod';

import { PublicKey, hashPublicKey } from './public_key.js';

/**
 * A non-owner's view of an account's master public keys.
 *
 * Only `ivpkM` is exposed as a point (since address derivation needs the curve
 * point in-circuit); the other five keys are exposed as their `hashPublicKey` digests.
 */
export class PublicKeys {
  public constructor(
    /** Hash of the master nullifier public key */
    public npkMHash: Fr,
    /** Master incoming viewing public key */
    public ivpkM: PublicKey,
    /** Hash of the master outgoing viewing public key */
    public ovpkMHash: Fr,
    /** Hash of the master tagging public key */
    public tpkMHash: Fr,
    /** Hash of the master message-signing public key */
    public mspkMHash: Fr,
    /** Hash of the master fallback public key */
    public fbpkMHash: Fr,
  ) {}

  /**
   * Accepts both shapes: the Grumpkin one (`ivpkM`, a point) and the pq1-fr one (`ivpkMHash`, a field, see
   * {@link PqPublicKeys}). The JSON key tells them apart, so parsing does not depend on the protocol hash switch.
   */
  static get schema() {
    return z.union([
      z
        .object({
          npkMHash: schemas.Fr,
          ivpkMHash: schemas.Fr,
          ovpkMHash: schemas.Fr,
          tpkMHash: schemas.Fr,
          mspkMHash: schemas.Fr,
          fbpkMHash: schemas.Fr,
        })
        .transform((fields): PublicKeys => PqPublicKeys.fromHashes(fields)),
      z
        .object({
          npkMHash: schemas.Fr,
          ivpkM: schemas.Point,
          ovpkMHash: schemas.Fr,
          tpkMHash: schemas.Fr,
          mspkMHash: schemas.Fr,
          fbpkMHash: schemas.Fr,
        })
        .transform(PublicKeys.from),
    ]);
  }

  static from(fields: FieldsOf<PublicKeys>) {
    return new PublicKeys(
      fields.npkMHash,
      fields.ivpkM,
      fields.ovpkMHash,
      fields.tpkMHash,
      fields.mspkMHash,
      fields.fbpkMHash,
    );
  }

  /**
   * Creates a PublicKeys from a plain object without Zod validation.
   * Suitable for deserializing trusted data (e.g., from C++ via MessagePack).
   */
  static fromPlainObject(obj: any): PublicKeys {
    if (obj instanceof PublicKeys) {
      return obj;
    }
    if (obj.ivpkMHash !== undefined) {
      return PqPublicKeys.fromHashes({
        npkMHash: Fr.fromPlainObject(obj.npkMHash),
        ivpkMHash: Fr.fromPlainObject(obj.ivpkMHash),
        ovpkMHash: Fr.fromPlainObject(obj.ovpkMHash),
        tpkMHash: Fr.fromPlainObject(obj.tpkMHash),
        mspkMHash: Fr.fromPlainObject(obj.mspkMHash),
        fbpkMHash: Fr.fromPlainObject(obj.fbpkMHash),
      });
    }
    return new PublicKeys(
      Fr.fromPlainObject(obj.npkMHash),
      PublicKey.fromPlainObject(obj.ivpkM),
      Fr.fromPlainObject(obj.ovpkMHash),
      Fr.fromPlainObject(obj.tpkMHash),
      Fr.fromPlainObject(obj.mspkMHash),
      Fr.fromPlainObject(obj.fbpkMHash),
    );
  }

  async hash() {
    if (this.isEmpty()) {
      return Fr.ZERO;
    }
    // Mirror Noir's `PublicKeys::hash`: hash the six single-key digests under
    // DOM_SEP__PUBLIC_KEYS_HASH. `ivpk_m` must be reduced to its single-key digest first
    // (Poseidon2 over [x, y]); passing the Point directly would omit the DOM_SEP__SINGLE_PUBLIC_KEY_HASH
    const ivpkMHash = await hashPublicKey(this.ivpkM);
    return poseidon2HashWithSeparator(
      [this.npkMHash, ivpkMHash, this.ovpkMHash, this.tpkMHash, this.mspkMHash, this.fbpkMHash],
      DomainSeparator.PUBLIC_KEYS_HASH,
    );
  }

  isEmpty() {
    return (
      this.npkMHash.isZero() &&
      this.ivpkM.isZero() &&
      this.ovpkMHash.isZero() &&
      this.tpkMHash.isZero() &&
      this.mspkMHash.isZero() &&
      this.fbpkMHash.isZero()
    );
  }

  static default(): PublicKeys {
    if (isPq1frSelected()) {
      return PqPublicKeys.default();
    }
    // Precomputed `hash_public_key(PublicKey { DEFAULT_*_X, DEFAULT_*_Y })` for the hash-only keys.
    // Sourced from constants.gen.ts (originally defined in
    // noir-protocol-circuits/crates/types/src/constants.nr); a self-test in public_keys.nr
    // (`default_hashes_match_default_points`) catches drift between the *_HASH constants and
    // the underlying X/Y points.
    return new PublicKeys(
      new Fr(DEFAULT_NPK_M_HASH),
      new PublicKey(new Fr(DEFAULT_IVPK_M_X), new Fr(DEFAULT_IVPK_M_Y)),
      new Fr(DEFAULT_OVPK_M_HASH),
      new Fr(DEFAULT_TPK_M_HASH),
      new Fr(DEFAULT_MSPK_M_HASH),
      new Fr(DEFAULT_FBPK_M_HASH),
    );
  }

  static async random(): Promise<PublicKeys> {
    if (isPq1frSelected()) {
      return PqPublicKeys.random();
    }
    const npkM = await PublicKey.random();
    const ovpkM = await PublicKey.random();
    const tpkM = await PublicKey.random();
    const mspkM = await PublicKey.random();
    const fbpkM = await PublicKey.random();
    return new PublicKeys(
      await hashPublicKey(npkM),
      await PublicKey.random(),
      await hashPublicKey(ovpkM),
      await hashPublicKey(tpkM),
      await hashPublicKey(mspkM),
      await hashPublicKey(fbpkM),
    );
  }

  equals(other: PublicKeys): boolean {
    if (other instanceof PqPublicKeys) {
      return false;
    }
    return (
      this.npkMHash.equals(other.npkMHash) &&
      this.ivpkM.equals(other.ivpkM) &&
      this.ovpkMHash.equals(other.ovpkMHash) &&
      this.tpkMHash.equals(other.tpkMHash) &&
      this.mspkMHash.equals(other.mspkMHash) &&
      this.fbpkMHash.equals(other.fbpkMHash)
    );
  }

  /**
   * Converts the PublicKeys instance into a Buffer.
   * This method should be used when encoding the address for storage, transmission or serialization purposes.
   *
   * @returns A Buffer representation of the PublicKeys instance.
   */
  toBuffer(): Buffer {
    return serializeToBuffer([
      this.npkMHash,
      this.ivpkM,
      this.ovpkMHash,
      this.tpkMHash,
      this.mspkMHash,
      this.fbpkMHash,
    ]);
  }

  static fromBuffer(buffer: Buffer | BufferReader): PublicKeys {
    if (isPq1frSelected()) {
      return PqPublicKeys.fromBuffer(buffer);
    }
    const reader = BufferReader.asReader(buffer);
    const npkMHash = Fr.fromBuffer(reader);
    const ivpkM = reader.readObject(PublicKey);
    const ovpkMHash = Fr.fromBuffer(reader);
    const tpkMHash = Fr.fromBuffer(reader);
    const mspkMHash = Fr.fromBuffer(reader);
    const fbpkMHash = Fr.fromBuffer(reader);
    return new PublicKeys(npkMHash, ivpkM, ovpkMHash, tpkMHash, mspkMHash, fbpkMHash);
  }

  toNoirStruct() {
    // We need to use lowercase identifiers as those are what the noir interface expects.
    /* eslint-disable camelcase */
    return {
      npk_m_hash: this.npkMHash,
      ivpk_m: this.ivpkM.toWrappedNoirStruct(),
      ovpk_m_hash: this.ovpkMHash,
      tpk_m_hash: this.tpkMHash,
      mspk_m_hash: this.mspkMHash,
      fbpk_m_hash: this.fbpkMHash,
    };
    /* eslint-enable camelcase */
  }

  /**
   * Wire-format fields matching Noir's struct flattening of `PublicKeys`:
   * `[npk_m_hash, ivpk_m.x, ivpk_m.y, ovpk_m_hash, tpk_m_hash, mspk_m_hash, fbpk_m_hash]`
   * (7 fields).
   */
  toFields(): Fr[] {
    return [this.npkMHash, this.ivpkM.x, this.ivpkM.y, this.ovpkMHash, this.tpkMHash, this.mspkMHash, this.fbpkMHash];
  }

  // Used in foundation/src/abi/encoder. Probably non-optimal but the encoder needs a refactor.
  encodeToNoir(): Fr[] {
    return this.toFields();
  }

  static fromFields(fields: Fr[] | FieldReader): PublicKeys {
    if (isPq1frSelected()) {
      return PqPublicKeys.fromFields(fields);
    }
    const reader = FieldReader.asReader(fields);
    const npkMHash = reader.readField();
    const ivpkM = reader.readObject(PublicKey);
    const ovpkMHash = reader.readField();
    const tpkMHash = reader.readField();
    const mspkMHash = reader.readField();
    const fbpkMHash = reader.readField();
    return new PublicKeys(npkMHash, ivpkM, ovpkMHash, tpkMHash, mspkMHash, fbpkMHash);
  }

  toString() {
    return bufferToHex(this.toBuffer());
  }

  static fromString(keys: string) {
    return PublicKeys.fromBuffer(Buffer.from(withoutHexPrefix(keys), 'hex'));
  }
}

/** The six key hashes of a pq1-fr address preimage, in hashing order. */
export type PqPublicKeysFields = Pick<
  PqPublicKeys,
  'npkMHash' | 'ivpkMHash' | 'ovpkMHash' | 'tpkMHash' | 'mspkMHash' | 'fbpkMHash'
>;

/**
 * An account's public keys under pq1-fr (`aztec_state/pq1fr/SPEC.md` §4): six field hashes, with the incoming viewing
 * key carried as `ivpkMHash = T253(SHA3-256(ek))` of the account's ML-KEM-768 encapsulation key instead of a Grumpkin
 * point. `fbpkMHash` is the fallback key hash, 0 until a fallback key exists.
 *
 * It extends {@link PublicKeys} so that every holder of a `PublicKeys` (contract instances, complete addresses, AVM
 * hints, the instance registry event) carries it unchanged; the static readers of `PublicKeys` (`fromBuffer`,
 * `fromFields`, `default`, `random`) return this class when the pq1-fr protocol hash scheme is selected, and the plain
 * object / JSON readers return it whenever the input has an `ivpkMHash` key. There is no key point, so reading
 * `ivpkM` throws: a caller that encrypts to an address must use the recipient's ML-KEM key instead.
 */
export class PqPublicKeys extends PublicKeys {
  /** `T253(SHA3-256(ek))` of the account's ML-KEM-768 encapsulation key. */
  public readonly ivpkMHash: Fr;

  public constructor(npkMHash: Fr, ivpkMHash: Fr, ovpkMHash: Fr, tpkMHash: Fr, mspkMHash: Fr, fbpkMHash: Fr) {
    super(npkMHash, PublicKey.INFINITY, ovpkMHash, tpkMHash, mspkMHash, fbpkMHash);
    this.ivpkMHash = ivpkMHash;
    // Not enumerable, so JSON and msgpack carry `ivpkMHash` only.
    Object.defineProperty(this, 'ivpkM', {
      get: (): PublicKey => {
        throw new Error('pq1-fr public keys have no ivpk_m point: use ivpkMHash, or the ML-KEM encapsulation key');
      },
      enumerable: false,
      configurable: true,
    });
  }

  static fromHashes(fields: PqPublicKeysFields): PqPublicKeys {
    return new PqPublicKeys(
      fields.npkMHash,
      fields.ivpkMHash,
      fields.ovpkMHash,
      fields.tpkMHash,
      fields.mspkMHash,
      fields.fbpkMHash,
    );
  }

  /** `H_PUBLIC_KEYS_HASH(npk, ivpk, ovpk, tpk, mspk, fallback)`. No special case for empty keys (SPEC §8.2). */
  override hash(): Promise<Fr> {
    return Promise.resolve(pq1frHash('PUBLIC_KEYS_HASH', this.toFields()));
  }

  override isEmpty() {
    return this.toFields().every(f => f.isZero());
  }

  /** pq1-fr default public keys: six zero key hashes (SPEC §8.2), e.g. for protocol contracts. */
  static override default(): PqPublicKeys {
    return new PqPublicKeys(Fr.ZERO, Fr.ZERO, Fr.ZERO, Fr.ZERO, Fr.ZERO, Fr.ZERO);
  }

  static override random(): Promise<PqPublicKeys> {
    return Promise.resolve(new PqPublicKeys(Fr.random(), Fr.random(), Fr.random(), Fr.random(), Fr.random(), Fr.ZERO));
  }

  override equals(other: PublicKeys): boolean {
    return other instanceof PqPublicKeys && this.toFields().every((f, i) => f.equals(other.toFields()[i]));
  }

  /** Six fields, 192 bytes: `[npk, ivpk, ovpk, tpk, mspk, fallback]` hashes. */
  override toBuffer(): Buffer {
    return serializeToBuffer(this.toFields());
  }

  static override fromBuffer(buffer: Buffer | BufferReader): PqPublicKeys {
    const reader = BufferReader.asReader(buffer);
    return PqPublicKeys.fromFields(reader.readArray(6, Fr));
  }

  override toNoirStruct() {
    /* eslint-disable camelcase */
    return {
      npk_m_hash: this.npkMHash,
      ivpk_m_hash: this.ivpkMHash,
      ovpk_m_hash: this.ovpkMHash,
      tpk_m_hash: this.tpkMHash,
      mspk_m_hash: this.mspkMHash,
      fbpk_m_hash: this.fbpkMHash,
    } as any;
    /* eslint-enable camelcase */
  }

  /** Six fields, the hashing order; an instance (registry event) is one field shorter than with a key point. */
  override toFields(): Fr[] {
    return [this.npkMHash, this.ivpkMHash, this.ovpkMHash, this.tpkMHash, this.mspkMHash, this.fbpkMHash];
  }

  static override fromFields(fields: Fr[] | FieldReader): PqPublicKeys {
    const reader = FieldReader.asReader(fields);
    const [npkMHash, ivpkMHash, ovpkMHash, tpkMHash, mspkMHash, fbpkMHash] = reader.readFieldArray(6);
    return new PqPublicKeys(npkMHash, ivpkMHash, ovpkMHash, tpkMHash, mspkMHash, fbpkMHash);
  }

  /** The msgpack / C++ wire shape (`avm_io.hpp`, the cdb schema): the key `ivpkMHash` replaces the point `ivpkM`. */
  toPlainObject() {
    return {
      npkMHash: this.npkMHash,
      ivpkMHash: this.ivpkMHash,
      ovpkMHash: this.ovpkMHash,
      tpkMHash: this.tpkMHash,
      mspkMHash: this.mspkMHash,
      fbpkMHash: this.fbpkMHash,
    };
  }
}
