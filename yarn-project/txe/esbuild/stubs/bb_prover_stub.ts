import { throwStub } from './stub_helpers.js';

export class BBCircuitVerifier {
  constructor(..._args: unknown[]) {
    throwStub('BBCircuitVerifier');
  }
}

export class BatchChonkVerifier {
  constructor(..._args: unknown[]) {
    throwStub('BatchChonkVerifier');
  }
}

export class QueuedIVCVerifier {
  constructor(..._args: unknown[]) {
    throwStub('QueuedIVCVerifier');
  }
}

export class SelfHealingChonkVerifier {
  constructor(..._args: unknown[]) {
    throwStub('SelfHealingChonkVerifier');
  }
}

export class LeanVmVerifier {
  static new(..._args: unknown[]): never {
    return throwStub('LeanVmVerifier');
  }

  static fromNative(..._args: unknown[]): never {
    return throwStub('LeanVmVerifier');
  }
}

/** The bundled TXE never verifies leanVM proofs, so it reads as a node without leanVM configured. */
export function leanVmVerifierConfigFromEnv(): undefined {
  return undefined;
}
