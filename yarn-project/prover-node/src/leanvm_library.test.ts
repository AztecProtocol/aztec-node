import { Buffer } from 'buffer';
import { LeanVmProgramLibrary } from '@aztec-labs/stdlib/proofs';

import { leanVmProgramLibraryOf } from './leanvm_library.js';

describe('leanVmProgramLibraryOf', () => {
  const a = Buffer.alloc(32, 1);
  const b = Buffer.alloc(32, 2);
  const addon = () => ({
    loadLibrary: () => [
      { index: 0, name: 'a', id: a },
      { index: 1, name: 'b', id: b },
    ],
  });

  it('derives the ids and key indexes from the library manifest with the addon', () => {
    const lib = leanVmProgramLibraryOf({ proverNodeLeanVmLibraryManifest: 'lib/manifest' }, addon, 'addon.node');
    expect(lib.indexOf(b)).toBe(1);
  });

  it('takes a listed library that agrees with the manifest and refuses one that does not', () => {
    const agree = `${a.toString('hex')},${b.toString('hex')}`;
    const disagree = `${b.toString('hex')},${a.toString('hex')}`;
    expect(
      leanVmProgramLibraryOf(
        { proverNodeLeanVmLibraryManifest: 'm', proverNodeLeanVmProgramIds: agree },
        addon,
        'addon.node',
      ).equals(LeanVmProgramLibrary.fromHexList(agree)),
    ).toBe(true);
    expect(() =>
      leanVmProgramLibraryOf(
        { proverNodeLeanVmLibraryManifest: 'm', proverNodeLeanVmProgramIds: disagree },
        addon,
        'addon.node',
      ),
    ).toThrow('disagrees');
  });

  it('needs a manifest or a list, and the addon for a manifest', () => {
    expect(() => leanVmProgramLibraryOf({}, addon, 'addon.node')).toThrow('must be set');
    expect(() => leanVmProgramLibraryOf({ proverNodeLeanVmLibraryManifest: 'm' }, addon, undefined)).toThrow(
      'LEANVM_VERIFIER_ADDON',
    );
    expect(leanVmProgramLibraryOf({ proverNodeLeanVmProgramIds: a.toString('hex') }, addon).indexOf(a)).toBe(0);
  });
});
