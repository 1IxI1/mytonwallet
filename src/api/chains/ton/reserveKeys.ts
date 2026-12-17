import {
  mnemonicToMlDsa44Seed, mnemonicToSlhDsaSha2_192sSeed, pbkdf2_sha512, sha512_sync,
} from '@ton/crypto';
import type { ReserveSignatureScheme } from '@ton/crypto/post-quantum.mjs';
import { mnemonicToSeed, validateMnemonic } from 'bip39';

import type { ApiAccountWithMnemonic } from '../../types';

import { TON_BIP39_PATH } from './derivationConstants';

// The post-quantum backend uses Object.hasOwn, which is missing in Chrome 87–92 workers.
if (!Object.hasOwn) {
  Object.defineProperty(Object, 'hasOwn', {
    configurable: true,
    writable: true,
    value: (obj: object, key: PropertyKey) => Object.prototype.hasOwnProperty.call(obj, key),
  });
}

function hashPublicKey(scheme: ReserveSignatureScheme, seed: Buffer) {
  try {
    return sha512_sync(Buffer.from(scheme.publicKeyFromSeed(seed)));
  } finally {
    seed.fill(0);
  }
}

export async function deriveReserveKeyHashes(type: ApiAccountWithMnemonic['type'], words: string[], index?: number) {
  const { mlDsa44, slhDsaSha2_192s } = await import('@ton/crypto/post-quantum.mjs');
  if (type === 'bip39') {
    const phrase = words.join(' ');
    if (!validateMnemonic(phrase)) throw new Error('Invalid BIP-39 mnemonic');
    const suffix = index === undefined ? '' : ` ${TON_BIP39_PATH.replace('{index}', String(index))}`;
    const root = await mnemonicToSeed(phrase);
    const deriveSeed = (scheme: string, length: number) =>
      pbkdf2_sha512(root, `TON ${scheme} seed${suffix}`, 100_000, length);
    try {
      return {
        ml: hashPublicKey(mlDsa44, await deriveSeed('ML-DSA-44', 32)),
        slh: hashPublicKey(slhDsaSha2_192s, await deriveSeed('SLH-DSA-SHA2-192s', 72)),
      };
    } finally {
      root.fill(0);
    }
  }

  if (words.length !== 24 || words.some((word) => !/^[a-z]+$/.test(word))) {
    throw new Error('Expected a native TON mnemonic');
  }
  return {
    ml: hashPublicKey(mlDsa44, await mnemonicToMlDsa44Seed(words)),
    slh: hashPublicKey(slhDsaSha2_192s, await mnemonicToSlhDsaSha2_192sSeed(words)),
  };
}
