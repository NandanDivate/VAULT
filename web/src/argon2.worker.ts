import { argon2id } from 'hash-wasm';

export interface Argon2Request {
  id: number;
  password: string;
  salt: Uint8Array;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  hashLen: number;
}

export interface Argon2Response {
  id: number;
  ok: true;
  derived: Uint8Array;
}

export interface Argon2ErrorResponse {
  id: number;
  ok: false;
  error: string;
}

self.onmessage = async (event: MessageEvent<Argon2Request>) => {
  const { id, password, salt, memoryKiB, iterations, parallelism, hashLen } = event.data;
  try {
    const derived = await argon2id({
      password,
      salt,
      parallelism,
      iterations,
      memorySize: memoryKiB,
      hashLength: hashLen,
      outputType: 'binary'
    });
    const response: Argon2Response = { id, ok: true, derived };
    self.postMessage(response, { transfer: [derived.buffer] });
  } catch (err) {
    const response: Argon2ErrorResponse = {
      id,
      ok: false,
      error: err instanceof Error ? err.message : 'Key derivation failed'
    };
    self.postMessage(response);
  }
};
