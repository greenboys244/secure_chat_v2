import 'react-native-get-random-values';
import {
  AESEncryptionKey,
  AESSealedData,
  aesDecryptAsync,
  aesEncryptAsync,
} from 'expo-crypto';
import forge from 'node-forge';

const utf8 = (text: string) => forge.util.encodeUtf8(text);
const bytesToB64 = (bytes: string) => forge.util.encode64(bytes);
const b64ToBytes = (text: string) => forge.util.decode64(text);

export const randomBytes = (length: number) => forge.random.getBytesSync(length);
export const bytesToBase64 = bytesToB64;
export const base64ToBytes = b64ToBytes;

export function sha512Base64(text: string): string {
  return bytesToB64(forge.md.sha512.create().update(utf8(text)).digest().getBytes());
}

export function sha256Hex(data: string): string {
  return forge.md.sha256.create().update(data).digest().toHex();
}

function doubleBlock(block: string): string {
  let out = '';
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    const next = ((block.charCodeAt(i) << 1) & 0xff) | carry;
    carry = (block.charCodeAt(i) & 0x80) ? 1 : 0;
    out = String.fromCharCode(next) + out;
  }
  if (carry) out = out.slice(0, 15) + String.fromCharCode(out.charCodeAt(15) ^ 0x87);
  return out;
}

function xorBlock(a: string, b: string): string {
  let out = '';
  for (let i = 0; i < 16; i++) out += String.fromCharCode(a.charCodeAt(i) ^ b.charCodeAt(i));
  return out;
}

function aesBlockEncrypt(keyBytes: string, block: string): string {
  const cipher = forge.cipher.createCipher('AES-ECB', keyBytes);
  cipher.start();
  cipher.update(forge.util.createBuffer(block));
  return cipher.output.getBytes();
}

export function cmac(keyBytes: string, data: string): string {
  const l = aesBlockEncrypt(keyBytes, '\0'.repeat(16));
  const k1 = doubleBlock(l);
  const k2 = doubleBlock(k1);
  const complete = data.length > 0 && data.length % 16 === 0;
  const blocks = Math.max(1, Math.ceil(data.length / 16));
  let padded: string;

  if (complete) padded = data;
  else padded = data + String.fromCharCode(0x80) + '\0'.repeat(15 - (data.length % 16));

  let state = '\0'.repeat(16);
  for (let i = 0; i < blocks - 1; i++) {
    state = aesBlockEncrypt(keyBytes, xorBlock(state, padded.slice(i * 16, (i + 1) * 16)));
  }
  const last = padded.slice((blocks - 1) * 16, blocks * 16);
  return aesBlockEncrypt(keyBytes, xorBlock(state, xorBlock(last, complete ? k1 : k2)));
}

function binaryBytes(value: string): Uint8Array {
  const result = new Uint8Array(value.length);
  for (let i = 0; i < value.length; i++) result[i] = value.charCodeAt(i);
  return result;
}

function binaryString(value: Uint8Array): string {
  let result = '';
  for (let i = 0; i < value.length; i++) result += String.fromCharCode(value[i]);
  return result;
}

export async function aesGcmEncrypt(
  keyBytes: string,
  nonce: string,
  plaintext: string,
  additionalData: string,
): Promise<string> {
  const key = await AESEncryptionKey.import(binaryBytes(keyBytes));
  const sealed = await aesEncryptAsync(binaryBytes(plaintext), key, {
    nonce: { bytes: binaryBytes(nonce) },
    additionalData: binaryBytes(additionalData),
    tagLength: 16,
  });
  const ciphertext = await sealed.ciphertext({ encoding: 'bytes' });
  const tag = await sealed.tag('bytes');
  const combined = new Uint8Array(ciphertext.length + tag.length);
  combined.set(ciphertext);
  combined.set(tag, ciphertext.length);
  return binaryString(combined);
}

export async function aesGcmDecrypt(
  keyBytes: string,
  nonce: string,
  ciphertextAndTag: string,
  additionalData: string,
): Promise<string> {
  const key = await AESEncryptionKey.import(binaryBytes(keyBytes));
  const sealed = AESSealedData.fromParts(
    binaryBytes(nonce),
    binaryBytes(ciphertextAndTag),
    16,
  );
  const plaintext = await aesDecryptAsync(sealed, key, {
    additionalData: binaryBytes(additionalData),
  });
  if (typeof plaintext === 'string') {
    throw new Error('AES-GCM returned unexpected text output');
  }
  return binaryString(plaintext);
}

export function rsaGeneratePair(): Promise<{ publicPem: string; privatePem: string; publicDer: string }> {
  return new Promise((resolve, reject) => {
    forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }, (error, key) => {
      if (error) {
        reject(error);
        return;
      }
      const publicPem = forge.pki.publicKeyToPem(key.publicKey);
      const privatePem = forge.pki.privateKeyToPem(key.privateKey);
      const publicDer = bytesToB64(
        forge.asn1.toDer(forge.pki.publicKeyToAsn1(key.publicKey)).getBytes(),
      );
      resolve({ publicPem, privatePem, publicDer });
    });
  });
}

export function rsaPrivateFromPem(pem: string): forge.pki.rsa.PrivateKey {
  return forge.pki.privateKeyFromPem(pem);
}

export function rsaPublicFromDer(base64: string): forge.pki.rsa.PublicKey {
  const der = forge.util.decode64(base64);
  return forge.pki.publicKeyFromAsn1(forge.asn1.fromDer(der));
}

export function rsaOaepEncrypt(publicKey: forge.pki.rsa.PublicKey, data: string): string {
  return publicKey.encrypt(data, 'RSA-OAEP', {
    md: forge.md.sha512.create(),
    mgf1: { md: forge.md.sha512.create() },
  });
}

export function rsaOaepDecrypt(privateKey: forge.pki.rsa.PrivateKey, data: string): string {
  return privateKey.decrypt(data, 'RSA-OAEP', {
    md: forge.md.sha512.create(),
    mgf1: { md: forge.md.sha512.create() },
  });
}

export function rsaPssSign(privateKey: forge.pki.rsa.PrivateKey, data: string): string {
  const md = forge.md.sha512.create();
  md.update(data);
  const pss = forge.pss.create({
    md: forge.md.sha512.create(),
    mgf: forge.mgf.mgf1.create(forge.md.sha512.create()),
    saltLength: 64,
  });
  return privateKey.sign(md, pss);
}

export function rsaPssVerify(publicKey: forge.pki.rsa.PublicKey, data: string, signature: string): boolean {
  const md = forge.md.sha512.create();
  md.update(data);
  const pss = forge.pss.create({
    md: forge.md.sha512.create(),
    mgf: forge.mgf.mgf1.create(forge.md.sha512.create()),
    saltLength: 64,
  });
  return publicKey.verify(md.digest().getBytes(), signature, pss);
}
