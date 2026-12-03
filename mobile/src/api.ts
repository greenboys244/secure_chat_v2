import { Platform } from 'react-native';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  cmac,
  randomBytes,
  rsaGeneratePair,
  rsaOaepDecrypt,
  rsaOaepEncrypt,
  rsaPrivateFromPem,
  rsaPublicFromDer,
  sha512Base64,
  sha256Hex,
  bytesToBase64,
  base64ToBytes,
  rsaPssSign,
  rsaPssVerify,
} from './crypto';

const lanApiUrl = process.env.EXPO_PUBLIC_API_URL || 'http://127.0.0.1:9443';
const androidApiUrl = process.env.EXPO_PUBLIC_ANDROID_API_URL || lanApiUrl;
export const API_URL = Platform.OS === 'android' ? androidApiUrl : lanApiUrl;

export type StoredKeys = {
  encPublicDer: string;
  encPrivatePem: string;
  sigPublicDer: string;
  sigPrivatePem: string;
};

export type Session = {
  id: string;
  key: string;
  username: string;
};

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = 'ApiError';
  }
}

export async function createKeys(): Promise<StoredKeys> {
  const enc = await rsaGeneratePair();
  const sig = await rsaGeneratePair();
  return {
    encPublicDer: enc.publicDer,
    encPrivatePem: enc.privatePem,
    sigPublicDer: sig.publicDer,
    sigPrivatePem: sig.privatePem,
  };
}

const utf8 = (text: string) => unescape(encodeURIComponent(text));
const newNonce = () => randomBytes(12);
const joinBytes = (...parts: string[]) => parts.join('');

async function rawApi(path: string, body?: unknown, session?: Session) {
  const method = body ? 'POST' : 'GET';
  const text = body ? JSON.stringify(body) : '';
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (session) {
    const stamp = String(Date.now());
    const nonce = bytesToBase64(randomBytes(12));
    const hash = sha512Base64(text);
    const signed = [method, path, stamp, nonce, hash].join('|');
    const tag = bytesToBase64(cmac(base64ToBytes(session.key), utf8(signed)));
    headers['X-Auth'] = [session.id, stamp, nonce, tag].join('|');
  }
  const response = await fetch(API_URL + path, {
    method,
    headers,
    body: body ? text : undefined,
  });
  const data = await response.json();
  if (!response.ok) throw new ApiError(data.error || `HTTP ${response.status}`, response.status);
  return data;
}

export async function sendEnvelope(
  action: 'register' | 'login',
  data: Record<string, unknown>,
  serverKey?: string,
): Promise<Session> {
  const publicKeyDer = serverKey ?? await getServerPublicKey();
  const aesRaw = randomBytes(32);
  const macRaw = randomBytes(32);
  const iv = newNonce();
  const sessionKey = randomBytes(32);
  const clear = utf8(JSON.stringify({
    ...data,
    sessionKey: bytesToBase64(sessionKey),
    time: Date.now(),
  }));
  const publicKey = rsaPublicFromDer(publicKeyDer);
  const keys = bytesToBase64(rsaOaepEncrypt(publicKey, aesRaw + macRaw));
  const ivBase64 = bytesToBase64(iv);
  const aad = utf8([action, keys, ivBase64].join('|'));
  const ciphertext = await aesGcmEncrypt(aesRaw, iv, clear, aad);
  const box = {
    keys,
    iv: ivBase64,
    ciphertext: bytesToBase64(ciphertext),
  };
  const mac = cmac(macRaw, utf8([action, keys, box.iv, box.ciphertext].join('|')));
  const answer = await rawApi('/api/' + action, { ...box, mac: bytesToBase64(mac) });
  return { id: answer.session, key: bytesToBase64(sessionKey), username: answer.username };
}

export async function getServerPublicKey(): Promise<string> {
  const serverKey = await rawApi('/api/server-key') as { key: string };
  const expectedFingerprint = process.env.EXPO_PUBLIC_SERVER_KEY_SHA256?.trim().toLowerCase();
  if (!expectedFingerprint) {
    throw new Error('Server key fingerprint is not configured in mobile/.env.');
  }
  const fingerprint = sha256Hex(base64ToBytes(serverKey.key));
  if (fingerprint !== expectedFingerprint) {
    throw new Error('Server key fingerprint mismatch. Verify the server key before logging in.');
  }
  return serverKey.key;
}

export async function register(
  username: string,
  password: string,
  keys: StoredKeys,
): Promise<Session> {
  return sendEnvelope('register', {
    username: username.toLowerCase(),
    password,
    encKey: keys.encPublicDer,
    sigKey: keys.sigPublicDer,
  });
}

export async function login(
  username: string,
  password: string,
  serverKey?: string,
): Promise<Session> {
  return sendEnvelope('login', {
    username: username.toLowerCase(),
    password,
  }, serverKey);
}

export function authenticatedApi(path: string, body: unknown, session: Session) {
  return rawApi(path, body, session);
}

export async function getUsers(session: Session): Promise<string[]> {
  return rawApi('/api/users', undefined, session);
}

export async function getPublicKeys(session: Session, user: string) {
  return rawApi('/api/keys?user=' + encodeURIComponent(user), undefined, session);
}

export type Message = {
  id: number;
  from: string;
  to: string;
  counter: string;
  bits: string;
  keyTo: string;
  keyFrom: string;
  iv: string;
  ciphertext: string;
  mac: string;
  signature: string;
};

export async function getMessages(session: Session, withUser: string, after: number): Promise<Message[]> {
  return rawApi(`/api/messages?with=${encodeURIComponent(withUser)}&after=${after}`, undefined, session);
}

export async function sendMessage(
  session: Session,
  from: string,
  to: string,
  text: string,
  recipientEncDer: string,
  recipientSigDer: string,
  myKeys: StoredKeys,
  counter: number,
) {
  const bits = 128;
  const aesRaw = randomBytes(bits / 8);
  const macRaw = randomBytes(bits / 8);
  const iv = newNonce();
  const secrets = aesRaw + macRaw;
  const m: Omit<Message, 'iv' | 'ciphertext' | 'mac' | 'signature'> = {
    id: 0,
    from,
    to,
    counter: String(counter),
    bits: String(bits),
    keyTo: bytesToBase64(rsaOaepEncrypt(rsaPublicFromDer(recipientEncDer), secrets)),
    keyFrom: bytesToBase64(rsaOaepEncrypt(rsaPublicFromDer(myKeys.encPublicDer), secrets)),
  };
  const header = utf8(JSON.stringify([m.from, m.to, m.counter, m.bits, m.keyTo, m.keyFrom]));
  const ciphertext = await aesGcmEncrypt(aesRaw, iv, utf8(text), header);
  const content = joinBytes(header, iv, ciphertext);
  const mac = cmac(macRaw, content);
  const sigPrivate = rsaPrivateFromPem(myKeys.sigPrivatePem);
  const signature = rsaPssSign(sigPrivate, joinBytes(content, mac));
  return rawApi('/api/send', {
    ...m,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext),
    mac: bytesToBase64(mac),
    signature: bytesToBase64(signature),
  } as Omit<Message, 'id'>, session);
}

export async function decryptMessage(
  message: Message,
  me: string,
  contactName: string,
  myKeys: StoredKeys,
  contactEncDer: string,
  contactSigDer: string,
): Promise<string> {
  const mine = message.from === me;
  if (!(mine ? message.to === contactName : message.from === contactName && message.to === me)) {
    throw new Error('wrong conversation');
  }
  const header = utf8(JSON.stringify([
    message.from, message.to, message.counter, message.bits, message.keyTo, message.keyFrom,
  ]));
  const iv = base64ToBytes(message.iv);
  const ciphertext = base64ToBytes(message.ciphertext);
  const mac = base64ToBytes(message.mac);
  const content = joinBytes(header, iv, ciphertext);
  const sigPublic = rsaPublicFromDer(mine ? myKeys.sigPublicDer : contactSigDer);
  if (!rsaPssVerify(sigPublic, joinBytes(content, mac), base64ToBytes(message.signature))) {
    throw new Error('invalid signature (modified or fake message)');
  }
  const encPrivate = rsaPrivateFromPem(myKeys.encPrivatePem);
  const secrets = rsaOaepDecrypt(encPrivate, base64ToBytes(mine ? message.keyFrom : message.keyTo));
  const half = secrets.length / 2;
  const expected = cmac(secrets.slice(half), content);
  if (bytesToBase64(expected) !== bytesToBase64(mac)) throw new Error('invalid CMAC');
  const clear = await aesGcmDecrypt(secrets.slice(0, half), iv, ciphertext, header);
  return decodeURIComponent(escape(clear));
}
