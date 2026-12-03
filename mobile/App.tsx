import { StatusBar } from 'expo-status-bar';
import * as SecureStore from 'expo-secure-store';
import { useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator,
  FlatList,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import {
  ApiError,
  API_URL,
  createKeys,
  decryptMessage,
  getServerPublicKey,
  getMessages,
  getPublicKeys,
  getUsers,
  login,
  register,
  sendMessage,
  Session,
  StoredKeys,
  Message,
} from './src/api';

type Screen = 'auth' | 'contacts' | 'chat';

type ContactData = {
  name: string;
  encKey: string;
  sigKey: string;
};

const secureStoreOptions = { keychainService: 'SecureChatKeysV2' };
const keyStoreName = (username: string, key: keyof StoredKeys) =>
  `securechat.keys.${username}.${key}`;

async function saveKeys(username: string, keys: StoredKeys) {
  for (const key of Object.keys(keys) as Array<keyof StoredKeys>) {
    await SecureStore.setItemAsync(keyStoreName(username, key), keys[key], secureStoreOptions);
  }
}

async function loadKeys(username: string): Promise<StoredKeys | null> {
  const entries: Array<[keyof StoredKeys, string | null]> = [];
  for (const key of ['encPublicDer', 'encPrivatePem', 'sigPublicDer', 'sigPrivatePem'] as const) {
    entries.push([key, await SecureStore.getItemAsync(keyStoreName(username, key), secureStoreOptions)]);
  }
  if (entries.every(([, value]) => value !== null)) {
    return Object.fromEntries(entries) as StoredKeys;
  }
  if (entries.some(([, value]) => value !== null)) {
    throw new Error('Stored private keys are incomplete. This account cannot be opened on this device.');
  }
  return null;
}

async function deleteKeys(username: string) {
  for (const key of ['encPublicDer', 'encPrivatePem', 'sigPublicDer', 'sigPrivatePem'] as const) {
    await SecureStore.deleteItemAsync(keyStoreName(username, key), secureStoreOptions);
  }
}

export default function App() {
  const [screen, setScreen] = useState<Screen>('auth');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [session, setSession] = useState<Session | null>(null);
  const [keys, setKeys] = useState<StoredKeys | null>(null);
  const [users, setUsers] = useState<string[]>([]);
  const [contact, setContact] = useState<ContactData | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState('');
  const lastCounter = useRef(0);
  const lastMessageId = useRef(0);
  const chatGeneration = useRef(0);
  const pollingGenerations = useRef(new Set<number>());

  useEffect(() => {
    const timer = setInterval(() => {
      if (screen === 'contacts' && session) refreshUsers(session).catch(setStatusError);
      if (screen === 'chat' && session && contact) pollMessages(session, contact, keys).catch(setStatusError);
    }, 2000);
    return () => clearInterval(timer);
  }, [screen, session, contact, keys]);

  const setStatusError = (error: unknown) =>
    setStatus(error instanceof Error ? error.message : String(error));

  async function refreshUsers(activeSession: Session) {
    setUsers(await getUsers(activeSession));
  }

  async function authenticate(action: 'login' | 'register') {
    if (username.trim().length < 3) throw new Error('Username: at least 3 characters');
    if (password.length < 8) throw new Error('Password: at least 8 characters');
    setBusy(true);
    setStatus(action === 'register' ? 'Generating RSA-2048 keys...' : 'Securing login...');
    try {
      await new Promise<void>(resolve => setTimeout(resolve, 50));
      const normalized = username.trim().toLowerCase();
      let activeKeys: StoredKeys | null = null;
      let loginServerKey = '';
      let loginStartedAt: number | null = null;
      let activeSession: Session;

      if (action === 'register') {
        activeKeys = await loadKeys(normalized);
        const generatedNow = !activeKeys;
        if (!activeKeys) {
          activeKeys = await createKeys();
          await saveKeys(normalized, activeKeys);
        }
        setStatus('Encrypting account registration...');
        try {
          activeSession = await register(normalized, password, activeKeys);
        } catch (error) {
          if (generatedNow && error instanceof ApiError && error.status === 409) {
            await deleteKeys(normalized);
          }
          throw error;
        }
        setSession(activeSession);
        setKeys(activeKeys);
      } else {
        loginStartedAt = Date.now();
        const keysStartedAt = Date.now();
        const serverKeyStartedAt = Date.now();
        try {
          setStatus('Preparing secure login...');
          const [storedKeys, serverKey] = await Promise.all([
            loadKeys(normalized).then(value => {
              if (__DEV__) console.info(`[login timing] local keys: ${Date.now() - keysStartedAt} ms`);
              return value;
            }),
            getServerPublicKey().then(value => {
              if (__DEV__) console.info(`[login timing] server key: ${Date.now() - serverKeyStartedAt} ms`);
              return value;
            }),
          ]);
          activeKeys = storedKeys;
          loginServerKey = serverKey;
        } catch (error) {
          if (error instanceof Error && /keystore operation failed/i.test(error.message)) {
            throw new Error(
              "Android could not unlock this account's private keys. They cannot be recovered from the server; create a new account on this emulator.",
            );
          }
          throw error;
        }
        if (!activeKeys) throw new Error('Private keys are only stored in the device where this account was created.');
        setStatus('Authenticating...');
        const requestStartedAt = Date.now();
        activeSession = await login(normalized, password, loginServerKey);
        if (__DEV__) console.info(`[login timing] envelope + server login: ${Date.now() - requestStartedAt} ms`);
        setSession(activeSession);
        setKeys(activeKeys);
      }
      setPassword('');
      setStatus('Loading contacts...');
      setScreen('contacts');
      const contactsStartedAt = Date.now();
      await refreshUsers(activeSession);
      if (loginStartedAt !== null && __DEV__) {
        console.info(`[login timing] contacts: ${Date.now() - contactsStartedAt} ms`);
        console.info(`[login timing] total: ${Date.now() - loginStartedAt} ms`);
      }
      setStatus('');
    } finally {
      setBusy(false);
    }
  }

  async function openChat(name: string) {
    if (!session) return;
    const generation = ++chatGeneration.current;
    setBusy(true);
    try {
      const publicKeys = await getPublicKeys(session, name);
      const pinKey = `securechat.pin.${session.username}.${name}`;
      const current = publicKeys.encKey + publicKeys.sigKey;
      const pinned = await SecureStore.getItemAsync(pinKey, secureStoreOptions);
      if (pinned && pinned !== current) {
        throw new Error('WARNING: this contact public keys changed. Possible key substitution.');
      }
      await SecureStore.setItemAsync(pinKey, current, secureStoreOptions);
      setContact({ name, encKey: publicKeys.encKey, sigKey: publicKeys.sigKey });
      setMessages([]);
      lastMessageId.current = 0;
      setScreen('chat');
      await pollMessages(
        session,
        { name, encKey: publicKeys.encKey, sigKey: publicKeys.sigKey },
        keys,
        generation,
      );
    } finally {
      setBusy(false);
    }
  }

  async function pollMessages(
    activeSession: Session,
    activeContact: ContactData,
    activeKeys: StoredKeys | null,
    generation = chatGeneration.current,
  ) {
    if (!activeKeys || pollingGenerations.current.has(generation)) return;
    pollingGenerations.current.add(generation);
    try {
      const list = await getMessages(activeSession, activeContact.name, lastMessageId.current);
      if (generation !== chatGeneration.current) return;
      for (const message of list) {
        if (generation !== chatGeneration.current) return;
        if (message.id <= lastMessageId.current) continue;
        let visibleMessage: Message;
        try {
          const text = await decryptMessage(
            message,
            activeSession.username,
            activeContact.name,
            activeKeys,
            activeContact.encKey,
            activeContact.sigKey,
          );
          visibleMessage = { ...message, ciphertext: text };
        } catch (error) {
          visibleMessage = {
            ...message,
            ciphertext: `BLOCKED: ${error instanceof Error ? error.message : String(error)}`,
          };
        }
        if (generation !== chatGeneration.current) return;
        lastMessageId.current = Math.max(lastMessageId.current, message.id);
        setMessages(previous => previous.some(item => item.id === message.id)
          ? previous
          : [...previous, visibleMessage]);
      }
    } finally {
      pollingGenerations.current.delete(generation);
    }
  }

  async function send() {
    if (!session || !contact || !keys || !draft.trim()) return;
    setBusy(true);
    setStatus('');
    try {
      lastCounter.current = Math.max(Date.now(), lastCounter.current + 1);
      await sendMessage(
        session,
        session.username,
        contact.name,
        draft.trim(),
        contact.encKey,
        contact.sigKey,
        keys,
        lastCounter.current,
      );
      setDraft('');
      await pollMessages(session, contact, keys);
    } catch (error) {
      setStatusError(error);
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    chatGeneration.current += 1;
    setSession(null);
    setKeys(null);
    setContact(null);
    setUsers([]);
    setMessages([]);
    setScreen('auth');
  }

  if (screen === 'auth') {
    return (
      <View style={styles.app}>
        <StatusBar style="light" />
        <KeyboardAvoidingView
          behavior={Platform.OS === 'ios' ? 'padding' : 'height'}
          style={styles.authCard}
        >
          <View style={styles.logo}>
            <Text style={styles.logoText}>S</Text>
          </View>
          <Text style={styles.title}>SecureChat</Text>
          <Text style={styles.subtitle}>Private end-to-end communication</Text>
          <Text style={styles.endpoint}>Network: {API_URL}</Text>
          <Text style={styles.endpointHint}>Keep Eve running; turn tampering off for normal sign-in.</Text>
          <TextInput
            value={username}
            onChangeText={setUsername}
            style={styles.input}
            placeholder="Username"
            placeholderTextColor="#718096"
            autoCapitalize="none"
          />
          <TextInput
            value={password}
            onChangeText={setPassword}
            style={styles.input}
            placeholder="Password"
            placeholderTextColor="#718096"
            secureTextEntry
          />
          <View style={styles.authButtons}>
            <Pressable
              disabled={busy}
              style={[styles.primaryButton, busy && styles.disabled]}
              onPress={() => authenticate('login').catch(setStatusError)}
            >
              {busy ? <ActivityIndicator color="#05141f" /> : <Text style={styles.buttonText}>Log in</Text>}
            </Pressable>
            <Pressable
              disabled={busy}
              style={[styles.secondaryButton, busy && styles.disabled]}
              onPress={() => authenticate('register').catch(setStatusError)}
            >
              <Text style={styles.secondaryText}>Create account</Text>
            </Pressable>
          </View>
          {!!status && <Text style={styles.status}>{status}</Text>}
        </KeyboardAvoidingView>
      </View>
    );
  }

  if (screen === 'contacts') {
    return (
      <View style={styles.app}>
        <StatusBar style="light" />
        <View style={styles.header}>
          <View>
            <Text style={styles.eyebrow}>SECURE NODE</Text>
            <Text style={styles.headerTitle}>{session?.username}</Text>
          </View>
          <Pressable onPress={logout} style={styles.logout}>
            <Text style={styles.secondaryText}>Log out</Text>
          </Pressable>
        </View>
        <FlatList
          data={users}
          keyExtractor={item => item}
          contentContainerStyle={styles.contacts}
          ListHeaderComponent={<Text style={styles.sectionTitle}>Contacts</Text>}
          renderItem={({ item }) => (
            <Pressable style={styles.contactRow} onPress={() => openChat(item).catch(setStatusError)}>
              <View style={styles.avatar}><Text style={styles.avatarText}>{item[0].toUpperCase()}</Text></View>
              <View style={styles.contactInfo}>
                <Text style={styles.contactName}>{item}</Text>
                <Text style={styles.online}>RSA key available</Text>
              </View>
              <Text style={styles.chevron}>›</Text>
            </Pressable>
          )}
          ListEmptyComponent={<Text style={styles.empty}>Create another account to start a conversation.</Text>}
        />
        {!!status && <Text style={styles.statusFloating}>{status}</Text>}
      </View>
    );
  }

  return (
    <View style={styles.app}>
      <StatusBar style="light" />
      <View style={styles.header}>
        <Pressable onPress={() => setScreen('contacts')} style={styles.backButton}>
          <Text style={styles.backText}>‹</Text>
        </Pressable>
        <View>
          <Text style={styles.eyebrow}>ENCRYPTED CHANNEL</Text>
          <Text style={styles.headerTitle}>{contact?.name}</Text>
        </View>
        <View style={styles.encryptedBadge}><Text style={styles.badgeText}>AES-GCM</Text></View>
      </View>
      <FlatList
        data={messages}
        keyExtractor={item => String(item.id)}
        contentContainerStyle={styles.messages}
        renderItem={({ item }) => {
          const mine = item.from === session?.username;
          const blocked = item.ciphertext.startsWith('BLOCKED:');
          return (
            <View style={[styles.bubble, mine ? styles.mine : styles.theirs, blocked && styles.blocked]}>
              <Text style={styles.messageText}>{item.ciphertext}</Text>
              <Text style={[styles.messageMeta, blocked && styles.blockedMeta]}>
                {blocked ? 'Integrity rejected' : mine ? 'You · RSA-PSS / CMAC' : 'Encrypted'}
              </Text>
            </View>
          );
        }}
      />
      {!!status && <Text style={styles.statusChat}>{status}</Text>}
      <KeyboardAvoidingView behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
        <View style={styles.composer}>
          <TextInput
            value={draft}
            onChangeText={setDraft}
            placeholder="Write a protected message"
            placeholderTextColor="#718096"
            style={styles.messageInput}
          />
          <Pressable disabled={busy || !draft.trim()} onPress={send} style={[styles.send, busy && styles.disabled]}>
            <Text style={styles.sendText}>↑</Text>
          </Pressable>
        </View>
      </KeyboardAvoidingView>
    </View>
  );
}

const styles = StyleSheet.create({
  app: { flex: 1, backgroundColor: '#07111e' },
  authCard: { flex: 1, justifyContent: 'center', paddingHorizontal: 28 },
  logo: { alignSelf: 'center', width: 62, height: 62, borderRadius: 18, backgroundColor: '#102d3d', alignItems: 'center', justifyContent: 'center', marginBottom: 14, borderWidth: 1, borderColor: '#1d9c78' },
  logoText: { color: '#42d6a4', fontSize: 32, fontWeight: '800' },
  title: { color: '#f2f7f5', fontSize: 34, fontWeight: '800', textAlign: 'center' },
  subtitle: { color: '#8da0b2', textAlign: 'center', marginTop: 6, marginBottom: 12 },
  endpoint: { color: '#53697a', textAlign: 'center', fontSize: 11, marginBottom: 22 },
  endpointHint: { color: '#8195a5', textAlign: 'center', fontSize: 11, marginTop: -14, marginBottom: 16 },
  input: { height: 54, backgroundColor: '#101d2c', color: '#edf6f2', borderWidth: 1, borderColor: '#1a2d3d', borderRadius: 14, paddingHorizontal: 16, marginBottom: 10 },
  authButtons: { gap: 10, marginTop: 6 },
  primaryButton: { height: 54, borderRadius: 14, backgroundColor: '#42d6a4', alignItems: 'center', justifyContent: 'center' },
  secondaryButton: { height: 54, borderRadius: 14, backgroundColor: '#152438', alignItems: 'center', justifyContent: 'center', borderWidth: 1, borderColor: '#263a4d' },
  buttonText: { color: '#05141f', fontWeight: '800', fontSize: 16 },
  secondaryText: { color: '#dce8e3', fontWeight: '700' },
  disabled: { opacity: 0.5 },
  status: { color: '#ffc86b', textAlign: 'center', marginTop: 12 },
  header: { height: 92, paddingHorizontal: 18, paddingTop: 36, backgroundColor: '#0b1725', borderBottomWidth: 1, borderBottomColor: '#182a3a', flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' },
  eyebrow: { color: '#42d6a4', fontSize: 9, fontWeight: '800', letterSpacing: 1.5 },
  headerTitle: { color: '#eef6f2', fontSize: 20, fontWeight: '800', marginTop: 3 },
  logout: { borderRadius: 10, backgroundColor: '#162638', paddingHorizontal: 12, paddingVertical: 9 },
  contacts: { padding: 18 },
  sectionTitle: { color: '#eef6f2', fontSize: 24, fontWeight: '800', marginBottom: 14 },
  contactRow: { height: 74, backgroundColor: '#0f1d2c', borderRadius: 16, paddingHorizontal: 12, flexDirection: 'row', alignItems: 'center', marginBottom: 10, borderWidth: 1, borderColor: '#172b3d' },
  avatar: { width: 46, height: 46, borderRadius: 23, backgroundColor: '#173c43', alignItems: 'center', justifyContent: 'center' },
  avatarText: { color: '#42d6a4', fontSize: 18, fontWeight: '800' },
  contactInfo: { flex: 1, marginLeft: 12 },
  contactName: { color: '#eef6f2', fontWeight: '800', fontSize: 16 },
  online: { color: '#42d6a4', fontSize: 12, marginTop: 4 },
  chevron: { color: '#688092', fontSize: 30 },
  empty: { color: '#7f94a5', textAlign: 'center', marginTop: 40 },
  statusFloating: { color: '#ffc86b', padding: 12, textAlign: 'center' },
  backButton: { width: 38, height: 38, borderRadius: 19, backgroundColor: '#152638', alignItems: 'center', justifyContent: 'center' },
  backText: { color: '#eef6f2', fontSize: 29, lineHeight: 31 },
  encryptedBadge: { backgroundColor: '#15352f', borderRadius: 10, paddingHorizontal: 9, paddingVertical: 7 },
  badgeText: { color: '#42d6a4', fontSize: 11, fontWeight: '800' },
  messages: { padding: 14, gap: 8 },
  bubble: { maxWidth: '82%', borderRadius: 18, paddingHorizontal: 14, paddingVertical: 10 },
  mine: { alignSelf: 'flex-end', backgroundColor: '#164e43', borderBottomRightRadius: 5 },
  theirs: { alignSelf: 'flex-start', backgroundColor: '#172638', borderBottomLeftRadius: 5 },
  blocked: { alignSelf: 'center', backgroundColor: '#4a1f2a', maxWidth: '92%' },
  messageText: { color: '#edf6f2', fontSize: 15 },
  messageMeta: { color: '#9db1a8', fontSize: 9, marginTop: 5 },
  blockedMeta: { color: '#ffaaa7' },
  statusChat: { color: '#ffc86b', fontSize: 12, textAlign: 'center', paddingBottom: 4 },
  composer: { flexDirection: 'row', alignItems: 'center', padding: 10, backgroundColor: '#0b1725', borderTopWidth: 1, borderTopColor: '#182a3a' },
  messageInput: { flex: 1, height: 48, borderRadius: 24, backgroundColor: '#152438', color: '#edf6f2', paddingHorizontal: 16 },
  send: { width: 48, height: 48, borderRadius: 24, marginLeft: 8, backgroundColor: '#42d6a4', alignItems: 'center', justifyContent: 'center' },
  sendText: { color: '#05141f', fontSize: 25, fontWeight: '800' },
});
