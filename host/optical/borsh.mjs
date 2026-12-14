// Borsh encodings of what a wallet signs: Transaction (V0), DelegateAction (NEP-366) and the
// NEP-413 payload, from near-connect's action objects; and the keys and account ids around them,
// including ML-DSA-65 keys (NEP-645) and the universal accounts they live in (NEP-655). No
// dependencies; Node and browsers.

import { base32Encode } from "./optical.mjs";
import { sha3_256 } from "./sha3.mjs";

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Key types by their borsh tag: the prefix of the string form, and the length of the key and of
/// a signature. The chain lists an ML-DSA-65 key by its handle, `ml-dsa-65-hash:` (see
/// `mlDsa65Handle`); transactions, AddKey, DeleteKey and `view_access_key` take the full key.
export const KEY_TYPES = [
    { tag: 0, prefix: "ed25519", keyLength: 32, signatureLength: 64 },
    { tag: 1, prefix: "secp256k1", keyLength: 64, signatureLength: 65 },
    { tag: 2, prefix: "ml-dsa-65", keyLength: 1952, signatureLength: 3309 },
];

function keyTypeByPrefix(prefix) {
    return KEY_TYPES.find((type) => type.prefix === prefix);
}

function keyTypeByTag(tag) {
    return KEY_TYPES.find((type) => type.tag === tag);
}

/// The key type of a raw key, by its length; undefined for any other length.
export function keyTypeOfKey(bytes) {
    return KEY_TYPES.find((type) => type.keyLength === bytes.length);
}

/// The key type of a raw signature, by its length; undefined for any other length.
export function keyTypeOfSignature(bytes) {
    return KEY_TYPES.find((type) => type.signatureLength === bytes.length);
}

export function base58Encode(bytes) {
    let value = 0n;
    for (const byte of bytes) value = value * 256n + BigInt(byte);
    let out = "";
    while (value > 0n) {
        out = BASE58[Number(value % 58n)] + out;
        value /= 58n;
    }
    for (const byte of bytes) {
        if (byte !== 0) break;
        out = "1" + out;
    }
    return out;
}

export function base58Decode(text) {
    let value = 0n;
    for (const char of text) {
        const digit = BASE58.indexOf(char);
        if (digit < 0) throw new Error(`not base58: ${text}`);
        value = value * 58n + BigInt(digit);
    }
    const bytes = [];
    while (value > 0n) {
        bytes.unshift(Number(value & 0xffn));
        value >>= 8n;
    }
    for (const char of text) {
        if (char !== "1") break;
        bytes.unshift(0);
    }
    return Uint8Array.from(bytes);
}

/// "ed25519:…", "secp256k1:…" or "ml-dsa-65:…" as the borsh PublicKey (key type, then the key).
export function publicKeyBytes(text) {
    const [prefix, encoded] = text.includes(":") ? text.split(":", 2) : ["ed25519", text];
    const type = keyTypeByPrefix(prefix);
    const key = base58Decode(encoded);
    if (!type || key.length !== type.keyLength) throw new Error(`bad public key: ${text}`);
    return concat(Uint8Array.of(type.tag), key);
}

/// The string form of a raw key, its prefix chosen by the key's length: 32 bytes are ed25519,
/// 64 secp256k1, 1952 ML-DSA-65.
export function publicKeyString(bytes) {
    const type = keyTypeOfKey(bytes);
    if (!type) throw new Error(`a public key is 32, 64 or 1952 bytes, not ${bytes.length}`);
    return `${type.prefix}:${base58Encode(bytes)}`;
}

/// The handle of an ML-DSA-65 key, what the chain stores and lists as `ml-dsa-65-hash:…`:
/// SHA3-256 of "near:ml-dsa-65-pubkey-hash:v1" followed by the raw 1952-byte key.
export function mlDsa65Handle(publicKey) {
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== 1952) {
        throw new Error("an ML-DSA-65 key is 1952 bytes");
    }
    return sha3_256(concat(new TextEncoder().encode("near:ml-dsa-65-pubkey-hash:v1"), publicKey));
}

/// The borsh PublicKeyHandle of a key, as a universal account's state init names its keys: tag 0
/// and the 32 bytes of an ed25519 key, tag 1 and the 64 of a secp256k1 key, tag 3 and the 32-byte
/// handle of an ML-DSA-65 key (tag 2 never appears in a handle).
export function publicKeyHandleBytes(keyText) {
    const bytes = publicKeyBytes(keyText);
    const key = bytes.subarray(1);
    return bytes[0] === 2 ? concat(Uint8Array.of(3), mlDsa65Handle(key)) : concat(Uint8Array.of(bytes[0]), key);
}

/// The canonical state init of a universal account that holds one key and nothing else, borsh
/// `UniversalStateInit::V1 { code: None, data: {}, access_keys: {handle} }`: 43 bytes for an
/// ML-DSA-65 handle.
export function keyOnlyStateInit(handleBytes) {
    return new Writer().u8(0).u8(0).u32(0).u32(1).raw(handleBytes).build();
}

const UNIVERSAL_ID = /^0u[0-9a-hjkmnp-tv-z]{51}[0g]$/;

/// The id of the universal account a state init creates: "0u" and the Crockford base32 (lower
/// case, 52 symbols) of SHA3-256 of the raw state init bytes.
export function universalAccountId(rawStateInit) {
    return `0u${base32Encode(sha3_256(rawStateInit)).toLowerCase()}`;
}

/// Whether a string has the shape of a universal account id: 54 characters, "0u" and 52 symbols
/// of Crockford base32 whose last one carries four padding bits, so it is "0" or "g".
export function isUniversalAccountId(text) {
    return typeof text === "string" && UNIVERSAL_ID.test(text);
}

/// The account a key stands for on its own: the implicit account (the key in hex) of an ed25519
/// key, the universal account of a key-only state init of an ML-DSA-65 key.
export function accountIdForPublicKey(keyText) {
    const bytes = publicKeyBytes(keyText);
    if (bytes[0] === 0) return Array.from(bytes.subarray(1), (b) => b.toString(16).padStart(2, "0")).join("");
    if (bytes[0] === 2) return universalAccountId(keyOnlyStateInit(publicKeyHandleBytes(keyText)));
    throw new Error(`no account of its own for ${keyText.split(":")[0]} keys`);
}

export function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

/// Little-endian integers and length-prefixed bytes, as borsh writes them.
class Writer {
    constructor() {
        this.parts = [];
    }

    u8(value) {
        this.parts.push(Uint8Array.of(value));
        return this;
    }

    u32(value) {
        const bytes = new Uint8Array(4);
        new DataView(bytes.buffer).setUint32(0, Number(value), true);
        this.parts.push(bytes);
        return this;
    }

    u64(value) {
        const bytes = new Uint8Array(8);
        new DataView(bytes.buffer).setBigUint64(0, BigInt(value), true);
        this.parts.push(bytes);
        return this;
    }

    u128(value) {
        let big = BigInt(value);
        if (big < 0n || big >= 1n << 128n) throw new RangeError(`u128 out of range: ${value}`);
        const bytes = new Uint8Array(16);
        for (let i = 0; i < 16; i++) {
            bytes[i] = Number(big & 0xffn);
            big >>= 8n;
        }
        this.parts.push(bytes);
        return this;
    }

    bytes(value) {
        this.u32(value.length);
        this.parts.push(value);
        return this;
    }

    /// A missing string throws: TextEncoder would quietly encode `undefined` as "".
    string(value) {
        if (typeof value !== "string") throw new TypeError(`expected a string, got ${typeof value}`);
        return this.bytes(new TextEncoder().encode(value));
    }

    raw(value) {
        this.parts.push(value);
        return this;
    }

    build() {
        return concat(...this.parts);
    }
}

/// Bytes given as bytes (a typed array, a DataView or an ArrayBuffer), or null.
function asBytes(value) {
    if (value instanceof Uint8Array) return value;
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    return null;
}

/// A function call's arguments: bytes as they are, base64 text decoded, any other object as JSON.
function argsBytes(args) {
    const bytes = asBytes(args);
    if (bytes) return bytes;
    if (typeof args === "string") return Uint8Array.from(atob(args), (c) => c.charCodeAt(0));
    if (args && typeof args === "object") return new TextEncoder().encode(JSON.stringify(args));
    return new Uint8Array(0);
}

/// One of near-connect's actions (`{type, params}`, the wallet-selector format) as a borsh Action.
export function actionBytes(action) {
    const w = new Writer();
    const p = action.params ?? {};
    switch (action.type) {
        case "CreateAccount":
            return w.u8(0).build();
        case "DeployContract": {
            // Contract code is bytes: anything else would deploy its JSON, or nothing.
            const code = asBytes(p.code);
            if (!code) throw new Error("DeployContract needs the contract code as bytes");
            return w.u8(1).bytes(code).build();
        }
        case "FunctionCall":
            return w
                .u8(2)
                .string(p.methodName)
                .bytes(argsBytes(p.args))
                .u64(p.gas ?? 30_000_000_000_000n)
                .u128(p.deposit ?? 0n)
                .build();
        case "Transfer":
            return w.u8(3).u128(p.deposit).build();
        case "Stake":
            return w.u8(4).u128(p.stake).raw(publicKeyBytes(p.publicKey)).build();
        case "AddKey": {
            w.u8(5)
                .raw(publicKeyBytes(p.publicKey))
                .u64(p.accessKey?.nonce ?? 0n);
            // The permission is never assumed: a missing one is refused, not made a full-access key.
            const permission = p.accessKey?.permission;
            if (permission === "FullAccess") return w.u8(1).build();
            if (!permission || typeof permission !== "object" || typeof permission.receiverId !== "string") {
                throw new Error('AddKey needs a permission: "FullAccess" or { receiverId, methodNames, allowance }');
            }
            w.u8(0);
            if (permission.allowance === undefined || permission.allowance === null) {
                w.u8(0);
            } else {
                w.u8(1).u128(permission.allowance);
            }
            w.string(permission.receiverId).u32((permission.methodNames ?? []).length);
            for (const name of permission.methodNames ?? []) w.string(name);
            return w.build();
        }
        case "DeleteKey":
            return w.u8(6).raw(publicKeyBytes(p.publicKey)).build();
        case "DeleteAccount":
            return w.u8(7).string(p.beneficiaryId).build();
        case "UniversalStateInit": {
            // The first action of a universal account's bootstrap transaction (NEP-655): the raw
            // state init bytes the account id was derived from, and a deposit that tops up its
            // storage staking.
            if (!(p.stateInit instanceof Uint8Array)) throw new Error("UniversalStateInit needs stateInit bytes");
            return w
                .u8(15)
                .bytes(p.stateInit)
                .u128(p.deposit ?? 0n)
                .build();
        }
        default:
            throw new Error(`unsupported action type: ${action.type}`);
    }
}

function actionsBytes(actions) {
    const w = new Writer().u32(actions.length);
    for (const action of actions) w.raw(actionBytes(action));
    return w.build();
}

/// borsh(Transaction), what `sign-tx` (APDU `80 02`) signs. `blockHash` is 32 bytes or base58.
export function buildTransaction({ signerId, publicKey, nonce, receiverId, blockHash, actions }) {
    const hash = typeof blockHash === "string" ? base58Decode(blockHash) : blockHash;
    if (hash.length !== 32) throw new Error("block hash must be 32 bytes");
    return new Writer()
        .string(signerId)
        .raw(publicKeyBytes(publicKey))
        .u64(nonce)
        .string(receiverId)
        .raw(hash)
        .raw(actionsBytes(actions))
        .build();
}

/// borsh(DelegateAction), what `sign-delegate` (APDU `80 08`) signs.
export function buildDelegateAction({ senderId, receiverId, actions, nonce, maxBlockHeight, publicKey }) {
    return new Writer()
        .string(senderId)
        .string(receiverId)
        .raw(actionsBytes(actions))
        .u64(nonce)
        .u64(maxBlockHeight)
        .raw(publicKeyBytes(publicKey))
        .build();
}

/// The 32-byte NEP-413 nonce an app passed (a typed array, an ArrayBuffer, or a plain array of
/// bytes, which is how a Uint8Array survives JSON), or an error: a missing nonce is never zeros.
export function nep413Nonce(value) {
    let bytes = asBytes(value);
    if (!bytes && Array.isArray(value) && value.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255)) {
        bytes = Uint8Array.from(value);
    }
    if (!bytes || bytes.length !== 32) throw new Error("The app's message has no 32-byte nonce (NEP-413).");
    return bytes;
}

/// borsh(Payload) of NEP-413, what `sign-message` (APDU `80 07`) signs. `nonce` is 32 bytes, and
/// the message and recipient are required (an empty recipient would bind the signature to none).
export function nep413Payload({ message, recipient, nonce, callbackUrl }) {
    if (!(nonce instanceof Uint8Array) || nonce.length !== 32) throw new Error("NEP-413 nonce must be 32 bytes");
    if (typeof message !== "string") throw new Error("The app's message is missing (NEP-413).");
    if (typeof recipient !== "string" || recipient === "") {
        throw new Error("The app's message names no recipient (NEP-413).");
    }
    const w = new Writer().string(message).raw(nonce).string(recipient);
    if (callbackUrl) {
        w.u8(1).string(callbackUrl);
    } else {
        w.u8(0);
    }
    return w.build();
}

/// A signed transaction or delegate action: the bytes, then the signature as borsh Signature,
/// its tag from its length (64 bytes ed25519, 3309 ML-DSA-65; the phone signs with nothing else).
export function withSignature(bytes, signature) {
    const type = keyTypeOfSignature(signature);
    if (!type || type.tag === 1) {
        throw new Error(`a signature is 64 (ed25519) or 3309 (ML-DSA-65) bytes, not ${signature.length}`);
    }
    return concat(bytes, Uint8Array.of(type.tag), signature);
}

function readU32LE(bytes, offset) {
    return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

/// The raw key of the borsh PublicKey at `offset`, or null when the tag is unknown or the key
/// runs past the end (or, with `exact`, does not end exactly there).
function publicKeyAt(bytes, offset, exact = false) {
    if (offset >= bytes.length) return null;
    const type = keyTypeByTag(bytes[offset]);
    if (!type) return null;
    const end = offset + 1 + type.keyLength;
    if (end > bytes.length || (exact && end !== bytes.length)) return null;
    return bytes.subarray(offset + 1, end);
}

/// The raw key a borsh Transaction names (after the signer id): 32 bytes for ed25519, 1952 for
/// ML-DSA-65; null for another key type.
export function transactionPublicKey(tx) {
    if (tx.length < 4) return null;
    return publicKeyAt(tx, 4 + readU32LE(tx, 0));
}

/// Reads borsh fields in order, to walk past them; throws past the end.
class Reader {
    constructor(data) {
        this.data = data;
        this.offset = 0;
    }

    skip(count) {
        if (this.offset + count > this.data.length) throw new RangeError("borsh: past the end");
        this.offset += count;
    }

    u8() {
        this.skip(1);
        return this.data[this.offset - 1];
    }

    u32() {
        this.skip(4);
        return readU32LE(this.data, this.offset - 4);
    }

    bytes() {
        this.skip(this.u32());
    }

    publicKey() {
        const type = keyTypeByTag(this.u8());
        if (!type) throw new RangeError("borsh: unknown key type");
        this.skip(type.keyLength);
    }

    /// Past one Action of the kinds `actionBytes` writes; throws on any other.
    action() {
        switch (this.u8()) {
            case 0: // CreateAccount
                return;
            case 1: // DeployContract
            case 7: // DeleteAccount
                return this.bytes();
            case 2: // FunctionCall: method name, args, gas, deposit
                this.bytes();
                this.bytes();
                return this.skip(24);
            case 3: // Transfer
                return this.skip(16);
            case 4: // Stake
                this.skip(16);
                return this.publicKey();
            case 5: {
                // AddKey: key, nonce, permission (FunctionCall: allowance, receiver, method names)
                this.publicKey();
                this.skip(8);
                if (this.u8() !== 0) return;
                if (this.u8() === 1) this.skip(16);
                this.bytes();
                const names = this.u32();
                for (let i = 0; i < names; i++) this.bytes();
                return;
            }
            case 6: // DeleteKey
                return this.publicKey();
            case 15: // UniversalStateInit
                this.bytes();
                return this.skip(16);
            default:
                throw new RangeError("borsh: unknown action");
        }
    }
}

/// The raw key a borsh DelegateAction names (its last field), 32 bytes for ed25519 or 1952 for
/// ML-DSA-65; null for another key type. The key's length follows from its tag, which sits after
/// the actions, so they are walked; an action this file does not know leaves the tail to decide:
/// an ed25519 tag 33 bytes before the end, else an ML-DSA-65 tag 1953 bytes before it.
export function delegatePublicKey(delegate) {
    try {
        const reader = new Reader(delegate);
        reader.bytes();
        reader.bytes();
        const count = reader.u32();
        for (let i = 0; i < count; i++) reader.action();
        reader.skip(16);
        return publicKeyAt(delegate, reader.offset, true);
    } catch {
        for (const type of [keyTypeByTag(0), keyTypeByTag(2)]) {
            const offset = delegate.length - 1 - type.keyLength;
            if (offset >= 0 && delegate[offset] === type.tag) return delegate.subarray(offset + 1);
        }
        return null;
    }
}

export const NEP413_PREFIX = Uint8Array.of(0x9d, 0x01, 0x00, 0x80); // (2^31 + 413) little-endian
export const NEP366_PREFIX = Uint8Array.of(0x6e, 0x01, 0x00, 0x40); // (2^30 + 366) little-endian

export function bytesToBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
}

export function base64ToBytes(text) {
    return Uint8Array.from(atob(text.trim()), (c) => c.charCodeAt(0));
}
