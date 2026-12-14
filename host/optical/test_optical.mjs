// Unit tests for the camera transfer codec: `node --test host/optical/`.
import assert from "node:assert/strict";
import { test } from "node:test";
import zlib from "node:zlib";
import {
    COMPRESSED_FLAG,
    ML_DSA_65_FLAG,
    RESPONSE_PREFIX,
    HELD_INDEXES_PER_FRAGMENT,
    MAX_MIXED_DEGREE,
    Receiver,
    ResponseReceiver,
    Sender,
    base32Decode,
    base32Encode,
    base45Decode,
    base45Encode,
    crc32,
    encodeRequest,
    encodeResponse,
    encodeResponseBytes,
    fountainDegree,
    fountainIndexes,
    grouped,
    inflateRequest,
    parseFrame,
    parseRequest,
    parseResponse,
    parseResponseBytes,
    pathBytes,
    responseText,
    statusMessage,
} from "./optical.mjs";
import {
    accountIdForPublicKey,
    actionBytes,
    base58Encode,
    base64ToBytes,
    buildDelegateAction,
    buildTransaction,
    concat,
    delegatePublicKey,
    isUniversalAccountId,
    keyOnlyStateInit,
    mlDsa65Handle,
    nep413Nonce,
    nep413Payload,
    publicKeyBytes,
    publicKeyHandleBytes,
    publicKeyString,
    transactionPublicKey,
    universalAccountId,
    withSignature,
} from "./borsh.mjs";
import { sha3_256 } from "./sha3.mjs";
import { qrMatrix, renderTerminal } from "./qr.mjs";

const utf8 = (text) => new TextEncoder().encode(text);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

function randomBytes(count, seed = 7) {
    const out = new Uint8Array(count);
    let x = seed;
    for (let i = 0; i < count; i++) {
        x = (Math.imul(x, 1103515245) + 12345) >>> 0;
        out[i] = x >>> 24;
    }
    return out;
}

test("base45 matches RFC 9285", () => {
    assert.equal(base45Encode(utf8("AB")), "BB8");
    assert.equal(base45Encode(utf8("Hello!!")), "%69 VD92EX0");
    assert.equal(base45Encode(utf8("base-45")), "UJCLQE7W581");
    assert.deepEqual(base45Decode("QED8WEX0"), utf8("ietf!"));
    assert.deepEqual(base45Decode(base45Encode(randomBytes(1001))), randomBytes(1001));
    assert.equal(base45Decode("A"), null, "a lone character");
    assert.equal(base45Decode("GGW"), null, "above 65535");
    assert.equal(base45Decode("ab8"), null, "lower case is not in the alphabet");
});

test("Crockford base32 is lenient on input", () => {
    const bytes = randomBytes(75);
    const text = base32Encode(bytes);
    assert.match(text, /^[0-9A-HJKMNP-TV-Z]+$/);
    assert.deepEqual(base32Decode(text), bytes);
    assert.deepEqual(base32Decode(grouped(text).toLowerCase()), bytes);
    assert.deepEqual(
        base32Decode(
            text
                .replaceAll("1", "l")
                .replaceAll("0", "O")
                .replaceAll(/(.{4})/g, "$1-"),
        ),
        bytes,
    );
    assert.equal(base32Decode("U"), null);
    assert.deepEqual(base32Decode(base32Encode(utf8("x"))), utf8("x"));
});

test("crc32 is the IEEE one", () => {
    assert.equal(crc32(utf8("123456789")), 0xcbf43926);
    assert.equal(crc32(new Uint8Array(0)), 0);
});

test("fountainIndexes is deterministic and within bounds", () => {
    assert.deepEqual(fountainIndexes(0x12345678, 3, 7), [3]);
    assert.deepEqual(fountainIndexes(0x12345678, 17, 7), [3], "even blocks repeat the fragments");
    assert.deepEqual(fountainIndexes(7, 538, 4), [2]);
    assert.ok(fountainIndexes(0x12345678, 10, 7).length > 1, "odd blocks mix");
    assert.deepEqual(fountainIndexes(0x12345678, 10, 7), [1, 2]);
    assert.deepEqual(fountainIndexes(1, 1000, 300), [130, 181, 258]);
    assert.deepEqual(fountainIndexes(0x12345678, 10, 7), fountainIndexes(0x12345678, 10, 7));
    for (let s = 7; s < 2000; s++) {
        const indexes = fountainIndexes(0x12345678, s, 7);
        assert.ok(indexes.length >= 1 && indexes.length <= 7);
        assert.equal(new Set(indexes).size, indexes.length, "distinct");
        assert.ok(indexes.every((i) => i >= 0 && i < 7));
    }
    // A zero seed is replaced, and the session id matters.
    assert.ok(fountainIndexes(0, 0, 1).length === 1);
    assert.notDeepEqual(
        Array.from({ length: 50 }, (_, s) => fountainIndexes(1, 300 + s, 300)),
        Array.from({ length: 50 }, (_, s) => fountainIndexes(2, 300 + s, 300)),
    );
});

test("borsh builders reproduce near-api-js bytes", () => {
    // The transfer host/compat uses: alice.testnet -> bob.testnet, built by near-api-js.
    const expected = base64ToBytes(
        "DQAAAGFsaWNlLnRlc3RuZXQAxXHjPi42wsco1hfqd6iOIyDIaX6si0Y638ASi5aCXL8HAAAAAAAAAAsAAABib2IudGVzdG5ldDlKvrNecHYJ3o9ztj1DvRo3b/5nk1yqaJN90pvATmc8AQAAAAMAAIBxZDO2KaM9AQAAAAAA",
    );
    const publicKey = `ed25519:${base58Encode(expected.subarray(18, 50))}`;
    const blockHash = expected.subarray(73, 105);
    let deposit = 0n;
    for (let i = 15; i >= 0; i--) deposit = (deposit << 8n) | BigInt(expected[110 + i]);
    const built = buildTransaction({
        signerId: "alice.testnet",
        publicKey,
        nonce: 7,
        receiverId: "bob.testnet",
        blockHash,
        actions: [{ type: "Transfer", params: { deposit } }],
    });
    assert.deepEqual(built, expected);
    assert.equal(deposit, 1_500_000_000_000_000_000_000_000n);

    const call = actionBytes({
        type: "FunctionCall",
        params: {
            methodName: "ft_transfer",
            args: { receiver_id: "bob.near", amount: "1" },
            gas: "30000000000000",
            deposit: "1",
        },
    });
    assert.equal(call[0], 2);
    assert.equal(new TextDecoder().decode(call.subarray(5, 16)), "ft_transfer");
    const addKey = actionBytes({
        type: "AddKey",
        params: {
            publicKey,
            accessKey: {
                permission: { receiverId: "app.near", methodNames: ["a", "bc"], allowance: "250000000000000000000000" },
            },
        },
    });
    assert.deepEqual(Array.from(addKey.subarray(0, 1)), [5]);
    assert.deepEqual(
        Array.from(addKey.subarray(34, 44)),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        "nonce 0, FunctionCall permission, Some(allowance)",
    );
    assert.deepEqual(
        Array.from(
            actionBytes({ type: "AddKey", params: { publicKey, accessKey: { permission: "FullAccess" } } }).subarray(
                42,
            ),
        ),
        [1],
    );

    const payload = nep413Payload({ message: "hi", recipient: "app.near", nonce: new Uint8Array(32) });
    assert.equal(payload.length, 4 + 2 + 32 + 4 + 8 + 1);
    assert.equal(payload[payload.length - 1], 0);
    const delegate = buildDelegateAction({
        senderId: "alice.near",
        receiverId: "bob.near",
        actions: [{ type: "Transfer", params: { deposit: "1" } }],
        nonce: 1,
        maxBlockHeight: 100,
        publicKey,
    });
    assert.equal(delegate.length, 14 + 12 + 4 + 17 + 8 + 8 + 33);
    assert.equal(withSignature(delegate, new Uint8Array(64)).length, delegate.length + 65);
});

test("sha3_256 is FIPS 202, not Keccak-256", () => {
    assert.equal(hex(sha3_256(new Uint8Array(0))), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    assert.equal(hex(sha3_256(utf8("abc"))), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    assert.equal(
        hex(sha3_256(new Uint8Array(200).fill(0xa3))),
        "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787",
    );
    // Around the 136-byte rate (python3: hashlib.sha3_256(bytes([0x5a] * n)).hexdigest()).
    assert.equal(
        hex(sha3_256(new Uint8Array(135).fill(0x5a))),
        "12fa8b3d366f54305d82b8eff1dae1df85046ee32ec82d6f6e290f8e9cae2f90",
    );
    assert.equal(
        hex(sha3_256(new Uint8Array(136).fill(0x5a))),
        "89e699b3685be673ff90f26e215dd8140b5364e1f931f27c6000dc184ee0533c",
    );
    assert.equal(
        hex(sha3_256(new Uint8Array(137).fill(0x5a))),
        "50bf5cd6f1906058d863c6d02a7b7dd7bed531bdca5dab2b55b135d295cb72a1",
    );
    // 300 bytes, three blocks (python3: hashlib.sha3_256(bytes(i % 251 for i in range(300)))).
    assert.equal(
        hex(sha3_256(Uint8Array.from({ length: 300 }, (_, i) => i % 251))),
        "4be64d77dff18f218eeb40368f86ed78e6d4f2381c71675ab5ada46aa4fee621",
    );
    assert.throws(() => sha3_256("abc"), TypeError);
});

/// A stand-in ML-DSA-65 key: 1952 bytes with a pattern (python3: bytes((i * 7 + 3) % 256 for i in range(1952))).
const ML_DSA_KEY = Uint8Array.from({ length: 1952 }, (_, i) => (i * 7 + 3) % 256);
const ML_DSA_KEY_TEXT = `ml-dsa-65:${base58Encode(ML_DSA_KEY)}`;

test("ML-DSA-65 keys: tags, handles, state inits and universal account ids", () => {
    const bytes = publicKeyBytes(ML_DSA_KEY_TEXT);
    assert.equal(bytes.length, 1953);
    assert.equal(bytes[0], 2);
    assert.deepEqual(bytes.subarray(1), ML_DSA_KEY);
    assert.equal(publicKeyString(ML_DSA_KEY), ML_DSA_KEY_TEXT);
    assert.equal(publicKeyString(new Uint8Array(32)).slice(0, 8), "ed25519:");
    assert.equal(publicKeyString(new Uint8Array(64)).slice(0, 10), "secp256k1:");
    assert.throws(() => publicKeyString(new Uint8Array(33)), /32, 64 or 1952/);
    assert.throws(() => publicKeyBytes(`ml-dsa-65:${base58Encode(new Uint8Array(32))}`), /bad public key/);
    assert.throws(() => publicKeyBytes(`ed25519:${base58Encode(ML_DSA_KEY)}`), /bad public key/);

    // The handle: SHA3-256 of the domain string and the key (python3: hashlib.sha3_256(b"near:ml-dsa-65-pubkey-hash:v1" + key)).
    assert.equal(hex(mlDsa65Handle(ML_DSA_KEY)), "c6732fc88b0b17abbea8397bd872d6272a24166b3309e279f266cecd03903334");
    assert.throws(() => mlDsa65Handle(new Uint8Array(32)), /1952/);
    const handle = publicKeyHandleBytes(ML_DSA_KEY_TEXT);
    assert.equal(handle.length, 33);
    assert.equal(handle[0], 3, "a handle's tag for ML-DSA-65 is 3, never the key's 2");
    assert.deepEqual(handle.subarray(1), mlDsa65Handle(ML_DSA_KEY));
    const ed = `ed25519:${base58Encode(new Uint8Array(32).fill(7))}`;
    assert.deepEqual(publicKeyHandleBytes(ed), concat(Uint8Array.of(0), new Uint8Array(32).fill(7)));

    // nearcore's vectors: a key-only V1 state init with a handle of 32 × 0x11.
    const stateInit = keyOnlyStateInit(concat(Uint8Array.of(3), new Uint8Array(32).fill(0x11)));
    assert.equal(stateInit.length, 43);
    assert.equal(hex(stateInit.subarray(0, 11)), "0000000000000100000003");
    assert.equal(universalAccountId(stateInit), "0ux8te7g99f9kqzdtp9h4qnwt9aczpgayymmtbdc50w199rcw3at1g");
    // V1 with code = CodeHash(32 × 0x22), data {"key": "value"}, no keys.
    const withCode = concat(
        Uint8Array.of(0, 1, 0),
        new Uint8Array(32).fill(0x22),
        Uint8Array.of(1, 0, 0, 0, 3, 0, 0, 0),
        utf8("key"),
        Uint8Array.of(5, 0, 0, 0),
        utf8("value"),
        Uint8Array.of(0, 0, 0, 0),
    );
    assert.equal(universalAccountId(withCode), "0uzvdgbyea2rd8ywx0kw3cg4vc0ez1x5fc2gyks4fdz9ae0xxvzan0");
    assert.ok(isUniversalAccountId("0ux8te7g99f9kqzdtp9h4qnwt9aczpgayymmtbdc50w199rcw3at1g"));
    assert.ok(isUniversalAccountId("0u4bfkw2qvgfzbf7zzkxykcppqymn0p2hbayjee3ygzrbhmmtyejx0"));
    assert.ok(
        !isUniversalAccountId("0ux8te7g99f9kqzdtp9h4qnwt9aczpgayymmtbdc50w199rcw3at1a"),
        "the last symbol is 0 or g",
    );
    assert.ok(!isUniversalAccountId("0UX8TE7G99F9KQZDTP9H4QNWT9ACZPGAYYMMTBDC50W199RCW3AT1G"), "lower case only");
    assert.ok(!isUniversalAccountId("0ux8te7g99f9kqzdtp9h4qnwt9aczpgayymmtbdc50w199rcw3at1"), "54 characters");
    assert.ok(!isUniversalAccountId("alice.near"));
    assert.ok(!isUniversalAccountId(hex(new Uint8Array(32))));

    // The account of a key on its own.
    assert.equal(accountIdForPublicKey(ed), "07".repeat(32));
    const own = accountIdForPublicKey(ML_DSA_KEY_TEXT);
    assert.ok(isUniversalAccountId(own), own);
    assert.equal(own, universalAccountId(keyOnlyStateInit(handle)));
    assert.throws(() => accountIdForPublicKey(`secp256k1:${base58Encode(new Uint8Array(64))}`));

    // The bootstrap action, tag 15: the state init as bytes, then the deposit.
    const action = actionBytes({ type: "UniversalStateInit", params: { stateInit, deposit: 0n } });
    assert.equal(action.length, 1 + 4 + 43 + 16);
    assert.equal(action[0], 15);
    assert.deepEqual(Array.from(action.subarray(1, 5)), [43, 0, 0, 0]);
    assert.deepEqual(action.subarray(5, 48), stateInit);
    assert.ok(action.subarray(48).every((b) => b === 0));
    assert.throws(() => actionBytes({ type: "UniversalStateInit", params: {} }), /stateInit/);
});

test("ML-DSA-65 keys in transactions, delegate actions and signatures", () => {
    const blockHash = randomBytes(32, 3);
    const transaction = buildTransaction({
        signerId: "0ux8te7g99f9kqzdtp9h4qnwt9aczpgayymmtbdc50w199rcw3at1g",
        publicKey: ML_DSA_KEY_TEXT,
        nonce: 1,
        receiverId: "0ux8te7g99f9kqzdtp9h4qnwt9aczpgayymmtbdc50w199rcw3at1g",
        blockHash,
        actions: [{ type: "UniversalStateInit", params: { stateInit: new Uint8Array(43), deposit: 0n } }],
    });
    assert.equal(transaction.length, 4 + 54 + 1953 + 8 + 4 + 54 + 32 + 4 + 64);
    assert.equal(transaction[58], 2);
    assert.deepEqual(transactionPublicKey(transaction), ML_DSA_KEY);
    const ed = `ed25519:${base58Encode(randomBytes(32, 5))}`;
    assert.deepEqual(
        transactionPublicKey(
            buildTransaction({
                ...{ signerId: "a", publicKey: ed, nonce: 1, receiverId: "b", blockHash, actions: [] },
            }),
        ),
        randomBytes(32, 5),
    );
    assert.equal(transactionPublicKey(new Uint8Array(3)), null);

    // The signature's tag follows its length.
    const signature = randomBytes(3309, 9);
    const signed = withSignature(transaction, signature);
    assert.equal(signed.length, transaction.length + 1 + 3309);
    assert.equal(signed[transaction.length], 2);
    assert.deepEqual(signed.subarray(transaction.length + 1), signature);
    assert.equal(withSignature(transaction, new Uint8Array(64))[transaction.length], 0);
    assert.throws(() => withSignature(transaction, new Uint8Array(65)), /64 .* or 3309/);
    assert.throws(() => withSignature(transaction, new Uint8Array(100)), /64 .* or 3309/);

    // A delegate action's key comes last; its actions are walked to find it.
    const actions = [
        { type: "Transfer", params: { deposit: "1" } },
        { type: "FunctionCall", params: { methodName: "m", args: { a: 1 }, gas: 1n, deposit: 2n } },
        {
            type: "AddKey",
            params: {
                publicKey: ed,
                accessKey: { permission: { receiverId: "app.near", methodNames: ["a", "bc"], allowance: "25" } },
            },
        },
        { type: "AddKey", params: { publicKey: ML_DSA_KEY_TEXT, accessKey: { permission: "FullAccess" } } },
        { type: "DeleteKey", params: { publicKey: ed } },
        { type: "Stake", params: { stake: "1", publicKey: ed } },
        { type: "DeployContract", params: { code: randomBytes(10) } },
        { type: "CreateAccount" },
        { type: "DeleteAccount", params: { beneficiaryId: "x" } },
        { type: "UniversalStateInit", params: { stateInit: new Uint8Array(43), deposit: 0n } },
    ];
    for (const publicKey of [ML_DSA_KEY_TEXT, ed]) {
        const delegate = buildDelegateAction({
            senderId: "alice.near",
            receiverId: "bob.near",
            actions,
            nonce: 1,
            maxBlockHeight: 100,
            publicKey,
        });
        assert.deepEqual(delegatePublicKey(delegate), publicKeyBytes(publicKey).subarray(1));
    }
    // An action the walker does not know (tag 9, DeployGlobalContract): the tail decides.
    const unknown = concat(
        Uint8Array.of(1, 0, 0, 0, 97, 1, 0, 0, 0, 98, 1, 0, 0, 0, 9),
        new Uint8Array(16),
        publicKeyBytes(ML_DSA_KEY_TEXT),
    );
    assert.deepEqual(delegatePublicKey(unknown), ML_DSA_KEY);
    assert.equal(delegatePublicKey(new Uint8Array(10)), null);
    assert.equal(
        delegatePublicKey(concat(new Uint8Array(28), Uint8Array.of(1), new Uint8Array(64))).length,
        64,
        "secp256k1, walked",
    );
});

test("an answer longer than one code travels as NSR1: frames", () => {
    const signature = randomBytes(3309, 11);
    const bytes = encodeResponseBytes({ sessionId: 0xfeedface, status: 0x9000, result: signature });
    assert.equal(bytes.length, 3320);
    assert.deepEqual(parseResponseBytes(bytes), { sessionId: 0xfeedface, status: 0x9000, result: signature });
    assert.deepEqual(parseResponse(responseText(bytes)), parseResponseBytes(bytes));
    assert.equal(responseText(bytes), encodeResponse({ sessionId: 0xfeedface, status: 0x9000, result: signature }));
    assert.equal(parseResponseBytes(bytes.subarray(0, 100)), null);
    const sender = new Sender(bytes, { sessionId: 0x0badcafe, fragmentSize: 600, prefix: RESPONSE_PREFIX });
    assert.equal(sender.fragmentCount, 6);
    assert.ok(sender.frame(0).startsWith("NSR1:"));
    assert.equal(parseFrame(sender.frame(0)), null, "a request receiver does not read answer frames");
    assert.equal(new Receiver().receive(sender.frame(0)).kind, "notAFrame");
    assert.equal(parseFrame(sender.frame(0), RESPONSE_PREFIX).sessionId, 0x0badcafe);

    // Frames in a camera's order: a shuffle with a gap, fed with strays in between.
    const order = [4, 1, 7, 3, 0, 9, 2, 5, 8, 6, 11, 10, 13, 12];
    const reader = new ResponseReceiver();
    assert.deepEqual(reader.receive("NS1:BB8"), { kind: "ignored", known: 0, total: 0 });
    assert.deepEqual(reader.receive("not a code"), { kind: "ignored", known: 0, total: 0 });
    let outcome;
    for (const s of order) {
        if (s === 7) continue;
        outcome = reader.receive(sender.frame(s));
        assert.notEqual(outcome.kind, "invalid");
        if (outcome.kind === "complete") break;
        assert.equal(outcome.kind, "progress");
        assert.equal(outcome.total, 6);
        assert.ok(outcome.known >= 1 && outcome.known < 6);
    }
    assert.equal(outcome.kind, "complete");
    assert.deepEqual(outcome.response, { sessionId: 0xfeedface, status: 0x9000, result: signature });
    assert.equal(outcome.text, responseText(bytes));
    assert.deepEqual(parseResponse(outcome.text), outcome.response);
    assert.equal(reader.receive(sender.frame(0)).kind, "complete", "stays complete");
    assert.equal(reader.receive(sender.frame(0)).known, 6);

    // A single code is complete on its own, and its text is the code's own.
    const one = encodeResponse({ sessionId: 1, status: 0x9000, result: randomBytes(64) });
    const direct = new ResponseReceiver().receive(grouped(one).toLowerCase());
    assert.equal(direct.kind, "complete");
    assert.equal(direct.text, grouped(one).toLowerCase());
    assert.deepEqual(direct.response, parseResponse(one));
    assert.deepEqual(new ResponseReceiver().receive(one.slice(0, -2) + "00"), { kind: "ignored", known: 0, total: 0 });

    // A loop whose bytes are no answer (a request message framed as one) is invalid, and the
    // reader starts over.
    const wrong = new Sender(encodeRequest({ kind: "publicKey", path: "m/44'/397'/0'/0'/1'" }), {
        sessionId: 3,
        fragmentSize: 10,
        prefix: RESPONSE_PREFIX,
    });
    const strict = new ResponseReceiver();
    let last;
    for (let s = 0; s < wrong.fragmentCount; s++) last = strict.receive(wrong.frame(s));
    assert.equal(last.kind, "invalid");
    assert.equal(last.reason, "notAResponse");
    assert.equal(strict.receive(sender.frame(0)).kind, "progress");
});

test("the key type is the instruction's bit 0x40, the path the same for both", () => {
    const path = "m/44'/397'/0'/0'/1'";
    assert.equal(ML_DSA_65_FLAG, 0x40);
    // An ML-DSA-65 public key request: 04 with the flag, the same 20 bytes of path.
    const key = encodeRequest({ kind: "publicKey", path, keyType: "ml-dsa-65" });
    assert.equal(key[0], 0x44);
    assert.equal(key.length, 21);
    assert.deepEqual(key.subarray(1), pathBytes(path));
    assert.deepEqual(parseRequest(key), { kind: "publicKey", path, keyType: "ml-dsa-65", payload: new Uint8Array(0) });
    // ed25519 is the default, and spelled out it is the same bytes: no flag.
    assert.equal(encodeRequest({ kind: "publicKey", path })[0], 0x04);
    assert.deepEqual(
        encodeRequest({ kind: "publicKey", path, keyType: "ed25519" }),
        encodeRequest({ kind: "publicKey", path }),
    );
    assert.equal(parseRequest(encodeRequest({ kind: "nep413", path, payload: utf8("m") })).keyType, "ed25519");
    // Every kind takes the flag.
    for (const [kind, ins] of [
        ["transaction", 0x42],
        ["nep413", 0x47],
        ["nep366", 0x48],
    ]) {
        const message = encodeRequest({ kind, path, payload: utf8("payload"), keyType: "ml-dsa-65" });
        assert.equal(message[0], ins, kind);
        assert.deepEqual(parseRequest(message), { kind, path, keyType: "ml-dsa-65", payload: utf8("payload") });
    }
    // With compression: C2 is a compressed ML-DSA-65 transaction, and it inflates with its type.
    const payload = new Uint8Array(5000).fill(0x61);
    const deflated = new Uint8Array(zlib.deflateRawSync(payload));
    const compressed = encodeRequest({ kind: "transaction", path, payload, deflated, keyType: "ml-dsa-65" });
    assert.equal(compressed[0], 0xc2);
    const parsed = parseRequest(compressed);
    assert.equal(parsed.keyType, "ml-dsa-65");
    assert.equal(parsed.compressed, true);
    const inflate = (bytes, expected) => new Uint8Array(zlib.inflateRawSync(bytes, { maxOutputLength: expected }));
    assert.deepEqual(inflateRequest(parsed, inflate), { kind: "transaction", path, keyType: "ml-dsa-65", payload });
    // The flag on a public key is fine, compression on one is not; an unknown key type is refused.
    const compressedKey = Uint8Array.from(key);
    compressedKey[0] |= COMPRESSED_FLAG;
    assert.equal(compressedKey[0], 0xc4);
    assert.equal(parseRequest(compressedKey), null);
    assert.throws(() => encodeRequest({ kind: "publicKey", path, keyType: "secp256k1" }), /unknown key type/);
    assert.throws(() => encodeRequest({ kind: "publicKey", path, keyType: "ML-DSA-65" }), /unknown key type/);
    // Bits other than the two flags still make an unknown instruction.
    const unknown = Uint8Array.from(key);
    unknown[0] = 0x24;
    assert.equal(parseRequest(unknown), null);
});

test("borsh builders refuse what they would otherwise fill in", () => {
    const publicKey = "ed25519:EHk3HArKPRpX7564aTMD7VJdbQRoWA9JvJaEvbta2iSz";
    // An AddKey without a permission is not a full-access key.
    assert.throws(() => actionBytes({ type: "AddKey", params: { publicKey } }), /AddKey needs a permission/);
    assert.throws(
        () => actionBytes({ type: "AddKey", params: { publicKey, accessKey: {} } }),
        /AddKey needs a permission/,
    );
    assert.throws(
        () => actionBytes({ type: "AddKey", params: { publicKey, accessKey: { permission: { methodNames: [] } } } }),
        /AddKey needs a permission/,
        "a function-call permission names its contract",
    );
    // Contract code is bytes, not missing and not an object turned into JSON.
    assert.throws(() => actionBytes({ type: "DeployContract", params: {} }), /contract code as bytes/);
    assert.throws(() => actionBytes({ type: "DeployContract", params: { code: { 0: 1 } } }), /contract code as bytes/);
    assert.equal(actionBytes({ type: "DeployContract", params: { code: new Uint8Array([1, 2]).buffer } }).length, 7);
    // A missing string is not an empty one.
    assert.throws(() => actionBytes({ type: "FunctionCall", params: { args: {}, gas: "1", deposit: "0" } }), /string/);
    assert.throws(() => actionBytes({ type: "DeleteAccount", params: {} }), /string/);
    // NEP-413: the nonce is the app's 32 bytes, never zeros filled in; the recipient is required.
    const nonce = randomBytes(32);
    assert.deepEqual(nep413Nonce(nonce), nonce);
    assert.deepEqual(nep413Nonce(Array.from(nonce)), nonce, "a Uint8Array that went through JSON");
    assert.deepEqual(nep413Nonce(nonce.buffer), nonce);
    for (const bad of [undefined, null, "", new Uint8Array(31), new Uint8Array(33), [256, ...new Array(31).fill(0)]]) {
        assert.throws(() => nep413Nonce(bad), /no 32-byte nonce/);
    }
    assert.throws(() => nep413Payload({ message: "hi", nonce }), /names no recipient/);
    assert.throws(() => nep413Payload({ message: "hi", recipient: "", nonce }), /names no recipient/);
    assert.throws(() => nep413Payload({ recipient: "app.near", nonce }), /message is missing/);
});

test("frames round-trip through parseFrame", () => {
    const sender = new Sender(utf8("hello"), { sessionId: 0x01020304, fragmentSize: 4 });
    assert.equal(sender.fragmentCount, 2);
    const frame = parseFrame(sender.frame(1));
    assert.equal(frame.sessionId, 0x01020304);
    assert.equal(frame.length, 5);
    assert.equal(frame.fragmentSize, 4);
    assert.equal(frame.sequence, 1);
    assert.deepEqual(frame.data, Uint8Array.of(111, 0, 0, 0));
    assert.equal(parseFrame("hello"), null);
    assert.equal(parseFrame("NS1:BB8"), null);
    assert.equal(parseFrame(sender.frame(0).slice(0, -3)), null, "a short frame");
    // A short message is one fragment of its own size.
    assert.equal(new Sender(utf8("hi"), { fragmentSize: 500 }).fragmentSize, 2);
});

test("receiver recovers a message in order", () => {
    const message = randomBytes(2000);
    const sender = new Sender(message, { sessionId: 42, fragmentSize: 100 });
    const receiver = new Receiver();
    let result;
    for (let s = 0; s < sender.fragmentCount; s++) {
        result = receiver.receive(sender.frame(s));
        if (s + 1 < sender.fragmentCount) assert.equal(result.kind, "progress");
    }
    assert.equal(result.kind, "complete");
    assert.deepEqual(result.message, message);
    assert.equal(receiver.receive(sender.frame(0)).kind, "complete", "stays complete");
});

test("receiver recovers a message from a lossy stream started midway", () => {
    const message = randomBytes(30000);
    const sender = new Sender(message, { sessionId: 0xdeadbeef, fragmentSize: 300 });
    const receiver = new Receiver();
    let x = 99;
    let frames = 0;
    for (let s = 57; ; s++) {
        x = (Math.imul(x, 1103515245) + 12345) >>> 0;
        if (x / 2 ** 32 < 0.4) continue;
        frames += 1;
        const result = receiver.receive(sender.frame(s));
        assert.notEqual(result.kind, "invalid");
        if (result.kind === "complete") {
            assert.deepEqual(result.message, message);
            break;
        }
        assert.ok(frames < 5000, "did not complete");
    }
    // Even blocks replay the fragments, so losses cost a little more than in a pure fountain.
    assert.ok(frames < sender.fragmentCount * 3, `took ${frames} frames for ${sender.fragmentCount} fragments`);
});

test("receiver handles one fragment and a large message", () => {
    const one = new Sender(utf8("x"), { fragmentSize: 50 });
    assert.equal(new Receiver().receive(one.frame(5)).kind, "complete", "a mixed frame of a single fragment");
    const message = randomBytes(300 * 1024);
    const sender = new Sender(message, { fragmentSize: 500 });
    const receiver = new Receiver();
    let result;
    for (let s = 0; s < sender.fragmentCount; s++) result = receiver.receive(sender.frame(s));
    assert.equal(result.kind, "complete");
    assert.deepEqual(result.message, message);
});

test("receiver skips frames that mix more than 1024 fragments", () => {
    // A hostile screen declares 65 535 one-byte fragments and holds up codes that mix thousands of
    // them: they are skipped before their fragments are chosen, and narrow frames are still kept.
    const count = 65535;
    const sender = new Sender(new Uint8Array(count).fill(0x5a), { sessionId: 77, fragmentSize: 1 });
    const receiver = new Receiver();
    let wide = 0;
    for (let s = count; wide < 20; s++) {
        const degree = fountainDegree(77, s, count);
        if (degree <= MAX_MIXED_DEGREE) continue;
        if (wide < 3) assert.equal(fountainIndexes(77, s, count).length, degree);
        assert.equal(receiver.receive(sender.frame(s)).kind, "duplicate");
        wide += 1;
    }
    assert.equal(receiver.session.held, 0);
    for (let s = count; ; s++) {
        if (fountainDegree(77, s, count) !== 3) continue;
        receiver.receive(sender.frame(s));
        break;
    }
    assert.equal(receiver.session.held, 3, "a frame of a few fragments is kept");
});

test("receiver holds a bounded number of unknown fragment indexes", () => {
    // Frames of up to 1024 fragments are kept while they fit, 16 indexes per fragment in all; past
    // the budget the oldest go, here until twice the budget has been shown.
    const heldOf = (receiver) => receiver.session.mixed.reduce((n, part) => n + part.indexes.size, 0);
    const small = 2000;
    const bounded = new Sender(new Uint8Array(small).fill(0x5a), { sessionId: 78, fragmentSize: 1 });
    const other = new Receiver();
    let shown = 0;
    for (let s = small; shown <= 2 * HELD_INDEXES_PER_FRAGMENT * small; s++) {
        const degree = fountainDegree(78, s, small);
        if (degree <= 200 || degree > MAX_MIXED_DEGREE) continue;
        other.receive(bounded.frame(s));
        shown += degree;
        assert.ok(other.session.held <= HELD_INDEXES_PER_FRAGMENT * small, `holds ${other.session.held}`);
        assert.equal(other.session.held, heldOf(other));
    }
    assert.ok(other.session.held > HELD_INDEXES_PER_FRAGMENT * small - MAX_MIXED_DEGREE, "kept while they fit");
});

test("receiver bounds the mixed frames it keeps", () => {
    // Fragments 0 and 1 never arrive directly, only mixed frames: many more than are kept.
    const message = randomBytes(4000);
    const sender = new Sender(message, { sessionId: 31, fragmentSize: 1000 });
    const receiver = new Receiver();
    receiver.receive(sender.frame(2));
    receiver.receive(sender.frame(3));
    let result;
    for (let s = 4; s < 5000; s++) {
        if (s % 4 < 2 && Math.floor(s / 4) % 2 === 0) continue; // fragments 0 and 1 in even blocks
        result = receiver.receive(sender.frame(s));
        assert.ok(receiver.session.mixed.length <= 16, "at most max(16, min(4K, 4096)) kept");
        if (result.kind === "complete") break;
    }
    assert.equal(result.kind, "complete");
    assert.deepEqual(result.message, message);
});

test("receiver rejects a corrupted message and ignores strays", () => {
    const sender = new Sender(randomBytes(300), { sessionId: 5, fragmentSize: 100 });
    const receiver = new Receiver();
    receiver.receive(sender.frame(0));
    receiver.receive(sender.frame(1));
    const bytes = sender.frameBytes(2);
    bytes[bytes.length - 1] ^= 0xff;
    const { base45Encode: encode } = { base45Encode };
    const result = receiver.receive("NS1:" + encode(bytes));
    assert.equal(result.kind, "invalid");
    assert.equal(result.reason, "crc");
    assert.equal(receiver.progress, null, "starts over");
    // Another transfer's frames are ignored until three arrive in a row.
    receiver.receive(sender.frame(0));
    const other = new Sender(randomBytes(50), { sessionId: 6, fragmentSize: 25 });
    assert.equal(receiver.receive(other.frame(0)).kind, "otherSession");
    assert.equal(receiver.receive(sender.frame(1)).kind, "progress");
    assert.equal(receiver.receive(other.frame(0)).kind, "otherSession");
    assert.equal(receiver.receive(other.frame(0)).kind, "otherSession");
    assert.equal(receiver.receive(other.frame(1)).kind, "progress", "the third starts over with the new transfer");
    assert.equal(receiver.progress.total, 2);
    assert.equal(receiver.receive(other.frame(1)).kind, "duplicate");
    assert.equal(receiver.receive("not a code").kind, "notAFrame");
});

test("requests and responses round-trip", () => {
    const request = encodeRequest({ kind: "transaction", path: "m/44'/397'/0'/0'/1'", payload: utf8("tx") });
    assert.equal(request[0], 0x02);
    assert.deepEqual(
        Array.from(request.subarray(1, 21)),
        [0x80, 0, 0, 44, 0x80, 0, 1, 141, 0x80, 0, 0, 0, 0x80, 0, 0, 0, 0x80, 0, 0, 1],
    );
    assert.deepEqual(parseRequest(request), {
        kind: "transaction",
        path: "m/44'/397'/0'/0'/1'",
        keyType: "ed25519",
        payload: utf8("tx"),
    });
    assert.deepEqual(pathBytes([44, 397, 0, 0, 1]), request.subarray(1, 21));
    assert.deepEqual(pathBytes("44'/397'/0'/0'/1'"), request.subarray(1, 21));
    assert.throws(() => pathBytes("m/44'/397'/0'"));
    assert.equal(encodeRequest({ kind: "publicKey", path: [44, 397, 0, 0, 1] }).length, 21);
    assert.equal(parseRequest(new Uint8Array(20)), null);

    const signature = randomBytes(64);
    const text = encodeResponse({ sessionId: 0x01020304, status: 0x9000, result: signature });
    assert.match(text, /^[0-9A-HJKMNP-TV-Z]+$/);
    assert.deepEqual(parseResponse(text), { sessionId: 0x01020304, status: 0x9000, result: signature });
    assert.deepEqual(parseResponse(grouped(text).toLowerCase()), {
        sessionId: 0x01020304,
        status: 0x9000,
        result: signature,
    });
    assert.equal(parseResponse(text.slice(0, -1) + (text.endsWith("A") ? "B" : "A")), null, "a typo fails the CRC");
    assert.equal(parseResponse(encodeResponse({ sessionId: 1, status: 0xb005 })).status, 0xb005);
    assert.equal(parseResponse(encodeResponse({ sessionId: 1, status: 0xb005 })).result.length, 0);
    // A message that isn't a request gets a status of its own, which the executor shows.
    for (const [status, words] of [
        [0x6d00, "doesn't know this request"],
        [0xb00b, "bad derivation path"],
        [0x6a80, "invalid data"],
    ]) {
        assert.equal(parseResponse(encodeResponse({ sessionId: 2, status })).status, status);
        assert.match(statusMessage(status), new RegExp(words));
    }
    assert.equal(statusMessage(0x1234), "status 1234");
});

test("compressed payloads: flag, length, inflate, and never for a public key", () => {
    const path = "m/44'/397'/0'/0'/1'";
    const payload = new Uint8Array(20000);
    for (let i = 0; i < payload.length; i++) payload[i] = (i * 7) % 251;
    const deflated = new Uint8Array(zlib.deflateRawSync(payload, { level: 9 }));
    assert.ok(deflated.length < payload.length / 4, "the sample compresses well");
    const inflate = (bytes, expected) => new Uint8Array(zlib.inflateRawSync(bytes, { maxOutputLength: expected }));

    const message = encodeRequest({ kind: "transaction", path, payload, deflated });
    assert.equal(message[0], 0x02 | COMPRESSED_FLAG);
    assert.equal(message.length, 25 + deflated.length);
    assert.deepEqual(Array.from(message.subarray(21, 25)), [0, 0, 0x4e, 0x20], "payload length, big-endian");
    const parsed = parseRequest(message);
    assert.equal(parsed.compressed, true);
    assert.equal(parsed.inflatedLength, 20000);
    assert.deepEqual(inflateRequest(parsed, inflate), { kind: "transaction", path, keyType: "ed25519", payload });
    // Plain when compression doesn't pay, or for a public key.
    const plain = encodeRequest({ kind: "transaction", path, payload, deflated: new Uint8Array(payload.length + 1) });
    assert.equal(plain[0], 0x02);
    assert.equal(plain.length, 21 + payload.length);
    assert.deepEqual(inflateRequest(parseRequest(plain), inflate), {
        kind: "transaction",
        path,
        keyType: "ed25519",
        payload,
    });
    assert.equal(encodeRequest({ kind: "publicKey", path, deflated: new Uint8Array(0) }).length, 21);
    // A bad length field, a lying length, or a flag on a public key is refused.
    const zeroLength = Uint8Array.from(message);
    zeroLength.set([0, 0, 0, 0], 21);
    assert.equal(parseRequest(zeroLength), null);
    const tooLong = Uint8Array.from(message);
    tooLong.set([0, 0x18, 0x6a, 0x01], 21); // 1 600 001
    assert.equal(parseRequest(tooLong), null);
    const lying = Uint8Array.from(message);
    lying.set([0, 0, 0x4e, 0x21], 21);
    assert.throws(() => inflateRequest(parseRequest(lying), inflate), /inflates to/);
    const keyFlag = encodeRequest({ kind: "publicKey", path });
    keyFlag[0] |= COMPRESSED_FLAG;
    assert.equal(parseRequest(keyFlag), null);
    assert.equal(parseRequest(message.subarray(0, 25)), null, "no compressed bytes");

    // Through the frames: what the phone does.
    const sender = new Sender(message, { sessionId: 0xc0ffee, fragmentSize: 500 });
    const receiver = new Receiver();
    let outcome;
    for (let s = 3; ; s++) {
        outcome = receiver.receive(sender.frame(s));
        if (outcome.kind === "complete") break;
    }
    assert.deepEqual(inflateRequest(parseRequest(outcome.message), inflate).payload, payload);
});

test("codes use the alphanumeric mode and render for a terminal", () => {
    const sender = new Sender(randomBytes(1000), { fragmentSize: 220 });
    const matrix = qrMatrix(sender.frame(0));
    assert.equal(matrix.size, 57, "version 10 holds a 220-byte fragment");
    const lines = renderTerminal(matrix);
    assert.equal(lines.length, (57 + 4) / 2 + 0.5);
    assert.ok(lines.every((line) => line.length === 61));
    assert.ok(qrMatrix(encodeResponse({ sessionId: 1, status: 0x9000, result: randomBytes(64) })).size <= 41);
});
