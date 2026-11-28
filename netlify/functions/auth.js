const fa = require("../fa");
const crypto = require("crypto");

const auth = fa.auth();
const rtdb = fa.database();
const fs = fa.firestore();

const encKey = process.env.auth_key;

if (!encKey) {
    throw new Error("Encryption Key is empty or not defined.");
}

const COLLECTION = "users";
const COOKIE_NAME = "skunkblox_token";
const TOKEN_SECRET = crypto
    .createHash("sha256")
    .update(encKey)
    .digest();

const ENCRYPTION_KEY = TOKEN_SECRET;
const TOKEN_MAX_DURATION = 30 * 24 * 60 * 60;
const KEY_PATTERN = /^[a-zA-Z0-9@._-]{8,128}$/;
const UID_PATTERN = /^\d{1,20}$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// --------------------------------------------------
// Utilities
// --------------------------------------------------

function response(statusCode, data, headers = {}) {
    return {
        statusCode,
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            ...headers
        },
        body: JSON.stringify(data)
    };
}

function getBody(event) {
    if (!event.body) return {};

    try {
        const body = event.isBase64Encoded
            ? Buffer.from(event.body, "base64").toString("utf8")
            : event.body;

        return JSON.parse(body);
    } catch {
        return null;
    }
}

function getQuery(event) {
    if (event.queryStringParameters) {
        return event.queryStringParameters;
    }

    const url = new URL(
        event.rawUrl || `https://localhost${event.path || "/"}`
    );

    return Object.fromEntries(url.searchParams);
}

function getPath(event) {
    const path = event.path || "/";

    return path
        .replace(/^\/\.netlify\/functions\/auth/, "")
        .replace(/^\/auth/, "")
        .replace(/\/+$/, "") || "/";
}

function getCookies(event) {
    const headers = event.headers || {};
    const cookieHeader =
        headers.cookie || headers.Cookie || "";

    const cookies = {};

    for (const part of cookieHeader.split(";")) {
        const index = part.indexOf("=");

        if (index === -1) continue;

        const name = part.slice(0, index).trim();
        const value = part.slice(index + 1).trim();

        cookies[name] = value;
    }

    return cookies;
}

function getAuthorization(event) {
    const headers = event.headers || {};

    return headers.authorization ||
        headers.Authorization ||
        "";
}

function getUserRef(uid) {
    return fs.collection(COLLECTION).doc(uid);
}

function sha256(value) {
    return crypto
        .createHash("sha256")
        .update(String(value))
        .digest("hex");
}

function safeEqual(a, b) {
    const first = Buffer.from(String(a));
    const second = Buffer.from(String(b));

    if (first.length !== second.length) return false;

    return crypto.timingSafeEqual(first, second);
}

function validUID(uid) {
    return typeof uid === "string" &&
        UID_PATTERN.test(uid);
}

function validSecurityKey(key) {
    return typeof key === "string" &&
        KEY_PATTERN.test(key);
}

function now() {
    return Math.floor(Date.now() / 1000);
}

// --------------------------------------------------
// AES-256-GCM
// --------------------------------------------------

function encryptKey(value) {
    const iv = crypto.randomBytes(12);

    const cipher = crypto.createCipheriv(
        "aes-256-gcm",
        ENCRYPTION_KEY,
        iv
    );

    const encrypted = Buffer.concat([
        cipher.update(value, "utf8"),
        cipher.final()
    ]);

    const tag = cipher.getAuthTag();

    return [
        "v1",
        iv.toString("base64url"),
        tag.toString("base64url"),
        encrypted.toString("base64url")
    ].join(".");
}

function decryptKey(value) {
    if (typeof value !== "string") {
        throw new Error("Invalid encrypted key.");
    }

    const parts = value.split(".");

    if (parts.length !== 4 || parts[0] !== "v1") {
        throw new Error("Invalid encrypted key format.");
    }

    const iv = Buffer.from(parts[1], "base64url");
    const tag = Buffer.from(parts[2], "base64url");
    const encrypted = Buffer.from(parts[3], "base64url");

    if (iv.length !== 12 || tag.length !== 16) {
        throw new Error("Invalid encryption parameters.");
    }

    const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        ENCRYPTION_KEY,
        iv
    );

    decipher.setAuthTag(tag);

    return Buffer.concat([
        decipher.update(encrypted),
        decipher.final()
    ]).toString("utf8");
}

// --------------------------------------------------
// Security key verification
// --------------------------------------------------

function verifySecurityKey(stored, provided) {
    try {
        const decrypted = decryptKey(stored);

        return safeEqual(decrypted, provided);
    } catch {
        return false;
    }
}

// --------------------------------------------------
// Temporary authentication tokens
// --------------------------------------------------

function createToken(uid, duration) {
    const issuedAt = now();

    const payload = {
        uid,
        iat: issuedAt,
        exp: issuedAt + duration,
        type: "skunkblox",
        nonce: crypto.randomBytes(16).toString("hex")
    };

    const encoded = Buffer
        .from(JSON.stringify(payload))
        .toString("base64url");

    const signature = crypto
        .createHmac("sha256", TOKEN_SECRET)
        .update(encoded)
        .digest("base64url");

    return `${encoded}.${signature}`;
}

function verifyToken(token) {
    try {
        if (typeof token !== "string") return null;

        const parts = token.split(".");

        if (parts.length !== 2) return null;

        const [encoded, signature] = parts;

        const expected = crypto
            .createHmac("sha256", TOKEN_SECRET)
            .update(encoded)
            .digest("base64url");

        if (!safeEqual(signature, expected)) return null;

        const payload = JSON.parse(
            Buffer.from(encoded, "base64url").toString("utf8")
        );

        if (
            payload.type !== "skunkblox" ||
            !validUID(payload.uid) ||
            !Number.isInteger(payload.exp) ||
            !Number.isInteger(payload.iat) ||
            payload.exp <= now() ||
            payload.iat > now() + 60 ||
            payload.exp - payload.iat > TOKEN_MAX_DURATION
        ) {
            return null;
        }

        return payload;
    } catch {
        return null;
    }
}

function parseAuthorization(event) {
    const authorization = getAuthorization(event);

    if (!authorization) return null;

    const match = authorization.match(
        /^(roblox|get|Bearer)\s+(.+)$/i
    );

    if (!match) return null;

    const scheme = match[1].toLowerCase();
    const value = match[2].trim();

    if (scheme === "bearer") {
        return {
            type: "token",
            value
        };
    }

    if (scheme === "get") {
        return {
            type: "recovery",
            uid: value
        };
    }

    const separator = value.indexOf(".");

    if (separator === -1) return null;

    const rawUID = value.slice(0, separator);
    const securityKey = value.slice(separator + 1);

    let uid = rawUID;

    // Token endpoint accepts Base64URL-encoded UIDs.
    // Other endpoints can use ordinary numeric UIDs.
    try {
        const decoded = Buffer
            .from(rawUID, "base64url")
            .toString("utf8");

        if (validUID(decoded)) {
            uid = decoded;
        }
    } catch {
        // Keep original UID.
    }

    return {
        type: "credentials",
        uid,
        securityKey
    };
}

// --------------------------------------------------
// Authentication middleware
// --------------------------------------------------

async function authenticate(event) {
    const authorization = parseAuthorization(event);

    // Temporary token in Authorization header.
    if (authorization?.type === "token") {
        const payload = verifyToken(authorization.value);

        if (!payload) return null;

        return {
            uid: payload.uid,
            method: "token"
        };
    }

    // Temporary token in HTTP-only cookie.
    const cookies = getCookies(event);

    if (cookies[COOKIE_NAME]) {
        const payload = verifyToken(cookies[COOKIE_NAME]);

        if (payload) {
            return {
                uid: payload.uid,
                method: "cookie"
            };
        }
    }

    // Permanent credential authentication.
    if (authorization?.type !== "credentials") {
        return null;
    }

    const { uid, securityKey } = authorization;

    if (!validUID(uid) || !validSecurityKey(securityKey)) {
        return null;
    }

    const snapshot = await getUserRef(uid).get();

    if (!snapshot.exists) return null;

    const user = snapshot.data();

    if (!verifySecurityKey(user.sk, securityKey)) {
        return null;
    }

    return {
        uid,
        method: "credentials"
    };
}

// --------------------------------------------------
// Account creation and login
// --------------------------------------------------

async function connect(event, body, query) {
    const mode = query.m;

    if (!["r", "l"].includes(mode)) {
        return response(400, {
            error: "INVALID_MODE",
            message: "Use ?m=r or ?m=l."
        });
    }

    const { uid, security_key, recovery_key } = body;

    if (!validUID(uid)) {
        return response(400, {
            error: "INVALID_UID"
        });
    }

    const ref = getUserRef(uid);
    const snapshot = await ref.get();

    // Account registration.
    if (mode === "r") {
        if (snapshot.exists) {
            return response(409, {
                error: "ACCOUNT_EXISTS"
            });
        }

        if (!validSecurityKey(security_key)) {
            return response(400, {
                error: "INVALID_SECURITY_KEY",
                message: "Security key must contain 8-128 allowed characters."
            });
        }

        const timestamp = now();

        const profile = {
            uid,
            name: typeof body.name === "string"
                ? body.name.slice(0, 100)
                : "",
            nick: typeof body.nick === "string"
                ? body.nick.slice(0, 100)
                : "",
            reg: typeof body.reg === "string"
                ? body.reg.slice(0, 100)
                : "",

            sk: encryptKey(security_key),

            rec_enabled: false,
            rec_keys: {},

            made_at: timestamp,
            updated_at: timestamp
        };

        await fs.runTransaction(async transaction => {
            const current = await transaction.get(ref);

            if (current.exists) {
                throw new Error("ACCOUNT_EXISTS");
            }

            transaction.create(ref, profile);
        });

        return response(201, {
            success: true,
            message: "SkunkBlox account created.",
            uid,
            made_at: timestamp
        });
    }

    // Account login.
    if (!snapshot.exists) {
        return response(404, {
            error: "ACCOUNT_NOT_FOUND"
        });
    }

    const user = snapshot.data();

    // Recovery-key login.
    if (recovery_key !== undefined) {
        if (typeof recovery_key !== "string") {
            return response(400, {
                error: "INVALID_RECOVERY_KEY"
            });
        }

        const hash = sha256(recovery_key);
        const recoveryEntry = user.rec_keys?.[hash];

        if (
            !user.rec_enabled ||
            !recoveryEntry ||
            now() - recoveryEntry.ts > 365 * 24 * 60 * 60
        ) {
            return response(401, {
                error: "INVALID_RECOVERY_KEY"
            });
        }

        return response(200, {
            success: true,
            uid,
            recovery_authenticated: true,
            message: "Recovery key verified. Use /sk/ to change your security key."
        });
    }

    if (!validSecurityKey(security_key)) {
        return response(400, {
            error: "INVALID_SECURITY_KEY"
        });
    }

    if (!verifySecurityKey(user.sk, security_key)) {
        return response(401, {
            error: "INVALID_CREDENTIALS"
        });
    }

    return response(200, {
        success: true,
        message: "Successfully signed in.",
        uid,
        user: {
            name: user.name || "",
            nick: user.nick || "",
            reg: user.reg || ""
        }
    });
}

// --------------------------------------------------
// Token endpoint
// --------------------------------------------------

async function token(event, body) {
    const session = await authenticate(event);

    if (!session) {
        return response(401, {
            error: "UNAUTHORIZED"
        });
    }

    const t = body.t || {};

    const units = {
        mo: 30 * 24 * 60 * 60,
        d: 24 * 60 * 60,
        h: 60 * 60,
        m: 60,
        s: 1
    };

    let duration = 0;

    for (const [key, multiplier] of Object.entries(units)) {
        const value = t[key] ?? 0;

        if (
            !Number.isInteger(value) ||
            value < 0 ||
            value > 100000
        ) {
            return response(400, {
                error: "INVALID_DURATION"
            });
        }

        duration += value * multiplier;
    }

    if (duration < 1 || duration > TOKEN_MAX_DURATION) {
        return response(400, {
            error: "INVALID_DURATION",
            message: "Token duration must be between 1 second and 30 days."
        });
    }

    const issuedToken = createToken(
        session.uid,
        duration
    );

    return response(200, {
        success: true,
        uid: session.uid,
        token: issuedToken,
        token_type: "Bearer",
        expires_in: duration,
        expires_at: now() + duration
    }, {
        "Set-Cookie":
            `${COOKIE_NAME}=${issuedToken}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${duration}`
    });
}

// --------------------------------------------------
// Email endpoint
// --------------------------------------------------

async function email(event, body) {
    const session = await authenticate(event);

    if (!session) {
        return response(401, {
            error: "UNAUTHORIZED"
        });
    }

    const ref = getUserRef(session.uid);
    const snapshot = await ref.get();

    if (!snapshot.exists) {
        return response(404, {
            error: "ACCOUNT_NOT_FOUND"
        });
    }

    const method = event.httpMethod.toUpperCase();

    if (method === "GET") {
        return response(200, {
            success: true,
            email: snapshot.data().email || null
        });
    }

    if (method === "POST") {
        const address = body.e;

        if (
            typeof address !== "string" ||
            address.length > 254 ||
            !EMAIL_PATTERN.test(address)
        ) {
            return response(400, {
                error: "INVALID_EMAIL"
            });
        }

        await ref.update({
            email: address.toLowerCase(),
            updated_at: now()
        });

        return response(200, {
            success: true,
            message: "Email updated."
        });
    }

    if (method === "PATCH") {
        await ref.update({
            email: fa.firestore.FieldValue.delete(),
            updated_at: now()
        });

        return response(200, {
            success: true,
            message: "Email removed."
        });
    }

    return response(405, {
        error: "METHOD_NOT_ALLOWED"
    });
}

// --------------------------------------------------
// Security key management
// --------------------------------------------------

async function securityKey(event, body, action) {
    const method = event.httpMethod.toUpperCase();

    if (method !== "POST") {
        return response(405, {
            error: "METHOD_NOT_ALLOWED"
        });
    }

    // Recovery authentication is intentionally separate
    // from ordinary account authentication.
    if (action === "recover") {
        const authorization = parseAuthorization(event);

        if (
            !authorization ||
            authorization.type !== "recovery" ||
            !validUID(authorization.uid)
        ) {
            return response(401, {
                error: "INVALID_RECOVERY_AUTHORIZATION"
            });
        }

        const uid = authorization.uid;
        const { recovery_id, security_key } = body;

        if (
            typeof recovery_id !== "string" ||
            !/^\d{12}$/.test(recovery_id) ||
            !validSecurityKey(security_key)
        ) {
            return response(400, {
                error: "INVALID_RECOVERY_DATA"
            });
        }

        const ref = getUserRef(uid);

        const result = await fs.runTransaction(async transaction => {
            const snapshot = await transaction.get(ref);

            if (!snapshot.exists) return false;

            const user = snapshot.data();

            if (!user.rec_enabled) return false;

            const hash = sha256(recovery_id);
            const recovery = user.rec_keys?.[hash];

            if (
                !recovery ||
                now() - recovery.ts > 365 * 24 * 60 * 60
            ) {
                return false;
            }

            const updatedKeys = { ...user.rec_keys };
            delete updatedKeys[hash];

            transaction.update(ref, {
                sk: encryptKey(security_key),
                rec_keys: updatedKeys,
                updated_at: now()
            });

            return true;
        });

        if (!result) {
            return response(401, {
                error: "RECOVERY_FAILED"
            });
        }

        return response(200, {
            success: true,
            message: "Security key recovered successfully."
        });
    }

    // Ordinary security key change.
    const session = await authenticate(event);

    if (!session) {
        return response(401, {
            error: "UNAUTHORIZED"
        });
    }

    const {
        old_key,
        new_key,
        retype_key
    } = body;

    if (
        !validSecurityKey(old_key) ||
        !validSecurityKey(new_key) ||
        new_key !== retype_key
    ) {
        return response(400, {
            error: "INVALID_SECURITY_KEY",
            message: "Check your old key, new key and confirmation."
        });
    }

    if (old_key === new_key) {
        return response(400, {
            error: "SAME_SECURITY_KEY"
        });
    }

    const ref = getUserRef(session.uid);

    const result = await fs.runTransaction(async transaction => {
        const snapshot = await transaction.get(ref);

        if (!snapshot.exists) return "NOT_FOUND";

        const user = snapshot.data();

        if (!verifySecurityKey(user.sk, old_key)) {
            return "INVALID_OLD_KEY";
        }

        transaction.update(ref, {
            sk: encryptKey(new_key),
            updated_at: now()
        });

        return "OK";
    });

    if (result === "NOT_FOUND") {
        return response(404, {
            error: "ACCOUNT_NOT_FOUND"
        });
    }

    if (result === "INVALID_OLD_KEY") {
        return response(401, {
            error: "INVALID_OLD_KEY"
        });
    }

    return response(200, {
        success: true,
        message: "Security key changed successfully."
    });
}

// --------------------------------------------------
// Recovery key management
// --------------------------------------------------

async function recoveryKeys(event, body) {
    const method = event.httpMethod.toUpperCase();

    if (method !== "GET" && method !== "POST") {
        return response(405, {
            error: "METHOD_NOT_ALLOWED"
        });
    }

    const session = await authenticate(event);

    if (!session) {
        return response(401, {
            error: "UNAUTHORIZED"
        });
    }

    const ref = getUserRef(session.uid);

    if (method === "GET") {
        const snapshot = await ref.get();

        if (!snapshot.exists) {
            return response(404, {
                error: "ACCOUNT_NOT_FOUND"
            });
        }

        const user = snapshot.data();

        return response(200, {
            success: true,
            rec_enabled: user.rec_enabled === true,
            recovery_keys: Object.values(user.rec_keys || {})
                .map(item => ({
                    ts: item.ts
                }))
        });
    }

    if (body.enabled !== true && body.enabled !== false) {
        return response(400, {
            error: "INVALID_RECOVERY_SETTING",
            message: "Provide enabled: true or false."
        });
    }

    if (body.enabled === false) {
        await ref.update({
            rec_enabled: false,
            rec_keys: {},
            updated_at: now()
        });

        return response(200, {
            success: true,
            rec_enabled: false,
            message: "Recovery keys disabled and invalidated."
        });
    }

    const recoveryId = crypto
        .randomInt(100000000000, 1000000000000)
        .toString();

    const hash = sha256(recoveryId);

    await fs.runTransaction(async transaction => {
        const snapshot = await transaction.get(ref);

        if (!snapshot.exists) {
            throw new Error("ACCOUNT_NOT_FOUND");
        }

        transaction.update(ref, {
            rec_enabled: true,
            [`rec_keys.${hash}`]: {
                ts: now()
            },
            updated_at: now()
        });
    });

    // The plaintext recovery key is returned only once.
    return response(201, {
        success: true,
        rec_enabled: true,
        recovery_key: recoveryId,
        message: "Save this recovery key securely. It will not be shown again."
    });
}

// --------------------------------------------------
// Main handler
// --------------------------------------------------

exports.handler = async (event) => {
    try {
        const path = getPath(event);
        const method = event.httpMethod.toUpperCase();
        const body = getBody(event);
        const query = getQuery(event);

        if (body === null) {
            return response(400, {
                error: "INVALID_JSON"
            });
        }

        // POST /connect?m=r
        // POST /connect?m=l
        if (path === "/connect" && method === "POST") {
            return await connect(event, body, query);
        }

        // POST /token
        if (path === "/token" && method === "POST") {
            return await token(event, body);
        }

        // GET /email
        // POST /email
        // PATCH /email
        if (path === "/email") {
            return await email(event, body);
        }

        // POST /sk/change
        // POST /sk/recover
        if (path === "/sk/change") {
            return await securityKey(event, body, "change");
        }

        if (path === "/sk/recover") {
            return await securityKey(event, body, "recover");
        }

        // GET /rk
        // POST /rk
        if (path === "/rk") {
            return await recoveryKeys(event, body);
        }

        return response(404, {
            error: "ENDPOINT_NOT_FOUND",
            path
        });
    } catch (error) {
        console.error("[SkunkBlox Auth]", error);

        if (error.message === "ACCOUNT_EXISTS") {
            return response(409, {
                error: "ACCOUNT_EXISTS"
            });
        }

        if (error.message === "ACCOUNT_NOT_FOUND") {
            return response(404, {
                error: "ACCOUNT_NOT_FOUND"
            });
        }

        return response(500, {
            error: "INTERNAL_SERVER_ERROR"
        });
    }
};
