-- crypto.lua (Versión de alto rendimiento 100% Lua puro para a-Shell)
local base64 = require("base64")
local dkjson = require("dkjson")

local crypto = {}

math.randomseed(os.time() ~ math.floor(os.clock() * 1000000) ~ tonumber(tostring({}):match("0x(%x+)") or 12345, 16))

local function rotr32(x, n)
    return ((x >> n) | (x << (32 - n))) & 0xffffffff
end

local function rotl32(x, n)
    return ((x << n) | (x >> (32 - n))) & 0xffffffff
end

local function to_hex(bin)
    return (bin:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function from_hex(hex)
    return (hex:gsub("..", function(cc) return string.char(tonumber(cc, 16)) end))
end

-- ========================================================================
-- 1. SHA-256 Y SHA-1 OPTIMIZADOS
-- ========================================================================
local K256 = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
}

local function sha256_bin(msg)
    msg = tostring(msg)
    local len = #msg
    local pad_len = 64 - ((len + 9) % 64)
    if pad_len == 64 then pad_len = 0 end
    msg = msg .. "\x80" .. string.rep("\0", pad_len) .. string.pack(">I8", len * 8)

    local h0, h1, h2, h3 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    local h4, h5, h6, h7 = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

    local w = {}
    for chunk = 1, #msg, 64 do
        w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8],
        w[9], w[10], w[11], w[12], w[13], w[14], w[15], w[16] =
            string.unpack(">I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4", msg, chunk)

        for i = 17, 64 do
            local w15, w2 = w[i - 15], w[i - 2]
            local s0 = (((w15 >> 7) | (w15 << 25)) ~ ((w15 >> 18) | (w15 << 14)) ~ (w15 >> 3)) & 0xffffffff
            local s1 = (((w2 >> 17) | (w2 << 15)) ~ ((w2 >> 19) | (w2 << 13)) ~ (w2 >> 10)) & 0xffffffff
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
        end

        local a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
        for i = 1, 64 do
            local S1 = (((e >> 6) | (e << 26)) ~ ((e >> 11) | (e << 21)) ~ ((e >> 25) | (e << 7))) & 0xffffffff
            local ch = (e & f) ~ ((~e) & g)
            local temp1 = (h + S1 + ch + K256[i] + w[i]) & 0xffffffff
            local S0 = (((a >> 2) | (a << 30)) ~ ((a >> 13) | (a << 19)) ~ ((a >> 22) | (a << 10))) & 0xffffffff
            local maj = (a & b) ~ (a & c) ~ (b & c)
            local temp2 = (S0 + maj) & 0xffffffff

            h, g, f = g, f, e
            e = (d + temp1) & 0xffffffff
            d, c, b = c, b, a
            a = (temp1 + temp2) & 0xffffffff
        end

        h0, h1, h2, h3 = (h0 + a) & 0xffffffff, (h1 + b) & 0xffffffff, (h2 + c) & 0xffffffff, (h3 + d) & 0xffffffff
        h4, h5, h6, h7 = (h4 + e) & 0xffffffff, (h5 + f) & 0xffffffff, (h6 + g) & 0xffffffff, (h7 + h) & 0xffffffff
    end

    return string.pack(">I4I4I4I4I4I4I4I4", h0, h1, h2, h3, h4, h5, h6, h7)
end

local function sha1_bin(msg)
    msg = tostring(msg)
    local len = #msg
    local pad_len = 64 - ((len + 9) % 64)
    if pad_len == 64 then pad_len = 0 end
    msg = msg .. "\x80" .. string.rep("\0", pad_len) .. string.pack(">I8", len * 8)

    local h0, h1, h2, h3, h4 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0
    local w = {}
    for chunk = 1, #msg, 64 do
        w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8],
        w[9], w[10], w[11], w[12], w[13], w[14], w[15], w[16] =
            string.unpack(">I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4", msg, chunk)

        for i = 17, 80 do
            w[i] = rotl32(w[i - 3] ~ w[i - 8] ~ w[i - 14] ~ w[i - 16], 1)
        end

        local a, b, c, d, e = h0, h1, h2, h3, h4
        for i = 1, 80 do
            local f, k
            if i <= 20 then
                f = (b & c) | ((~b) & d); k = 0x5a827999
            elseif i <= 40 then
                f = b ~ c ~ d; k = 0x6ed9eba1
            elseif i <= 60 then
                f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc
            else
                f = b ~ c ~ d; k = 0xca62c1d6
            end
            local temp = (rotl32(a, 5) + f + e + k + w[i]) & 0xffffffff
            e, d, c, b, a = d, c, rotl32(b, 30), a, temp
        end

        h0, h1, h2, h3, h4 = (h0 + a) & 0xffffffff, (h1 + b) & 0xffffffff, (h2 + c) & 0xffffffff, (h3 + d) & 0xffffffff, (h4 + e) & 0xffffffff
    end

    return string.pack(">I4I4I4I4I4", h0, h1, h2, h3, h4)
end

function crypto.sha256(datos) return to_hex(sha256_bin(datos)) end
function crypto.sha1(datos)   return to_hex(sha1_bin(datos)) end

function crypto.hash_file(alg, ruta)
    local f = io.open(ruta, "rb")
    if not f then return nil, "no se pudo abrir archivo" end
    local data = f:read("*a")
    f:close()
    if alg:lower() == "sha1" then return crypto.sha1(data) end
    return crypto.sha256(data)
end

-- ========================================================================
-- 2. HMAC Y PBKDF2 CON PADDING PRE-CALCULADO (ALTA VELOCIDAD)
-- ========================================================================
local function preparar_hmac_pads(hash_fn, key)
    key = tostring(key)
    if #key > 64 then key = hash_fn(key) end
    if #key < 64 then key = key .. string.rep("\0", 64 - #key) end
    local o_pad, i_pad = {}, {}
    for i = 1, 64 do
        local b = key:byte(i)
        o_pad[i] = string.char(b ~ 0x5c)
        i_pad[i] = string.char(b ~ 0x36)
    end
    return table.concat(o_pad), table.concat(i_pad)
end

local function hmac_raw(hash_fn, key, msg)
    local opad, ipad = preparar_hmac_pads(hash_fn, key)
    return hash_fn(opad .. hash_fn(ipad .. tostring(msg)))
end

function crypto.hmac_sha256(clave, datos)
    return to_hex(hmac_raw(sha256_bin, clave, datos))
end

local function pbkdf2_raw(password, salt, iter, dklen)
    iter = iter or 500
    dklen = dklen or 32
    local opad, ipad = preparar_hmac_pads(sha256_bin, password)
    local blocks = math.ceil(dklen / 32)
    local out = {}

    for b = 1, blocks do
        local u = sha256_bin(opad .. sha256_bin(ipad .. salt .. string.pack(">I4", b)))
        local t1, t2, t3, t4, t5, t6, t7, t8 = string.unpack(">I4I4I4I4I4I4I4I4", u)
        for _ = 2, iter do
            u = sha256_bin(opad .. sha256_bin(ipad .. u))
            local u1, u2, u3, u4, u5, u6, u7, u8 = string.unpack(">I4I4I4I4I4I4I4I4", u)
            t1, t2, t3, t4 = t1 ~ u1, t2 ~ u2, t3 ~ u3, t4 ~ u4
            t5, t6, t7, t8 = t5 ~ u5, t6 ~ u6, t7 ~ u7, t8 ~ u8
        end
        out[b] = string.pack(">I4I4I4I4I4I4I4I4", t1, t2, t3, t4, t5, t6, t7, t8)
    end
    return table.concat(out):sub(1, dklen)
end

function crypto.pbkdf2(password, salt, iter, bytes)
    salt = salt or crypto.random_bytes(16)
    return to_hex(pbkdf2_raw(password, salt, iter or 500, bytes or 32)), to_hex(salt)
end

-- ========================================================================
-- 3. BYTES ALEATORIOS Y UUID V4
-- ========================================================================
function crypto.random_bytes(n)
    local t = {}
    for i = 1, (n or 16) do
        t[i] = string.char(math.random(0, 255))
    end
    return table.concat(t)
end

function crypto.random_hex(n)
    return to_hex(crypto.random_bytes(n or 16))
end

function crypto.uuid()
    local b = { crypto.random_bytes(16):byte(1, 16) }
    b[7] = (b[7] & 0x0f) | 0x40
    b[9] = (b[9] & 0x3f) | 0x80
    return string.format("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", table.unpack(b))
end

-- ========================================================================
-- 4. CIFRADO SIMÉTRICO AUTENTICADO (PBKDF2 + SHA256-CTR + HMAC-SHA256)
-- ========================================================================
local function keystream(enc_key, iv, length)
    local out = {}
    local blocks = math.ceil(length / 32)
    local prefix = enc_key .. iv
    for i = 1, blocks do
        out[i] = sha256_bin(prefix .. string.pack(">I4", i))
    end
    return table.concat(out):sub(1, length)
end

function crypto.encrypt(texto, password)
    texto = tostring(texto)
    local salt = crypto.random_bytes(16)
    local iv   = crypto.random_bytes(16)
    local keys = pbkdf2_raw(password, salt, 500, 64)
    local enc_key, mac_key = keys:sub(1, 32), keys:sub(33, 64)

    local ks = keystream(enc_key, iv, #texto)
    local cipher = {}
    for i = 1, #texto do
        cipher[i] = string.char(texto:byte(i) ~ ks:byte(i))
    end
    local cipher_bin = table.concat(cipher)
    local tag = hmac_raw(sha256_bin, mac_key, salt .. iv .. cipher_bin)

    return base64.encode(salt .. iv .. tag .. cipher_bin)
end

function crypto.decrypt(texto_b64, password)
    local ok, raw = pcall(base64.decode, texto_b64)
    if not ok or not raw or #raw < 64 then
        return nil, "datos corruptos"
    end
    local salt = raw:sub(1, 16)
    local iv   = raw:sub(17, 32)
    local tag  = raw:sub(33, 64)
    local cipher_bin = raw:sub(65)

    local keys = pbkdf2_raw(password, salt, 500, 64)
    local enc_key, mac_key = keys:sub(1, 32), keys:sub(33, 64)

    if hmac_raw(sha256_bin, mac_key, salt .. iv .. cipher_bin) ~= tag then
        return nil, "clave incorrecta o datos alterados"
    end

    local ks = keystream(enc_key, iv, #cipher_bin)
    local plain = {}
for i = 1, #cipher_bin do
plain[i] = string.char(cipher_bin:byte(i) ~ ks:byte(i))
end
return table.concat(plain)
end
-- ========================================================================
-- 5. RSA ASIMÉTRICO OPTIMIZADO (BASE 2^30 + CRIBA DE PRIMOS)
-- ========================================================================
local BITS_LIMB = 30
local BASE = 0x40000000 -- 2^30 (30*30 = 60 bits < 63 bits max integer en Lua 64-bit)
local MASK = 0x3fffffff
local function bi_trim(a)
while #a > 1 and a[#a] == 0 do table.remove(a) end
return a
end
local function bi_from_bytes(bin)
local res, acc, bits = {}, 0, 0
for i = #bin, 1, -1 do
acc = acc | (bin:byte(i) << bits)
bits = bits + 8
if bits >= BITS_LIMB then
table.insert(res, acc & MASK)
acc = acc >> BITS_LIMB
bits = bits - BITS_LIMB
end
end
if acc > 0 or #res == 0 then table.insert(res, acc) end
return bi_trim(res)
end
local function bi_to_bytes(a)
local bytes, acc, bits = {}, 0, 0
for i = 1, #a do
acc = acc | (a[i] << bits)
bits = bits + BITS_LIMB
while bits >= 8 do
table.insert(bytes, 1, string.char(acc & 0xff))
acc = acc >> 8
bits = bits - 8
end
end
while acc > 0 do
table.insert(bytes, 1, string.char(acc & 0xff))
acc = acc >> 8
end
local s = table.concat(bytes):gsub("^\0+", "")
return s == "" and "\0" or s
end
local function bi_cmp(a, b)
if #a ~= #b then return #a > #b and 1 or -1 end
for i = #a, 1, -1 do
if a[i] ~= b[i] then return a[i] > b[i] and 1 or -1 end
end
return 0
end
local function bi_add(a, b)
local res, carry, n = {}, 0, math.max(#a, #b)
for i = 1, n do
local s = (a[i] or 0) + (b[i] or 0) + carry
res[i] = s & MASK
carry = s >> BITS_LIMB
end
if carry > 0 then res[n + 1] = carry end
return res
end
local function bi_sub(a, b)
local res, borrow = {}, 0
for i = 1, #a do
local d = a[i] - (b[i] or 0) - borrow
if d < 0 then d = d + BASE; borrow = 1 else borrow = 0 end
res[i] = d
end
return bi_trim(res)
end
local function bi_mul(a, b)
local na, nb = #a, #b
local res = {}
for i = 1, na + nb do res[i] = 0 end
for i = 1, na do
local ai, carry = a[i], 0
for j = 1, nb do
local p = ai * b[j] + res[i + j - 1] + carry
res[i + j - 1] = p & MASK
carry = p >> BITS_LIMB
end
res[i + nb] = res[i + nb] + carry
end
return bi_trim(res)
end
local function bi_mod(a, m)
if bi_cmp(a, m) < 0 then return a end
local rem = { 0 }
for i = #a, 1, -1 do
local limb = a[i]
for bit = BITS_LIMB - 1, 0, -1 do
rem = bi_add(rem, rem)
if ((limb >> bit) & 1) == 1 then rem[1] = rem[1] | 1 end
if bi_cmp(rem, m) >= 0 then rem = bi_sub(rem, m) end
end
end
return rem
end
local function bi_modpow(base, exp, mod)
local res = { 1 }
base = bi_mod(base, mod)
for i = 1, #exp do
local limb = exp[i]
local max_bit = (i == #exp) and (31 - 0) or (BITS_LIMB - 1)
for bit = 0, BITS_LIMB - 1 do
if ((limb >> bit) & 1) == 1 then
res = bi_mod(bi_mul(res, base), mod)
end
if i < #exp or (limb >> (bit + 1)) > 0 then
base = bi_mod(bi_mul(base, base), mod)
else
break
end
end
end
return res
end
local function bi_modinv(e, phi)
local t, newt = { 0 }, { 1 }
local t_neg, newt_neg = false, false
local r, newr = phi, e
while not (#newr == 1 and newr[1] == 0) do
local q, rem = { 0 }, { 0 }
for i = #r, 1, -1 do
local limb = r[i]
for bit = BITS_LIMB - 1, 0, -1 do
q = bi_add(q, q)
rem = bi_add(rem, rem)
if ((limb >> bit) & 1) == 1 then rem[1] = rem[1] | 1 end
if bi_cmp(rem, newr) >= 0 then
rem = bi_sub(rem, newr)
q[1] = q[1] | 1
end
end
end
r, newr = newr, rem
local prod = bi_mul(q, newt)
local next_t, next_neg
if t_neg == newt_neg then
if bi_cmp(t, prod) >= 0 then
next_t, next_neg = bi_sub(t, prod), t_neg
else
next_t, next_neg = bi_sub(prod, t), not t_neg
end
else
next_t, next_neg = bi_add(t, prod), t_neg
end
t, t_neg, newt, newt_neg = newt, newt_neg, next_t, next_neg
end
if t_neg then t = bi_sub(phi, t) end
return t
end
local PRIMOS_CHICOS = {
3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149
}
local function divisible_por_primo_chico(n)
for _, p in ipairs(PRIMOS_CHICOS) do
local rem = 0
for i = #n, 1, -1 do
rem = ((rem << BITS_LIMB) + n[i]) % p
end
if rem == 0 then return true end
end
return false
end
local function es_primo_probable(n)
if (n[1] & 1) == 0 then return false end
local n1 = bi_sub(n, { 1 })
local d = n1
local s = 0
while (d[1] & 1) == 0 do
local res, carry = {}, 0
for i = #d, 1, -1 do
local cur = d[i] + (carry << BITS_LIMB)
res[i] = cur >> 1
carry = cur & 1
end
d = bi_trim(res)
s = s + 1
end
for _, a_val in ipairs({ 2, 3, 5, 7 }) do
local x = bi_modpow({ a_val }, d, n)
if not ((#x == 1 and x[1] == 1) or bi_cmp(x, n1) == 0) then
local comp = true
for _ = 1, s - 1 do
x = bi_mod(bi_mul(x, x), n)
if bi_cmp(x, n1) == 0 then comp = false; break end
end
if comp then return false end
end
end
return true
end
local function generar_primo(bits)
local bytes = math.ceil(bits / 8)
while true do
local raw = { crypto.random_bytes(bytes):byte(1, bytes) }
raw[1] = raw[1] | 0xc0
raw[#raw] = raw[#raw] | 0x01
local cand = bi_from_bytes(string.char(table.unpack(raw)))
if not divisible_por_primo_chico(cand) and es_primo_probable(cand) then
return cand
end
end
end
function crypto.rsa_generate_keys(bits)
bits = tonumber(bits) or 512
local half = math.floor(bits / 2)
local e = { 65537 }
local p = generar_primo(half)
local q = generar_primo(half)
local n = bi_mul(p, q)
local phi = bi_mul(bi_sub(p, { 1 }), bi_sub(q, { 1 }))
local d = bi_modinv(e, phi)
local n_b64 = base64.encode(bi_to_bytes(n))
local pub  = base64.encode(dkjson.encode({ n = n_b64, e = "AQAB" }))
local priv = base64.encode(dkjson.encode({ n = n_b64, d = base64.encode(bi_to_bytes(d)) }))
return priv, pub
end
function crypto.rsa_encrypt(texto, pub_key)
local k = dkjson.decode(base64.decode(pub_key))
if not k or not k.n then return nil, "llave pública inválida" end
local m = bi_from_bytes(tostring(texto))
local n = bi_from_bytes(base64.decode(k.n))
if bi_cmp(m, n) >= 0 then return nil, "texto demasiado largo para RSA directo (usa hybrid_encrypt)" end
local c = bi_modpow(m, bi_from_bytes(base64.decode(k.e)), n)
return base64.encode(bi_to_bytes(c))
end
function crypto.rsa_decrypt(cifrado_b64, priv_key)
local k = dkjson.decode(base64.decode(priv_key))
if not k or not k.n then return nil, "llave privada inválida" end
local c = bi_from_bytes(base64.decode(cifrado_b64))
local m = bi_modpow(c, bi_from_bytes(base64.decode(k.d)), bi_from_bytes(base64.decode(k.n)))
return bi_to_bytes(m)
end
function crypto.hybrid_encrypt(texto_largo, pub_key)
local clave_sesion = crypto.random_hex(24)
local clave_cifrada, err = crypto.rsa_encrypt(clave_sesion, pub_key)
if not clave_cifrada then return nil, err end
local datos_cifrados = crypto.encrypt(texto_largo, clave_sesion)
return base64.encode(dkjson.encode({ k = clave_cifrada, d = datos_cifrados }))
end
function crypto.hybrid_decrypt(paquete_b64, priv_key)
local p = dkjson.decode(base64.decode(paquete_b64))
if not p or not p.k then return nil, "paquete inválido" end
local clave_sesion, err = crypto.rsa_decrypt(p.k, priv_key)
if not clave_sesion then return nil, err end
return crypto.decrypt(p.d, clave_sesion)
end
-- ========================================================================
-- 6. JWT (HS256) Y 2FA / TOTP EN LUA PURO
-- ========================================================================
local function b64url_encode(str)
return base64.encode(str):gsub("%+", "-"):gsub("/", "_"):gsub("=+$", "")
end
local function b64url_decode(str)
local s = str:gsub("-", "+"):gsub("_", "/")
local pad = #s % 4
if pad > 0 then s = s .. string.rep("=", 4 - pad) end
return base64.decode(s)
end
function crypto.jwt_encode(payload_tbl, secret)
local h_b64 = b64url_encode(dkjson.encode({ alg = "HS256", typ = "JWT" }))
local p_b64 = b64url_encode(dkjson.encode(payload_tbl))
local msg = h_b64 .. "." .. p_b64
local sig = b64url_encode(hmac_raw(sha256_bin, secret, msg))
return msg .. "." .. sig
end
function crypto.jwt_decode(token, secret)
local h_b64, p_b64, s_b64 = token:match("^([^%.]+)%.([^%.]+)%.([^%.]+)$")
if not h_b64 then return nil, "formato JWT inválido" end
local payload = dkjson.decode(b64url_decode(p_b64))
if not payload then return nil, "payload JWT inválido" end
if secret then
local esperado = b64url_encode(hmac_raw(sha256_bin, secret, h_b64 .. "." .. p_b64))
if esperado ~= s_b64 then return nil, "firma JWT inválida" end
end
if payload.exp and os.time() > tonumber(payload.exp) then
return nil, "token JWT expirado"
end
return payload
end
local function base32_decode(str)
local alfabeto = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
str = str:upper():gsub("[^A-Z2-7]", "")
local bits = ""
for i = 1, #str do
local val = alfabeto:find(str:sub(i, i), 1, true) - 1
for b = 4, 0, -1 do bits = bits .. ((val >> b) & 1) end
end
local bytes = {}
for i = 1, #bits - 7, 8 do
table.insert(bytes, string.char(tonumber(bits:sub(i, i + 7), 2)))
end
return table.concat(bytes)
end
function crypto.totp(secret_base32, timestamp)
local key = base32_decode(secret_base32)
local counter = math.floor((timestamp or os.time()) / 30)
local hmac_bin = hmac_raw(sha1_bin, key, string.pack(">I8", counter))
local offset = (hmac_bin:byte(20) & 0x0f) + 1
local code = (string.unpack(">I4", hmac_bin, offset) & 0x7fffffff) % 1000000
return string.format("%06d", code)
end

return crypto