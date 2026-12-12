-- lsqlite3.lua (Completo para a-Shell con transacciones en bloque e iteradores de PC)
local dkjson = require("dkjson")

local sqlite3 = {
    OK = 0,
    ERROR = 1,
    BUSY = 5,
    ROW = 100,
    DONE = 101
}

local function esc(s)
    return tostring(s):gsub("'", "'\\''")
end

local contador_tmp = 0
local function crear_tmp()
    contador_tmp = contador_tmp + 1
    local dir = (os.getenv("TMPDIR") or "."):gsub("/$", "")
    return string.format("%s/.lua_sql_%d_%d_%d", dir, os.time(), math.random(10000, 99999), contador_tmp)
end

local function formatear_valor_sql(v)
    if v == nil then
        return "NULL"
    elseif type(v) == "number" then
        return tostring(v)
    elseif type(v) == "boolean" then
        return v and "1" or "0"
    else
        return "'" .. tostring(v):gsub("'", "''") .. "'"
    end
end

local DB = {}
DB.__index = DB

local STMT = {}
STMT.__index = STMT

function sqlite3.open(filename)
    local self = setmetatable({
        filename = filename or ":memory:",
        is_open = true,
        last_err = "",
        _in_tx = false,
        _tx_buffer = {},
        _last_rowid = 0,
        _last_changes = 0
    }, DB)
    return self
end

function sqlite3.open_memory()
    local tmp = crear_tmp() .. ".db"
    local db = sqlite3.open(tmp)
    db._is_temp_mem = true
    return db
end

function DB:isopen() return self.is_open end
function DB:errmsg() return self.last_err end
function DB:last_insert_rowid() return self._last_rowid end
function DB:changes() return self._last_changes end

function DB:close()
    if self._in_tx then self:rollback() end
    self.is_open = false
    if self._is_temp_mem and self.filename then
        os.remove(self.filename)
    end
    return sqlite3.OK
end

---------------------------------------------------------------------------
-- TRANSACCIONES EN BLOQUE (Alta velocidad en iOS / a-Shell)
---------------------------------------------------------------------------
function DB:begin()
    if not self.is_open then return sqlite3.ERROR, "base de datos cerrada" end
    self._in_tx = true
    self._tx_buffer = {}
    return sqlite3.OK
end

function DB:rollback()
    self._in_tx = false
    self._tx_buffer = {}
    return sqlite3.OK
end

function DB:commit()
    if not self._in_tx then return sqlite3.ERROR, "no hay transacción activa" end
    local bloque = "BEGIN TRANSACTION;\n" .. table.concat(self._tx_buffer, ";\n") .. ";\nCOMMIT;"
    self._in_tx = false
    self._tx_buffer = {}
    return self:exec(bloque)
end

-- Helper seguro: ejecuta una función dentro de BEGIN/COMMIT y hace ROLLBACK si hay error
function DB:transaction(fn)
    self:begin()
    local ok, err = pcall(fn, self)
    if not ok then
        self:rollback()
        return nil, err
    end
    local rc, commit_err = self:commit()
    if rc ~= sqlite3.OK then
        return nil, commit_err
    end
    return true
end

---------------------------------------------------------------------------
-- EJECUCIÓN DE CONSULTAS
---------------------------------------------------------------------------
function DB:exec(sql)
    if not self.is_open then return sqlite3.ERROR, "base de datos cerrada" end

    -- Si hay una transacción abierta, encolamos la sentencia en lugar de abrir sqlite3
    if self._in_tx then
        table.insert(self._tx_buffer, sql)
        return sqlite3.OK
    end

    local f_sql = crear_tmp() .. ".sql"
    local f = io.open(f_sql, "w")
    if not f then return sqlite3.ERROR, "no se pudo crear archivo SQL temporal" end

    -- Agregamos consulta de metadatos al final para actualizar rowid y changes
    f:write(sql .. ";\nSELECT last_insert_rowid() AS _rid, changes() AS _chg;")
    f:close()

    local cmd = string.format("sqlite3 -json '%s' < '%s' 2>&1", esc(self.filename), esc(f_sql))
    local pipe = io.popen(cmd)
    local out = pipe and pipe:read("*a") or ""
    local ok = pipe and pipe:close()
    os.remove(f_sql)

    if not ok or out:match("Error:") or out:match("Parse error") then
        self.last_err = out:gsub("[\r\n]+$", "")
        return sqlite3.ERROR, self.last_err
    end

    -- Extraer metadatos del último bloque JSON devuelto
    local ultimo_json = out:match("(%[%s*{[^%]]*}%s*%])%s*$")
    if ultimo_json then
        local meta = dkjson.decode(ultimo_json)
        if meta and meta[1] then
            self._last_rowid = tonumber(meta[1]._rid) or self._last_rowid
            self._last_changes = tonumber(meta[1]._chg) or self._last_changes
        end
    end

    self.last_err = ""
    return sqlite3.OK
end

function DB:_query_rows(sql)
    if self._in_tx then
        return nil, "no se puede hacer SELECT dentro de una transacción diferida sin hacer commit primero"
    end

    local f_sql = crear_tmp() .. ".sql"
    local f = io.open(f_sql, "w")
    if not f then return nil, "error temporal" end
    f:write(sql)
    f:close()

    local cmd = string.format("sqlite3 -json '%s' < '%s' 2>&1", esc(self.filename), esc(f_sql))
    local pipe = io.popen(cmd)
    local out = pipe and pipe:read("*a") or ""
    local ok = pipe and pipe:close()
    os.remove(f_sql)

    if not ok or out:match("Error:") or out:match("Parse error") then
        self.last_err = out:gsub("[\r\n]+$", "")
        return nil, self.last_err
    end

    if out == "" or out:match("^%s*$") then return {} end

    local filas, _, err = dkjson.decode(out)
    if err then
        self.last_err = err
        return nil, err
    end
    return filas or {}
end

---------------------------------------------------------------------------
-- ITERADORES ESTÁNDAR DE LSQLITE3 (nrows, rows, urows, first_row)
---------------------------------------------------------------------------
-- 1. Iterador por diccionario: fila.nombre
function DB:nrows(sql)
    local filas = self:_query_rows(sql) or {}
    local i = 0
    return function()
        i = i + 1
        return filas[i]
    end
end

-- 2. Iterador por tabla indexada: fila[1], fila[2]
function DB:rows(sql)
    local filas = self:_query_rows(sql) or {}
    local i = 0
    return function()
        i = i + 1
        local obj = filas[i]
        if not obj then return nil end
        local arr = {}
        for _, v in pairs(obj) do table.insert(arr, v) end
        return arr
    end
end

-- 3. Iterador desempaquetado: for id, nombre in db:urows("SELECT id, nombre...")
function DB:urows(sql)
    local filas = self:_query_rows(sql) or {}
    local i = 0
    return function()
        i = i + 1
        local obj = filas[i]
        if not obj then return nil end
        local arr = {}
        for _, v in pairs(obj) do table.insert(arr, v) end
        return table.unpack(arr)
    end
end

-- 4. Devuelve solo la primera fila encontrada (o nil)
function DB:first_row(sql)
    local filas = self:_query_rows(sql)
    return filas and filas[1] or nil
end

---------------------------------------------------------------------------
-- SENTENCIAS PREPARADAS (db:prepare)
---------------------------------------------------------------------------
function DB:prepare(sql)
    return setmetatable({
        db = self,
        sql_template = sql,
        sql_final = sql,
        rows = nil,
        idx = 0
    }, STMT)
end

function STMT:bind_values(...)
    local args = { ... }
    local i = 0
    self.sql_final = self.sql_template:gsub("%?", function()
        i = i + 1
        return formatear_valor_sql(args[i])
    end)
    return sqlite3.OK
end

function STMT:bind_names(tbl)
    self.sql_final = self.sql_template:gsub("[:@$]([%w_]+)", function(key)
        return formatear_valor_sql(tbl[key])
    end)
    return sqlite3.OK
end

function STMT:step()
    local sql_trim = self.sql_final:match("^%s*(.-)%s*$")
    if sql_trim:upper():match("^SELECT") or sql_trim:upper():match("^PRAGMA") then
        if not self.rows then
            local res, err = self.db:_query_rows(self.sql_final)
            if not res then return sqlite3.ERROR, err end
            self.rows = res
        end
        self.idx = self.idx + 1
        return self.rows[self.idx] and sqlite3.ROW or sqlite3.DONE
    else
        local rc = self.db:exec(self.sql_final)
        return rc == sqlite3.OK and sqlite3.DONE or sqlite3.ERROR
    end
end

function STMT:get_named_values()
    return self.rows and self.rows[self.idx] or nil
end

function STMT:reset()
    self.rows = nil
    self.idx = 0
    return sqlite3.OK
end

function STMT:finalize()
    self.rows = nil
    return sqlite3.OK
end

return sqlite3