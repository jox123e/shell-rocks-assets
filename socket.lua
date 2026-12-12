-- socket.lua (Módulo base compatible con LuaSocket en a-Shell)
local socket = {
    _VERSION = "LuaSocket 3.0-rc1 (a-Shell)",
    url = require("socket.url")
}

-- Devuelve el tiempo actual en segundos con decimales (ej: 1734033060.45)
function socket.gettime()
    local f = io.popen("python3 -c 'import time; print(time.time())' 2>/dev/null || date +%s")
    if f then
        local out = f:read("*a")
        f:close()
        local num = tonumber(out)
        if num then return num end
    end
    return os.time()
end

-- Pausa la ejecución durante 'sec' segundos (soporta decimales como 0.5)
function socket.sleep(sec)
    sec = tonumber(sec) or 0
    if sec <= 0 then return end
    os.execute("sleep " .. tostring(sec))
end

-- Atajos estándar de LuaSocket que redirigen a ltn12
local ltn12 = require("ltn12")
socket.sink = ltn12.sink
socket.source = ltn12.source

-- Helpers estándar de protección y cadenas
function socket.protect(func)
    return function(...)
        local ok, res1, res2, res3 = pcall(func, ...)
        if not ok then return nil, res1 end
        return res1, res2, res3
    end
end

function socket.try(ret, err)
    if not ret then error(err or "error en socket", 2) end
    return ret
end

function socket.skip(d, ...)
    return select(d + 1, ...)
end

return socket
