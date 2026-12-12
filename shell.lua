local dkjson = require("dkjson")
local shell = {}

local contador_tmp = 0
local function crear_tmp()
    contador_tmp = contador_tmp + 1
    local dir = (os.getenv("TMPDIR") or "."):gsub("/$", "")
    return string.format("%s/.lua_sh_%d_%d_%d", dir, os.time(), math.random(10000, 99999), contador_tmp)
end

local function leer_y_borrar(ruta)
    local f = io.open(ruta, "rb")
    local contenido = ""
    if f then
        contenido = f:read("*a") or ""
        f:close()
    end
    os.remove(ruta)
    return (contenido:gsub("[\r\n]+$", ""))
end

-- Ejecuta un comando usando os.execute y devuelve: json_bonito, tabla_resultado
function shell.exec(cmd, opciones)
    opciones = opciones or {}
    local pretty = (opciones.pretty ~= false) -- pretty-print activado por defecto

    local f_out = crear_tmp() .. ".out"
    local f_err = crear_tmp() .. ".err"

    -- Redirigimos stdout (>) y stderr (2>) a archivos temporales permitidos en iOS
    local cmd_completo = string.format("%s > '%s' 2> '%s'", cmd, f_out, f_err)

    local inicio = os.clock()
    local ok, tipo_salida, codigo = os.execute(cmd_completo)
    local duracion = math.floor((os.clock() - inicio) * 1000)

    local stdout_txt = leer_y_borrar(f_out)
    local stderr_txt = leer_y_borrar(f_err)

    -- En Lua 5.3/5.4: os.execute devuelve (true/nil, "exit", return_code)
    local return_code = tonumber(codigo) or (ok and 0 or 1)

    local resultado = {
        command = cmd,
        stdout = stdout_txt,
        stderr = stderr_txt,
        return_code = return_code,
        success = (return_code == 0),
        duration_ms = duracion
    }

    local json_str = dkjson.encode(resultado, { indent = pretty })
    return json_str, resultado
end

return shell