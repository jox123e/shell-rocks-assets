-- socket/http.lua
local http = {
    TIMEOUT = 60,
    USERAGENT = "LuaSocket 3.0-rc1",
    SCHEME = "http",
    PORT = 80
}

local function esc(s)
    return tostring(s):gsub("'", "'\\''")
end

-- Genera nombres temporales seguros dentro del sandbox de iOS / a-Shell
local contador_tmp = 0
local function crear_tmp()
    contador_tmp = contador_tmp + 1
    local dir = os.getenv("TMPDIR") or "."
    dir = dir:gsub("/$", "")
    return string.format("%s/.lua_tmp_%d_%d_%d", dir, os.time(), math.random(10000, 99999), contador_tmp)
end

local function parse_headers(raw)
    local headers = {}
    local status_line = ""
    local bloques = {}
    for b in raw:gmatch("(HTTP/%d%.?%d?.-)\r?\n\r?\n") do
        table.insert(bloques, b)
    end
    local ultimo = bloques[#bloques] or raw

    for linea in ultimo:gmatch("([^\r\n]+)") do
        if linea:match("^HTTP/") then
            status_line = linea
        else
            local k, v = linea:match("^([^:]+):%s*(.*)$")
            if k and v then
                local kl = k:lower()
                if headers[kl] then
                    headers[kl] = headers[kl] .. ", " .. v
                else
                    headers[kl] = v
                end
            end
        end
    end
    return headers, status_line
end

function http.request(reqt, body)
    if type(reqt) == "string" then
        local t = {}
        local r = {
            url = reqt,
            method = body and "POST" or "GET",
            sink = function(chunk)
                if chunk then table.insert(t, chunk) end
                return 1
            end
        }
        if body then
            r.headers = {
                ["Content-Type"] = "application/x-www-form-urlencoded",
                ["Content-Length"] = tostring(#body)
            }
            r.source = tostring(body)
        end
        local ok, code, headers, status = http.request(r)
        if not ok then return nil, code end
        return table.concat(t), code, headers, status
    end

    assert(type(reqt) == "table" and reqt.url, "Se esperaba tabla con 'url'")

    local method = (reqt.method or "GET"):upper()
    local f_headers = crear_tmp()
    local f_body_in = nil

    local cmd = { "curl -s -N" }

    if reqt.redirect ~= false then
        table.insert(cmd, "-L")
        if reqt.maxredirects then
            table.insert(cmd, "--max-redirs " .. tonumber(reqt.maxredirects))
        end
    end

    local timeout = reqt.timeout or http.TIMEOUT
    if timeout then
        table.insert(cmd, "--max-time " .. tonumber(timeout))
    end

    if reqt.user and reqt.password then
        table.insert(cmd, string.format("-u '%s:%s'", esc(reqt.user), esc(reqt.password)))
    end

    if reqt.proxy or http.PROXY then
        table.insert(cmd, string.format("-x '%s'", esc(reqt.proxy or http.PROXY)))
    end

    if method == "HEAD" then
        table.insert(cmd, "-I")
    else
        table.insert(cmd, "-X " .. esc(method))
    end

    local has_ua = false
    if reqt.headers then
        for k, v in pairs(reqt.headers) do
            local kl = k:lower()
            if kl == "user-agent" then has_ua = true end
            if kl ~= "content-length" then
                table.insert(cmd, string.format("-H '%s: %s'", esc(k), esc(v)))
            end
        end
    end
    if not has_ua then
        table.insert(cmd, string.format("-H 'User-Agent: %s'", esc(http.USERAGENT)))
    end

    if reqt.source then
        local payload = ""
        if type(reqt.source) == "function" then
            local chunks = {}
            while true do
                local c, err = reqt.source()
                if err then
                    os.remove(f_headers)
                    return nil, err
                end
                if not c then break end
                table.insert(chunks, c)
            end
            payload = table.concat(chunks)
        else
            payload = tostring(reqt.source)
        end

        f_body_in = crear_tmp()
        local fb = io.open(f_body_in, "wb")
        if fb then
            fb:write(payload)
            fb:close()
            table.insert(cmd, string.format("--data-binary '@%s'", esc(f_body_in)))
        end
    end

    table.insert(cmd, string.format("-D '%s'", esc(f_headers)))
    table.insert(cmd, string.format("'%s'", esc(reqt.url)))
    table.insert(cmd, "-w '\\n%{http_code}'")

    local pipe = io.popen(table.concat(cmd, " "), "r")
    if not pipe then
        os.remove(f_headers)
        if f_body_in then os.remove(f_body_in) end
        return nil, "error al iniciar conexión"
    end

    local salida = pipe:read("*a") or ""
    pipe:close()

    local fh = io.open(f_headers, "r")
    local raw_headers = fh and fh:read("*a") or ""
    if fh then fh:close() end

    os.remove(f_headers)
    if f_body_in then os.remove(f_body_in) end

    local texto, code_str = salida:match("^(.*)\n(%d%d%d)$")
    local code = tonumber(code_str) or 0
    texto = texto or salida

    if code == 0 then
        return nil, "connection refused or timeout"
    end

    local resp_headers, status_line = parse_headers(raw_headers)

    if type(reqt.sink) == "function" then
        if #texto > 0 then
            local ok_s, err_s = reqt.sink(texto)
            if not ok_s then return nil, err_s or "sink error" end
        end
        reqt.sink(nil)
    end

    return 1, code, resp_headers, status_line
end

return http