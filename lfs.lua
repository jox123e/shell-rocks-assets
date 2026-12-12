-- lfs.lua (Emulador de LuaFileSystem para a-Shell)
local lfs = { _VERSION = "LuaFileSystem 1.8.0 (a-Shell)" }

local function esc(s)
    return tostring(s):gsub("'", "'\\''")
end

function lfs.currentdir()
    local f = io.popen("pwd")
    if not f then return nil end
    local res = f:read("*l")
    f:close()
    return res
end

function lfs.mkdir(dirname)
    local ok = os.execute("mkdir -p '" .. esc(dirname) .. "'")
    return ok and true or nil
end

function lfs.rmdir(dirname)
    local ok = os.execute("rmdir '" .. esc(dirname) .. "'")
    return ok and true or nil
end

function lfs.dir(path)
    path = path or "."
    local f = io.popen("ls -a '" .. esc(path) .. "' 2>/dev/null")
    local items = {}
    if f then
        for linea in f:lines() do
            table.insert(items, linea)
        end
        f:close()
    end
    local i = 0
    return function()
        i = i + 1
        return items[i]
    end
end

function lfs.attributes(filepath, attr)
    local f = io.popen(string.format("stat -f '%%HT|%%z|%%m' '%s' 2>/dev/null", esc(filepath)))
    if not f then return nil end
    local out = f:read("*l")
    f:close()
    if not out or out == "" then return nil end

    local tipo_raw, size, mod = out:match("^([^|]+)|(%d+)|(%d+)$")
    local mode = "other"
    if tipo_raw == "Regular File" then mode = "file"
    elseif tipo_raw == "Directory" then mode = "directory" end

    local res = {
        mode = mode,
        size = tonumber(size) or 0,
        modification = tonumber(mod) or 0
    }
    if attr then return res[attr] end
    return res
end

return lfs
