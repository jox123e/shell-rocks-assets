-- cjson.lua (Compatibilidad con lua-cjson usando dkjson)
local dkjson = require("dkjson")
local cjson = {
    null = dkjson.null,
    _VERSION = "2.1.0-aShell"
}

function cjson.encode(val)
    local res, err = dkjson.encode(val)
    if not res then error(err or "error encoding JSON", 2) end
    return res
end

function cjson.decode(str)
    local res, _, err = dkjson.decode(str)
    if err then error(err, 2) end
    return res
end

return cjson
