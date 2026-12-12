-- mime.lua (Compatibilidad básica con LuaSocket mime en a-Shell)
local base64 = require("base64")
local mime = {}

function mime.b64(str)
    return base64.encode(str)
end

function mime.unb64(str)
    return base64.decode(str)
end

return mime
