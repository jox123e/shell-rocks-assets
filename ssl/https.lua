-- ssl/https.lua
local http = require("socket.http")
local https = {
    TIMEOUT = 60,
    USERAGENT = "LuaSec 1.0"
}

function https.request(reqt, body)
    if type(reqt) == "table" and not reqt.timeout then
        reqt.timeout = https.TIMEOUT
    end
    return http.request(reqt, body)
end

return https
