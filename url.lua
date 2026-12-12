-- socket/url.lua
local url = {}

function url.escape(s)
    return tostring(s):gsub("([^A-Za-z0-9_])", function(c)
        return string.format("%%%02x", string.byte(c))
    end)
end

function url.unescape(s)
    return tostring(s):gsub("%%(%x%x)", function(hex)
        return string.char(tonumber(hex, 16))
    end)
end

function url.parse(u)
    local parsed = {}
    parsed.scheme, u = u:match("^([%w%+%-%.]+):(.*)$")
    if u:sub(1, 2) == "//" then
        u = u:sub(3)
        local auth, rest = u:match("^([^/]+)(.*)$")
        parsed.authority = auth
        u = rest or ""
    end
    local path_query, frag = u:match("^([^#]*)#?(.*)$")
    if frag ~= "" then parsed.fragment = frag end
    local path, query = path_query:match("^([^?]*)%??(.*)$")
    if path ~= "" then parsed.path = path end
    if query ~= "" then parsed.query = query end
    return parsed
end

return url
