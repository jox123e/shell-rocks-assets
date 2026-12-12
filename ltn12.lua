-- ltn12.lua
local ltn12 = {
    source = {},
    sink = {},
    filter = {},
    pump = {}
}

function ltn12.source.string(str)
    local sent = false
    return function()
        if not sent and str then
            sent = true
            return str
        end
        return nil
    end
end

function ltn12.source.cat(...)
    local arg = { ... }
    local src = table.remove(arg, 1)
    return function()
        while src do
            local chunk, err = src()
            if chunk then return chunk end
            if err then return nil, err end
            src = table.remove(arg, 1)
        end
        return nil
    end
end

function ltn12.source.file(handle, msg)
    if not handle then
        return function() return nil, msg or "invalid file" end
    end
    return function()
        local chunk = handle:read(4096)
        if not chunk then handle:close() end
        return chunk
    end
end

function ltn12.source.empty()
    return function() return nil end
end

function ltn12.sink.table(t)
    t = t or {}
    return function(chunk)
        if chunk then table.insert(t, chunk) end
        return 1
    end, t
end

function ltn12.sink.file(handle, msg)
    if not handle then
        return function() return nil, msg or "invalid file" end
    end
    return function(chunk)
        if not chunk then
            handle:close()
            return 1
        end
        return handle:write(chunk)
    end
end

function ltn12.sink.null()
    return function() return 1 end
end

function ltn12.pump.step(src, snk)
    local chunk, src_err = src()
    local ret, snk_err = snk(chunk, src_err)
    if chunk and ret then return 1
    else return nil, src_err or snk_err end
end

function ltn12.pump.all(src, snk)
    while true do
        local ret, err = ltn12.pump.step(src, snk)
        if not ret then
            if err then return nil, err
            else return 1 end
        end
    end
end

return ltn12
