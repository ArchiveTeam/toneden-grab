local urlparse = require("socket.url")
local https = require("ssl.https")
local cjson = require("cjson")
local utf8 = require("utf8")
local html_entities = require("htmlEntities")
local openssl_digest = require("openssl.digest")
local basexx = require("basexx")

local item_dir = os.getenv("item_dir")
local warc_file_base = os.getenv("warc_file_base")
local item_type = nil
local item_name = nil
local item_value = nil

local url_count = 0
local tries = 0
local downloaded = {}
local addedtolist = {}
local abortgrab = false
local killgrab = false
local logged_response = false
local status_code = 0
local content_type = ""

local discovered_outlinks = {}
local discovered_items = {
  ["post"]={},
  ["user"]={},
  ["link"]={},
  ["media"]={}
}
local bad_items = {}
local ids = {}

local retry_url = false
local context = {}
local warc_digests = {}

local item_patterns = {
  ["^https?://www%.toneden%.io/api/v1/users/([0-9]+)$"] = "user",
  ["^https?://www%.toneden%.io/api/v1/users/([0-9]+)[/%?]"] = "user",
  ["^https?://www%.toneden%.io/api/v1/posts/([0-9]+)$"] = "post",
  ["^https?://www%.toneden%.io/api/v1/posts/([0-9]+)[/%?]"] = "post",
  ["^https?://www%.toneden%.io/api/v1/attachments/([0-9]+)$"] = "post",
  ["^https?://www%.toneden%.io/api/v1/attachments/([0-9]+)[/%?]"] = "post",
  ["^https?://(ar%.toneden%.io/[^#]+)$"] = "media",
  ["^https?://(i%.toneden%.io/[^#]+)$"] = "media",
  ["^https?://(io%.toneden%.io/[^#]+)$"] = "media",
  ["^https?://(i%.scdn%.co/[^#]+)$"] = "media",
  ["^https?://(p%.scdn%.co/[^#]+)$"] = "media",
  ["^https?://([ai][0-9]+%.sndcdn%.com/[^#]+)$"] = "media",
  ["^https?://([^/]+%.fbcdn%.net/[^#]+)$"] = "media",
  ["^https?://(platform%-lookaside%.fbsbx%.com/[^#]+)$"] = "media",
  ["^https?://(fbcdn%-profile%-a%.akamaihd%.net/[^#]+)$"] = "media",
  ["^https?://([^#]+)"] = "link",
}

abort_item = function(item)
  abortgrab = true
  if not item then
    item = item_name
  end
  if not bad_items[item] then
    io.stdout:write("Aborting item " .. item .. ".\n")
    io.stdout:flush()
    bad_items[item] = true
  end
end

kill_grab = function(item)
  io.stdout:write("Aborting crawling.\n")
  io.stdout:flush()
  killgrab = true
end

read_file = function(file)
  if file then
    local f = assert(io.open(file, "rb"))
    local body = f:read("*all")
    f:close()
    return body
  else
    return ""
  end
end

processed = function(url)
  if downloaded[url] or addedtolist[url] then
    return true
  end
  return false
end

discover_item = function(target, item)
  if item ~= item_name and not target[item] then
    target[item] = true
    return true
  end
  return false
end

percent_encode_url = function(newurl)
  newurl = string.gsub(newurl, "(.)", function(c)
    local b = string.byte(c)
    if b < 32 or b > 126 then
      return string.format("%%%02X", b)
    end
    return c
  end)
  return newurl
end

find_item = function(url)
  local found = nil
  for pattern, type_ in pairs(item_patterns) do
    local value = string.match(url, pattern)
    if value
      and (
        type_ ~= "link"
        or not string.match(url, "^https?://www%.toneden%.io/")
      ) then
      found = {
        ["value"]=percent_encode_url(value),
        ["type"]=type_
      }
      if type_ ~= "link" then
        return found
      end
    end
  end
  return found
end

finish_item = function()
  if item_name then
    for _, checked in pairs(context["digests"]) do
      if checked ~= true and not warc_digests[checked] then
        error("WARC digest does not match downloaded data.")
      end
    end
  end
end

set_item = function(url)
  if ids[url] then
    return nil
  end
  local found = find_item(url)
  if found then
    local new_item_type = found["type"]
    local new_item_value = found["value"]
    local new_item_name = new_item_type .. ":" .. new_item_value
    if new_item_name ~= item_name then
      finish_item()
      ids = {}
      context = {
        ["entry_url"]=url,
        ["digests"]={}
      }
      item_value = new_item_value
      item_type = new_item_type
      ids[url] = true
      abortgrab = false
      tries = 0
      retry_url = false
      item_name = new_item_name
      print("Archiving item " .. item_name)
    end
  end
end

allowed = function(url, parent)
  local lower = string.lower(url)
  if ids[url] then
    return true
  end

  if not string.match(url, "^https?://[^/%?#]+") then
    return false
  end

  for _, pattern in pairs({
    "^https?://[^/]*googletagmanager%.com/",
    "^https?://[^/]*google%-analytics%.com/",
    "^https?://[^/]*doubleclick%.net/",
    "^https?://t%.co/i/adsct[%?/]",
    "^https?://analytics%.twitter%.com/i/adsct[%?/]",
    "^https?://www%.facebook%.com/tr[%?/]"
  }) do
    if string.match(lower .. "?", pattern) then
      return false
    end
  end

  local host = string.match(lower, "^https?://([^/%?#]+)")
  local entry_host = string.match(string.lower(context["entry_url"]), "^https?://([^/%?#]+)")
  local found = find_item(url)
  if found
    and (
      found["type"] ~= "link"
      or ({
        ["fanlink.tv"]=true,
        ["eventlink.to"]=true,
        ["streamlink.to"]=true,
        ["tourlink.to"]=true,
        ["podlink.to"]=true,
        ["biglink.to"]=true,
        ["helpgive.to"]=true
      })[string.match(host, "([^%.]+%.[^%.]+)$")]
      or (item_type == "link" and host == entry_host)
    ) then
    local new_item = found["type"] .. ":" .. found["value"]
    if new_item ~= item_name then
      discover_item(discovered_items[found["type"]], percent_encode_url(new_item))
      return false
    end
    return true
  end

  if host == "www.toneden.io" then
    local path = string.match(url, "^https?://[^/]+([^%?#]+)") or "/"
    local identifier = nil
    if item_type == "user" then
      if path == "/api/v1/users" or string.match(path, "^/api/v1/users/") then
        identifier = string.match(url, "[%?&]username=([^&]+)")
        if identifier then
          identifier = string.gsub(identifier, "%+", " ")
        end
      elseif not string.match(path, "^/api/")
        and not string.match(path, "^/[^/]+/post/") then
        identifier = string.match(path, "^/([^/]+)")
      end
    elseif item_type == "post" then
      if path == "/api/v1/posts" then
        local author_username = string.match(url, "[%?&]author_username=([^&]+)")
        local link_path = string.match(url, "[%?&]link_path=([^&]+)")
        if author_username and link_path then
          identifier = string.gsub(author_username .. "/post/" .. link_path, "%+", " ")
        end
      else
        identifier = string.match(path, "^/([^/]+/post/[^/]+)")
      end
    end
    if identifier and ids[urlparse.unescape(identifier)] then
      return true
    end
    if string.match(path, "^/api/") then
      return false
    end
  end

  discover_item(discovered_outlinks, string.match(percent_encode_url(url), "^([^%s]+)"))
  return false
end

wget.callbacks.download_child_p = function(urlpos, parent, depth, start_url_parsed, iri, verdict, reason)
  return false
end

decode_codepoint = function(newurl)
  newurl = string.gsub(
    newurl, "\\[uU]([0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F])",
    function(s)
      return utf8.char(tonumber(s, 16))
    end
  )
  return newurl
end

wget.callbacks.get_urls = function(file, url, is_css, iri)
  local urls = {}
  local html = nil

  downloaded[url] = true

  if abortgrab then
    return {}
  end

  local function fix_case(newurl)
    if not string.match(newurl, "^https?://[^/]") then
      return newurl
    end
    if string.match(newurl, "^https?://[^/]+$") then
      newurl = newurl .. "/"
    end
    local a, b = string.match(newurl, "^(https?://[^/]+/)(.*)$")
    return string.lower(a) .. b
  end

  local function check(newurl, body_data)
    if not newurl then
      newurl = ""
    end
    newurl = html_entities.decode(decode_codepoint(newurl))
    newurl = string.gsub(newurl, "\\/", "/")
    newurl = string.match(newurl, "^%s*(.-)%s*$")
    newurl = fix_case(newurl)
    if not string.match(newurl, "^https?://") or string.match(newurl, "[%s\\\"<>]") then
      return nil
    end
    local url = string.match(newurl, "^([^#]+)")
    local url_ = url
    while string.match(url_, "&amp;") do
      url_ = string.gsub(url_, "&amp;", "&")
    end
    local key = (body_data and "POST" or "GET") .. "\0" .. url_ .. "\0" .. (body_data or "")
    if not processed(key)
      and (body_data or not processed(url_))
      and allowed(url_) then
      local url_data = {
        url=url_,
        headers={}
      }
      if (
        item_type == "post"
        or item_type == "user"
      )
        and string.match(url_, "^https?://www%.toneden%.io/api/v1/") then
        url_data["headers"]["Accept"] = "application/json"
        if context["page_url"] then
          url_data["headers"]["Referer"] = context["page_url"]
          if item_type == "user" then
            local list = string.match(url_, "^https?://www%.toneden%.io/api/v1/users/[0-9]+/([^/%?]+)")
            if list == "saves" or list == "following" or list == "followers" then
              url_data["headers"]["Referer"] = context["page_url"] .. "/" .. list
            end
          end
        end
      end
      if body_data then
        url_data["body_data"] = body_data
        url_data["method"] = "POST"
        url_data["headers"]["Content-Type"]="application/x-www-form-urlencoded; charset=UTF-8"
      end
      table.insert(urls, url_data)
      addedtolist[key] = true
      if not body_data then
        addedtolist[url_] = true
        addedtolist[url] = true
      end
      return true
    end
  end

  local function checknewurl(newurl)
    if not newurl then
      newurl = ""
    end
    newurl = decode_codepoint(newurl)
    if string.match(newurl, "['\"><]") then
      return nil
    end
    if string.match(newurl, "^https?:////") then
      check((string.gsub(newurl, ":////", "://")))
    elseif string.match(newurl, "^https?://") then
      check(newurl)
    elseif string.match(newurl, "^https?:\\/\\?/") then
      check((string.gsub(newurl, "\\", "")))
    elseif string.match(newurl, "^\\/\\/") then
      checknewurl((string.gsub(newurl, "\\", "")))
    elseif string.match(newurl, "^//") then
      check(urlparse.absolute(url, newurl))
    elseif string.match(newurl, "^\\/") then
      checknewurl((string.gsub(newurl, "\\", "")))
    elseif string.match(newurl, "^/") then
      check(urlparse.absolute(url, newurl))
    elseif string.match(newurl, "^%.%./") then
      if string.match(url, "^https?://[^/]+/[^/]+/") then
        check(urlparse.absolute(url, newurl))
      else
        checknewurl(string.match(newurl, "^%.%.(/.+)$"))
      end
    elseif string.match(newurl, "^%./") then
      check(urlparse.absolute(url, newurl))
    end
  end

  local function checknewshorturl(newurl)
    newurl = decode_codepoint(newurl)
    if string.match(newurl, "['\"><]") then
      return nil
    end
    newurl = string.gsub(newurl, " ", "%%20")
    if string.match(newurl, "^%?") then
      check(urlparse.absolute(url, newurl))
    elseif not (
      string.match(newurl, "^https?:\\?/\\?//?/?")
      or string.match(newurl, "^[/\\]")
      or string.match(newurl, "^%./")
      or string.match(newurl, "^[jJ]ava[sS]cript:")
      or string.match(newurl, "^[mM]ail[tT]o:")
      or string.match(newurl, "^vine:")
      or string.match(newurl, "^android%-app:")
      or string.match(newurl, "^ios%-app:")
      or string.match(newurl, "^data:")
      or string.match(newurl, "^irc:")
      or string.match(newurl, "^%${")
    ) then
      check(urlparse.absolute(url, newurl))
    end
  end

  local function encode_component(value)
    value = string.gsub(value, "([^a-zA-Z0-9_%.!~%*'%(%)%-])", function(c)
      return string.format("%%%02X", string.byte(c))
    end)
    return value
  end

  local function scan_json(data)
    for key, value in pairs(data) do
      if type(value) == "table" then
        if string.match(tostring(key), "_collaborators$") then
          for _, user in pairs(value) do
            if type(user) == "table" then
              user = user["id"]
            end
            check("https://www.toneden.io/api/v1/users/" .. tostring(user))
          end
        end
        scan_json(value)
      elseif (
          key == "attachment_id"
          or key == "rsvp_attachment_id"
        )
        and value ~= cjson.null then
        check("https://www.toneden.io/api/v1/posts/" .. tostring(value))
      elseif type(value) == "string" then
        local image_url = value
        local source = string.match(value, "^https?://i%.toneden%.io/.-/(https?%%3[Aa]%%2[Ff]%%2[Ff].+)$")
        if source then
          image_url = urlparse.unescape(source)
        end
        if string.match(image_url, "^https?://ar%.toneden%.io/") then
          if source then
            check(image_url)
          end
          if key ~= "avatar_url" then
            for _, size in pairs({"1920x1080", "468x"}) do
              check("https://i.toneden.io/unsafe/full-fit-in/" .. size .. "/filters:no_upscale()/" .. encode_component(image_url))
            end
          end
        end
        local shard, path = string.match(image_url, "^https?://i([1-4])%.sndcdn%.com/(artworks%-.+)%-t500x500%.jpg$")
        if key ~= "avatar_url" and shard then
          for i=1,4 do
            if shard == "1" or shard == tostring(i) then
              for _, size in pairs({"t500x500", "mini"}) do
                check("https://i" .. tostring(i) .. ".sndcdn.com/" .. path .. "-" .. size .. ".jpg")
              end
            end
          end
        end
      end
    end
  end

  if allowed(url) and status_code < 300 then
    if item_type == "media" then
      local source = string.match(url, "^https?://i%.toneden%.io/unsafe/full%-fit%-in/[0-9]+x[0-9]*/filters:no_upscale%(%)/(.+)$")
      if source then
        check("https://i.toneden.io/unsafe/full-fit-in/0x0/filters:no_upscale():quality(100)/" .. source)
        source = urlparse.unescape(source)
        if string.match(source, "^https?://ar%.toneden%.io/") then
          check(source)
        end
      end
      local base, size, extension, query = string.match(url, "^https?://(i[0-9]+%.sndcdn%.com/[^/%?]+)%-([a-zA-Z0-9]+)%.([a-zA-Z]+)(%??[^#]*)$")
      if base
        and size ~= "original"
        and (
          string.match(base, "/artworks%-")
          or string.match(base, "/avatars%-")
        ) then
        for _, format in pairs({extension, "jpg", "png"}) do
          check("https://" .. base .. "-original." .. format .. query)
        end
      end
      for small, large in pairs({
        ["ab67616d00004851"]="ab67616d000082c1",
        ["ab67616d00001e02"]="ab67616d000082c1",
        ["ab67616d0000b273"]="ab67616d000082c1",
        ["ab67757000003b82"]="ab6775700000ee85"
      }) do
        local path = string.match(url, "^https?://i%.scdn%.co/image/" .. small .. "(.+)$")
        if path then
          check("https://i.scdn.co/image/" .. large .. path)
        end
      end
    else
      html = read_file(file)
      if item_type == "user" then
        if string.match(url, "^https?://www%.toneden%.io/api/v1/") then
          local data = cjson.decode(html)
          if url == context["entry_url"] then
            local user = data["user"]
            if user["username"]
              and user["username"] ~= cjson.null
              and string.len(user["username"]) > 0 then
              ids[user["username"]] = true
              context["page_url"] = "https://www.toneden.io/" .. encode_component(user["username"])
              check(context["page_url"])
            else
              for _, list in pairs({"attachments", "saves", "following", "followers"}) do
                local limit = (list == "attachments" and 12) or 15
                check("https://www.toneden.io/api/v1/users/" .. item_value .. "/" .. list .. "?limit=" .. tostring(limit))
              end
            end
          end
          local list = string.match(url, "^https?://www%.toneden%.io/api/v1/users/[0-9]+/([a-z]+)%?")
          if list == "attachments"
            or list == "saves"
            or list == "following"
            or list == "followers" then
            for _, object in ipairs(data[list]) do
              if list == "attachments" or list == "saves" then
                check("https://www.toneden.io/api/v1/posts/" .. tostring(object["id"]))
              else
                check("https://www.toneden.io/api/v1/users/" .. tostring(object["id"]))
              end
            end
            if #data[list] > 0 then
              local limit = tonumber(string.match(url, "[%?&]limit=([0-9]+)"))
              local offset = tonumber(string.match(url, "[%?&]offset=([0-9]+)")) or 0
              offset = offset + #data[list]
              if list == "attachments" then
                limit = 8
              end
              check(
                "https://www.toneden.io/api/v1/users/" .. item_value .. "/" .. list
                .. "?limit=" .. tostring(limit)
                .. "&offset=" .. tostring(offset)
              )
            end
          end
          scan_json(data)
        else
          local list = string.match(url, "^https?://www%.toneden%.io/[^/%?#]+/([a-z]+)$")
          if not list then
            list = "attachments"
            for _, tab in pairs({"saves", "following", "followers"}) do
              check(context["page_url"] .. "/" .. tab)
            end
          end
          if list == "attachments"
            or list == "saves"
            or list == "following"
            or list == "followers" then
            local limit = (list == "attachments" and 12) or 15
            check("https://www.toneden.io/api/v1/users/" .. item_value .. "/" .. list .. "?limit=" .. tostring(limit))
            local username = string.match(context["page_url"], "^https://www%.toneden%.io/([^/]+)$")
            check("https://www.toneden.io/api/v1/users?username=" .. username)
            check("https://www.toneden.io/api/v1/users/trends?username=" .. username)
            check("https://www.toneden.io/api/v1/users/socialStats?username=" .. username)
          end
        end
      elseif item_type == "post" then
        if string.match(url, "^https?://www%.toneden%.io/api/v1/") then
          local data = cjson.decode(html)
          local post = data["post"]
          if post and post ~= cjson.null then
            if url == context["entry_url"] then
              local author = post["author"]
              if post["link_path"]
                and post["link_path"] ~= cjson.null
                and string.len(post["link_path"]) > 0
                and author
                and author ~= cjson.null
                and author["username"]
                and author["username"] ~= cjson.null
                and string.len(author["username"]) > 0 then
                ids[author["username"] .. "/post/" .. post["link_path"]] = true
                check("https://www.toneden.io/" .. encode_component(author["username"]) .. "/post/" .. encode_component(post["link_path"]))
              else
                check("https://www.toneden.io/api/v1/attachments/" .. item_value .. "/gateMetadata")
              end
            else
              check("https://www.toneden.io/api/v1/attachments/" .. item_value .. "/gateMetadata")
            end
            if post["owner_id"] and post["owner_id"] ~= cjson.null then
              check("https://www.toneden.io/api/v1/users/" .. tostring(post["owner_id"]))
            end
          end
          scan_json(data)
        else
          context["page_url"] = url
          local author_username, link_path = string.match(url, "^https?://www%.toneden%.io/([^/]+)/post/([^/%?#]+)")
          check(
            "https://www.toneden.io/api/v1/posts"
            .. "?author_username=" .. encode_component(urlparse.unescape(author_username))
            .. "&link_path=" .. encode_component(urlparse.unescape(link_path))
          )
        end
      elseif item_type == "link" then
        local data = cjson.decode(string.match(html, "window%.preloadLink%s*=%s*(.-);%s*window%.preloadCustomDomain"))
        if data["user_id"] and data["user_id"] ~= cjson.null then
          check("https://www.toneden.io/api/v1/users/" .. tostring(data["user_id"]))
        end
        scan_json(data)
      end
    end

    if html then
      for quote, quoted in pairs({
        ["\""]=string.gsub(html, "&[qQ][uU][oO][tT];", "\""),
        ["'"]=string.gsub(html, "&#039;", "'")
      }) do
        for newurl in string.gmatch(quoted, "([^" .. quote .. "]+)") do
          checknewurl(newurl)
        end
        for _, attribute in pairs({"href", "src", "data-src"}) do
          for newurl in string.gmatch(html, "[^%-]" .. string.gsub(attribute, "%-", "%%-") .. "=" .. quote .. "([^" .. quote .. "]+)" .. quote) do
            checknewshorturl(newurl)
          end
        end
      end
      for newurl in string.gmatch(html, "url%(%s*(.-)%s*%)") do
        newurl = string.gsub(html_entities.decode(newurl), "^[\"'](.-)[\"']$", "%1")
        checknewurl(newurl)
        checknewshorturl(newurl)
      end
      for newurl in string.gmatch(html, "<link>(.-)</link>") do
        check(string.match(newurl, "^%s*<!%[CDATA%[(.-)%]%]>%s*$") or newurl)
      end
      html = string.gsub(html, "&gt;", ">")
      html = string.gsub(html, "&lt;", "<")
      for newurl in string.gmatch(html, ">%s*([^<%s]+)") do
        checknewurl(newurl)
      end
    end
  end

  return urls
end

wget.callbacks.dedup_response = function(url, digest)
  if context["digests"][url] then
    if digest ~= context["digests"][url] then
      error("WARC digest does not match downloaded data.")
    end
    context["digests"][url] = true
  end
  warc_digests[digest] = true
end

wget.callbacks.write_to_warc = function(url, http_stat)
  local headers = http_stat["response_headers"]["headers"]
  status_code = http_stat["statcode"]
  content_type = (headers["content-type"] and string.lower(headers["content-type"][1])) or ""
  set_item(url["url"])

  url_count = url_count + 1
  io.stdout:write(url_count .. "=" .. status_code .. " " .. url["url"] .. " \n")
  io.stdout:flush()

  logged_response = true
  if not item_name then
    error("No item name found.")
  end

  if abortgrab then
    print("Not writing to WARC.")
    return false
  end

  if http_stat["res"] < 0 then
    return false
  end

  if not (
    status_code == 200
    or (
      (
        item_type == "link"
        or item_type == "media"
      )
      and (
        status_code == 301
        or status_code == 302
      )
    )
    or (
      status_code == 404
      and (
        item_type == "media"
        or (
          (
            item_type == "user"
            or item_type == "link"
          )
          and url["url"] == context["entry_url"]
        )
      )
    )
  ) then
    retry_url = true
    return false
  end

  if status_code == 200
    or (
      status_code == 404
      and (
        item_type == "user"
        or item_type == "link"
      )
    ) then
    if (http_stat["contlen"] >= 0 and http_stat["len"] ~= http_stat["contlen"])
      or http_stat["len"] == 0 then
      retry_url = true
      return false
    end

    if item_type == "user" then
      local html = read_file(http_stat["local_file"])
      if status_code == 404 then
        if string.match(content_type, "application/json") then
          local data = cjson.decode(html)
          if data["error"] ~= true or data["name"] ~= "userDoesNotExist" then
            retry_url = true
            return false
          end
        elseif not string.match(html, "<title>ToneDen %- Page Not Found</title>") then
          retry_url = true
          return false
        end
      elseif string.match(url["url"], "^https?://www%.toneden%.io/api/v1/") then
        local data = cjson.decode(html)
        if data["error"] then
          retry_url = true
          return false
        end
        local list = string.match(url["url"], "^https?://www%.toneden%.io/api/v1/users/[0-9]+/([a-z]+)%?")
        if list == "attachments"
          or list == "saves"
          or list == "following"
          or list == "followers" then
          if not string.match(html, "\"" .. list .. "\"%s*:%s*%[")
            or #data[list] > tonumber(string.match(url["url"], "[%?&]limit=([0-9]+)")) then
            retry_url = true
            return false
          end
          for _, object in ipairs(data[list]) do
            if not object["id"] or object["id"] == cjson.null then
              retry_url = true
              return false
            end
          end
        elseif string.match(url["url"], "/users/trends%?") then
          if type(data["trends"]) ~= "table" then
            retry_url = true
            return false
          end
        elseif string.match(url["url"], "/users/socialStats%?") then
          if type(data["stats"]) ~= "table" then
            retry_url = true
            return false
          end
        elseif tostring(data["user"]["id"]) ~= item_value then
          retry_url = true
          return false
        end
      elseif not string.match(html, "window%.preloadOwner%s*=%s*{") then
        retry_url = true
        return false
      end
    elseif item_type == "post" then
      local html = read_file(http_stat["local_file"])
      if string.match(url["url"], "^https?://www%.toneden%.io/api/v1/posts[%?/]") then
        local post = cjson.decode(html)["post"]
        if (
            post == cjson.null
            and url["url"] ~= context["entry_url"]
          )
          or (
            post ~= cjson.null
            and tostring(post["id"]) ~= item_value
          ) then
          retry_url = true
          return false
        end
      elseif string.match(url["url"], "^https?://www%.toneden%.io/api/v1/attachments/[0-9]+/gateMetadata$") then
        local data = cjson.decode(html)
        local metadata = data["metadata"]
        if (metadata["id"] and tostring(metadata["id"]) ~= item_value)
          or (not metadata["id"] and not data["status"]["platforms"]) then
          retry_url = true
          return false
        end
      elseif not string.match(html, "window%.preloadOwner%s*=%s*{") then
        retry_url = true
        return false
      end
    elseif item_type == "link" then
      local html = read_file(http_stat["local_file"])
      if status_code == 404 then
        if not string.match(html, "<title>ToneDen %- Page Not Found</title>") then
          retry_url = true
          return false
        end
      else
        local data = string.match(html, "window%.preloadLink%s*=%s*(.-);%s*window%.preloadCustomDomain")
        data = cjson.decode(data)
        local shortened_path = string.match(url["url"], "^https?://[^/]+/([^/%?#]+)")
        if not data["id"]
          or data["id"] == cjson.null
          or data["shortened_path"] ~= urlparse.unescape(shortened_path) then
          retry_url = true
          return false
        end
      end
    end

    local expected = nil
    local md5 = nil
    if item_type == "media"
      and (
        string.match(url["url"], "^https?://ar%.toneden%.io/")
        or string.match(url["url"], "^https?://i%.toneden%.io/")
        or string.match(url["url"], "^https?://[ip]%.scdn%.co/")
      ) then
      expected = headers["etag"] and headers["etag"][1]
      if not expected then
        retry_url = true
        return false
      end
      if not string.match(url["url"], "^https?://i%.toneden%.io/") then
        md5 = openssl_digest.new("md5")
      end
    end
    if expected or item_type ~= "media" then
      local sha1 = openssl_digest.new("sha1")
      local file = assert(io.open(http_stat["local_file"], "rb"))
      while true do
        local data = file:read(16 * 1024 * 1024)
        if not data then
          break
        end
        sha1:update(data)
        if md5 then
          md5:update(data)
        end
      end
      file:close()
      local digest = sha1:final()
      if expected and string.upper(expected) ~= "\"" .. basexx.to_hex((md5 and md5:final()) or digest) .. "\"" then
        error("File does not match etag.")
      end
      context["digests"][url["url"]] = "sha1:" .. basexx.to_base32(digest)
    end
  end

  if status_code >= 300 and status_code <= 399 then
    if not http_stat["newloc"] then
      retry_url = true
      return false
    end
    local newloc = urlparse.absolute(url["url"], http_stat["newloc"])
    if string.match(newloc, "[%s\\\"]") or not string.match(newloc, "^https?://") then
      retry_url = true
      return false
    end
  end

  retry_url = false
  tries = 0
  return true
end

wget.callbacks.httploop_result = function(url, err, http_stat)
  status_code = http_stat["statcode"]
  set_item(url["url"])

  if not logged_response then
    url_count = url_count + 1
    io.stdout:write(url_count .. "=" .. status_code .. " " .. url["url"] .. " \n")
    io.stdout:flush()
    retry_url = true
  end
  logged_response = false

  if killgrab then
    return wget.actions.ABORT
  end

  if not item_name then
    error("No item name found.")
  end

  if abortgrab then
    abort_item()
    return wget.actions.EXIT
  end

  local newloc = nil
  if status_code >= 300 and status_code <= 399 then
    if http_stat["newloc"] then
      newloc = urlparse.absolute(url["url"], http_stat["newloc"])
    end
  end

  if status_code == 0 or http_stat["res"] < 0 or retry_url then
    io.stdout:write("Server returned bad response. ")
    io.stdout:flush()
    tries = tries + 1
    local maxtries = 2
    if item_type == "media"
      and not string.match(item_value, "^toneden%.io/")
      and not string.match(item_value, "^[^/]+%.toneden%.io/") then
      maxtries = 0
    end
    if tries > maxtries then
      io.stdout:write(" Skipping.\n")
      io.stdout:flush()
      tries = 0
      abort_item()
      return wget.actions.EXIT
    end
    local sleep_time = math.random(
      math.floor(math.pow(2, tries-0.5)),
      math.floor(math.pow(2, tries))
    )
    io.stdout:write("Sleeping " .. sleep_time .. " seconds.\n")
    io.stdout:flush()
    os.execute("sleep " .. sleep_time)
    return wget.actions.CONTINUE
  else
    downloaded[url["url"]] = true
  end

  if newloc then
    if processed(newloc) or not allowed(newloc, url["url"]) then
      tries = 0
      return wget.actions.EXIT
    end
  end

  tries = 0

  return wget.actions.NOTHING
end

wget.callbacks.finish = function(start_time, end_time, wall_time, numurls, total_downloaded_bytes, total_download_time)
  finish_item()
  local function submit_backfeed(items, key)
    local tries = 0
    local maxtries = 5
    while tries < maxtries do
      if killgrab then
        return false
      end
      local body, code, headers, status = https.request(
        "https://legacy-api.arpa.li/backfeed/legacy/" .. key,
        items .. "\0"
      )
      if code == 200 and body ~= nil and cjson.decode(body)["status_code"] == 200 then
        io.stdout:write(string.match(body, "^(.-)%s*$") .. "\n")
        io.stdout:flush()
        return nil
      end
      io.stdout:write("Failed to submit discovered URLs." .. tostring(code) .. tostring(body) .. "\n")
      io.stdout:flush()
      os.execute("sleep " .. math.floor(math.pow(2, tries)))
      tries = tries + 1
    end
    kill_grab()
    error()
  end

  local file = io.open(item_dir .. "/" .. warc_file_base .. "_bad-items.txt", "w")
  for url, _ in pairs(bad_items) do
    file:write(url .. "\n")
  end
  file:close()
  for key, data in pairs({
    ["toneden-post-71yrygmtiz8196o2"] = discovered_items["post"],
    ["toneden-user-r3j2foqdlujb5p3k"] = discovered_items["user"],
    ["toneden-link-g5dbdt6wu5upmau2"] = discovered_items["link"],
    ["toneden-media-t9lsmeus9cnxlppa"] = discovered_items["media"],
    ["urls-h627gw10chsa9269"] = discovered_outlinks
  }) do
    print("queuing for", string.match(key, "^(.+)%-"))
    local items = nil
    local count = 0
    for item, _ in pairs(data) do
      print("found item", item)
      if items == nil then
        items = item
      else
        items = items .. "\0" .. item
      end
      count = count + 1
      if count == 1000 then
        submit_backfeed(items, key)
        items = nil
        count = 0
      end
    end
    if items ~= nil then
      submit_backfeed(items, key)
    end
  end
end

wget.callbacks.before_exit = function(exit_status, exit_status_string)
  if killgrab then
    return wget.exits.IO_FAIL
  end
  if abortgrab then
    abort_item()
  end
  return exit_status
end
