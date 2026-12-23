description = [[
Lists DICOM studies, series, and (optionally) instances on a PACS server
via C-FIND queries, and can download matching instances via C-GET when
<code>dicom-cfind-ls.save</code> is set.

Defaults to <code>SERIES</code> level (requesting
<code>NumberOfSeriesRelatedInstances</code> so image counts appear with
one query per study), <code>max_results=25</code>, a per-run sub-query
cap, and 40-line listing truncation unless <code>-v</code> is given.
Associations are serialized per host and reused across queries to protect
clinical PACS association pools.

When <code>dicom-cfind-ls.private_tags</code> or <code>save</code> is
set, the script automatically queries at <code>IMAGE</code> level and
inspects private elements (and downloaded instances) for suspicious
embedded payloads or polyglot headers (MZ/PE CVE-2019-11687, ELF, Mach-O,
ZIP/JAR, PDF, scripts, or oversized binary private elements). Note that
SQL-indexed PACS servers may only expose full private elements during
<code>C-GET</code> (<code>save</code>).
]]

---
-- @usage
-- nmap -p 4242 --script dicom-cfind-ls <target>
-- @usage
-- nmap -p 4242 --script dicom-cfind-ls \
--   --script-args dicom-cfind-ls.called_ae=ORTHANC,dicom-cfind-ls.level=IMAGE \
--   <target>
-- @usage
-- nmap -p 4242 --script dicom-cfind-ls \
--   --script-args dicom-cfind-ls.private_tags='00091001:LO;00291010:OB' \
--   <target>
-- @usage
-- nmap -p 4242 --script dicom-cfind-ls \
--   --script-args 'dicom-cfind-ls.save=/tmp/dicom-dump' <target>
--
-- @args dicom-cfind-ls.called_ae     Target AE Title (default: dicom.called_aet
--                                    or "ANY-SCP").
-- @args dicom-cfind-ls.calling_ae    Our AE Title (default: dicom.calling_aet
--                                    or "FINDSCU").
-- @args dicom-cfind-ls.level         Deepest query level: PATIENT, STUDY,
--                                    SERIES (default), or IMAGE (auto-selected
--                                    when save or private_tags is set).
-- @args dicom-cfind-ls.max_results   Maximum results per query (default: 25).
-- @args dicom-cfind-ls.timeout       Response timeout time spec (default: 10s).
-- @args dicom-cfind-ls.max_pdu       Max PDU length in bytes (default: 16384).
-- @args dicom-cfind-ls.patient_name  Filter by PatientName (default: "*").
-- @args dicom-cfind-ls.patient_id    Filter by PatientID (default: all).
-- @args dicom-cfind-ls.study_date    Filter by StudyDate (YYYYMMDD or range).
-- @args dicom-cfind-ls.modality      Filter by Modality (CT, MR, etc.).
-- @args dicom-cfind-ls.private_tags  "true"/"all" probes common vendor private
--                                    creator/data blocks at IMAGE level, or
--                                    pass "GGGGEEEE[:VR];..." (auto-reserves
--                                    Private Creator). SQL-indexed PACS may
--                                    only expose full private tags via save.
-- @args dicom-cfind-ls.save          Directory to save instances via C-GET
--                                    (also scans downloaded objects for
--                                    suspicious private/polyglot payloads).
-- @args dicom-cfind-ls.info_model    "study" (default, auto-falls back to
--                                    "patient") or "patient".
-- @args dicom-cfind-ls.full          Include extended Study return-key tags;
--                                    auto-retries minimal tags on A-ABORT.
--                                    Default: false.
-- @args dicom.called_aet             Suite-wide Called AE Title.
-- @args dicom.calling_aet            Suite-wide Calling AE Title.
-- @args dicom.tls                    Force DICOM-over-TLS ("true"/"false").
--
-- @output
-- PORT     STATE SERVICE
-- 4242/tcp open  dicom
-- | dicom-cfind-ls:
-- |   DICOM Q/R Results: (Study Root, FIND)
-- |   Patients: 2
-- |   Studies: 3
-- |   Series: 4
-- |   Instances: 47
-- |   Listing:
-- |     [Patient] John Doe (ID: PATIENT001)
-- |       [Study] 20250115 - CT Abdomen (CT) 1.2.3.4.5.1
-- |         [Series] #1 CT (30 images) 1.2.3.4.5.1.1
-- |       [Study] 20250320 - MR Brain (MR) 1.2.3.4.5.2
-- |         [Series] #1 MR (15 images) 1.2.3.4.5.2.1
-- |     [Patient] Jane Smith (ID: PATIENT002)
-- |       [Study] 20250210 - CR Chest (CR) 1.2.3.4.5.3
-- |         [Series] #1 CR (2 images) 1.2.3.4.5.3.1
-- |_  WARNING: Patient data accessible without authentication
--
-- @xmloutput
-- <elem key="DICOM Q/R Results">(Study Root, FIND)</elem>
-- <elem key="Patients">2</elem>
-- <elem key="Studies">3</elem>
-- <elem key="Series">4</elem>
-- <elem key="Instances">47</elem>
-- <table key="Listing">
--   <elem>[Patient] John Doe (ID: PATIENT001)</elem>
--   <elem>  [Study] 20250115 - CT Abdomen (CT) 1.2.3.4.5.1</elem>
--   <elem>    [Series] #1 CT (30 images) 1.2.3.4.5.1.1</elem>
-- </table>
-- <elem key="WARNING">Patient data accessible without authentication</elem>
--
-- @see dicom-info.nse
-- @see dicom-ping.nse
-- @see dicom-brute.nse
---

author = {
  "Paulino Calderon <paulino()calderonpale.com>",
  "Tyler M <tmart234()gmail.com>",
}
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}
dependencies = {"dicom-brute"}

local dicom     = require "dicom"
local lfs       = require "lfs"
local math      = require "math"
local nmap      = require "nmap"
local shortport = require "shortport"
local stdnse    = require "stdnse"
local string    = require "string"
local table     = require "table"

local VALID_LEVELS = {
  PATIENT = true, STUDY = true, SERIES = true, IMAGE = true,
}
local MAX_CANCEL_DRAIN          = 64
local DEFAULT_MAX_RESULTS       = 25
local DEFAULT_MAX_SUBQUERIES    = 50
local VERBOSE_MAX_SUBQUERIES    = 500
local DEFAULT_MAX_LISTING_LINES = 40
local DEFAULT_RETRIES           = 2
local DEFAULT_BACKOFF_MS        = 2000

portrule = shortport.port_or_service(
  {104, 2345, 2761, 2762, 4242, 11112}, {"dicom", "dicom-tls"}, "tcp", "open")

-----------------------------------------------------------------------
-- HELPERS
-----------------------------------------------------------------------

local function get_arg(key, default)
  local v = stdnse.get_script_args("dicom-cfind-ls." .. key)
  if v == nil then return default end
  return v
end

local function first_nonempty(...)
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    if v and v ~= "" then return v end
  end
  return ""
end

local function effective_max_pdu(server_max_pdu, client_max_pdu)
  -- Per PS3.8 Annex D.1.1, a server max_pdu of 0 means unlimited.
  if server_max_pdu and server_max_pdu > 0 then
    return math.min(server_max_pdu, client_max_pdu)
  end
  return client_max_pdu
end

-- Create a directory path recursively using lfs.mkdir (no shell invocation).
local function mkdir_p(path)
  if not path or path == "" then return end
  local sep = path:find("\\", 1, true) and "\\" or "/"
  local acc = ""
  if path:sub(1, 1) == "/" then acc = "/" end
  for part in path:gmatch("[^/\\]+") do
    if acc == "" then
      acc = part
    elseif acc == "/" then
      acc = "/" .. part
    else
      acc = acc .. sep .. part
    end
    if not acc:match("^[A-Za-z]:$") then
      lfs.mkdir(acc)
    end
  end
end

-- Check whether a do_associate() error string represents a transient PACS
-- association-pool busy reject (source=3, reason=1 or 2).
local function is_busy_reject_str(err)
  if type(err) ~= "string" then return false end
  local src, rsn = err:match("^REJECT%(result=%d+,source=(%d+),reason=(%d+)%)$")
  return src == "3" and (rsn == "1" or rsn == "2")
end

local function associate_with_backoff(host, port, called_ae, calling_ae,
    sop_classes, max_pdu, timeout_s, transfer_uids, roles, tls)
  local ok, sock, pctxs, server_max_pdu, elapsed, ac_info
  for attempt = 0, DEFAULT_RETRIES do
    if attempt > 0 then
      local delay = math.floor(DEFAULT_BACKOFF_MS * 2 ^ (attempt - 1))
      stdnse.debug1("C-FIND: SCP busy (%s); retry %d/%d in %d ms",
        tostring(sock), attempt, DEFAULT_RETRIES, delay)
      stdnse.sleep(delay / 1000)
    end
    ok, sock, pctxs, server_max_pdu, elapsed, ac_info =
      dicom.do_associate(host, port, called_ae, calling_ae, sop_classes,
        max_pdu, timeout_s, transfer_uids, roles, tls)
    if ok or not is_busy_reject_str(sock) then break end
  end
  return ok, sock, pctxs, server_max_pdu, elapsed, ac_info
end

-- Common vendor Private Creator and data blocks probed when
-- dicom-cfind-ls.private_tags is set to "true" or "all".
local DEFAULT_PRIVATE_TAGS = {
  {group=0x0009, elem=0x0010, vr="LO", value=""},
  {group=0x0009, elem=0x1001, vr="UN", value=""},
  {group=0x0011, elem=0x0010, vr="LO", value=""},
  {group=0x0019, elem=0x0010, vr="LO", value=""},
  {group=0x0019, elem=0x100A, vr="UN", value=""},
  {group=0x0021, elem=0x0010, vr="LO", value=""},
  {group=0x0025, elem=0x0010, vr="LO", value=""},
  {group=0x0029, elem=0x0010, vr="LO", value=""},
  {group=0x0029, elem=0x1010, vr="UN", value=""},
  {group=0x0029, elem=0x1020, vr="UN", value=""},
  {group=0x0043, elem=0x0010, vr="LO", value=""},
  {group=0x0043, elem=0x1001, vr="UN", value=""},
  {group=0x7005, elem=0x0010, vr="LO", value=""},
}

-- Build private query tags, auto-reserving Private Creator (gggg,00xx) when
-- a private data element (gggg,xxee) is requested.
local function build_private_query_tags(priv_arg)
  if not priv_arg or priv_arg == "" then return {} end
  local low = tostring(priv_arg):lower()
  if low == "false" or low == "no" or low == "0" or low == "off" then
    return {}
  end
  if low == "true" or low == "yes" or low == "1"
      or low == "all" or low == "on" then
    local copy = {}
    for i, t in ipairs(DEFAULT_PRIVATE_TAGS) do copy[i] = t end
    return copy
  end
  local parsed = dicom.parse_tag_spec(priv_arg)
  local creators_seen = {}
  for _, t in ipairs(parsed) do
    if dicom.is_private_tag(t.group)
        and t.elem >= 0x0010 and t.elem <= 0x00FF then
      creators_seen[string.format("%04X,%04X", t.group, t.elem)] = true
    end
  end
  local out = {}
  for _, t in ipairs(parsed) do
    if dicom.is_private_tag(t.group) and t.elem >= 0x1000 then
      local c_elem = math.floor(t.elem / 0x100)
      local c_key  = string.format("%04X,%04X", t.group, c_elem)
      if not creators_seen[c_key] then
        creators_seen[c_key] = true
        out[#out + 1] = {
          group = t.group, elem = c_elem, vr = "LO", value = "",
        }
      end
    end
    out[#out + 1] = t
  end
  return out
end

local function append_tags(dst, extra)
  local seen = {}
  for _, t in ipairs(dst) do
    seen[string.format("%04X,%04X", t.group, t.elem)] = true
  end
  for _, t in ipairs(extra) do
    local k = string.format("%04X,%04X", t.group, t.elem)
    if not seen[k] then
      seen[k] = true
      dst[#dst + 1] = t
    end
  end
end

local function clone_tags(src)
  local out = {}
  for i, t in ipairs(src) do out[i] = t end
  return out
end

local function record_payload_alerts(alerts, seen, scope_id, priv_list)
  for _, p in ipairs(priv_list or {}) do
    if p.signature then
      local label = p.creator
        and string.format("%s (%s)", p.tag, p.creator) or p.tag
      local size_s = p.raw_len and string.format(" (%d bytes)", p.raw_len) or ""
      local msg = string.format("SUSPICIOUS PAYLOAD in %s [%s]: %s%s",
        scope_id, label, p.signature, size_s)
      if not seen[msg] then
        seen[msg] = true
        alerts[#alerts + 1] = msg
      end
    end
  end
end

local function format_private_lines(priv_list, indent)
  local out = {}
  for _, p in ipairs(priv_list or {}) do
    local suffix = ""
    if p.signature then
      local len_s = p.raw_len and string.format(", %dB", p.raw_len) or ""
      suffix = string.format(" [SUSPICIOUS: %s%s]", p.signature, len_s)
    end
    if p.is_creator then
      out[#out + 1] = string.format("%s[PrivateCreator %s] %s%s",
        indent, p.tag, p.value, suffix)
    elseif p.creator then
      out[#out + 1] = string.format("%s[Private %s (%s)] %s%s",
        indent, p.tag, p.creator, p.value, suffix)
    else
      out[#out + 1] = string.format("%s[Private %s] %s%s",
        indent, p.tag, p.value, suffix)
    end
  end
  return out
end

-- Hex-dump helper for debug level >= 2.
local function hexdump(label, data)
  if not data or #data == 0 or nmap.debugging() < 2 then return end
  local parts = {}
  for i = 1, #data do
    parts[#parts + 1] = string.format("%02X", string.byte(data, i))
    if i % 32 == 0 then parts[#parts + 1] = "\n  " end
  end
  stdnse.debug2("%s (%d bytes):\n  %s", label, #data, table.concat(parts, " "))
end

-----------------------------------------------------------------------
-- REUSABLE C-FIND SESSION
-----------------------------------------------------------------------

local CfindSession = {}
CfindSession.__index = CfindSession

function CfindSession.new(host, port, called_ae, calling_ae, find_sop,
    max_pdu, timeout_s, tls)
  return setmetatable({
    host            = host,
    port            = port,
    called_ae       = called_ae,
    calling_ae      = calling_ae,
    find_sop        = find_sop,
    max_pdu         = max_pdu,
    timeout_s       = timeout_s,
    tls             = tls,
    sock            = nil,
    pctx_id         = nil,
    ts              = nil,
    eff_max         = max_pdu,
    carry           = "",
    msg_id          = 0,
    dicom_confirmed = false,
  }, CfindSession)
end

function CfindSession:drop(send_abort)
  if self.sock then
    if send_abort then
      dicom.do_abort(self.sock)
    else
      pcall(self.sock.close, self.sock)
    end
    self.sock = nil
  end
  self.pctx_id = nil
  self.carry = ""
end

function CfindSession:release()
  if self.sock then
    dicom.do_release(self.sock, 3)
    self.sock = nil
  end
  self.pctx_id = nil
  self.carry = ""
end

function CfindSession:ensure_open()
  if self.sock then return true end
  local cfind_ts = {
    dicom.TRANSFER_SYNTAX.EXPLICIT_LE,
    dicom.TRANSFER_SYNTAX.IMPLICIT_LE,
    dicom.TRANSFER_SYNTAX.EXPLICIT_BE,
  }
  local ok, sock, pctxs, server_max_pdu = associate_with_backoff(
    self.host, self.port, self.called_ae, self.calling_ae,
    {self.find_sop}, self.max_pdu, self.timeout_s, cfind_ts, nil, self.tls)
  if not ok then
    local err_s = tostring(sock)
    if err_s:find("^REJECT%(") or err_s == "A-ABORT" then
      self.dicom_confirmed = true
    end
    return false, err_s
  end

  self.dicom_confirmed = true
  local pctx_id = dicom.pick_accepted_pctx(pctxs)
  if not pctx_id then
    dicom.do_release(sock, 3)
    return false, "NO_ACCEPTED_PCTX"
  end

  self.sock    = sock
  self.pctx_id = pctx_id
  self.ts      = dicom.get_accepted_ts(pctxs, pctx_id)
                 or dicom.TRANSFER_SYNTAX.EXPLICIT_LE
  self.eff_max = effective_max_pdu(server_max_pdu, self.max_pdu)
  self.carry   = ""
  self.msg_id  = 0
  return true
end

function CfindSession:query_once(query_tags, level, max_results)
  local was_reused = (self.sock ~= nil)
  local ok, err = self:ensure_open()
  if not ok then
    return false, err
  end

  self.msg_id = (self.msg_id % 65535) + 1
  local cur_msg_id = self.msg_id

  stdnse.debug1("C-FIND: level=%s msg_id=%d pctx_id=%d TS=%s tags=%d",
    level, cur_msg_id, self.pctx_id, self.ts, #query_tags)

  local cmd_bytes = dicom.build_cfind_rq(cur_msg_id, self.find_sop)
  local ds_bytes  = dicom.build_cfind_dataset(
    level, clone_tags(query_tags), self.ts)

  hexdump("C-FIND command set", cmd_bytes)
  hexdump("C-FIND dataset", ds_bytes)

  local sent_ok = dicom.send_dimse(
    self.sock, self.pctx_id, cmd_bytes, ds_bytes, self.eff_max)
  if not sent_ok then
    self:drop(false)
    if was_reused then
      return self:query_once(query_tags, level, max_results)
    end
    return false, "Failed to send C-FIND DIMSE message"
  end

  local results = {}
  local count = 0
  local cancelled = false
  local drain_count = 0

  while true do
    local pdu_type, cmd_elems, resp_ds_bytes, raw
    pdu_type, cmd_elems, resp_ds_bytes, raw, self.carry =
      dicom.recv_dimse(self.sock, self.timeout_s, self.carry)

    if not pdu_type then
      stdnse.debug1("C-FIND recv error: %s", tostring(raw))
      if was_reused and count == 0 and tostring(raw) == "CONNECTION_RESET" then
        self:drop(false)
        return self:query_once(query_tags, level, max_results)
      end
      self:drop(true)
      if #results > 0 then return true, results end
      return false, tostring(raw)
    end

    if pdu_type == dicom.PDU_CODES.ABORT then
      stdnse.debug1("C-FIND: received A-ABORT (tags=%d, level=%s)",
        #query_tags, level)
      hexdump("A-ABORT PDU", raw)
      self:drop(false)
      if #results > 0 then return true, results end
      return false, "A-ABORT"
    end

    if pdu_type ~= dicom.PDU_CODES.DATA then
      stdnse.debug1("C-FIND: unexpected PDU type 0x%02X", pdu_type)
      self:drop(true)
      if #results > 0 then return true, results end
      return false, string.format("UNEXPECTED_PDU(0x%02X)", pdu_type)
    end

    local cfind_status = 0xFFFF
    if cmd_elems and cmd_elems["0000,0900"] then
      cfind_status = cmd_elems["0000,0900"].value
    end

    if cfind_status == dicom.STATUS.PENDING
        or cfind_status == dicom.STATUS.PENDING_WARN then
      if not cancelled then
        if #resp_ds_bytes > 0 then
          local ds_elems = dicom.parse_dataset(resp_ds_bytes, self.ts)
          if ds_elems then
            results[#results + 1] = ds_elems
            count = count + 1
            if count >= max_results then
              stdnse.debug1(
                "C-FIND: max_results (%d) reached; sending C-CANCEL-RQ",
                max_results)
              dicom.send_dimse(self.sock, self.pctx_id,
                dicom.build_ccancel_rq(cur_msg_id), nil, self.eff_max)
              cancelled = true
            end
          end
        end
      else
        drain_count = drain_count + 1
        if drain_count >= MAX_CANCEL_DRAIN then
          stdnse.debug1(
            "C-FIND: SCP ignored C-CANCEL-RQ after %d PDUs; aborting",
            drain_count)
          self:drop(true)
          return true, results
        end
      end
    elseif cfind_status == dicom.STATUS.SUCCESS
        or cfind_status == dicom.STATUS.CANCEL
        or (cfind_status >= 0xB000 and cfind_status <= 0xBFFF) then
      stdnse.debug1("C-FIND: finished (status=0x%04X) -- %d results",
        cfind_status, #results)
      break
    else
      stdnse.debug1("C-FIND: failure status 0x%04X -- stopping", cfind_status)
      if #results > 0 then return true, results end
      return false, string.format("DIMSE_STATUS(0x%04X)", cfind_status)
    end
  end

  return true, results
end

-- Perform a C-FIND query with automatic fallback to minimal tags on A-ABORT
-- or DIMSE identifier/processing refusal (0xA9xx / 0xCxxx).
function CfindSession:query(query_tags, level, max_results, minimal_tags)
  local ok, results = self:query_once(query_tags, level, max_results)
  if ok then
    return true, results, false
  end

  local err_s = tostring(results or "")
  local can_retry_minimal = (err_s == "A-ABORT")
    or (err_s:find("^DIMSE_STATUS%(0xA9") ~= nil)
    or (err_s:find("^DIMSE_STATUS%(0xC") ~= nil)

  if can_retry_minimal and minimal_tags and #query_tags > #minimal_tags then
    stdnse.debug1("C-FIND: %s with %d tags at %s; retrying with %d minimal",
      err_s, #query_tags, level, #minimal_tags)
    ok, results = self:query_once(minimal_tags, level, max_results)
    if ok then
      return true, results, true
    end
  end

  return false, results, false
end

-----------------------------------------------------------------------
-- C-GET RETRIEVAL & PAYLOAD INSPECTION
-----------------------------------------------------------------------

-- Build a DICOM Part 10 File Meta Information header (PS3.10 section 7.1).
local function build_part10_header(sop_class, sop_instance, ts_uid)
  local meta = dicom.explicit_elem(0x0002, 0x0001, "OB", "\x00\x01")
    .. dicom.explicit_elem(0x0002, 0x0002, "UI", sop_class or "")
    .. dicom.explicit_elem(0x0002, 0x0003, "UI", sop_instance or "")
    .. dicom.explicit_elem(0x0002, 0x0010, "UI",
      ts_uid or dicom.TRANSFER_SYNTAX.IMPLICIT_LE)
    .. dicom.explicit_elem(0x0002, 0x0012, "UI", dicom.IMPL_CLASS_UID)
    .. dicom.explicit_elem(0x0002, 0x0013, "SH", dicom.IMPL_VERSION)
  local grp_len = dicom.explicit_elem(0x0002, 0x0000, "UL", #meta)
  return string.rep("\x00", 128) .. "DICM" .. grp_len .. meta
end

-- Download DICOM instances via C-GET, inspect incoming datasets for
-- suspicious private-tag / polyglot payloads, and save Part 10 files.
local function do_cget(host, port, called_ae, calling_ae, get_sop,
    storage_sops, query_tags, level, max_pdu, timeout_s, save_dir, tls)
  local all_sops = {get_sop}
  local roles = {}
  local limit = math.min(#storage_sops, 127)
  if #storage_sops > 127 then
    stdnse.debug1("C-GET: capping storage SOPs at 127 (found %d)",
      #storage_sops)
  end
  for i = 1, limit do
    local sop = storage_sops[i]
    all_sops[#all_sops + 1] = sop
    roles[#roles + 1] = { uid = sop, scu = true, scp = true }
  end

  local cget_ts = {
    dicom.TRANSFER_SYNTAX.EXPLICIT_LE,
    dicom.TRANSFER_SYNTAX.IMPLICIT_LE,
    dicom.TRANSFER_SYNTAX.EXPLICIT_BE,
  }
  local ok, sock, pctxs, server_max_pdu = associate_with_backoff(
    host, port, called_ae, calling_ae, all_sops, max_pdu,
    timeout_s, cget_ts, roles, tls)
  if not ok then
    return 0, 0, {}, sock
  end

  local pctx_id = pctxs[1] and pctxs[1].accepted and 1 or nil
  if not pctx_id then
    dicom.do_release(sock, 3)
    return 0, 0, {}, "No accepted presentation context for C-GET"
  end

  local ts = dicom.get_accepted_ts(pctxs, pctx_id)
      or dicom.TRANSFER_SYNTAX.EXPLICIT_LE
  local eff_max = effective_max_pdu(server_max_pdu, max_pdu)

  local cmd_bytes = dicom.build_cget_rq(1, get_sop)
  local ds_bytes  = dicom.build_cget_dataset(level, clone_tags(query_tags), ts)

  local sent_ok = dicom.send_dimse(sock, pctx_id, cmd_bytes, ds_bytes, eff_max)
  if not sent_ok then
    dicom.do_abort(sock)
    return 0, 0, {}, "Failed to send C-GET-RQ"
  end

  local saved, errors = 0, 0
  local cget_alerts, seen_alerts = {}, {}
  local carry = ""
  local clean_end = false
  local peer_aborted = false

  while true do
    local pdu_type, cmd_elems, resp_ds, raw, sub_pctx_id
    pdu_type, cmd_elems, resp_ds, raw, carry, sub_pctx_id =
      dicom.recv_dimse(sock, timeout_s, carry)

    if not pdu_type then
      stdnse.debug1("C-GET recv error: %s", tostring(raw))
      break
    end
    if pdu_type == dicom.PDU_CODES.ABORT then
      stdnse.debug1("C-GET: received A-ABORT")
      peer_aborted = true
      break
    end
    if pdu_type ~= dicom.PDU_CODES.DATA then
      stdnse.debug1("C-GET: unexpected PDU 0x%02X", pdu_type)
      break
    end

    local cmd_field = 0
    if cmd_elems and cmd_elems["0000,0100"] then
      cmd_field = cmd_elems["0000,0100"].value
    end

    if cmd_field == dicom.COMMAND_FIELD.C_STORE_RQ then
      local sop_class = ""
      if cmd_elems["0000,0002"] then
        sop_class = tostring(cmd_elems["0000,0002"].value)
          :gsub("%z", ""):gsub("%s+$", "")
      end
      local sop_instance = ""
      if cmd_elems["0000,1000"] then
        sop_instance = tostring(cmd_elems["0000,1000"].value)
          :gsub("%z", ""):gsub("%s+$", "")
      end
      if sop_instance == "" then sop_instance = dicom.generate_fake_uid() end
      local msg_id_rsp = 1
      if cmd_elems["0000,0110"] then
        msg_id_rsp = cmd_elems["0000,0110"].value
      end

      local safe_name = sop_instance:gsub("[^%w%.%-_]", "_"):gsub("^%.+", "")
      if safe_name == "" then safe_name = dicom.generate_fake_uid() end
      local filename = safe_name .. ".dcm"
      local filepath = save_dir:gsub("[/\\]+$", "") .. "/" .. filename
      local store_ts = (sub_pctx_id
        and dicom.get_accepted_ts(pctxs, sub_pctx_id)) or ts

      if resp_ds and #resp_ds > 0 then
        local findings = dicom.inspect_dataset_payloads(resp_ds, store_ts)
        record_payload_alerts(cget_alerts, seen_alerts, filename, findings)
      end

      local file_data = (resp_ds and #resp_ds > 0)
        and (build_part10_header(sop_class, sop_instance, store_ts) .. resp_ds)
        or (resp_ds or "")
      local wok, werr = dicom.write_file(filepath, file_data)
      if wok then
        saved = saved + 1
        stdnse.debug1("C-GET: saved %s (%d bytes)", filename, #file_data)
      else
        errors = errors + 1
        stdnse.debug1("C-GET: save failed: %s", tostring(werr))
      end

      local rsp_cmd = dicom.build_cstore_rsp(
        msg_id_rsp, sop_class, sop_instance)
      dicom.send_dimse(sock, sub_pctx_id or pctx_id, rsp_cmd, nil, eff_max)

    elseif cmd_field == dicom.COMMAND_FIELD.C_GET_RSP then
      local cget_status = 0xFFFF
      if cmd_elems["0000,0900"] then
        cget_status = cmd_elems["0000,0900"].value
      end
      if cget_status ~= dicom.STATUS.PENDING
          and cget_status ~= dicom.STATUS.PENDING_WARN then
        stdnse.debug1("C-GET: final RSP status 0x%04X", cget_status)
        clean_end = true
        break
      end
    else
      stdnse.debug1("C-GET: unknown command field 0x%04X", cmd_field)
    end
  end

  if peer_aborted then
    pcall(sock.close, sock)
  elseif clean_end then
    dicom.do_release(sock, 3)
  else
    dicom.do_abort(sock)
  end
  return saved, errors, cget_alerts
end

-----------------------------------------------------------------------
-- MAIN ACTION
-----------------------------------------------------------------------

action = function(host, port)
  local called_ae = get_arg("called_ae",
    stdnse.get_script_args("dicom.called_aet") or "ANY-SCP")
  local calling_ae = get_arg("calling_ae",
    stdnse.get_script_args("dicom.calling_aet") or "FINDSCU")

  local save_dir  = get_arg("save", nil)
  local priv_tags = build_private_query_tags(get_arg("private_tags", nil))

  local explicit_level = stdnse.get_script_args("dicom-cfind-ls.level")
  local default_level = (save_dir or #priv_tags > 0) and "IMAGE" or "SERIES"
  local max_level = tostring(explicit_level or default_level):upper()
  if not VALID_LEVELS[max_level] then
    stdnse.debug1("Unknown level %q; defaulting to %s",
      max_level, default_level)
    max_level = default_level
  end

  local max_results = math.max(1, math.floor(
    tonumber(get_arg("max_results", DEFAULT_MAX_RESULTS))
    or DEFAULT_MAX_RESULTS))

  local timeout_s = 10
  local timeout_arg = get_arg("timeout", nil)
  if timeout_arg ~= nil then
    local parsed, terr = stdnse.parse_timespec(tostring(timeout_arg))
    if parsed and parsed > 0 then
      timeout_s = parsed
    else
      stdnse.debug1("Invalid timeout %q (%s); using 10s",
        tostring(timeout_arg), tostring(terr))
    end
  end

  local max_pdu = math.max(512, math.floor(
    tonumber(get_arg("max_pdu", 16384)) or 16384))
  local pat_name   = tostring(get_arg("patient_name", "*"))
  local pat_id     = tostring(get_arg("patient_id",   ""))
  local study_date = tostring(get_arg("study_date",   ""))
  local modality   = tostring(get_arg("modality",     ""))
  local explicit_model = stdnse.get_script_args("dicom-cfind-ls.info_model")
  local info_model = tostring(explicit_model or "study"):lower()
  local want_extra = dicom.parse_bool_arg(get_arg("full", nil), false)
    or study_date ~= ""
    or modality ~= ""

  local is_tls   = dicom.tls_enabled(port)
  local verbose  = nmap.verbosity() > 1
  local debug_on = nmap.debugging() > 0
  local max_subqueries = (verbose or debug_on)
    and VERBOSE_MAX_SUBQUERIES or DEFAULT_MAX_SUBQUERIES

  local find_sop, get_sop
  if info_model == "patient" or max_level == "PATIENT" then
    info_model = "patient"
    find_sop = dicom.SOP_CLASS.PATIENT_ROOT_QR_FIND
    get_sop  = dicom.SOP_CLASS.PATIENT_ROOT_QR_GET
  else
    info_model = "study"
    find_sop = dicom.SOP_CLASS.STUDY_ROOT_QR_FIND
    get_sop  = dicom.SOP_CLASS.STUDY_ROOT_QR_GET
  end

  local out = stdnse.output_table()

  local run_ok, run_err, used_fallback, patients, patient_order,
        study_count, series_count, instance_count, dicom_confirmed,
        subquery_capped

  run_ok, run_err, used_fallback, patients, patient_order,
  study_count, series_count, instance_count, dicom_confirmed,
  subquery_capped =
    dicom.with_host_lock(host, function()
      local sess = CfindSession.new(host, port, called_ae, calling_ae,
        find_sop, max_pdu, timeout_s, is_tls)

      local function build_study_tags(for_patient_id)
        local base = {}
        if info_model == "patient" then
          base[#base + 1] = {
            group=0x0010, elem=0x0020, vr="LO", value=for_patient_id,
          }
          base[#base + 1] = {group=0x0020, elem=0x000D, vr="UI", value=""}
        else
          base[#base + 1] = {
            group=0x0010, elem=0x0010, vr="PN", value=pat_name,
          }
          base[#base + 1] = {
            group=0x0010, elem=0x0020, vr="LO", value=pat_id,
          }
          base[#base + 1] = {group=0x0020, elem=0x000D, vr="UI", value=""}
        end
        local tags = clone_tags(base)
        if want_extra then
          if info_model == "study" then
            tags[#tags + 1] = {group=0x0010, elem=0x0030, vr="DA", value=""}
            tags[#tags + 1] = {group=0x0010, elem=0x0040, vr="CS", value=""}
          end
          tags[#tags + 1] = {
            group=0x0008, elem=0x0020, vr="DA", value=study_date,
          }
          tags[#tags + 1] = {group=0x0008, elem=0x0030, vr="TM", value=""}
          tags[#tags + 1] = {group=0x0008, elem=0x0050, vr="SH", value=""}
          tags[#tags + 1] = {
            group=0x0008, elem=0x0061, vr="CS", value=modality,
          }
          tags[#tags + 1] = {group=0x0008, elem=0x1030, vr="LO", value=""}
          tags[#tags + 1] = {group=0x0020, elem=0x0010, vr="SH", value=""}
        end
        append_tags(tags, priv_tags)
        return tags, base
      end

      local pats = {}
      local pat_order = {}
      local st_count = 0
      local sr_count = 0
      local inst_count = 0
      local any_fallback = false
      local anon_counter = 0
      local subqueries = 0
      local capped = false

      local function take_subquery()
        if subqueries >= max_subqueries then
          capped = true
          return false
        end
        subqueries = subqueries + 1
        return true
      end

      local function ensure_patient(pid_raw, pname_raw, psex, pdob, ppriv)
        local pid = first_nonempty(pid_raw, "UNKNOWN")
        local pname = first_nonempty(pname_raw, "UNKNOWN")
        local pkey = pid
        if pid == "UNKNOWN" then
          if pname ~= "UNKNOWN" then
            pkey = "UNKNOWN|" .. pname
          else
            anon_counter = anon_counter + 1
            pkey = "UNKNOWN#" .. tostring(anon_counter)
          end
        end
        if not pats[pkey] then
          pats[pkey] = {
            id           = pid,
            name         = pname,
            sex          = psex or "",
            dob          = pdob or "",
            private_tags = ppriv or {},
            studies      = {},
          }
          pat_order[#pat_order + 1] = pkey
        end
        return pats[pkey]
      end

      local function run_top_query()
        if info_model == "patient" then
          local base_pat = {
            {group=0x0010, elem=0x0010, vr="PN", value=pat_name},
            {group=0x0010, elem=0x0020, vr="LO", value=pat_id},
          }
          local pat_tags = clone_tags(base_pat)
          if want_extra then
            pat_tags[#pat_tags + 1] = {
              group=0x0010, elem=0x0030, vr="DA", value="",
            }
            pat_tags[#pat_tags + 1] = {
              group=0x0010, elem=0x0040, vr="CS", value="",
            }
          end
          append_tags(pat_tags, priv_tags)
          local ok, rows, fb = sess:query(
            pat_tags, "PATIENT", max_results, base_pat)
          if not ok then return false, rows end
          if fb then any_fallback = true end
          for _, p in ipairs(rows) do
            ensure_patient(p["0010,0020"], p["0010,0010"],
              p["0010,0040"], p["0010,0030"], dicom.extract_private_tags(p))
          end
          if max_level ~= "PATIENT" then
            for _, pkey in ipairs(pat_order) do
              local pat = pats[pkey]
              if pat.id ~= "UNKNOWN" then
                if not take_subquery() then break end
                local stags, sbase = build_study_tags(pat.id)
                local sok, srows, sfb = sess:query(
                  stags, "STUDY", max_results, sbase)
                if sfb then any_fallback = true end
                if sok and srows then
                  for _, s in ipairs(srows) do
                    pat.studies[#pat.studies + 1] = {
                      uid          = s["0020,000D"] or "",
                      date         = s["0008,0020"] or "",
                      time         = s["0008,0030"] or "",
                      description  = s["0008,1030"] or "",
                      modality     = first_nonempty(
                        s["0008,0060"], s["0008,0061"]),
                      study_id     = s["0020,0010"] or "",
                      accession    = s["0008,0050"] or "",
                      private_tags = dicom.extract_private_tags(s),
                      series       = {},
                    }
                    st_count = st_count + 1
                  end
                end
              end
            end
          end
          return true
        else
          local stags, sbase = build_study_tags("")
          local ok, rows, fb = sess:query(stags, "STUDY", max_results, sbase)
          if not ok and (rows == "NO_ACCEPTED_PCTX"
              or rows == "DIMSE_STATUS(0x0122)") and not explicit_model then
            stdnse.debug1(
              "C-FIND: Study Root unavailable (%s); falling back to Patient",
              tostring(rows))
            info_model = "patient"
            find_sop = dicom.SOP_CLASS.PATIENT_ROOT_QR_FIND
            get_sop  = dicom.SOP_CLASS.PATIENT_ROOT_QR_GET
            sess:drop(false)
            sess.find_sop = find_sop
            return run_top_query()
          end
          if not ok then return false, rows end
          if fb then any_fallback = true end
          for _, s in ipairs(rows) do
            local pat = ensure_patient(s["0010,0020"], s["0010,0010"],
              s["0010,0040"], s["0010,0030"], {})
            pat.studies[#pat.studies + 1] = {
              uid          = s["0020,000D"] or "",
              date         = s["0008,0020"] or "",
              time         = s["0008,0030"] or "",
              description  = s["0008,1030"] or "",
              modality     = first_nonempty(s["0008,0060"], s["0008,0061"]),
              study_id     = s["0020,0010"] or "",
              accession    = s["0008,0050"] or "",
              private_tags = dicom.extract_private_tags(s),
              series       = {},
            }
            st_count = st_count + 1
          end
          return true
        end
      end

      local top_ok, top_err = run_top_query()
      if not top_ok then
        sess:release()
        return false, top_err, any_fallback, pats, pat_order,
          st_count, sr_count, inst_count, sess.dicom_confirmed, capped
      end

      -- SERIES-level C-FIND (requests 0020,1209 NumberOfSeriesRelatedInstances)
      if (max_level == "SERIES" or max_level == "IMAGE") and not capped then
        for _, pkey in ipairs(pat_order) do
          local pat = pats[pkey]
          for _, study in ipairs(pat.studies) do
            if capped then break end
            if study.uid ~= "" then
              if not take_subquery() then break end
              local base_series = {
                {group=0x0008, elem=0x0060, vr="CS", value=""},
                {group=0x0008, elem=0x103E, vr="LO", value=""},
                {group=0x0020, elem=0x000D, vr="UI", value=study.uid},
                {group=0x0020, elem=0x000E, vr="UI", value=""},
                {group=0x0020, elem=0x0011, vr="IS", value=""},
                {group=0x0020, elem=0x1209, vr="IS", value=""},
              }
              if info_model == "patient" and pat.id ~= "UNKNOWN" then
                base_series[#base_series + 1] = {
                  group=0x0010, elem=0x0020, vr="LO", value=pat.id,
                }
              end
              local min_series = {
                {group=0x0020, elem=0x000D, vr="UI", value=study.uid},
                {group=0x0020, elem=0x000E, vr="UI", value=""},
              }
              if info_model == "patient" and pat.id ~= "UNKNOWN" then
                min_series[#min_series + 1] = {
                  group=0x0010, elem=0x0020, vr="LO", value=pat.id,
                }
              end
              local series_tags = clone_tags(base_series)
              append_tags(series_tags, priv_tags)

              local sok, series_list = sess:query(series_tags, "SERIES",
                max_results, #priv_tags > 0 and base_series or min_series)
              if sok and series_list then
                for _, sr in ipairs(series_list) do
                  local rel_imgs = tonumber(sr["0020,1209"]) or 0
                  study.series[#study.series + 1] = {
                    uid          = sr["0020,000E"] or "",
                    modality     = sr["0008,0060"] or "",
                    description  = sr["0008,103E"] or "",
                    number       = sr["0020,0011"] or "",
                    private_tags = dicom.extract_private_tags(sr),
                    instances    = {},
                    num_images   = rel_imgs,
                  }
                  sr_count = sr_count + 1
                  if max_level == "SERIES" then
                    inst_count = inst_count + rel_imgs
                  end
                end
              end
            end
          end
          if capped then break end
        end
      end

      -- IMAGE-level C-FIND
      if max_level == "IMAGE" and not capped then
        for _, pkey in ipairs(pat_order) do
          local pat = pats[pkey]
          for _, study in ipairs(pat.studies) do
            for _, series in ipairs(study.series) do
              if capped then break end
              if series.uid ~= "" then
                if not take_subquery() then break end
                local base_img = {
                  {group=0x0008, elem=0x0016, vr="UI", value=""},
                  {group=0x0008, elem=0x0018, vr="UI", value=""},
                  {group=0x0020, elem=0x000D, vr="UI", value=study.uid},
                  {group=0x0020, elem=0x000E, vr="UI", value=series.uid},
                  {group=0x0020, elem=0x0013, vr="IS", value=""},
                }
                if info_model == "patient" and pat.id ~= "UNKNOWN" then
                  base_img[#base_img + 1] = {
                    group=0x0010, elem=0x0020, vr="LO", value=pat.id,
                  }
                end
                local min_img = {
                  {group=0x0008, elem=0x0016, vr="UI", value=""},
                  {group=0x0008, elem=0x0018, vr="UI", value=""},
                  {group=0x0020, elem=0x000D, vr="UI", value=study.uid},
                  {group=0x0020, elem=0x000E, vr="UI", value=series.uid},
                }
                if info_model == "patient" and pat.id ~= "UNKNOWN" then
                  min_img[#min_img + 1] = {
                    group=0x0010, elem=0x0020, vr="LO", value=pat.id,
                  }
                end
                local img_tags = clone_tags(base_img)
                append_tags(img_tags, priv_tags)

                local iok, imgs = sess:query(img_tags, "IMAGE", max_results,
                  #priv_tags > 0 and base_img or min_img)
                if iok and imgs then
                  for _, img in ipairs(imgs) do
                    series.instances[#series.instances + 1] = {
                      sop_class    = img["0008,0016"] or "",
                      sop_instance = img["0008,0018"] or "",
                      number       = img["0020,0013"] or "",
                      private_tags = dicom.extract_private_tags(img),
                    }
                    inst_count = inst_count + 1
                  end
                  series.num_images = #series.instances
                end
              end
            end
            if capped then break end
          end
          if capped then break end
        end
      end

      sess:release()
      return true, nil, any_fallback, pats, pat_order,
        st_count, sr_count, inst_count, sess.dicom_confirmed, capped
    end)

  if not run_ok then
    local err_s = tostring(run_err)
    if not dicom_confirmed
        and not err_s:find("^REJECT%(") and err_s ~= "A-ABORT" then
      stdnse.debug1("C-FIND failed on unconfirmed endpoint: %s", err_s)
      return nil
    end
    local dimse_hex = err_s:match("^DIMSE_STATUS%(0x(%x+)%)$")
    if err_s == "NO_ACCEPTED_PCTX" then
      out["Error"] = "No accepted presentation context for C-FIND"
    elseif err_s == "A-ABORT" then
      out["Error"] = string.format(
        "C-FIND aborted by server (A-ABORT; calling_ae='%s', called_ae='%s').",
        calling_ae, called_ae)
    elseif dimse_hex then
      local code = tonumber(dimse_hex, 16) or 0
      if code == 0x0124 then
        out["Error"] = string.format(
          "C-FIND refused: Not Authorized (0x0124; calling_ae='%s', "
          .. "called_ae='%s')", calling_ae, called_ae)
      elseif code == 0x0122 then
        out["Error"] = "C-FIND refused: SOP Class not supported (0x0122)"
      elseif code >= 0xA700 and code <= 0xA7FF then
        out["Error"] = string.format(
          "C-FIND refused: Out of Resources (0x%04X)", code)
      elseif code >= 0xA900 and code <= 0xA9FF then
        out["Error"] = string.format(
          "C-FIND failed: Identifier does not match SOP Class (0x%04X)", code)
      elseif code >= 0xC000 and code <= 0xCFFF then
        out["Error"] = string.format(
          "C-FIND failed: Unable to process (0x%04X; calling_ae='%s')",
          code, calling_ae)
      else
        out["Error"] = string.format(
          "C-FIND refused with DIMSE status 0x%04X", code)
      end
    else
      out["Error"] = string.format("C-FIND failed: %s", err_s)
    end
    return out
  end

  if used_fallback and verbose then
    stdnse.verbose1("C-FIND: server rejected extended tags; used minimal query")
  end

  if #patient_order == 0 then
    out["Result"] = "No studies found (check AE title or filters)"
    return out
  end

  -- C-GET DOWNLOAD (if save option is set)
  local saved_total = 0
  local payload_alerts, seen_alerts = {}, {}

  if save_dir and max_level == "IMAGE" and instance_count > 0 then
    mkdir_p(save_dir)

    local sop_set = {}
    local storage_sops = {}
    for _, pkey in ipairs(patient_order) do
      for _, study in ipairs(patients[pkey].studies) do
        for _, series in ipairs(study.series) do
          for _, inst in ipairs(series.instances) do
            if inst.sop_class ~= "" and not sop_set[inst.sop_class] then
              sop_set[inst.sop_class] = true
              storage_sops[#storage_sops + 1] = inst.sop_class
            end
          end
        end
      end
    end

    dicom.with_host_lock(host, function()
      for _, pkey in ipairs(patient_order) do
        local pat = patients[pkey]
        for _, study in ipairs(pat.studies) do
          if study.uid ~= "" then
            local get_tags = {
              {group=0x0020, elem=0x000D, vr="UI", value=study.uid},
            }
            if info_model == "patient" and pat.id ~= "UNKNOWN" then
              get_tags[#get_tags + 1] = {
                group=0x0010, elem=0x0020, vr="LO", value=pat.id,
              }
            end
            local nsaved, _, alerts = do_cget(host, port, called_ae,
              calling_ae, get_sop, storage_sops, get_tags, "STUDY", max_pdu,
              timeout_s, save_dir, is_tls)
            saved_total = saved_total + nsaved
            for _, a in ipairs(alerts or {}) do
              if not seen_alerts[a] then
                seen_alerts[a] = true
                payload_alerts[#payload_alerts + 1] = a
              end
            end
            if nsaved > 0 then
              stdnse.verbose1("C-GET: saved %d instances for study %s",
                nsaved, study.uid)
            end
          end
        end
      end
    end)
  end

  -- FORMAT OUTPUT & COLLECT C-FIND PAYLOAD ALERTS
  local model_name = info_model == "patient" and "Patient Root" or "Study Root"
  out["DICOM Q/R Results"] = string.format("(%s, FIND)", model_name)
  out["Patients"] = #patient_order
  if study_count > 0 or max_level ~= "PATIENT" then
    out["Studies"] = study_count
  end
  if series_count > 0 then out["Series"] = series_count end
  if instance_count > 0 then out["Instances"] = instance_count end

  local lines = {}
  for _, pkey in ipairs(patient_order) do
    local p = patients[pkey]
    record_payload_alerts(payload_alerts, seen_alerts,
      "Patient " .. p.id, p.private_tags)
    local pline = string.format("[Patient] %s (ID: %s)", p.name, p.id)
    if p.sex ~= "" then pline = pline .. " " .. p.sex end
    if p.dob ~= "" then pline = pline .. " DOB:" .. p.dob end
    lines[#lines + 1] = pline
    for _, pl in ipairs(format_private_lines(p.private_tags, "  ")) do
      lines[#lines + 1] = pl
    end

    for _, study in ipairs(p.studies) do
      record_payload_alerts(payload_alerts, seen_alerts,
        "Study " .. first_nonempty(study.uid, "?"), study.private_tags)
      local sline = string.format("  [Study] %s",
        study.date ~= "" and study.date or "no-date")
      if study.description ~= "" then
        sline = sline .. " - " .. study.description
      end
      if study.modality ~= "" then
        sline = sline .. " (" .. study.modality .. ")"
      end
      if study.uid ~= "" then sline = sline .. " " .. study.uid end
      lines[#lines + 1] = sline
      for _, pl in ipairs(format_private_lines(study.private_tags, "    ")) do
        lines[#lines + 1] = pl
      end

      for _, series in ipairs(study.series) do
        record_payload_alerts(payload_alerts, seen_alerts,
          "Series " .. first_nonempty(series.uid, "?"), series.private_tags)
        local srline = string.format("    [Series] #%s %s",
          series.number ~= "" and series.number or "?",
          series.modality)
        if series.description ~= "" then
          srline = srline .. " - " .. series.description
        end
        if series.num_images > 0 then
          srline = srline .. string.format(" (%d images)", series.num_images)
        end
        if series.uid ~= "" then srline = srline .. " " .. series.uid end
        lines[#lines + 1] = srline
        for _, pl in ipairs(
            format_private_lines(series.private_tags, "      ")) do
          lines[#lines + 1] = pl
        end

        for ii, inst in ipairs(series.instances) do
          record_payload_alerts(payload_alerts, seen_alerts,
            "Instance " .. first_nonempty(inst.sop_instance, "?"),
            inst.private_tags)
          local has_priv = #inst.private_tags > 0
          local show_inst = debug_on or (verbose and ii <= 5) or has_priv
          if show_inst then
            local iline = string.format("      [Instance] #%s %s (%s)",
              inst.number ~= "" and tostring(inst.number) or "?",
              tostring(inst.sop_instance), tostring(inst.sop_class))
            lines[#lines + 1] = iline
            for _, pl in ipairs(
                format_private_lines(inst.private_tags, "        ")) do
              lines[#lines + 1] = pl
            end
          elseif verbose and ii == 6 then
            lines[#lines + 1] = string.format(
              "      ... and %d more instances (use -d for all)",
              #series.instances - 5)
          end
        end
      end
    end
  end

  if not verbose and not debug_on and #lines > DEFAULT_MAX_LISTING_LINES then
    local omitted = #lines - DEFAULT_MAX_LISTING_LINES
    local trimmed = {}
    for i = 1, DEFAULT_MAX_LISTING_LINES do trimmed[i] = lines[i] end
    trimmed[#trimmed + 1] = string.format(
      "... (%d more lines omitted; use -v for full listing)", omitted)
    lines = trimmed
  end

  if subquery_capped then
    lines[#lines + 1] = string.format(
      "... (sub-query cap of %d reached; use -v or narrow filters)",
      max_subqueries)
  end

  out["Listing"] = lines

  local auth_warn
  if called_ae == "ANY-SCP" and calling_ae == "FINDSCU" then
    auth_warn = "Patient data accessible without authentication"
  else
    auth_warn = string.format(
      "Patient data accessible without user authentication "
      .. "(calling_ae='%s', called_ae='%s')", calling_ae, called_ae)
  end

  if #payload_alerts > 0 then
    local warnings = { auth_warn }
    local show_n = verbose and #payload_alerts
      or math.min(#payload_alerts, 10)
    for i = 1, show_n do
      warnings[#warnings + 1] = payload_alerts[i]
    end
    if #payload_alerts > show_n then
      warnings[#warnings + 1] = string.format(
        "... and %d more suspicious payloads (use -v for all)",
        #payload_alerts - show_n)
    end
    out["WARNING"] = warnings
  else
    out["WARNING"] = auth_warn
  end

  if saved_total > 0 then
    out["Saved"] = string.format("%d instances to %s", saved_total, save_dir)
  elseif save_dir and instance_count == 0 then
    out["Save"] = "No instances found to download"
  elseif save_dir and max_level ~= "IMAGE" then
    out["Save"] = "Set level=IMAGE to enable C-GET download"
  end

  nmap.set_port_state(host, port, "open")
  port.version.name = is_tls and "dicom-tls" or "dicom"
  nmap.set_port_version(host, port)

  return out
end
