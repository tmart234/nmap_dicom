---
-- DICOM protocol library for Nmap NSE scripts.
--
-- Implements the DICOM Upper Layer protocol (PS3.8) and core DIMSE
-- services (PS3.7), including A-ASSOCIATE negotiation, P-DATA-TF PDU
-- encoding/parsing, dataset encoding/parsing (Implicit VR LE, Explicit
-- VR LE/BE), implementation identification, and embedded payload
-- inspection across private tags and EncapsulatedDocument elements.
--
-- Preserves the legacy API (start_connection, send, receive,
-- pdu_header_encode, associate, send_pdata) alongside the DIMSE and
-- presentation-context negotiation APIs (do_associate,
-- associate_extended, with_host_lock, resolve_vendor_info).
--
-- @args dicom.called_aet  Called Application Entity Title. Default: ANY-SCP
-- @args dicom.calling_aet Calling Application Entity Title. Default: ECHOSCU
-- @args dicom.tls         Force transport: "true" for DICOM-over-TLS,
--                         "false" for plain TCP. When unset, auto-enables
--                         TLS for -sV SSL tunnels, port 2762, or the
--                         dicom-tls service.
--
-- @author Paulino Calderon <paulino@calderonpale.com>
-- @author Tyler M <tmart234()gmail.com>
-- @author Nichelle Gilbert <nich.gilbert()gmail.com>
-- @copyright Same as Nmap--See https://nmap.org/book/man-legal.html
---

local coroutine = require "coroutine"
local io        = require "io"
local math      = require "math"
local nmap      = require "nmap"
local os        = require "os"
local stdnse    = require "stdnse"
local string    = require "string"
local table     = require "table"

_ENV = stdnse.module("dicom", stdnse.seeall)

-----------------------------------------------------------------------
-- 1. CONSTANTS
-----------------------------------------------------------------------

--- Minimum size in bytes of a valid A-ASSOCIATE-RQ PDU.
MIN_SIZE_ASSOC_REQ = 68
--- Maximum PDU size accepted when reading from the network.
MAX_SIZE_PDU       = 128000
--- Length in bytes of a DICOM Upper Layer PDU header.
MIN_HEADER_LEN     = 6

---
-- DICOM Upper Layer PDU type codes (PS3.8 Table 9-1).
-- @class table
-- @name PDU_CODES
PDU_CODES = {
  ASSOCIATE_REQUEST  = 0x01,
  ASSOCIATE_ACCEPT   = 0x02,
  ASSOCIATE_REJECT   = 0x03,
  DATA               = 0x04,
  RELEASE_REQUEST    = 0x05,
  RELEASE_RESPONSE   = 0x06,
  ABORT              = 0x07,
}

---
-- Reverse map of PDU_CODES: numeric type code to its name.
-- @class table
-- @name PDU_NAMES
PDU_NAMES = {}
for i, v in pairs(PDU_CODES) do
  PDU_NAMES[v] = i
end

---
-- DIMSE Command Field values (PS3.7 Table E.1-1).
-- @class table
-- @name COMMAND_FIELD
COMMAND_FIELD = {
  C_STORE_RQ  = 0x0001,
  C_STORE_RSP = 0x8001,
  C_GET_RQ    = 0x0010,
  C_GET_RSP   = 0x8010,
  C_FIND_RQ   = 0x0020,
  C_FIND_RSP  = 0x8020,
  C_MOVE_RQ   = 0x0021,
  C_MOVE_RSP  = 0x8021,
  C_ECHO_RQ   = 0x0030,
  C_ECHO_RSP  = 0x8030,
  C_CANCEL_RQ = 0x0FFF,
}

---
-- DIMSE Status codes (PS3.7 Table C.4-1 ff.).
-- @class table
-- @name STATUS
STATUS = {
  SUCCESS              = 0x0000,
  PENDING              = 0xFF00,
  PENDING_WARN         = 0xFF01,
  CANCEL               = 0xFE00,
  WARN_COERCE          = 0xB000,
  FAIL_REFUSED_MV      = 0xA700,
  FAIL_REFUSED_SOP     = 0xA900,
  FAIL_ERROR           = 0xC000,
}

---
-- Well-known SOP Class UIDs (storage and Query/Retrieve information models).
-- @class table
-- @name SOP_CLASS
SOP_CLASS = {
  VERIFICATION          = "1.2.840.10008.1.1",
  CT_IMAGE_STORAGE      = "1.2.840.10008.5.1.4.1.1.2",
  ENHANCED_CT_STORAGE   = "1.2.840.10008.5.1.4.1.1.2.1",
  MR_IMAGE_STORAGE      = "1.2.840.10008.5.1.4.1.1.4",
  SECONDARY_CAPTURE     = "1.2.840.10008.5.1.4.1.1.7",
  PET_IMAGE_STORAGE     = "1.2.840.10008.5.1.4.1.1.128",
  RT_DOSE_STORAGE       = "1.2.840.10008.5.1.4.1.1.481.2",
  RT_PLAN_STORAGE       = "1.2.840.10008.5.1.4.1.1.481.5",
  -- Query/Retrieve Information Models
  STUDY_ROOT_QR_FIND    = "1.2.840.10008.5.1.4.1.2.2.1",
  STUDY_ROOT_QR_MOVE    = "1.2.840.10008.5.1.4.1.2.2.2",
  STUDY_ROOT_QR_GET     = "1.2.840.10008.5.1.4.1.2.2.3",
  PATIENT_ROOT_QR_FIND  = "1.2.840.10008.5.1.4.1.2.1.1",
  PATIENT_ROOT_QR_MOVE  = "1.2.840.10008.5.1.4.1.2.1.2",
  PATIENT_ROOT_QR_GET   = "1.2.840.10008.5.1.4.1.2.1.3",
}

---
-- Transfer Syntax UIDs (PS3.5).
-- @class table
-- @name TRANSFER_SYNTAX
TRANSFER_SYNTAX = {
  IMPLICIT_LE         = "1.2.840.10008.1.2",
  EXPLICIT_LE         = "1.2.840.10008.1.2.1",
  EXPLICIT_BE         = "1.2.840.10008.1.2.2",
  DEFLATED_LE         = "1.2.840.10008.1.2.1.99",
  JPEG_BASELINE       = "1.2.840.10008.1.2.4.50",
  JPEG_EXTENDED       = "1.2.840.10008.1.2.4.51",
  JPEG_LOSSLESS_NH    = "1.2.840.10008.1.2.4.57",
  JPEG_LOSSLESS       = "1.2.840.10008.1.2.4.70",
  JPEG_LS             = "1.2.840.10008.1.2.4.80",
  JPEG_LS_LOSSY       = "1.2.840.10008.1.2.4.81",
  JPEG2000_LOSSLESS   = "1.2.840.10008.1.2.4.90",
  JPEG2000            = "1.2.840.10008.1.2.4.91",
  RLE                 = "1.2.840.10008.1.2.5",
  HTJ2K_LOSSLESS      = "1.2.840.10008.1.2.4.201",
  HTJ2K_LOSSLESS_RPCL = "1.2.840.10008.1.2.4.202",
  HTJ2K               = "1.2.840.10008.1.2.4.203",
}

---
-- Names of the TRANSFER_SYNTAX UIDs, keyed by UID (PS3.6 Annex A).
-- @class table
-- @name TRANSFER_SYNTAX_NAMES
TRANSFER_SYNTAX_NAMES = {
  ["1.2.840.10008.1.2"]       = "Implicit VR Little Endian",
  ["1.2.840.10008.1.2.1"]     = "Explicit VR Little Endian",
  ["1.2.840.10008.1.2.2"]     = "Explicit VR Big Endian",
  ["1.2.840.10008.1.2.1.99"]  = "Deflated Explicit VR Little Endian",
  ["1.2.840.10008.1.2.4.50"]  = "JPEG Baseline (Process 1)",
  ["1.2.840.10008.1.2.4.51"]  = "JPEG Extended (Process 2 & 4)",
  ["1.2.840.10008.1.2.4.57"]  = "JPEG Lossless, Non-Hierarchical (Process 14)",
  ["1.2.840.10008.1.2.4.70"]  = "JPEG Lossless, Non-Hierarchical,"
      .. " First-Order Prediction",
  ["1.2.840.10008.1.2.4.80"]  = "JPEG-LS Lossless",
  ["1.2.840.10008.1.2.4.81"]  = "JPEG-LS Lossy (Near-Lossless)",
  ["1.2.840.10008.1.2.4.90"]  = "JPEG 2000 Image Compression (Lossless Only)",
  ["1.2.840.10008.1.2.4.91"]  = "JPEG 2000 Image Compression",
  ["1.2.840.10008.1.2.5"]     = "RLE Lossless",
  ["1.2.840.10008.1.2.4.201"] = "HTJ2K Lossless",
  ["1.2.840.10008.1.2.4.202"] = "HTJ2K Lossless RPCL",
  ["1.2.840.10008.1.2.4.203"] = "HTJ2K",
}

---
-- Presentation context result codes in an A-ASSOCIATE-AC, keyed by code
-- (PS3.8 Table 9-18).
-- @class table
-- @name PC_RESULT_NAMES
PC_RESULT_NAMES = {
  [0] = "accepted",
  [1] = "user-rejection",
  [2] = "no-reason",
  [3] = "abstract-syntax-not-supported",
  [4] = "transfer-syntaxes-not-supported",
}

--- DICOM Application Context Name UID (PS3.7).
APP_CTX_UID = "1.2.840.10008.3.1.1.1"

--- Implementation Class UID advertised in A-ASSOCIATE-RQ (DCMTK-compatible).
IMPL_CLASS_UID   = "1.2.276.0.7230010.3.0.3.6.7"
--- Implementation Version Name advertised in A-ASSOCIATE-RQ.
IMPL_VERSION     = "OFFIS_DCMTK_367"
--- Default maximum PDU length proposed during association.
MAX_PDU_DEFAULT  = 16384

---
-- Query/Retrieve levels (0008,0052 QueryRetrieveLevel values).
-- @class table
-- @name QR_LEVEL
QR_LEVEL = {
  PATIENT = "PATIENT",
  STUDY   = "STUDY",
  SERIES  = "SERIES",
  IMAGE   = "IMAGE",
}

---
-- VRs that use the long (12-byte) explicit encoding in Explicit VR LE
-- (PS3.5 Table 7.1-1). Membership test: LONG_VRS[vr] is true for these.
-- @class table
-- @name LONG_VRS
LONG_VRS = {
  OB = true, OD = true, OF = true, OL = true, OV = true, OW = true,
  SQ = true, UC = true, UN = true, UR = true, UT = true,
  SV = true, UV = true,
}

--- All valid DICOM Value Representations (PS3.5 Table 6.2-1). Used to detect a
-- corrupt File Meta element whose VR bytes are not a real VR, so the Explicit
-- VR walk can stop instead of misaligning on a bogus length.
-- @class table
-- @name KNOWN_VRS
KNOWN_VRS = {
  AE = true, AS = true, AT = true, CS = true, DA = true, DS = true,
  DT = true, FL = true, FD = true, IS = true, LO = true, LT = true,
  OB = true, OD = true, OF = true, OL = true, OV = true, OW = true,
  PN = true, SH = true, SL = true, SQ = true, SS = true, ST = true,
  SV = true, TM = true, UC = true, UI = true, UL = true, UN = true,
  UR = true, US = true, UT = true, UV = true,
}

--- CommandDataSetType (0000,0800) sentinel: a dataset follows the command.
DATASET_PRESENT     = 0x0001
--- CommandDataSetType (0000,0800) sentinel: no dataset follows the command.
DATASET_NOT_PRESENT = 0x0101

-----------------------------------------------------------------------
-- 2. LOW-LEVEL UTILITIES
-----------------------------------------------------------------------

--- Pack a big-endian unsigned integer into n bytes.
-- @param val Unsigned integer value
-- @param n   Width in bytes
-- @return Packed byte string
function pack_be(val, n)
  if n == 1 then return string.pack(">B",  val) end
  if n == 2 then return string.pack(">I2", val) end
  if n == 4 then return string.pack(">I4", val) end
  return string.pack(">I" .. n, val)
end

--- Pack a little-endian unsigned integer into n bytes.
-- @param val Unsigned integer value
-- @param n   Width in bytes
-- @return Packed byte string
function pack_le(val, n)
  if n == 1 then return string.pack("<B",  val) end
  if n == 2 then return string.pack("<I2", val) end
  if n == 4 then return string.pack("<I4", val) end
  return string.pack("<I" .. n, val)
end

--- Pad or truncate a string to exactly n bytes (space-padded on right).
-- @param s Input string (nil treated as "")
-- @param n Target length in bytes
-- @return Fixed-length byte string
function pad_str(s, n)
  s = s or ""
  if #s >= n then return s:sub(1, n) end
  return s .. string.rep(" ", n - #s)
end

--- Build a TLV item: type(1) + reserved(1) + length(2, BE) + data.
-- @param item_type Item type byte
-- @param data      Item payload bytes
-- @return Encoded TLV item bytes
function mk_item(item_type, data)
  return string.pack(">B B I2", item_type, 0x00, #data) .. data
end

--- Generate a plausible fake DICOM UID.
-- @return UID string
function generate_fake_uid()
  return string.format("1.2.3.4.5.99999.%d.%d",
    os.time(), math.random(100000, 999999))
end

--- Read a file from disk.
-- @param path File path to read
-- @return data (string or nil), err (string or nil)
function read_file(path)
  local f, err = io.open(path, "rb")
  if not f then return nil, "Cannot open file: " .. tostring(err) end
  local data = f:read("*a")
  f:close()
  if not data then return nil, "Cannot read file: " .. path end
  return data, nil
end

--- Write binary data to a file.
-- @param path Destination file path
-- @param data Raw byte string to write
-- @return true on success, or nil and error message
function write_file(path, data)
  local f, err = io.open(path, "wb")
  if not f then
    return nil, "Cannot open file for writing: " .. tostring(err)
  end
  f:write(data)
  f:close()
  return true
end

-----------------------------------------------------------------------
-- 3. PDU HEADER
-----------------------------------------------------------------------

--- Encode a DICOM PDU header (6 bytes).
-- @param pdu_type PDU type byte
-- @param length   Length of the PDU body
-- @return status (bool), header_or_err (string)
function pdu_header_encode(pdu_type, length)
  if type(pdu_type) ~= "number" then
    return false, "PDU Type must be an unsigned integer. Range:0-7"
  end
  if type(length) ~= "number" then
    return false, "Length must be an unsigned integer."
  end
  local header = string.pack(">B B I4", pdu_type, 0, length)
  if #header < MIN_HEADER_LEN then
    return false, "Header must be at least 6 bytes. Something went wrong."
  end
  return true, header
end

-----------------------------------------------------------------------
-- 4. ASSOCIATION PDU BUILDERS
-----------------------------------------------------------------------

--- Build an SCP/SCU Role Selection sub-item (PS3.7 D.3.3.4, type 0x54).
-- Used to request role reversal so the SCU can receive C-STORE
-- sub-operations (required for C-GET).
-- @param uid  Abstract Syntax (SOP Class) UID the role applies to
-- @param scu  SCU role boolean or byte
-- @param scp  SCP role boolean or byte
-- @return Encoded role selection sub-item bytes
function mk_role_item(uid, scu, scp)
  -- body: UID-length(2) + UID + SCU-role(1) + SCP-role(1)
  local body = string.pack(">I2", #uid) .. uid
             .. string.pack(">B B", scu and 1 or 0, scp and 1 or 0)
  return mk_item(0x54, body)
end

--- Build User Information sub-item for A-ASSOCIATE-RQ.
-- @param max_pdu Max PDU length to advertise
-- @param roles   Optional list of {uid, scu, scp} role-selection entries
-- @return Encoded User Information item bytes
function mk_user_info(max_pdu, roles)
  max_pdu = max_pdu or MAX_PDU_DEFAULT
  local max_pdu_item = string.pack(">B B I2 I4", 0x51, 0x00, 0x04, max_pdu)
  local inner = max_pdu_item
  -- Role selection items must precede the implementation identification items
  -- in typical peer implementations; place them here for maximum
  -- compatibility.
  if roles then
    for _, r in ipairs(roles) do
      inner = inner .. mk_role_item(r.uid, r.scu ~= false, r.scp == true)
    end
  end
  inner = inner
        .. mk_item(0x52, IMPL_CLASS_UID)
        .. mk_item(0x55, IMPL_VERSION)
  return mk_item(0x50, inner)
end

--- Build a Presentation Context sub-item for A-ASSOCIATE-RQ.
-- @param pctx_id       Odd integer 1-255
-- @param sop_class     Abstract Syntax UID string
-- @param transfer_uids Optional list of Transfer Syntax UIDs
-- @return Encoded Presentation Context item bytes
function mk_pres_ctx(pctx_id, sop_class, transfer_uids)
  transfer_uids = transfer_uids or {
    TRANSFER_SYNTAX.EXPLICIT_LE,
    TRANSFER_SYNTAX.IMPLICIT_LE,
  }
  local inner = string.pack(">B B B B", pctx_id, 0x00, 0x00, 0x00)
              .. mk_item(0x30, sop_class)
  for _, ts in ipairs(transfer_uids) do
    inner = inner .. mk_item(0x40, ts)
  end
  return mk_item(0x20, inner)
end

--- Build a complete A-ASSOCIATE-RQ PDU.
-- @param called_ae     Called AE Title (max 16 chars)
-- @param calling_ae    Calling AE Title (max 16 chars)
-- @param sop_classes   List of Abstract Syntax UIDs, or tables
--                      {abstract_syntax = uid, transfer_syntaxes = {uid, ...}}
-- @param max_pdu       Max PDU length to propose
-- @param transfer_uids Optional list of TS UIDs for all presentation contexts
-- @param roles         Optional list of {uid, scu, scp} role-selection entries
-- @return Full PDU bytes ready to send
function build_assoc_rq(called_ae, calling_ae, sop_classes, max_pdu,
    transfer_uids, roles)
  called_ae  = pad_str(called_ae  or "ANY-SCP",   16)
  calling_ae = pad_str(calling_ae or "ECHOSCU",    16)

  local parts = {
    string.pack(">I2 I2", 0x0001, 0x0000),
    called_ae, calling_ae, string.rep("\x00", 32),
    mk_item(0x10, APP_CTX_UID),
  }

  for i, sop in ipairs(sop_classes) do
    local pctx_id = (2 * i - 1)
    if pctx_id > 255 then
      stdnse.debug1(
          "DICOM: build_assoc_rq capped at 128 presentation contexts")
      break
    end
    if type(sop) == "table" then
      parts[#parts + 1] = mk_pres_ctx(pctx_id, sop.abstract_syntax,
          sop.transfer_syntaxes)
    else
      parts[#parts + 1] = mk_pres_ctx(pctx_id, sop, transfer_uids)
    end
  end
  parts[#parts + 1] = mk_user_info(max_pdu, roles)
  local body = table.concat(parts)

  return string.pack(">B B I4", PDU_CODES.ASSOCIATE_REQUEST, 0x00, #body)
      .. body
end

--- Parse A-ASSOCIATE-AC to extract accepted presentation contexts.
-- @param data  Raw A-ASSOCIATE-AC PDU bytes
-- @return Table { pctxs = {pctx_id -> {accepted, result, transfer_syntax}},
-- max_pdu = n }, where result is the presentation context result code (see
-- PC_RESULT_NAMES)
function parse_assoc_ac(data)
  local result = {
    pctxs = {},
    max_pdu = MAX_PDU_DEFAULT,
    roles = {}, -- Accepted SCP/SCU role selections {uid -> {scu,scp}}
    -- Fingerprinting fields (populated from A-ASSOCIATE-AC)
    called_ae       = "",   -- Called AE Title (from fixed header)
    calling_ae      = "",   -- Calling AE Title (from fixed header)
    impl_class_uid  = "",   -- Implementation Class UID (User Info 0x52)
    impl_version    = "",   -- Implementation Version Name (User Info 0x55)
    protocol_ver    = 0,    -- Protocol Version (should be 1)
  }
  if #data < 10 then return result end

  -- Fixed header after PDU header(6): protocol version(2) + reserved(2) +
  -- called(16) + calling(16) + reserved(32) = 68
  if #data >= 74 then
    result.protocol_ver = string.unpack(">I2", data, 7)
    -- Called AE Title: bytes 11-26 (16 bytes, space-padded)
    result.called_ae  = data:sub(11, 26):gsub("%s+$", "")
    -- Calling AE Title: bytes 27-42 (16 bytes, space-padded)
    result.calling_ae = data:sub(27, 42):gsub("%s+$", "")
  end

  local pos = 75
  if pos + 3 > #data then return result end

  while pos + 3 <= #data do
    local item_type = string.byte(data, pos)
    local item_len  = string.unpack(">I2", data, pos + 2)
    local item_data = data:sub(pos + 4, pos + 3 + item_len)
    pos = pos + 4 + item_len

    if item_type == 0x21 and #item_data >= 4 then
      -- Presentation Context (AC)
      local pctx_id     = string.byte(item_data, 1)
      local result_code = string.byte(item_data, 3)
      local ts_uid = ""
      if #item_data >= 8 then
        local ts_type = string.byte(item_data, 5)
        if ts_type == 0x40 then
          local ts_len = string.unpack(">I2", item_data, 7)
          ts_uid = item_data:sub(9, 8 + ts_len):gsub("%z", ""):gsub("%s+$", "")
        end
      end
      result.pctxs[pctx_id] = {
        accepted        = (result_code == 0x00),
        result          = result_code,
        transfer_syntax = ts_uid,
      }
    elseif item_type == 0x50 then
      -- User Information sub-items (PS3.7 Annex D.3.3)
      local upos = 1
      while upos + 3 <= #item_data do
        local u_type = string.byte(item_data, upos)
        local u_len  = string.unpack(">I2", item_data, upos + 2)
        local u_val  = item_data:sub(upos + 4, upos + 3 + u_len)
        if u_type == 0x51 and u_len == 4 and #u_val >= 4 then
          -- Maximum Length sub-item (0 means unlimited per PS3.8 Annex D.1.1)
          result.max_pdu = string.unpack(">I4", u_val, 1)
        elseif u_type == 0x52 then
          -- Implementation Class UID
          result.impl_class_uid = u_val:gsub("%z", ""):gsub("%s+$", "")
        elseif u_type == 0x55 then
          -- Implementation Version Name
          result.impl_version = u_val:gsub("%z", ""):gsub("%s+$", "")
        elseif u_type == 0x54 then
          -- SCP/SCU Role Selection (accepted): UID-len(2)+UID+SCU(1)+SCP(1)
          if u_len >= 4 and #u_val >= 4 then
            local uid_len = string.unpack(">I2", u_val, 1)
            if uid_len + 2 <= #u_val then
              local uid    = u_val:sub(3, 2 + uid_len)
              local scu_b  = string.byte(u_val, 3 + uid_len) or 0
              local scp_b  = string.byte(u_val, 4 + uid_len) or 0
              result.roles[uid] = { scu = (scu_b == 1), scp = (scp_b == 1) }
            end
          end
        end
        upos = upos + 4 + u_len
      end
    end
  end
  return result
end

-----------------------------------------------------------------------
-- 5. P-DATA-TF PDU BUILDER / PARSER
-----------------------------------------------------------------------

--- Chunk data into one or more P-DATA-TF PDUs (single-stream).
-- Use build_pdata_pdus when you need separate command/dataset PDU lists.
-- Use send_dimse() for the preferred combined approach.
-- @param pctx_id    Presentation context ID
-- @param data       Raw bytes to send
-- @param is_command true for command set, false for dataset
-- @param max_pdu    Max PDU length (0 means unlimited per PS3.8 Annex D.1.1)
-- @return List of PDU byte strings
function build_pdata_pdus(pctx_id, data, is_command, max_pdu)
  if not max_pdu or max_pdu == 0 then max_pdu = MAX_PDU_DEFAULT end
  -- Overhead: 6 (PDU header) + 4 (PDV length) + 1 (PC-ID) + 1 (MCH) = 12
  local frag_size = max_pdu - 12
  if frag_size < 1 then frag_size = 512 end

  local pdus = {}
  local total = #data
  local offset = 1

  while offset <= total do
    local chunk_end = math.min(offset + frag_size - 1, total)
    local chunk   = data:sub(offset, chunk_end)
    local is_last = (chunk_end >= total)

    -- PS3.8 9.3.5.1: bit 0 = 1 (cmd) / 0 (data), bit 1 = 1 (last fragment)
    local mch
    if is_command then
      mch = is_last and 0x03 or 0x01
    else
      mch = is_last and 0x02 or 0x00
    end

    local pdv_len = 2 + #chunk   -- PC-ID + MCH + data
    local pdv = string.pack(">I4 B B", pdv_len, pctx_id, mch) .. chunk
    local pdu = string.pack(">B B I4", PDU_CODES.DATA, 0x00, #pdv) .. pdv
    pdus[#pdus + 1] = pdu
    offset = chunk_end + 1
  end
  return pdus
end

--- Extract command bytes and dataset bytes from a single P-DATA-TF PDU.
-- @param data  Raw P-DATA-TF PDU bytes
-- @return cmd_bytes, dataset_bytes, cmd_complete, ds_complete, pctx_id
function parse_pdata(data)
  local cmd_parts, ds_parts = {}, {}
  local cmd_complete, ds_complete, pctx_id = false, false, nil
  if not data or #data < 6 then
    return "", "", cmd_complete, ds_complete, pctx_id
  end

  local pos = 1
  while pos <= #data - 5 do
    local pdu_type = string.byte(data, pos)
    if pdu_type ~= PDU_CODES.DATA then break end
    local pdu_len  = string.unpack(">I4", data, pos + 2)
    local pdu_end  = pos + 5 + pdu_len
    local pdu_data = data:sub(pos + 6, pdu_end)
    pos = pdu_end + 1

    -- Walk PDV items inside this PDU
    local ppos = 1
    while ppos + 5 <= #pdu_data do
      local pdv_len = string.unpack(">I4", pdu_data, ppos)
      if pdv_len < 2 then break end
      local pdv_pcid = string.byte(pdu_data, ppos + 4)
      local pdv_mch  = string.byte(pdu_data, ppos + 5)
      local pdv_frag = pdu_data:sub(ppos + 6, ppos + 3 + pdv_len)
      ppos = ppos + 4 + pdv_len

      -- PS3.8 9.3.5.1: bit 0 = 1 (cmd) / 0 (data), bit 1 = 1 (last fragment)
      if pdv_mch and (pdv_mch & 0x01) == 0x01 then
        cmd_parts[#cmd_parts + 1] = pdv_frag
        cmd_complete = (pdv_mch & 0x02) == 0x02
        pctx_id = pdv_pcid
      else
        ds_parts[#ds_parts + 1] = pdv_frag
        ds_complete = (pdv_mch & 0x02) == 0x02
        if pctx_id == nil then pctx_id = pdv_pcid end
      end
    end
  end
  return table.concat(cmd_parts), table.concat(ds_parts),
      cmd_complete, ds_complete, pctx_id
end

-----------------------------------------------------------------------
-- 6. DATA ELEMENT ENCODING
-----------------------------------------------------------------------

-- Binary VRs that require NUL padding (PS3.5 Table 6.2-1) and hex rendering.
local BINARY_VRS = {
  OB = true, OW = true, OF = true, OD = true, OL = true, OV = true,
}

--- Check whether a DICOM group number is a Private Tag group (PS3.5 7.8).
-- Private groups have an odd group number > 0x0007 (excluding 0xFFFE/0xFFFF).
-- @param group  16-bit group number
-- @return true if private group
function is_private_tag(group)
  return type(group) == "number" and (group % 2) == 1
      and group > 0x0007 and group < 0xFFFE
end

-- Infer a default VR when none is given (used for private tag queries).
-- Per PS3.5 section 7.8.1, Private Creator elements (gggg,0010-00FF) have
-- VR = LO; private data elements (gggg,1000-FFFF) default to UN.
local function default_vr(group, elem, vr)
  if vr and vr ~= "" then return vr end
  if is_private_tag(group) and elem >= 0x0010 and elem <= 0x00FF then
    return "LO"
  end
  return "UN"
end

-- Pack an element's raw value bytes with VR-appropriate even-length padding.
local function pack_elem_value(vr, val, endian)
  if val == nil or val == "" then return "" end
  if type(val) == "number" then
    if vr == "US" then return string.pack(endian .. "I2", val) end
    if vr == "UL" then return string.pack(endian .. "I4", val) end
    if vr == "SS" then return string.pack(endian .. "i2", val) end
    if vr == "SL" then return string.pack(endian .. "i4", val) end
  end
  local bytes = tostring(val)
  if #bytes % 2 ~= 0 then
    local pad = (vr == "UI" or vr == "UN" or BINARY_VRS[vr]) and "\x00" or " "
    bytes = bytes .. pad
  end
  return bytes
end

--- Encode a single DICOM element in Implicit VR Little Endian (PS3.5 7.1.2).
-- @param group  Group number (0x0000, 0x0008, 0x0010, or odd private group)
-- @param elem   Element number
-- @param vr     VR string ("US", "UL", "UI", "CS", "LO", "UN", etc.)
-- @param val    Value (number for US/UL, string otherwise)
-- @return Encoded element bytes
function implicit_elem(group, elem, vr, val)
  vr = default_vr(group, elem, vr)
  local val_bytes = pack_elem_value(vr, val, "<")
  return string.pack("<I2I2I4", group, elem, #val_bytes) .. val_bytes
end

--- Encode a single DICOM element in Explicit VR (PS3.5 section 7.1.1).
-- Uses long format for OB/OD/OF/OL/OV/OW/SQ/UC/UN/UR/UT/SV/UV,
-- short format for all other VRs.
-- @param group  Group number
-- @param elem   Element number
-- @param vr     VR string (2 characters; inferred for private tags if nil/"")
-- @param val    Value (number for US/UL/SS/SL, string otherwise)
-- @param endian Optional byte order: "<" (default, LE) or ">" (BE)
-- @return Encoded element bytes
function explicit_elem(group, elem, vr, val, endian)
  vr = default_vr(group, elem, vr)
  endian = endian or "<"
  local val_bytes = pack_elem_value(vr, val, endian)
  local tag_bytes = string.pack(endian .. "I2I2", group, elem)
  if LONG_VRS[vr] then
    return tag_bytes .. vr .. string.pack(endian .. "I2I4", 0, #val_bytes)
        .. val_bytes
  end
  return tag_bytes .. vr .. string.pack(endian .. "I2", #val_bytes)
      .. val_bytes
end

--- Encode a single element using the specified transfer syntax.
-- @param group           Group number
-- @param elem            Element number
-- @param vr              VR string
-- @param val             Value
-- @param transfer_syntax Transfer syntax UID (default: Explicit VR LE)
-- @return Encoded element bytes
function encode_element(group, elem, vr, val, transfer_syntax)
  if transfer_syntax == TRANSFER_SYNTAX.IMPLICIT_LE then
    return implicit_elem(group, elem, vr, val)
  elseif transfer_syntax == TRANSFER_SYNTAX.EXPLICIT_BE then
    return explicit_elem(group, elem, vr, val, ">")
  end
  return explicit_elem(group, elem, vr, val, "<")
end

--- Encode a dataset (list of tag definitions) using the specified TS.
-- Each tag is {group=N, elem=N, vr="XX", value=...}.
-- Tags are sorted by (group, elem) without mutating the caller's list.
-- @param tags            List of tag tables
-- @param transfer_syntax Transfer syntax UID (default: Explicit VR LE)
-- @return Encoded dataset bytes
function encode_dataset(tags, transfer_syntax)
  transfer_syntax = transfer_syntax or TRANSFER_SYNTAX.EXPLICIT_LE
  local sorted = {}
  for i = 1, #tags do sorted[i] = tags[i] end
  table.sort(sorted, function(a, b)
    if a.group == b.group then return a.elem < b.elem end
    return a.group < b.group
  end)

  local parts = {}
  for _, t in ipairs(sorted) do
    parts[#parts + 1] = encode_element(
        t.group, t.elem, t.vr, t.value, transfer_syntax)
  end
  return table.concat(parts)
end

-----------------------------------------------------------------------
-- 7. DATA ELEMENT PARSING
-----------------------------------------------------------------------

--- Parse Implicit VR LE command set bytes into a keyed table.
-- For group 0x0000, auto-decodes US/UL values; for others, returns raw.
-- @param cmd_bytes  Raw command set bytes
-- @return Table { "GGGG,EEEE" -> {group, elem, raw, value} }
function parse_command_set(cmd_bytes)
  local elements = {}
  local pos = 1
  while pos <= #cmd_bytes - 7 do
    local group = string.unpack("<I2", cmd_bytes, pos)
    local elem  = string.unpack("<I2", cmd_bytes, pos + 2)
    local vlen  = string.unpack("<I4", cmd_bytes, pos + 4)
    if pos + 7 + vlen > #cmd_bytes + 1 then break end
    local raw   = cmd_bytes:sub(pos + 8, pos + 7 + vlen)
    pos = pos + 8 + vlen

    local key = string.format("%04X,%04X", group, elem)
    local value = raw
    if group == 0x0000 then
      if vlen == 2 then
        value = string.unpack("<I2", raw)
      elseif vlen == 4 then
        value = string.unpack("<I4", raw)
      end
    end
    elements[key] = { group = group, elem = elem, raw = raw, value = value }
  end
  return elements
end

-- Weak-keyed cache mapping parsed dataset tables to private-tag and
-- EncapsulatedDocument metadata captured prior to hex truncation.
local PAYLOAD_META_CACHE = setmetatable({}, { __mode = "k" })

local MACHO_MAGICS = {
  ["\xFE\xED\xFA\xCE"] = true,
  ["\xCE\xFA\xED\xFE"] = true,
  ["\xFE\xED\xFA\xCF"] = true,
  ["\xCF\xFA\xED\xFE"] = true,
}

local ENCAP_TEXT_SOPS = {
  ["1.2.840.10008.5.1.4.1.1.104.4"] = true,  -- Encapsulated OBJ
  ["1.2.840.10008.5.1.4.1.1.104.5"] = true,  -- Encapsulated MTL
}

local function hex_preview(raw, max_bytes, total_len)
  local hex = {}
  local n = math.min(#raw, max_bytes or 32)
  for i = 1, n do hex[#hex + 1] = string.format("%02X", raw:byte(i)) end
  local len = total_len or #raw
  return "0x" .. table.concat(hex) .. (len > n and "..." or "")
end

-- Inspect raw element bytes for embedded executable, archive, or script
-- magic headers (magic-only: never flags benign clinical binary blobs by
-- size alone).
local function detect_payload_signature(head, ds_bytes, data_start, vlen,
    allow_pdf)
  if type(head) ~= "string" or #head < 2 then return nil end
  local len = vlen or #head

  if head:sub(1, 2) == "MZ" and len >= 64 and #head >= 64 then
    local e_lfanew = string.unpack("<I4", head, 61)
    local pe_ok = false
    if e_lfanew >= 0x40 and e_lfanew + 4 <= len then
      if ds_bytes and data_start then
        local pe_off = data_start + e_lfanew
        if pe_off + 3 <= #ds_bytes then
          pe_ok = (ds_bytes:sub(pe_off, pe_off + 3) == "PE\0\0")
        end
      elseif e_lfanew + 4 <= #head then
        pe_ok = (head:sub(e_lfanew + 1, e_lfanew + 4) == "PE\0\0")
      end
    end
    if pe_ok then
      return "Embedded PE executable (MZ/PE)", "magic"
    elseif head:find("PE\0\0", 1, true)
        or head:find("This program ", 1, true)
        or (e_lfanew >= 0x40 and e_lfanew <= 0x100000
            and (e_lfanew % 4) == 0) then
      return "Embedded DOS/PE header (MZ)", "magic"
    end
  end

  if #head >= 4 then
    local m4 = head:sub(1, 4)
    if m4 == "\x7fELF" then
      return "ELF executable", "magic"
    elseif MACHO_MAGICS[m4] then
      return "Mach-O executable", "magic"
    elseif m4 == "\xCA\xFE\xBA\xBE" and #head >= 8 then
      local nfat = string.unpack(">I4", head, 5)
      if nfat >= 1 and nfat <= 20 then
        return "Mach-O universal binary", "magic"
      end
    elseif m4 == "PK\x03\x04" then
      return "ZIP/JAR archive", "magic"
    elseif not allow_pdf and #head >= 5 and head:sub(1, 5) == "%PDF-" then
      return "PDF document", "magic"
    end
  end

  if head:sub(1, 2) == "#!" and head:match("^#!%s*/[%w%._%-/]+") then
    return "script (shebang)", "magic"
  end

  return nil
end

-- Inspect EncapsulatedDocument (0042,0011): always flag embedded executables,
-- archives, or scripts, and flag payloads that are not standard clinical
-- PDF, CDA XML, STL, or OBJ/MTL documents.
local function check_encapsulated_doc(head, ds_bytes, data_start, vlen,
    sop_uid)
  local sig, skind = detect_payload_signature(
      head, ds_bytes, data_start, vlen, true)
  if sig then return sig, skind end

  -- Legitimate Encapsulated PDF
  if head:match("^%s*%%PDF%-") then return nil end
  -- Legitimate Encapsulated CDA (XML, optional UTF-8 BOM)
  local xml_head = head:gsub("^\xEF\xBB\xBF", "")
  if xml_head:match("^%s*<%?xml")
      or xml_head:match("^%s*<ClinicalDocument") then
    return nil
  end
  -- Legitimate Encapsulated STL (ASCII or 84 + 50*N binary)
  if head:match("^solid%s") then return nil end
  if vlen >= 84 and #head >= 84 then
    local tri = string.unpack("<I4", head, 81)
    if 84 + tri * 50 == vlen then return nil end
  end
  -- Legitimate Encapsulated OBJ / MTL text
  if sop_uid and ENCAP_TEXT_SOPS[sop_uid]
      and not head:find("[^\32-\126\r\n\t%z]") then
    return nil
  end
  return "Unexpected non-PDF/CDA/STL EncapsulatedDocument payload", "unexpected"
end

-- Format a raw element value as a clean string. Standard (even-group) tags
-- keep the exact string normalization used across all upstream scripts;
-- private (odd-group) tags decode numeric VRs and render binary payloads
-- as hex.
local function format_elem_value(raw, vr, group, endian, total_len)
  if not is_private_tag(group) then
    return raw:gsub("%z", ""):gsub("%s+$", "")
  end
  local len = total_len or #raw
  if len == 0 then return "" end
  local e = endian or "<"
  if len == #raw then
    if vr == "US" and len == 2 then
      return tostring((string.unpack(e .. "I2", raw)))
    elseif vr == "UL" and len == 4 then
      return tostring((string.unpack(e .. "I4", raw)))
    elseif vr == "SS" and len == 2 then
      return tostring((string.unpack(e .. "i2", raw)))
    elseif vr == "SL" and len == 4 then
      return tostring((string.unpack(e .. "i4", raw)))
    elseif vr == "FL" and len == 4 then
      return tostring((string.unpack(e .. "f", raw)))
    elseif vr == "FD" and len == 8 then
      return tostring((string.unpack(e .. "d", raw)))
    end
  end
  -- Per PS3.5 section 6.2, at most one trailing NUL is valid padding for
  -- UI/UN; embedded NULs, all-NUL buffers, or binary VRs are raw bytes.
  local is_binary = BINARY_VRS[vr]
      or raw:find("^%z+$") ~= nil
      or (#raw > 1 and raw:sub(1, #raw - 1):find("%z") ~= nil)
  local cleaned = raw:gsub("%z+$", ""):gsub("%s+$", "")
  if is_binary or cleaned:find("[^\32-\126\r\n\t]") then
    return hex_preview(raw, 32, len)
  end
  return len > #raw and (cleaned:sub(1, 64) .. "...") or cleaned
end

-- Skip an undefined-length sequence or encapsulated pixel fragment stream
-- (PS3.5 sections 6.2.2 and 7.5), returning the next byte position.
local function skip_undef_seq(ds_bytes, pos, seq_implicit, endian)
  local s2 = seq_implicit and "<I2" or (endian .. "I2")
  local s4 = seq_implicit and "<I4" or (endian .. "I4")
  local depth = 1
  while pos + 7 <= #ds_bytes and depth > 0 do
    local g2 = string.unpack(s2, ds_bytes, pos)
    local e2 = string.unpack(s2, ds_bytes, pos + 2)
    if g2 == 0xFFFE then
      local l2 = string.unpack(s4, ds_bytes, pos + 4)
      if e2 == 0xE0DD or e2 == 0xE00D then
        depth = depth - 1
        pos = pos + 8
      elseif e2 == 0xE000 then
        if l2 == 0xFFFFFFFF then
          depth = depth + 1
          pos = pos + 8
        else
          if pos + 7 + l2 > #ds_bytes + 1 then return #ds_bytes + 1 end
          pos = pos + 8 + l2
        end
      else
        pos = pos + 8
      end
    elseif seq_implicit then
      local l2 = string.unpack("<I4", ds_bytes, pos + 4)
      if l2 == 0xFFFFFFFF then
        depth = depth + 1
        pos = pos + 8
      else
        if pos + 7 + l2 > #ds_bytes + 1 then return #ds_bytes + 1 end
        pos = pos + 8 + l2
      end
    else
      local vr2 = ds_bytes:sub(pos + 4, pos + 5)
      local l2, dstart
      if not KNOWN_VRS[vr2] then
        -- Hybrid Implicit-VR element inside SQ item (legacy SCP quirk)
        l2 = string.unpack(s4, ds_bytes, pos + 4)
        dstart = pos + 8
      elseif LONG_VRS[vr2] then
        if pos + 11 > #ds_bytes then return #ds_bytes + 1 end
        l2 = string.unpack(s4, ds_bytes, pos + 8)
        dstart = pos + 12
      else
        l2 = string.unpack(s2, ds_bytes, pos + 6)
        dstart = pos + 8
      end
      if l2 == 0xFFFFFFFF then
        depth = depth + 1
        pos = dstart
      else
        if dstart + l2 - 1 > #ds_bytes then return #ds_bytes + 1 end
        pos = dstart + l2
      end
    end
  end
  return pos
end

-- Shared DICOM dataset walker supporting Implicit VR LE and Explicit VR LE/BE.
-- Pass opts.skip_pixel_data = true to skip group 7FE0 in O(1) without copying.
local function walk_dataset(ds_bytes, implicit, endian, opts)
  local e = (not implicit and endian == ">") and ">" or "<"
  local i2_fmt = e .. "I2"
  local i4_fmt = e .. "I4"
  local skip_px = opts and opts.skip_pixel_data == true
  local elements = {}
  local meta = {}
  local pos = 1

  while pos + 3 <= #ds_bytes do
    local group = string.unpack(i2_fmt, ds_bytes, pos)
    local elem  = string.unpack(i2_fmt, ds_bytes, pos + 2)
    local vr, vlen, data_start

    if group == 0xFFFE then
      if pos + 7 > #ds_bytes then break end
      local l = string.unpack(i4_fmt, ds_bytes, pos + 4)
      if elem == 0xE000 and l ~= 0xFFFFFFFF then
        pos = pos + 8 + l
      else
        pos = pos + 8
      end
      goto continue
    end

    if implicit then
      if pos + 7 > #ds_bytes then break end
      vlen = string.unpack("<I4", ds_bytes, pos + 4)
      data_start = pos + 8
    else
      if pos + 5 > #ds_bytes then break end
      vr = ds_bytes:sub(pos + 4, pos + 5)
      if not KNOWN_VRS[vr] then break end
      if LONG_VRS[vr] then
        if pos + 11 > #ds_bytes then break end
        vlen = string.unpack(i4_fmt, ds_bytes, pos + 8)
        data_start = pos + 12
      else
        if pos + 7 > #ds_bytes then break end
        vlen = string.unpack(i2_fmt, ds_bytes, pos + 6)
        data_start = pos + 8
      end
    end

    if vlen == 0xFFFFFFFF then
      -- Per PS3.5 section 6.2.2, undefined-length UN is Implicit VR LE.
      pos = skip_undef_seq(ds_bytes, data_start, implicit or (vr == "UN"), e)
    else
      if data_start + vlen - 1 > #ds_bytes then break end
      if skip_px and group == 0x7FE0 then
        pos = data_start + vlen
      else
        local key = string.format("%04X,%04X", group, elem)
        local is_priv = is_private_tag(group)
        local is_encap = (group == 0x0042 and elem == 0x0011)
        if is_priv or is_encap then
          local head_len = math.min(vlen, 4096)
          local head = ds_bytes:sub(data_start, data_start + head_len - 1)
          if vlen > 0 then
            local sig, skind, label
            if is_priv then
              sig, skind = detect_payload_signature(
                  head, ds_bytes, data_start, vlen, false)
            else
              sig, skind = check_encapsulated_doc(
                  head, ds_bytes, data_start, vlen, elements["0008,0016"])
              label = "EncapsulatedDocument"
            end
            if is_priv or sig then
              meta[key] = {
                raw_len   = vlen,
                vr        = vr,
                signature = sig,
                sig_kind  = skind,
                label     = label,
              }
            end
          end
          elements[key] = is_priv
              and format_elem_value(head, vr, group, e, vlen)
              or hex_preview(head, 32, vlen)
        else
          local raw = ds_bytes:sub(data_start, data_start + vlen - 1)
          elements[key] = raw:gsub("%z", ""):gsub("%s+$", "")
        end
        pos = data_start + vlen
      end
    end

    ::continue::
  end

  PAYLOAD_META_CACHE[elements] = meta
  return elements, meta
end

--- Parse Implicit VR LE dataset bytes into a tag -> string table.
-- @param ds_bytes Raw dataset bytes
-- @param opts     Optional table ({ skip_pixel_data = true })
-- @return elements ({ "GGGG,EEEE" -> cleaned_string }),
--         meta ({ "GGGG,EEEE" -> {raw_len, vr, signature, sig_kind} })
function parse_dataset_implicit(ds_bytes, opts)
  return walk_dataset(ds_bytes, true, "<", opts)
end

--- Parse Explicit VR dataset bytes into a tag -> string table.
-- Supports both Little Endian (default) and Big Endian (endian=">").
-- @param ds_bytes Raw dataset bytes
-- @param endian   Optional byte order: "<" (default, LE) or ">" (BE)
-- @param opts     Optional table ({ skip_pixel_data = true })
-- @return elements ({ "GGGG,EEEE" -> cleaned_string }),
--         meta ({ "GGGG,EEEE" -> {raw_len, vr, signature, sig_kind} })
function parse_dataset_explicit(ds_bytes, endian, opts)
  return walk_dataset(ds_bytes, false, (endian == ">") and ">" or "<", opts)
end

--- Parse a user-supplied tag list into {group, elem, vr, value} entries.
-- Accepts semicolon- or pipe-separated specs of the form:
--   "GGGGEEEE" | "GGGG.EEEE" | "GGGG-EEEE" | "GGGG,EEEE"
-- optionally followed by ":VR", "=VAL", or ":VR=VAL".
-- @param spec  Tag specification string
-- @return List of {group=int, elem=int, vr=string, value=string}
function parse_tag_spec(spec)
  local out = {}
  if not spec or spec == "" then return out end
  for token in tostring(spec):gmatch("[^;|]+") do
    local s = token:match("^%s*(.-)%s*$")
    if s ~= "" then
      local g_hex, e_hex, rest =
          s:match("^([%x][%x][%x][%x])[.,%-]?([%x][%x][%x][%x])(.*)$")
      if g_hex and e_hex then
        local grp  = tonumber(g_hex, 16)
        local elem = tonumber(e_hex, 16)
        local vr, val = nil, ""
        if rest and rest ~= "" then
          local v_vr, v_eq = rest:match("^:([A-Za-z][A-Za-z])=(.*)$")
          if v_vr then
            vr, val = v_vr:upper(), v_eq
          else
            v_vr = rest:match("^:([A-Za-z][A-Za-z])$")
            if v_vr then
              vr = v_vr:upper()
            else
              local eq = rest:match("^=(.*)$")
              if eq then val = eq end
            end
          end
        end
        vr = default_vr(grp, elem, vr)
        out[#out + 1] = { group = grp, elem = elem, vr = vr, value = val }
      else
        stdnse.debug1("DICOM: ignoring invalid tag spec %q", s)
      end
    end
  end
  return out
end

local function resolve_private_creator(ds_elems, grp, elem)
  if not is_private_tag(grp) or elem < 0x1000 then return nil end
  local ckey = string.format("%04X,00%02X", grp, math.floor(elem / 0x100))
  local val = ds_elems[ckey]
  return (val and val ~= "") and val or nil
end

--- Extract Private Tags (odd groups, PS3.5 section 7.8) from a parsed dataset.
-- Resolves each private element (gggg,xxee) against its Private Creator
-- (gggg,00xx) and preserves raw byte length and magic payload signatures.
-- @param ds_elems Table { "GGGG,EEEE" -> value_string } from parse_dataset
-- @param meta_map Optional metadata table returned by parse_dataset
-- @return Sorted list of { tag, creator, is_creator, value, raw_len, vr,
--         signature, sig_kind }
function extract_private_tags(ds_elems, meta_map)
  local list = {}
  if type(ds_elems) ~= "table" then return list end
  local mmap = meta_map or PAYLOAD_META_CACHE[ds_elems]
  for key, val in pairs(ds_elems) do
    local g_hex, e_hex = key:match("^([%x][%x][%x][%x]),([%x][%x][%x][%x])$")
    if g_hex and e_hex then
      local grp, elem = tonumber(g_hex, 16), tonumber(e_hex, 16)
      if is_private_tag(grp) and val ~= "" then
        local is_creator = (elem >= 0x0010 and elem <= 0x00FF)
        local m = mmap and mmap[key]
        list[#list + 1] = {
          tag        = key,
          creator    = not is_creator
              and resolve_private_creator(ds_elems, grp, elem) or nil,
          is_creator = is_creator,
          value      = val,
          raw_len    = m and m.raw_len or nil,
          vr         = m and m.vr or nil,
          signature  = m and m.signature or nil,
          sig_kind   = m and m.sig_kind or nil,
        }
      end
    end
  end
  table.sort(list, function(a, b) return a.tag < b.tag end)
  return list
end

--- Extract suspicious payload findings (private tags and EncapsulatedDocument)
-- captured during parse_dataset().
-- @param ds_elems Table returned by parse_dataset
-- @param meta_map Optional metadata table returned by parse_dataset
-- @return Sorted list of { tag, creator, vr, raw_len, signature, sig_kind,
--         preview }
function extract_payload_findings(ds_elems, meta_map)
  local findings = {}
  if type(ds_elems) ~= "table" then return findings end
  local mmap = meta_map or PAYLOAD_META_CACHE[ds_elems]
  if not mmap then return findings end
  for key, m in pairs(mmap) do
    if m.signature then
      local creator = m.label
      if not creator then
        local g_hex, e_hex =
            key:match("^([%x][%x][%x][%x]),([%x][%x][%x][%x])$")
        if g_hex and e_hex then
          creator = resolve_private_creator(
              ds_elems, tonumber(g_hex, 16), tonumber(e_hex, 16))
        end
      end
      findings[#findings + 1] = {
        tag       = key,
        creator   = creator,
        vr        = m.vr,
        raw_len   = m.raw_len,
        signature = m.signature,
        sig_kind  = m.sig_kind,
        preview   = ds_elems[key],
      }
    end
  end
  table.sort(findings, function(a, b) return a.tag < b.tag end)
  return findings
end

--- Parse a dataset using the appropriate decoder for the transfer syntax.
-- Handles Implicit VR LE, Explicit VR LE, and Explicit VR BE, with heuristic
-- fallback to Implicit VR LE when Explicit VR bytes are not a valid VR.
-- @param ds_bytes        Raw dataset bytes
-- @param transfer_syntax Transfer syntax UID
-- @param opts            Optional table ({ skip_pixel_data = true })
-- @return elements ({ "GGGG,EEEE" -> cleaned_string }), meta
function parse_dataset(ds_bytes, transfer_syntax, opts)
  if not ds_bytes or #ds_bytes == 0 then return {}, {} end
  if transfer_syntax == TRANSFER_SYNTAX.IMPLICIT_LE then
    return parse_dataset_implicit(ds_bytes, opts)
  end
  local endian = (transfer_syntax == TRANSFER_SYNTAX.EXPLICIT_BE) and ">" or "<"
  if #ds_bytes >= 6 then
    local vr = ds_bytes:sub(5, 6)
    if KNOWN_VRS[vr] then
      return parse_dataset_explicit(ds_bytes, endian, opts)
    else
      local b5, b6 = string.byte(ds_bytes, 5, 6)
      stdnse.debug1("DICOM: Expected Explicit VR but VR bytes 0x%02X%02X" ..
                    " invalid; falling back to Implicit", b5, b6)
      return parse_dataset_implicit(ds_bytes, opts)
    end
  end
  return parse_dataset_explicit(ds_bytes, endian, opts)
end

-----------------------------------------------------------------------
-- 8. DIMSE COMMAND SET BUILDERS
-----------------------------------------------------------------------
-- Command sets are ALWAYS encoded in Implicit VR LE (PS3.7 section 6.3.1).

local function build_cmd(fields)
  local parts = {}
  for i = 1, #fields do
    local f = fields[i]
    parts[i] = implicit_elem(0x0000, f[1], f[2], f[3])
  end
  local body = table.concat(parts)
  return implicit_elem(0x0000, 0x0000, "UL", #body) .. body
end

--- Build a C-ECHO-RQ command set.
-- @param msg_id Message ID (default: 1)
-- @return Command set bytes (Implicit VR LE)
function build_cecho_rq(msg_id)
  return build_cmd({
    { 0x0002, "UI", SOP_CLASS.VERIFICATION },
    { 0x0100, "US", COMMAND_FIELD.C_ECHO_RQ },
    { 0x0110, "US", msg_id or 1 },
    { 0x0800, "US", DATASET_NOT_PRESENT },
  })
end

--- Build a C-STORE-RQ command set.
-- @param msg_id           Message ID
-- @param sop_class_uid    Affected SOP Class UID
-- @param sop_instance_uid Affected SOP Instance UID
-- @param priority         Priority (default: LOW = 0x0002)
-- @return Command set bytes (Implicit VR LE)
function build_cstore_rq(msg_id, sop_class_uid, sop_instance_uid, priority)
  return build_cmd({
    { 0x0002, "UI", sop_class_uid },
    { 0x0100, "US", COMMAND_FIELD.C_STORE_RQ },
    { 0x0110, "US", msg_id },
    { 0x0700, "US", priority or 0x0002 },
    { 0x0800, "US", DATASET_PRESENT },
    { 0x1000, "UI", sop_instance_uid },
  })
end

--- Build a C-FIND-RQ command set.
-- @param msg_id        Message ID
-- @param sop_class_uid Abstract Syntax UID for the Q/R information model
-- @param priority      Priority (default: LOW = 0x0002)
-- @return Command set bytes (Implicit VR LE)
function build_cfind_rq(msg_id, sop_class_uid, priority)
  return build_cmd({
    { 0x0002, "UI", sop_class_uid },
    { 0x0100, "US", COMMAND_FIELD.C_FIND_RQ },
    { 0x0110, "US", msg_id },
    { 0x0700, "US", priority or 0x0002 },
    { 0x0800, "US", DATASET_PRESENT },
  })
end

--- Build a C-GET-RQ command set.
-- @param msg_id        Message ID
-- @param sop_class_uid Abstract Syntax UID for the Q/R information model
-- @param priority      Priority (default: LOW = 0x0002)
-- @return Command set bytes (Implicit VR LE)
function build_cget_rq(msg_id, sop_class_uid, priority)
  return build_cmd({
    { 0x0002, "UI", sop_class_uid },
    { 0x0100, "US", COMMAND_FIELD.C_GET_RQ },
    { 0x0110, "US", msg_id },
    { 0x0700, "US", priority or 0x0002 },
    { 0x0800, "US", DATASET_PRESENT },
  })
end

--- Build a C-MOVE-RQ command set.
-- @param msg_id        Message ID
-- @param sop_class_uid Abstract Syntax UID for the Q/R information model
-- @param move_dest     Move Destination AE Title (max 16 chars)
-- @param priority      Priority (default: LOW = 0x0002)
-- @return Command set bytes (Implicit VR LE)
function build_cmove_rq(msg_id, sop_class_uid, move_dest, priority)
  local dest = (move_dest or "MOVESCP"):sub(1, 16)
  return build_cmd({
    { 0x0002, "UI", sop_class_uid },
    { 0x0100, "US", COMMAND_FIELD.C_MOVE_RQ },
    { 0x0110, "US", msg_id },
    { 0x0600, "AE", dest },
    { 0x0700, "US", priority or 0x0002 },
    { 0x0800, "US", DATASET_PRESENT },
  })
end

--- Build a C-STORE-RSP command set.
-- @param msg_id_rsp    Message ID Being Responded To
-- @param sop_class_uid Affected SOP Class UID
-- @param sop_inst_uid  Affected SOP Instance UID
-- @param status_code   Status code (default: SUCCESS = 0x0000)
-- @return Command set bytes (Implicit VR LE)
function build_cstore_rsp(msg_id_rsp, sop_class_uid, sop_inst_uid, status_code)
  return build_cmd({
    { 0x0002, "UI", sop_class_uid },
    { 0x0100, "US", COMMAND_FIELD.C_STORE_RSP },
    { 0x0120, "US", msg_id_rsp },
    { 0x0800, "US", DATASET_NOT_PRESENT },
    { 0x0900, "US", status_code or STATUS.SUCCESS },
    { 0x1000, "UI", sop_inst_uid },
  })
end

--- Build a C-CANCEL-RQ command set (PS3.7 Table 9.3-5).
-- @param msg_id_rsp Message ID Being Responded To (default: 1)
-- @return Command set bytes (Implicit VR LE)
function build_ccancel_rq(msg_id_rsp)
  return build_cmd({
    { 0x0100, "US", COMMAND_FIELD.C_CANCEL_RQ },
    { 0x0120, "US", msg_id_rsp or 1 },
    { 0x0800, "US", DATASET_NOT_PRESENT },
  })
end

--- Build a C-FIND query dataset for a given Q/R level.
-- @param level           QR_LEVEL value ("STUDY", "SERIES", "IMAGE")
-- @param query_tags      List of {group, elem, vr, value} tag tables
-- @param transfer_syntax Transfer syntax UID (default: Explicit VR LE)
-- @return Dataset bytes
function build_cfind_dataset(level, query_tags, transfer_syntax)
  local all_tags = {{ group = 0x0008, elem = 0x0052, vr = "CS", value = level }}
  for _, t in ipairs(query_tags) do
    if not (t.group == 0x0008 and t.elem == 0x0052) then
      all_tags[#all_tags + 1] = t
    end
  end
  return encode_dataset(all_tags, transfer_syntax)
end

--- Build a C-GET query dataset.
-- @param level      QR_LEVEL value
-- @param query_tags List of {group, elem, vr, value} tag tables
-- @param transfer_syntax  Transfer syntax for encoding
-- @return Dataset bytes
function build_cget_dataset(level, query_tags, transfer_syntax)
  return build_cfind_dataset(level, query_tags, transfer_syntax)
end

-----------------------------------------------------------------------
-- 9. DIMSE RESPONSE PARSERS
-----------------------------------------------------------------------

--- Parse a C-STORE-RSP from P-DATA-TF PDU bytes.
-- @param data  Raw PDU bytes
-- @return status_code (int), error_comment (string)
function parse_cstore_rsp(data)
  local cmd_bytes = parse_pdata(data)
  local elems = parse_command_set(cmd_bytes)
  local status = 0xFFFF
  local error_comment = ""
  if elems["0000,0900"] then status = elems["0000,0900"].value end
  if elems["0000,0902"] then
    error_comment = tostring(elems["0000,0902"].value):gsub("%z",
        ""):gsub("%s+$", "")
  end
  return status, error_comment
end

--- Parse a C-FIND-RSP from P-DATA-TF PDU bytes.
-- @param data             Raw PDU bytes
-- @param transfer_syntax  Transfer syntax for dataset decoding (default:
-- Explicit VR LE)
-- @return status (int), dataset_elements (table or nil), cmd_elements (table)
function parse_cfind_rsp(data, transfer_syntax)
  transfer_syntax = transfer_syntax or TRANSFER_SYNTAX.EXPLICIT_LE
  local cmd_bytes, dataset_bytes = parse_pdata(data)
  local cmd_elems = parse_command_set(cmd_bytes)

  local status = 0xFFFF
  if cmd_elems["0000,0900"] then
    status = cmd_elems["0000,0900"].value
  end

  -- CommandDataSetType: 0x0101 = no dataset
  local has_dataset = true
  if cmd_elems["0000,0800"] then
    has_dataset = (cmd_elems["0000,0800"].value ~= DATASET_NOT_PRESENT)
  end

  local ds_elems = nil
  if has_dataset and #dataset_bytes > 0 then
    ds_elems = parse_dataset(dataset_bytes, transfer_syntax)
  end

  return status, ds_elems, cmd_elems
end

-----------------------------------------------------------------------
-- 10. NETWORK LAYER
-----------------------------------------------------------------------

--- Parse a boolean script-arg value (accepts flag-style 1/true and string
-- "true"/"1"/"yes"/"on" vs "false"/"0"/"no"/"off").
-- @param val      Script-arg value (nil, boolean, number, or string)
-- @param default  Value to return when val is nil or unrecognized
-- @return boolean (or default)
function parse_bool_arg(val, default)
  if val == nil then return default end
  if type(val) == "boolean" then return val end
  if type(val) == "number" then return val ~= 0 end
  local s = tostring(val):lower()
  if s == "true" or s == "1" or s == "yes" or s == "on" then
    return true
  elseif s == "false" or s == "0" or s == "no" or s == "off" then
    return false
  end
  return default
end

--- Create a new Nmap socket with timeout.
-- @param timeout_s Optional timeout in seconds (default: 10)
-- @return Nmap socket
function new_sock(timeout_s)
  local s = nmap.new_socket()
  s:set_timeout((timeout_s or 10) * 1000)
  return s
end

--- Whether DICOM-over-TLS should be used for a port.
-- Honors dicom.tls when set; otherwise checks -sV SSL tunnel / service name
-- and falls back to IANA port 2762 or the dicom-tls service name.
-- @param port (optional) Port table
-- @return boolean
function tls_enabled(port)
  local arg = stdnse.get_script_args("dicom.tls")
  if arg ~= nil then
    return parse_bool_arg(arg, false)
  end
  if type(port) ~= "table" then
    return false
  end
  local v = port.version
  if v then
    if v.service_tunnel == "ssl"
        or (type(v.name) == "string" and v.name:match("tls") ~= nil) then
      return true
    end
    if type(v.name) == "string" and v.name ~= "" and v.name ~= "unknown" then
      return false
    end
  end
  return tonumber(port.number) == 2762 or port.service == "dicom-tls"
end

--- Connect a socket over TCP or TLS.
-- @param sock Nmap socket
-- @param host Host object
-- @param port Port object (or number)
-- @param tls  true = TLS, false = plain TCP, nil = honor dicom.tls / port
-- @return ok (bool), err (string or nil)
function tcp_connect(sock, host, port, tls)
  if tls == nil then tls = tls_enabled(port) end
  return sock:connect(host, port, tls and "ssl" or "tcp")
end

--- Fetch the peer's TLS certificate from a connected TLS socket, if any.
-- @param sock Connected Nmap socket (TLS)
-- @return certificate table (see nmap sslcert), or nil
function get_cert(sock)
  local ok, cert = pcall(sock.get_ssl_certificate, sock)
  if ok then return cert end
  return nil
end

--- Send all bytes on a socket.
-- @param sock Nmap socket
-- @param data Raw bytes to send
-- @return ok (bool), err (string or nil)
function tcp_send(sock, data)
  if not data or #data == 0 then return true end
  return sock:send(data)
end

-- Maximum P-DATA-TF PDU body accepted when receiving large images (16 MB).
local MAX_DATA_PDU_LEN = 16 * 1024 * 1024

-- Extract one complete DICOM PDU from buf if ready. Returns:
--   "ok", pdu_data, remaining  when a full PDU (or non-DICOM banner) is ready
--   "err", err_str, ""         when the declared PDU length exceeds safe bounds
--   nil                        when more bytes are needed from the socket
local function try_extract_pdu(buf)
  if #buf < 1 then return nil end
  local ptype = string.byte(buf, 1)
  -- Non-DICOM protocol response (HTTP, SSH, TLS alert 0x15, etc.): return
  -- immediately instead of waiting for bogus length bytes.
  if ptype < PDU_CODES.ASSOCIATE_REQUEST or ptype > PDU_CODES.ABORT then
    return "ok", buf, ""
  end
  if #buf < 6 then return nil end
  local pdu_len = string.unpack(">I4", buf, 3)
  local max_len
  if ptype == PDU_CODES.DATA then
    max_len = MAX_DATA_PDU_LEN
  elseif ptype == PDU_CODES.ASSOCIATE_REQUEST
      or ptype == PDU_CODES.ASSOCIATE_ACCEPT then
    max_len = MAX_SIZE_PDU
  else
    -- A-ASSOCIATE-RJ, A-RELEASE-RQ/RP, A-ABORT have a fixed 4-byte body.
    max_len = 64
  end
  if pdu_len > max_len then
    return "err", string.format("PDU_TOO_LARGE(%d)", pdu_len), ""
  end
  if #buf >= 6 + pdu_len then
    return "ok", buf:sub(1, 6 + pdu_len), buf:sub(6 + pdu_len + 1)
  end
  return nil
end

--- Receive bytes until one complete PDU is assembled.
-- Accepts an optional carry buffer containing leftover bytes from a previous
-- call and returns the extracted PDU plus any remaining bytes.
-- @param sock      Nmap socket
-- @param timeout_s Optional timeout in seconds (bounds overall PDU assembly)
-- @param carry     (optional) leftover bytes from a previous recv_pdu call
-- @return ok (bool), data_or_err (string), remaining (string)
function recv_pdu(sock, timeout_s, carry)
  local chunks = { carry or "" }
  local total = #chunks[1]
  if total > 0 then
    local state, pdu_or_err, rem = try_extract_pdu(chunks[1])
    if state == "ok" then return true, pdu_or_err, rem end
    if state == "err" then return false, pdu_or_err, "" end
  end

  local deadline_ms = nil
  if type(timeout_s) == "number" and timeout_s > 0 then
    deadline_ms = nmap.clock_ms() + math.max(timeout_s * 1000 * 3, 15000)
  end

  local need = nil
  for _ = 1, 4096 do
    if deadline_ms and nmap.clock_ms() > deadline_ms then
      return false, "TIMEOUT", ""
    end
    local ok, chunk = sock:receive()
    if not ok then
      if chunk and chunk:find("TIMEOUT") then
        return false, "TIMEOUT", ""
      end
      return false, "CONNECTION_RESET", ""
    end
    chunks[#chunks + 1] = chunk
    total = total + #chunk
    if not need or total >= need then
      local buf = table.concat(chunks)
      local state, pdu_or_err, rem = try_extract_pdu(buf)
      if state == "ok" then
        return true, pdu_or_err, rem
      elseif state == "err" then
        return false, pdu_or_err, ""
      end
      chunks = { buf }
      if #buf >= 6 then
        need = 6 + string.unpack(">I4", buf, 3)
      end
    end
  end
  if total > 0 then return false, "TRUNCATED_PDU", "" end
  return false, "NO_DATA", ""
end

-----------------------------------------------------------------------
-- 11. DIMSE MESSAGE I/O
-----------------------------------------------------------------------

--- Send a DIMSE message (command set + optional dataset) as P-DATA-TF PDU(s).
-- Sends the command set in its own P-DATA-TF PDU followed by the dataset
-- fragmented across P-DATA-TF PDUs sized to max_pdu (PS3.8 section 9.3.5).
-- @param sock      Nmap socket
-- @param pctx_id   Accepted presentation context ID
-- @param cmd_bytes Command set bytes (Implicit VR LE)
-- @param ds_bytes  Dataset bytes (already encoded in negotiated TS), or nil
-- @param max_pdu   Max PDU size (0 means unlimited per PS3.8 Annex D.1.1)
-- @return ok (bool), err (string or nil)
function send_dimse(sock, pctx_id, cmd_bytes, ds_bytes, max_pdu)
  if not max_pdu or max_pdu == 0 then max_pdu = MAX_PDU_DEFAULT end
  local max_frag = max_pdu - 12
  if max_frag < 1 then max_frag = 512 end

  -- Command PDV: MCH 0x03 = command + last fragment (PS3.8 section 9.3.5.1).
  -- Sent in its own P-DATA-TF PDU for compatibility with Orthanc/DCMTK.
  local cmd_pdv = string.pack(">I4 B B", 2 + #cmd_bytes, pctx_id, 0x03)
      .. cmd_bytes
  local pdu1 = string.pack(">B B I4", PDU_CODES.DATA, 0x00, #cmd_pdv)
      .. cmd_pdv
  local ok, err = tcp_send(sock, pdu1)
  if not ok then return false, err end

  if not ds_bytes or #ds_bytes == 0 then
    return true
  end

  local offset = 1
  while offset <= #ds_bytes do
    local chunk_end = math.min(offset + max_frag - 1, #ds_bytes)
    local chunk   = ds_bytes:sub(offset, chunk_end)
    local mch     = (chunk_end >= #ds_bytes) and 0x02 or 0x00
    local ds_pdv  = string.pack(">I4 B B", 2 + #chunk, pctx_id, mch) .. chunk
    local pdu     = string.pack(">B B I4", PDU_CODES.DATA, 0x00, #ds_pdv)
        .. ds_pdv
    ok, err = tcp_send(sock, pdu)
    if not ok then return false, err end
    offset = chunk_end + 1
  end
  return true
end

--- Receive a single DIMSE response (command + optional dataset).
-- Reassembles fragmented command and dataset PDUs in O(N) time and returns
-- any carry bytes for chained reads.
-- @param sock      Nmap socket
-- @param timeout_s Timeout in seconds
-- @param carry     (optional) leftover bytes from previous recv_pdu
-- @return pdu_type (int or nil), cmd_elems (table), ds_bytes (string),
--         raw_pdu (string), remaining (string), pctx_id (int or nil)
function recv_dimse(sock, timeout_s, carry)
  local remaining = carry or ""

  local ok, data
  ok, data, remaining = recv_pdu(sock, timeout_s, remaining)
  if not ok then return nil, nil, "", data, remaining, nil end

  local pdu_type = string.byte(data, 1)
  if pdu_type ~= PDU_CODES.DATA then
    return pdu_type, nil, "", data, remaining, nil
  end

  local first_cmd, first_ds, cmd_complete, ds_complete,
      pctx_id = parse_pdata(data)
  local cmd_chunks = (#first_cmd > 0) and { first_cmd } or {}
  local ds_chunks  = (#first_ds > 0) and { first_ds } or {}

  -- Reassemble fragmented command sets if split across PDUs.
  local cmd_reads = 0
  while #cmd_chunks > 0 and not cmd_complete and cmd_reads < 64 do
    cmd_reads = cmd_reads + 1
    local okc, datac
    okc, datac, remaining = recv_pdu(sock, timeout_s, remaining)
    if not okc then
      stdnse.debug2("recv_dimse: command reassembly read error: %s",
          tostring(datac))
      break
    end
    if string.byte(datac, 1) ~= PDU_CODES.DATA then
      remaining = datac .. remaining
      break
    end
    local extra_cmd, extra_ds, extra_cmd_complete, extra_ds_complete,
        extra_pcid = parse_pdata(datac)
    if #extra_cmd > 0 then
      cmd_chunks[#cmd_chunks + 1] = extra_cmd
      cmd_complete = extra_cmd_complete
    end
    if #extra_ds > 0 then
      ds_chunks[#ds_chunks + 1] = extra_ds
      ds_complete = extra_ds_complete
    end
    if pctx_id == nil then pctx_id = extra_pcid end
  end

  local cmd_elems = {}
  if #cmd_chunks > 0 then
    cmd_elems = parse_command_set(table.concat(cmd_chunks))
  end

  local has_dataset = false
  if cmd_elems["0000,0800"] then
    has_dataset = (cmd_elems["0000,0800"].value ~= DATASET_NOT_PRESENT)
  end

  if has_dataset then
    local reads = 0
    while not ds_complete and reads < 16384 do
      reads = reads + 1
      local ok2, data2
      ok2, data2, remaining = recv_pdu(sock, timeout_s, remaining)
      if not ok2 then
        stdnse.debug2("recv_dimse: dataset reassembly read error: %s",
            tostring(data2))
        break
      end
      if string.byte(data2, 1) ~= PDU_CODES.DATA then
        remaining = data2 .. remaining
        break
      end
      local _, extra_ds, _, extra_ds_complete = parse_pdata(data2)
      if #extra_ds > 0 then
        ds_chunks[#ds_chunks + 1] = extra_ds
      end
      ds_complete = extra_ds_complete
    end
  end

  return pdu_type, cmd_elems, table.concat(ds_chunks), data, remaining, pctx_id
end

-----------------------------------------------------------------------
-- 12. CONNECTION / ASSOCIATION MANAGEMENT
-----------------------------------------------------------------------

-- --- Legacy API (backward-compatible with built-in dicom.lua) -------

--- Legacy helper that opens a TCP/TLS connection and returns a session table.
-- @param host Host table
-- @param port Port table
-- @return status (bool), dcm_or_err (table or string)
function start_connection(host, port)
  local dcm = {}
  dcm['socket'] = nmap.new_socket()
  local proto = tls_enabled(port) and "ssl" or "tcp"
  local status, err = dcm['socket']:connect(host, port, proto)
  if not status then
    return false, "DICOM: Failed to connect to host: " .. err
  end
  return true, dcm
end

--- Legacy helper to send raw bytes on a session returned by start_connection().
-- @param dcm  DICOM session table
-- @param data Raw bytes to send
-- @return status (bool), err (string or nil)
function send(dcm, data)
  stdnse.debug2("DICOM: Sending DICOM packet (%d)", #data)
  if dcm['socket'] then
    local status, err = dcm['socket']:send(data)
    if not status then return false, err end
  else
    return false, "No socket found. Check your DICOM object"
  end
  return true
end

--- Legacy helper to receive raw bytes on a DICOM session table.
-- @param dcm DICOM session table
-- @return status (bool), data_or_err (string)
function receive(dcm)
  local status, data = dcm['socket']:receive()
  if not status then return false, data end
  stdnse.debug1("DICOM: receive() read %d bytes", #data)
  return true, data
end

--- Legacy helper to negotiate a Verification-only DICOM association.
-- @param host        Host table
-- @param port        Port table
-- @param calling_aet Optional Calling AE Title
-- @param called_aet  Optional Called AE Title
-- @return status (bool), dcm_or_err (table or string)
function associate(host, port, calling_aet, called_aet)
  local status, dcm = start_connection(host, port)
  if not status then return false, dcm end

  local called_ae_title = called_aet
      or stdnse.get_script_args("dicom.called_aet") or "ANY-SCP"
  local calling_ae_title = calling_aet
      or stdnse.get_script_args("dicom.calling_aet") or "ECHOSCU"
  if #called_ae_title > 16 or #calling_ae_title > 16 then
    pcall(dcm['socket'].close, dcm['socket'])
    return false,
        "Calling/Called Application Entity Title must be less than 16 bytes"
  end

  local assoc_request = build_assoc_rq(
      called_ae_title, calling_ae_title,
      { SOP_CLASS.VERIFICATION }, MAX_PDU_DEFAULT,
      { TRANSFER_SYNTAX.IMPLICIT_LE })
  if #assoc_request < MIN_SIZE_ASSOC_REQ then
    pcall(dcm['socket'].close, dcm['socket'])
    return false, string.format(
        "ASSOCIATE request PDU must be at least %d bytes (got %d).",
        MIN_SIZE_ASSOC_REQ, #assoc_request)
  end

  local err
  status, err = send(dcm, assoc_request)
  if not status then
    pcall(dcm['socket'].close, dcm['socket'])
    return false, string.format("Couldn't send ASSOCIATE request:%s", err)
  end
  status, err = receive(dcm)
  if not status then
    pcall(dcm['socket'].close, dcm['socket'])
    return false, string.format("Couldn't read ASSOCIATE response:%s", err)
  end
  if #err < MIN_HEADER_LEN then
    pcall(dcm['socket'].close, dcm['socket'])
    return false, "Received short response"
  end

  local resp_type, _, resp_length = string.unpack(">B B I4", err)
  stdnse.debug1("PDU Type:%d Length:%d", resp_type, resp_length)
  if resp_type == PDU_CODES["ASSOCIATE_ACCEPT"] then
    stdnse.debug1("ASSOCIATE ACCEPT message found!")
    return true, dcm
  elseif resp_type == PDU_CODES["ASSOCIATE_REJECT"] then
    stdnse.debug1("ASSOCIATE REJECT message found!")
    pcall(dcm['socket'].close, dcm['socket'])
    return false, "ASSOCIATE REJECT received"
  end
  pcall(dcm['socket'].close, dcm['socket'])
  return false, "Received unknown response"
end

--- Legacy helper to send a P-DATA-TF PDU on a DICOM session table.
-- @param dicom DICOM session table
-- @param data  P-DATA payload bytes
-- @return false and error message on failure, or nil on success
function send_pdata(dicom, data)
  local status, header = pdu_header_encode(PDU_CODES["DATA"], #data)
  if not status then return false, header end
  local err
  status, err = send(dicom, header .. data)
  if not status then return false, err end
end

-- --- Association Engine & Host Lock ---------------------------------

local DEFAULT_TIMEOUT_MS   = 3000
local MAX_PCS_PER_RQ       = 128
local DEFAULT_MAX_PCS      = 64
local DEFAULT_MAX_RQ_BYTES = 16384
local DEFAULT_RETRIES      = 2
local DEFAULT_BACKOFF_MS   = 2000
local BATCH_GAP_MS         = 250

local ASSOC_RJ_RESULT = {
  [1] = "rejected-permanent",
  [2] = "rejected-transient",
}
local ASSOC_RJ_SOURCE = {
  [1] = "DICOM-UL-service-user",
  [2] = "DICOM-UL-service-provider-ACSE",
  [3] = "DICOM-UL-service-provider-Presentation",
}
local ASSOC_RJ_REASON = {
  [1] = {
    [1] = "no-reason-given",
    [2] = "application-context-not-supported",
    [3] = "calling-AE-title-not-recognized",
    [7] = "called-AE-title-not-recognized",
  },
  [2] = {
    [1] = "no-reason-given",
    [2] = "protocol-version-not-supported",
  },
  [3] = {
    [0] = "reserved",
    [1] = "temporary-congestion",
    [2] = "local-limit-exceeded",
  },
}

local function nonempty(s)
  if s == "" then return nil end
  return s
end

-- Decode an A-ASSOCIATE-RJ PDU (PS3.8 Table 9-21).
local function decode_reject(pdu)
  local result, source, reason
  if #pdu >= 10 then
    result, source, reason = string.byte(pdu, 8, 10)
  end
  return {
    err         = "ASSOCIATE REJECT received",
    result      = result,
    source      = source,
    reason      = reason,
    result_text = result and ASSOC_RJ_RESULT[result],
    source_text = source and ASSOC_RJ_SOURCE[source],
    reason_text = source and ASSOC_RJ_REASON[source]
        and ASSOC_RJ_REASON[source][reason],
  }
end

-- A-ASSOCIATE-RJ from the UL service-provider (presentation related) with
-- temporary-congestion or local-limit-exceeded (PS3.8 section 9.3.4).
local function is_busy_reject(err)
  return type(err) == "table" and err.source == 3
      and (err.reason == 1 or err.reason == 2)
end

-- Whether port is expected to speak DICOM-over-TLS (prevents false mTLS
-- diagnostics on non-DICOM HTTPS services).
local function is_expected_dicom_tls_port(port, explicit_tls)
  local vname = type(port) == "table" and port.version and port.version.name
  if vname == "dicom-tls" or vname == "dicom" then return true end
  if vname and vname ~= "" and vname ~= "unknown" then return false end
  if explicit_tls or stdnse.get_script_args("dicom.tls") ~= nil then
    return true
  end
  if type(port) ~= "table" then return false end
  return tonumber(port.number) == 2762
      or port.service == "dicom-tls" or port.service == "dicom"
end

--- Send A-ABORT (PS3.8 section 9.3.8) and close the socket (best-effort).
-- @param sock   Nmap socket
-- @param source Abort source byte (default: 0 = DICOM UL service-user)
-- @param reason Reason/diag byte (default: 0 = not-specified)
function do_abort(sock, source, reason)
  if not sock then return end
  source = source or 0
  reason = reason or 0
  pcall(tcp_send, sock, string.pack(">B B I4 B B B B",
      PDU_CODES.ABORT, 0x00, 0x04, 0x00, 0x00, source, reason))
  pcall(sock.close, sock)
end

--- Send A-RELEASE-RQ and wait for A-RELEASE-RP (best-effort).
-- Falls back to A-ABORT if the release response never arrives.
-- @param sock      Nmap socket
-- @param timeout_s Optional timeout in seconds (default: 3)
function do_release(sock, timeout_s)
  if not sock then return end
  local t = timeout_s or 3
  sock:set_timeout(math.max(100, math.floor(t * 1000)))
  local ok = tcp_send(sock, string.pack(">B B I4 I4",
      PDU_CODES.RELEASE_REQUEST, 0x00, 0x04, 0x00000000))
  local rok, resp = false, nil
  if ok then rok, resp = recv_pdu(sock, t) end
  local ptype = rok and string.byte(resp, 1) or nil
  if ptype == PDU_CODES.RELEASE_RESPONSE or ptype == PDU_CODES.ABORT then
    pcall(sock.close, sock)
  else
    do_abort(sock)
  end
end

-- Tracks current coroutine owner and depth per host key so with_host_lock()
-- is safely reentrant (nmap.mutex is non-recursive).
local LOCK_OWNERS = {}

--- Execute fn(...) while holding the per-host DICOM association mutex.
-- Shared across scripts so concurrent threads on one PACS never exhaust
-- clinical association pools. Reentrant within the same coroutine.
-- @param host Host table or IP string
-- @param fn   Function to run under the lock
-- @return Whatever fn(...) returns
function with_host_lock(host, fn, ...)
  local key = type(host) == "table" and host.ip or tostring(host)
  local co = coroutine.running()
  local owner = LOCK_OWNERS[key]
  if owner and owner.co == co then
    owner.depth = owner.depth + 1
    local r = table.pack(pcall(fn, ...))
    owner.depth = owner.depth - 1
    if not r[1] then error(r[2], 0) end
    return table.unpack(r, 2, r.n)
  end
  local mutex = nmap.mutex("dicom-association-" .. key)
  mutex "lock"
  LOCK_OWNERS[key] = { co = co, depth = 1 }
  local r = table.pack(pcall(fn, ...))
  LOCK_OWNERS[key] = nil
  mutex "done"
  if not r[1] then error(r[2], 0) end
  return table.unpack(r, 2, r.n)
end

-- Perform a single A-ASSOCIATE-RQ / reply exchange. Leaves the socket open
-- on accept; always closes or aborts on failure.
local function associate_raw(host, port, called_ae, calling_ae, sop_classes,
    max_pdu, timeout_ms, transfer_uids, roles, tls)
  local explicit_tls = (tls == true)
  if tls == nil then tls = tls_enabled(port) end
  local tms = math.max(100, math.floor(tonumber(timeout_ms)
      or DEFAULT_TIMEOUT_MS))
  local sock = nmap.new_socket()
  sock:set_timeout(tms)
  local t0 = nmap.clock_ms()

  local ok, err = tcp_connect(sock, host, port, tls)
  if not ok then
    pcall(sock.close, sock)
    -- Only flag mTLS on connect failure when -sV already confirmed an SSL
    -- tunnel and OpenSSL returned a handshake ERROR (not TIMEOUT/refused).
    local confirmed_ssl = type(port) == "table" and port.version
        and port.version.service_tunnel == "ssl"
    local mtls = tls and confirmed_ssl
        and is_expected_dicom_tls_port(port, explicit_tls)
        and tostring(err or "") == "ERROR"
    return {
      ok = false, code = "CONN_REFUSED", tls = tls, mtls = mtls,
      err = "DICOM: Failed to connect to host: " .. tostring(err),
      elapsed = nmap.clock_ms() - t0,
    }
  end
  if tls then stdnse.debug1("DICOM: Using DICOM-over-TLS") end

  -- Grab peer certificate right after TLS handshake so TLS 1.3 post-handshake
  -- certificate_required alerts still prove TLS handshook.
  local cert = tls and get_cert(sock) or nil
  local rq = build_assoc_rq(called_ae, calling_ae, sop_classes,
      max_pdu or MAX_PDU_DEFAULT, transfer_uids, roles)
  ok, err = tcp_send(sock, rq)
  if not ok then
    do_abort(sock)
    local mtls = tls and cert ~= nil
        and is_expected_dicom_tls_port(port, explicit_tls)
    return {
      ok = false, code = "SEND_FAILED", tls = tls, cert = cert, mtls = mtls,
      err = "Couldn't send ASSOCIATE request: " .. tostring(err),
      elapsed = nmap.clock_ms() - t0,
    }
  end

  local resp
  ok, resp = recv_pdu(sock, tms / 1000)
  local elapsed = nmap.clock_ms() - t0
  if not ok then
    do_abort(sock)
    local rs = tostring(resp or "")
    local mtls = tls and cert ~= nil
        and is_expected_dicom_tls_port(port, explicit_tls)
        and rs ~= "TIMEOUT"
        and not rs:find("PDU_TOO_LARGE", 1, true)
        and not rs:find("TRUNCATED_PDU", 1, true)
    return {
      ok = false, code = rs, tls = tls, cert = cert, mtls = mtls,
      err = "Couldn't read ASSOCIATE response: " .. rs,
      elapsed = elapsed,
    }
  end

  local pdu_type = string.byte(resp, 1)
  if pdu_type == PDU_CODES.ASSOCIATE_ACCEPT then
    local pok, ac = pcall(parse_assoc_ac, resp)
    if not pok then
      do_abort(sock)
      error(ac, 0)
    end
    ac.tls = tls
    ac.cert = cert
    return { ok = true, sock = sock, ac = ac, elapsed = elapsed }
  elseif pdu_type == PDU_CODES.ASSOCIATE_REJECT then
    pcall(sock.close, sock)
    local rj = decode_reject(resp)
    return {
      ok = false, err = rj, tls = tls, cert = cert, elapsed = elapsed,
      code = string.format("REJECT(result=%d,source=%d,reason=%d)",
          rj.result or 0, rj.source or 0, rj.reason or 0),
    }
  elseif pdu_type == PDU_CODES.ABORT then
    pcall(sock.close, sock)
    return {
      ok = false, code = "A-ABORT", tls = tls, cert = cert, elapsed = elapsed,
      err = string.format("Received A-ABORT (source=%s, reason=%s)",
          tostring(string.byte(resp, 9)), tostring(string.byte(resp, 10))),
    }
  end

  do_abort(sock, 2, 2)
  return {
    ok = false, pdu_type = pdu_type, tls = tls, cert = cert, elapsed = elapsed,
    code = string.format("UNEXPECTED_PDU(0x%02X)", pdu_type),
    err = "Received unexpected response PDU type: " .. tostring(pdu_type),
  }
end

-- Retry associate_raw() with exponential backoff on transient SCP busy rejects.
local function associate_retry(host, port, called_ae, calling_ae, sop_classes,
    max_pdu, timeout_ms, transfer_uids, roles, tls, retries, backoff_ms)
  local n = math.max(0, math.floor(tonumber(retries) or 0))
  local base_ms = math.max(0, tonumber(backoff_ms) or DEFAULT_BACKOFF_MS)
  local res
  for attempt = 0, n do
    if attempt > 0 then
      local delay = math.floor(base_ms * 2 ^ (attempt - 1))
      stdnse.debug1("DICOM: SCP busy (%s); retry %d/%d in %d ms",
          res.err.reason_text or "?", attempt, n, delay)
      stdnse.sleep(delay / 1000)
    end
    res = associate_raw(host, port, called_ae, calling_ae, sop_classes,
        max_pdu, timeout_ms, transfer_uids, roles, tls)
    if res.ok or not is_busy_reject(res.err) then break end
  end
  return res
end

--- Perform A-ASSOCIATE-RQ and parse A-ASSOCIATE-AC, keeping the socket open.
-- @param host          Nmap host object
-- @param port          Nmap port object
-- @param called_ae     Called AE Title
-- @param calling_ae    Calling AE Title
-- @param sop_classes   List of SOP Class UIDs to propose
-- @param max_pdu       Max PDU length
-- @param timeout_s     Socket timeout in seconds
-- @param transfer_uids Optional list of TS UIDs for presentation contexts
-- @param roles         Optional list of {uid=,scu=,scp=} role-selection entries
-- @param tls           Optional TLS boolean (nil honors dicom.tls / port)
-- @param retries       Optional retries on SCP busy rejects (default: 0)
-- @return ok, sock_or_err, pctx_map, server_max_pdu, elapsed_ms, ac_info
function do_associate(host, port, called_ae, calling_ae, sop_classes, max_pdu,
    timeout_s, transfer_uids, roles, tls, retries)
  local res = associate_retry(host, port, called_ae, calling_ae, sop_classes,
      max_pdu, (timeout_s or 10) * 1000, transfer_uids, roles, tls,
      retries or 0, DEFAULT_BACKOFF_MS)
  if res.ok then
    return true, res.sock, res.ac.pctxs, res.ac.max_pdu, res.elapsed, res.ac
  end
  return false, res.code, nil, nil, res.elapsed
end

--- Find the first accepted presentation context ID from a pctx map.
-- @param pctxs Table from parse_assoc_ac {pctx_id -> {accepted,
--              transfer_syntax}}
-- @return pctx_id (int) or nil
function pick_accepted_pctx(pctxs)
  local sorted = {}
  for pid, _ in pairs(pctxs) do sorted[#sorted + 1] = pid end
  table.sort(sorted)
  for _, pid in ipairs(sorted) do
    if pctxs[pid].accepted then return pid end
  end
  return nil
end

--- Get the negotiated transfer syntax for an accepted presentation context.
-- @param pctxs   Table from parse_assoc_ac
-- @param pctx_id Presentation context ID
-- @return Transfer syntax UID string, or nil
function get_accepted_ts(pctxs, pctx_id)
  if pctxs and pctx_id and pctxs[pctx_id] and pctxs[pctx_id].accepted then
    return pctxs[pctx_id].transfer_syntax
  end
  return nil
end

-----------------------------------------------------------------------
-- 13. FILE META / DATASET EXTRACTION
-----------------------------------------------------------------------

-- Walk Part 10 File Meta Information (Explicit VR LE, group 0002).
-- Returns dataset_offset, sop_class, sop_instance, ts_uid, meta_note.
local function parse_part10_meta(data)
  local pos = 133
  local sop_class, sop_instance = "", ""
  local ts_uid = TRANSFER_SYNTAX.EXPLICIT_LE
  while pos <= #data - 8 do
    local grp = string.unpack("<I2", data, pos)
    if grp ~= 0x0002 then
      return pos, sop_class, sop_instance, ts_uid, nil
    end
    local elem = string.unpack("<I2", data, pos + 2)
    local vr   = data:sub(pos + 4, pos + 5)
    if not KNOWN_VRS[vr] then
      local b1, b2 = vr:byte(1, 2)
      local detail = string.format(
          "File Meta (%04X,%04X) has invalid VR 0x%02X%02X at offset %d",
          grp, elem, b1 or 0, b2 or 0, pos)
      stdnse.debug1("parse_part10_meta: %s", detail)
      return pos, sop_class, sop_instance, ts_uid, detail
    end
    local vlen, next_pos
    if LONG_VRS[vr] then
      vlen     = string.unpack("<I4", data, pos + 8)
      next_pos = pos + 12 + vlen
    else
      vlen     = string.unpack("<I2", data, pos + 6)
      next_pos = pos + 8 + vlen
    end
    if next_pos <= pos or next_pos > #data + 1 then
      local detail = string.format(
          "File Meta (%04X,%04X) length %d overruns buffer at offset %d",
          grp, elem, vlen, pos)
      stdnse.debug1("parse_part10_meta: %s", detail)
      return pos, sop_class, sop_instance, ts_uid, detail
    end
    local val = data:sub(next_pos - vlen, next_pos - 1)
    if elem == 0x0002 then
      sop_class = val:gsub("%z", ""):gsub("%s+$", "")
    elseif elem == 0x0003 then
      sop_instance = val:gsub("%z", ""):gsub("%s+$", "")
    elseif elem == 0x0010 then
      ts_uid = val:gsub("%z", ""):gsub("%s+$", "")
    end
    pos = next_pos
  end
  return pos, sop_class, sop_instance, ts_uid, nil
end

--- Extract the DICOM dataset from a raw .dcm file.
-- Strips the 128-byte preamble, "DICM" magic, and File Meta Information.
-- @param filepath Path to .dcm file
-- @return dataset_bytes, sop_class_uid, sop_instance_uid, transfer_syntax_uid,
--         err
function read_dcm_dataset(filepath)
  local data, err = read_file(filepath)
  if not data then return nil, nil, nil, nil, err end
  if #data >= 132 and data:sub(129, 132) == "DICM" then
    local pos, sc, si, ts, note = parse_part10_meta(data)
    return data:sub(pos), sc, si, ts, note
  end
  stdnse.debug2("No DICM magic in %s -- sending raw file as dataset", filepath)
  return data, SOP_CLASS.CT_IMAGE_STORAGE, generate_fake_uid(),
      TRANSFER_SYNTAX.EXPLICIT_LE
end

--- Read a .dcm file and return its bytes verbatim along with File Meta UIDs.
-- @param filepath       Path to the .dcm file
-- @param after_preamble If true, drop the 128-byte preamble and "DICM" magic
-- @return raw_bytes (string or nil), sop_class, sop_instance, ts_uid,
--         meta_note_or_err
function read_dcm_raw(filepath, after_preamble)
  local data, err = read_file(filepath)
  if not data then return nil, nil, nil, nil, err end
  local has_dicm = (#data >= 132 and data:sub(129, 132) == "DICM")
  local sc, si, ts, note
  if has_dicm then
    local pos
    pos, sc, si, ts, note = parse_part10_meta(data)
    if not pos then return nil, nil, nil, nil, note end
  else
    sc, si, ts = SOP_CLASS.CT_IMAGE_STORAGE, generate_fake_uid(),
        TRANSFER_SYNTAX.EXPLICIT_LE
  end
  local payload = (after_preamble and has_dicm) and data:sub(133) or data
  return payload, sc, si, ts, note
end

-----------------------------------------------------------------------
-- 14. PRESENTATION CONTEXT NEGOTIATION & ASSOCIATION CACHE
-----------------------------------------------------------------------

-- A-ASSOCIATE-RQ size before any presentation context items.
local RQ_BASE_LEN = #build_assoc_rq("", "", {}, MAX_PDU_DEFAULT)

-- Anchor Verification context added to follow-up batches so SCPs that abort
-- requests with zero acceptable contexts still return per-context results.
local ANCHOR_PC = {
  abstract_syntax   = SOP_CLASS.VERIFICATION,
  transfer_syntaxes = { TRANSFER_SYNTAX.IMPLICIT_LE },
}

local function pc_item_len(pc)
  return #mk_pres_ctx(1, pc.abstract_syntax, pc.transfer_syntaxes)
end

-- Split proposal indices into per-association batches under max_pcs and
-- max_bytes. Batches after the first start with the anchor (index 0).
local function plan_batches(pcs, max_pcs, max_bytes)
  local anchor_len = pc_item_len(ANCHOR_PC)
  local batches = {}
  local cur, real, size = {}, 0, RQ_BASE_LEN
  for i, pc in ipairs(pcs) do
    local len = pc_item_len(pc)
    if real > 0 and (#cur >= max_pcs or size + len > max_bytes) then
      batches[#batches + 1] = cur
      cur, real, size = { 0 }, 0, RQ_BASE_LEN + anchor_len
    end
    cur[#cur + 1] = i
    real = real + 1
    size = size + len
  end
  batches[#batches + 1] = cur
  return batches
end

local function err_text(err)
  if type(err) == "table" then
    return string.format("%s (%s / %s / %s)", err.err,
        err.result_text or "?", err.source_text or "?", err.reason_text or "?")
  end
  return tostring(err)
end

local function cache_assoc(host, port, called_aet, entry)
  if type(host) ~= "table" or type(port) ~= "table" or not host.registry then
    return
  end
  host.registry.dicom = host.registry.dicom or {}
  local key = port.number .. "\0" .. called_aet
  local prev = host.registry.dicom[key]
  if prev and prev.ok and not entry.ok then return end
  host.registry.dicom[key] = entry
end

--- Retrieve a cached A-ASSOCIATE outcome from host.registry.dicom.
-- Populated by associate_extended() so scripts running later in the same scan
-- (such as dicom-ping after dicom-info in -sC) reuse the result without
-- opening a second association on the wire.
-- @param host       Host table
-- @param port       Port table
-- @param called_aet Called AE Title (default: dicom.called_aet, ANY-SCP)
-- @return Cached entry {ok, err, info, called_aet, calling_aet}, or nil
function get_cached_assoc(host, port, called_aet)
  if type(host) ~= "table" or type(port) ~= "table"
      or not host.registry or not host.registry.dicom then
    return nil
  end
  called_aet = called_aet or stdnse.get_script_args("dicom.called_aet")
      or "ANY-SCP"
  return host.registry.dicom[port.number .. "\0" .. called_aet]
end

--- Propose presentation contexts and report per-context SCP answers.
-- Serializes associations per host (holding one lock across split batches
-- and inter-batch pauses) and closes accepted associations with A-RELEASE-RQ.
-- @param host                  Host table
-- @param port                  Port table
-- @param calling_aet           Calling AE Title (default: ECHOSCU)
-- @param called_aet            Called AE Title (default: ANY-SCP)
-- @param presentation_contexts List of {abstract_syntax=, transfer_syntaxes=}
-- @param opts                  Optional overrides {max_pcs, max_rq_bytes,
--                              max_pdu, timeout_ms, retries, backoff_ms,
--                              tls, no_cache}
-- @return ok (bool), err (nil, string, or reject table), pc_results, info
function associate_extended(host, port, calling_aet, called_aet,
    presentation_contexts, opts)
  if not presentation_contexts or #presentation_contexts == 0 then
    return false, "presentation_contexts must contain at least one entry"
  end
  called_aet = called_aet or stdnse.get_script_args("dicom.called_aet")
      or "ANY-SCP"
  calling_aet = calling_aet or stdnse.get_script_args("dicom.calling_aet")
      or "ECHOSCU"
  if #called_aet > 16 or #calling_aet > 16 then
    return false,
        "Calling/Called Application Entity Title must be at most 16 bytes"
  end

  local max_pcs = math.max(2, math.min(MAX_PCS_PER_RQ, math.floor(
      tonumber(opts and opts.max_pcs) or DEFAULT_MAX_PCS)))
  local max_bytes = tonumber(opts and opts.max_rq_bytes)
      or DEFAULT_MAX_RQ_BYTES
  local timeout_ms = math.max(100, math.floor(
      tonumber(opts and opts.timeout_ms) or DEFAULT_TIMEOUT_MS))
  local retries = tonumber(opts and opts.retries) or DEFAULT_RETRIES
  local backoff_ms = tonumber(opts and opts.backoff_ms) or DEFAULT_BACKOFF_MS
  local tls = opts and opts.tls
  local max_pdu = opts and opts.max_pdu

  local batches = plan_batches(presentation_contexts, max_pcs, max_bytes)
  if #batches > 1 then
    stdnse.debug1(
        "DICOM: Splitting %d presentation contexts across %d associations",
        #presentation_contexts, #batches)
  end

  local ok_all, first_err, fail_info
  local pc_results, info, errors, accepted = {}, nil, {}, 0

  with_host_lock(host, function()
    for b, batch in ipairs(batches) do
      local pcs = {}
      for k, i in ipairs(batch) do
        pcs[k] = (i == 0) and ANCHOR_PC or presentation_contexts[i]
      end
      if b > 1 then
        stdnse.sleep(BATCH_GAP_MS / 1000)
      end
      local res = associate_retry(host, port, called_aet, calling_aet, pcs,
          max_pdu, timeout_ms, nil, nil, tls, retries, backoff_ms)
      if not res.ok then
        if b == 1 then
          ok_all = false
          first_err = res.err
          fail_info = {
            tls = res.tls, cert = res.cert,
            mtls = res.mtls, pdu_type = res.pdu_type,
          }
          return
        end
        errors[#errors + 1] = string.format("association %d of %d failed: %s",
            b, #batches, err_text(res.err))
        break
      end
      do_release(res.sock, timeout_ms / 1000)
      accepted = accepted + 1
      info = info or {
        max_pdu      = res.ac.max_pdu,
        impl_uid     = nonempty(res.ac.impl_class_uid),
        impl_version = nonempty(res.ac.impl_version),
        tls          = res.ac.tls,
        cert         = res.ac.cert,
      }
      for k, i in ipairs(batch) do
        if i > 0 then
          local pc_id = 2 * k - 1
          local pc = res.ac.pctxs[pc_id] or {}
          pc_results[i] = {
            pc_id       = pc_id,
            result      = pc.result,
            accepted_ts = pc.accepted and nonempty(pc.transfer_syntax) or nil,
          }
        end
      end
    end
    ok_all = true
  end)

  if not ok_all then
    if not (opts and opts.no_cache) then
      cache_assoc(host, port, called_aet, {
        ok = false, err = first_err, info = fail_info,
        called_aet = called_aet, calling_aet = calling_aet,
      })
    end
    return false, first_err, nil, fail_info
  end

  for i, pc in ipairs(presentation_contexts) do
    local r = pc_results[i] or {}
    r.abstract_syntax   = pc.abstract_syntax
    r.transfer_syntaxes = pc.transfer_syntaxes
    pc_results[i] = r
  end

  info.associations = accepted
  info.associations_planned = #batches
  info.errors = (#errors > 0) and errors or nil
  if not (opts and opts.no_cache) then
    cache_assoc(host, port, called_aet, {
      ok = true, info = info,
      called_aet = called_aet, calling_aet = calling_aet,
    })
  end
  return true, nil, pc_results, info
end

-----------------------------------------------------------------------
-- 15. IMPLEMENTATION IDENTIFICATION
-----------------------------------------------------------------------

-- Implementation Class UID (0x52) roots. "toolkit" is the DICOM library on
-- the wire (where the parser bugs and CVEs live); "manufacturer" is the
-- device OEM (asset inventory). Most-specific patterns first.
local TOOLKIT_UID_PATTERNS = {
  {"^1%.3%.6%.1%.4%.1%.25403%.",                   "ClearCanvas"},
  {"^1%.2%.826%.0%.1%.3680043%.2%.1343%.",         "ClearCanvas"},
  {"^1%.3%.6%.1%.4%.1%.30071%.8",                  "fo-dicom"},
  {"^1%.2%.826%.0%.1%.3680043%.9%.3811%.",         "pynetdicom"},
  {"^1%.2%.826%.0%.1%.3680043%.8%.498%.",          "pydicom"},
  {"^1%.2%.826%.0%.1%.3680043%.2%.1545%.1%.2%.1%.9$", "MicroDicom"},
  {"^1%.2%.826%.0%.1%.3680043%.8%.641%.",          "Orthanc"},
  {"^1%.2%.826%.0%.1%.3680043%.2%.1545%.",         "Orthanc"},
  {"^1%.2%.826%.0%.1%.3680043%.8%.1057%.",         "OsiriX/Horos"},
  {"^1%.2%.276%.0%.7238010%.3%.",                  "Horos"},
  {"^2%.16%.756%.5%.5%.100%.3611%.",               "OsiriX"},
  {"^1%.2%.276%.0%.7230010%.3%.",                  "DCMTK"},
  {"^1%.2%.40%.0%.13%.1%.3$",                      "dcm4chee Archive"},
  {"^1%.2%.40%.0%.13%.1%.3%.",                     "dcm4chee Archive"},
  {"^1%.2%.40%.0%.13%.",                           "dcm4che"},
  {"^1%.2%.826%.0%.1%.3680043%.2%.1143%.",         "GDCM"},
  {"^1%.2%.826%.0%.1%.3680043%.2%.46%.",           "Merge Healthcare SDK"},
  {"^1%.2%.826%.0%.1%.3680043%.2%.135%.1066%.101", "ConQuest"},
}

local MANUFACTURER_UID_PATTERNS = {
  {"^1%.2%.840%.113619%.",                    "GE Healthcare"},
  {"^1%.3%.12%.2%.1107%.",                    "Siemens"},
  {"^1%.2%.840%.114257%.",                    "Agfa"},
  {"^1%.2%.124%.113532%.",                    "Agfa"},
  {"^1%.2%.840%.113704%.",                    "Philips"},
  {"^1%.3%.46%.670589%.",                     "Philips"},
  {"^1%.2%.840%.113564%.",                    "Carestream"},
  {"^1%.2%.392%.200036%.9116%.",              "Canon Medical / Toshiba"},
  {"^1%.2%.392%.200036%.9125%.",              "Fujifilm"},
  {"^1%.2%.392%.200036%.9123%.",              "Fujifilm Healthcare / Hitachi"},
  {"^1%.2%.392%.200036%.",                    "Fujifilm/Canon Medical"},
  {"^1%.2%.840%.114302%.",                    "Fujifilm"},
  {"^1%.2%.840%.113669%.",                    "Merge Healthcare"},
  {"^1%.2%.752%.24%.7%.",                     "Sectra"},
  {"^1%.2%.826%.0%.1%.3680043%.2%.228%.",     "Visage Imaging"},
}

-- Toolkit signatures in the Implementation Version Name (0x55): a
-- case-insensitive plain-text match against the cleaned value. More
-- specific substrings come before any that would also match.
local TOOLKIT_PATTERNS = {
  {"offis",          "DCMTK"},
  {"dcmtk",          "DCMTK"},
  {"mergecom",       "Merge Healthcare SDK"},
  {"dcm4che",        "dcm4che"},
  {"pynetdicom",     "pynetdicom"},
  {"pydicom",        "pydicom"},
  {"gdcm",           "GDCM"},
  {"microdicom",     "MicroDicom"},
  {"leadtools",      "LeadTools"},
  {"clearcanvas",    "ClearCanvas"},
  {"orthanc",        "Orthanc"},
  {"osirix",         "OsiriX"},
  {"horos",          "Horos"},
  {"conquest",       "ConQuest"},
  {"dgate",          "ConQuest"},
  {"fo-dicom",       "fo-dicom"},
  {"dicomobjects",   "DICOMObjects"},  -- DicomObjects.NET default
  {"dcmobj",         "DICOMObjects"},  -- DicomObjects.COM ("DCMOBJw.x.y.z")
  {"logipacs",       "LogiPACS"},
  {"neologica",      "LogiPACS"},
}

local function trim(s)
  return (s:gsub("%z", ""):match("^%s*(.-)%s*$"))
end

-- Whether two canonical names refer to the same entity, e.g. toolkit
-- "OsiriX" and UID root "OsiriX/Horos".
local function names_match(a, b)
  return a == b or a:find(b, 1, true) ~= nil or b:find(a, 1, true) ~= nil
end

-- Match an Implementation Class UID against both UID tables.
-- Returns name, category ("toolkit" or "manufacturer"), or nil.
local function identify_vendor_from_uid(uid)
  if not uid then return nil end
  uid = trim(uid)
  for _, entry in ipairs(TOOLKIT_UID_PATTERNS) do
    if uid:match(entry[1]) then return entry[2], "toolkit" end
  end
  for _, entry in ipairs(MANUFACTURER_UID_PATTERNS) do
    if uid:match(entry[1]) then return entry[2], "manufacturer" end
  end
  stdnse.debug1("DICOM: 0x52 UID unrecognized: %s", uid)
  return nil
end

-- Match an Implementation Version Name against TOOLKIT_PATTERNS.
local function identify_toolkit(version_str)
  if not version_str then return nil end
  local low = trim(version_str):lower()
  if low == "" then return nil end
  for _, entry in ipairs(TOOLKIT_PATTERNS) do
    if low:find(entry[1], 1, true) then return entry[2] end
  end
  stdnse.debug1("DICOM: 0x55 unrecognized: %s", version_str)
  return nil
end

local VERSION_PATTERNS = {
  { "dcm4che",      "dcm4che",     "dcm4che[%w-]*[%s/:-]+(%d+%.%d+%.%d+)" },
  { "orthanc",      "orthanc",     "orthanc[%s/-]*v?(%d+%.%d+%.?%d*)" },
  { "osirix",       "osirix",      "v(%d+%.%d+%.%d+)" },
  { "horos",        "horos",       "v(%d+%.%d+%.%d+)" },
  { "clearcanvas",  "clearcanvas", "clearcanvas[_-](%d+%.%d+%.?%d*)" },
  { "fo-dicom",     "fo-dicom",    "fo%-dicom[%s_/:-]+(%d+%.%d+%.?%d*)" },
  { "dicomobjects", "dcmobj",      "dcmobj[%s_/:-]*(%d+%.%d+[%.%d]*)" },
}

-- Pull a version number out of an Implementation Version Name (or a
-- version-bearing Implementation Class UID such as DCMTK or pynetdicom).
local function extract_clean_version(version_str, vendor, impl_uid)
  local s = version_str and trim(version_str) or ""
  local u = impl_uid and trim(impl_uid) or ""
  local v = vendor and vendor:lower() or ""
  local low = s:lower()

  if v == "dcmtk" or low:find("dcmtk", 1, true)
      or low:find("offis", 1, true) then
    local sem = low:match("dcmtk%D*(%d+%.%d+%.%d+)")
    if sem then return sem end
    local a, b, c = low:match("dcmtk%D*(%d)(%d)(%d+)")
    if a then return string.format("%s.%s.%s", a, b, c) end
    local uid_ver = u:match("^1%.2%.276%.0%.7230010%.3%.0%.(%d+%.%d+%.%d+)$")
    if uid_ver then return uid_ver end
  end

  if v == "pynetdicom" or low:find("pynetdicom", 1, true) then
    local sem = low:match("pynetdicom[%s_/:-]+(%d+%.%d+%.?%d*)")
    if sem then return sem end
    local uid_ver = u:match(
        "^1%.2%.826%.0%.1%.3680043%.9%.3811%.(%d+%.%d+%.?%d*)$")
    if uid_ver then return uid_ver end
  end

  if s == "" then return nil end

  for _, vp in ipairs(VERSION_PATTERNS) do
    if v:find(vp[1], 1, true) or low:find(vp[2], 1, true) then
      local sem = low:match(vp[3])
      if sem then return sem end
    end
  end

  return s:match("(%d+%.%d+%.%d+)") or s:match("(%d+%.%d+)")
end

---
-- Identifies the implementation behind an A-ASSOCIATE-AC.
--
-- The toolkit named in the Implementation Version Name wins over the
-- Implementation Class UID, because device manufacturers often ship a
-- commercial toolkit (DCMTK, MergeCOM3, dcm4che) under their own UID root
-- without changing the version name, and the toolkit is the code actually
-- listening on the wire. A manufacturer UID root is reported separately as
-- device_vendor.
--
-- @param impl_version Implementation Version Name (User Information 0x55)
-- @param impl_uid Implementation Class UID (User Information 0x52)
-- @return version: the cleaned version, or impl_version if none was found
-- @return vendor: the toolkit name, or nil
-- @return clean_version: the version number alone, or nil
-- @return device_vendor: the manufacturer from the UID root, or nil
-- @return impl_version unchanged
function resolve_vendor_info(impl_version, impl_uid)
  local toolkit = identify_toolkit(impl_version)
  local uid_name, uid_category = identify_vendor_from_uid(impl_uid)
  local vendor, clean_version, device_vendor

  if toolkit then
    vendor = toolkit
    if uid_category == "manufacturer" then
      device_vendor = uid_name
    elseif uid_category == "toolkit"
        and not names_match(uid_name, toolkit) then
      stdnse.debug1(
          "DICOM: 0x52 toolkit (%s) differs from 0x55 (%s); using 0x55",
          uid_name, toolkit)
    end
  elseif uid_category == "toolkit" then
    vendor = uid_name
  elseif uid_category == "manufacturer" then
    device_vendor = uid_name
  end
  clean_version = extract_clean_version(impl_version, vendor, impl_uid)
  stdnse.debug1("DICOM: vendor=%s device=%s version=%s",
      tostring(vendor), tostring(device_vendor), tostring(clean_version))

  return clean_version or impl_version, vendor, clean_version, device_vendor,
      impl_version
end

local unittest = require "unittest"
if not unittest.testing() then
  return _ENV
end

test_suite = unittest.TestSuite:new()

-- 1. PDU header encoding & boolean script-arg parser
do
  local ok, hdr = pdu_header_encode(PDU_CODES.ASSOCIATE_REQUEST, 0x0102)
  test_suite:add_test(unittest.is_true(ok), "pdu_header_encode valid code")
  test_suite:add_test(
      unittest.equal(hdr, "\x01\x00\x00\x00\x01\x02"),
      "pdu_header_encode wire format")
  test_suite:add_test(
      unittest.is_false(pdu_header_encode("invalid", 10)),
      "pdu_header_encode rejects non-numeric")
  test_suite:add_test(
      unittest.is_true(parse_bool_arg("true", false)), "parse_bool_arg true")
  test_suite:add_test(
      unittest.is_true(parse_bool_arg("1", false)), "parse_bool_arg 1")
  test_suite:add_test(
      unittest.is_false(parse_bool_arg("false", true)), "parse_bool_arg false")
  test_suite:add_test(
      unittest.is_false(parse_bool_arg("off", true)), "parse_bool_arg off")
  test_suite:add_test(
      unittest.is_true(parse_bool_arg(nil, true)), "parse_bool_arg nil")
end

-- 2. Dataset encode/decode round-trip, non-mutation, and binary VR NUL-padding
do
  local tags = {
    { group = 0x0010, elem = 0x0020, vr = "LO", value = "PAT001" },
    { group = 0x0008, elem = 0x0052, vr = "CS", value = "STUDY" },
    { group = 0x0010, elem = 0x0010, vr = "PN", value = "DOE^JANE" },
    { group = 0x0009, elem = 0x0010, vr = "LO", value = "ACME_CREATOR" },
    { group = 0x0009, elem = 0x1001, vr = "US", value = 512 },
  }
  for _, ts in ipairs({
    TRANSFER_SYNTAX.IMPLICIT_LE,
    TRANSFER_SYNTAX.EXPLICIT_LE,
    TRANSFER_SYNTAX.EXPLICIT_BE,
  }) do
    local raw = encode_dataset(tags, ts)
    test_suite:add_test(
        unittest.equal(tags[1].group, 0x0010),
        "encode_dataset preserves caller order")
    local parsed = parse_dataset(raw, ts)
    test_suite:add_test(
        unittest.equal(parsed["0008,0052"], "STUDY"), "round-trip 0008,0052")
    test_suite:add_test(
        unittest.equal(parsed["0010,0010"], "DOE^JANE"), "round-trip PN")
    test_suite:add_test(
        unittest.equal(parsed["0010,0020"], "PAT001"), "round-trip LO")
    if ts ~= TRANSFER_SYNTAX.IMPLICIT_LE then
      local priv = extract_private_tags(parsed)
      test_suite:add_test(
          unittest.equal(#priv, 2), "extract_private_tags count")
      test_suite:add_test(
          unittest.is_true(priv[1] and priv[1].is_creator),
          "private creator flag")
      test_suite:add_test(
          unittest.equal(priv[2] and priv[2].creator, "ACME_CREATOR"),
          "private creator resolved")
      test_suite:add_test(
          unittest.equal(priv[2] and priv[2].value, "512"),
          "private US value")
      test_suite:add_test(
          unittest.equal(priv[2] and priv[2].raw_len, 2),
          "private raw_len preserved")
    end
  end
  local ow_raw = explicit_elem(0x7FE0, 0x0010, "OW", "\x01\x02\x03")
  test_suite:add_test(
      unittest.equal(ow_raw:byte(#ow_raw), 0x00),
      "OW binary VR pads with NUL byte")
end

-- 3. PS3.5 section 6.2.2 undefined-length UN sequence (Implicit-VR items)
do
  local item_body = implicit_elem(0x0010, 0x0010, "PN", "NESTED^NAME")
  local un_seq = string.pack("<I2I2c2I2I4", 0x0009, 0x1010, "UN", 0, 0xFFFFFFFF)
      .. string.pack("<I2I2I4", 0xFFFE, 0xE000, 0xFFFFFFFF)
      .. item_body
      .. string.pack("<I2I2I4", 0xFFFE, 0xE00D, 0)
      .. string.pack("<I2I2I4", 0xFFFE, 0xE0DD, 0)
  local full_ds = explicit_elem(0x0008, 0x0060, "CS", "CT")
      .. un_seq
      .. explicit_elem(0x0010, 0x0020, "LO", "AFTER_UN_SEQ")
  local parsed = parse_dataset_explicit(full_ds, "<")
  test_suite:add_test(
      unittest.equal(parsed["0008,0060"], "CT"),
      "element before UN undefined-length seq")
  test_suite:add_test(
      unittest.equal(parsed["0010,0020"], "AFTER_UN_SEQ"),
      "element after UN undefined-length seq")
end

-- 4. Tag spec parser
do
  local p = parse_tag_spec("0009.0010:LO=GEMS_IDEN_01;0009-1001|00111010:SH")
  test_suite:add_test(unittest.equal(#p, 3), "parse_tag_spec count")
  test_suite:add_test(unittest.equal(p[1].vr, "LO"), "parse_tag_spec VR")
  test_suite:add_test(
      unittest.equal(p[1].value, "GEMS_IDEN_01"), "parse_tag_spec value")
  test_suite:add_test(
      unittest.equal(p[2].vr, "UN"), "parse_tag_spec default UN VR")
end

-- 5. Vendor & OEM OID resolution + zero-regression check vs upstream 7.992
do
  local _, vendor, ver, dev = resolve_vendor_info(
      "OFFIS_DCMTK_367", "1.2.840.113619.2.55.3")
  test_suite:add_test(unittest.equal(vendor, "DCMTK"), "resolve DCMTK")
  test_suite:add_test(unittest.equal(ver, "3.6.7"), "resolve DCMTK version")
  test_suite:add_test(unittest.equal(dev, "GE Healthcare"), "resolve GE OEM")

  local upstream_uids = {
    "1.2.276.0.7230010.3.0.3.6.0",
    "1.2.276.0.7230010.3.0.3.6.8",
    "1.2.826.0.1.3680043.2.1545.1.2.1.7",
    "1.2.40.0.13.1.1",
    "1.2.40.0.13.1.3",
    "1.2.826.0.1.3680043.2.1143.107.104.103.115.2",
    "1.2.826.0.1.3680043.9.3811.2.0.1",
    "1.2.826.0.1.3680043.8.498.1",
    "1.2.276.0.7238010.3.0.3.6.0",
    "2.16.756.5.5.100.3611.1.1",
    "1.2.826.0.1.3680043.2.1343.8806",
    "1.2.826.0.1.3680043.2.46.1.1",
    "1.2.826.0.1.3680043.2.135.1066.101",
    "1.2.826.0.1.3680043.2.1545.1.2.1.9",
    "1.3.6.1.4.1.30071.8",
    "1.3.46.670589.50",
    "1.2.840.113619.6.5",
    "1.3.12.2.1107.5.8.1",
    "1.2.124.113532.3500.8.1",
    "1.2.840.113564.3.5",
    "1.2.392.200036.9116.7.8.1.1",
    "1.2.392.200036.9123.10.1",
    "1.2.392.200036.9999.1",
    "1.2.752.24.7.123",
    "1.2.826.0.1.3680043.2.228.1",
  }
  for _, u in ipairs(upstream_uids) do
    local _, vnd, _, oem = resolve_vendor_info(nil, u)
    test_suite:add_test(
        unittest.is_true((vnd or oem) ~= nil),
        "upstream UID recognized: " .. u)
  end
end

-- 6. Magic-only payload detection (private tags + EncapsulatedDocument)
do
  local pe_blob = "MZ" .. string.rep("\x00", 58)
      .. string.pack("<I4", 0x80) .. string.rep("\x00", 0x80 - 64)
      .. "PE\0\0" .. string.rep("\x00", 60)
  local sig, kind = detect_payload_signature(pe_blob)
  test_suite:add_test(unittest.equal(kind, "magic"), "detect PE magic kind")
  test_suite:add_test(
      unittest.equal(sig, "Embedded PE executable (MZ/PE)"),
      "accurate PE wording without CVE-2019-11687 misattribution")
  test_suite:add_test(
      unittest.equal(detect_payload_signature("\x7fELF\x02\x01\x01\x00"),
          "ELF executable"), "detect ELF")
  test_suite:add_test(
      unittest.equal(detect_payload_signature("\xCF\xFA\xED\xFE\x07\x00"),
          "Mach-O executable"), "detect Mach-O")
  test_suite:add_test(
      unittest.equal(detect_payload_signature("PK\x03\x04\x14\x00"),
          "ZIP/JAR archive"), "detect ZIP/JAR")
  test_suite:add_test(
      unittest.equal(detect_payload_signature("%PDF-1.7\n"),
          "PDF document"), "detect PDF in private tag")
  test_suite:add_test(
      unittest.equal(detect_payload_signature("#!/bin/sh\nid\n"),
          "script (shebang)"), "detect shebang")

  -- Negative cases: large benign clinical blob, MZ ASCII, TIFF header
  test_suite:add_test(
      unittest.is_nil(detect_payload_signature(string.rep("\xAB", 5120))),
      "no false positive on 5KB benign binary private tag")
  test_suite:add_test(
      unittest.is_nil(detect_payload_signature(
          "MZ_SCANNER_PROTOCOL_VERSION_1_0_" .. string.rep("A", 48))),
      "no false positive on MZ ASCII text")
  test_suite:add_test(
      unittest.is_nil(detect_payload_signature("II*\x00\x08\x00")),
      "no false positive on TIFF header")

  -- Unified walker with skip_pixel_data + extract_payload_findings
  local evil_ds = explicit_elem(0x0008, 0x0060, "CS", "CT")
      .. explicit_elem(0x0009, 0x0010, "LO", "EVIL_VENDOR")
      .. explicit_elem(0x0009, 0x1010, "OB", pe_blob)
      .. explicit_elem(0x0009, 0x1020, "OB", string.rep("\xAB", 5120))
      .. explicit_elem(0x7FE0, 0x0010, "OW", string.rep("\x00", 8192))
  local parsed = parse_dataset(evil_ds, TRANSFER_SYNTAX.EXPLICIT_LE,
      { skip_pixel_data = true })
  test_suite:add_test(
      unittest.is_nil(parsed["7FE0,0010"]),
      "skip_pixel_data skips 7FE0,0010")
  local findings = extract_payload_findings(parsed)
  test_suite:add_test(
      unittest.equal(#findings, 1),
      "magic-only findings ignores 5KB benign private blob")
  test_suite:add_test(
      unittest.equal(findings[1] and findings[1].tag, "0009,1010"),
      "extract_payload_findings tag")
  test_suite:add_test(
      unittest.equal(findings[1] and findings[1].creator, "EVIL_VENDOR"),
      "extract_payload_findings creator")

  -- EncapsulatedDocument (0042,0011): valid PDF/CDA/STL clean; PE/junk flagged
  local pdf_ds = explicit_elem(0x0042, 0x0011, "OB", "%PDF-1.7\n%%EOF\n")
  test_suite:add_test(
      unittest.equal(#extract_payload_findings(
          parse_dataset(pdf_ds, TRANSFER_SYNTAX.EXPLICIT_LE)), 0),
      "EncapsulatedDocument valid PDF clean")
  local cda_ds = explicit_elem(0x0042, 0x0011, "OB",
      "<?xml version=\"1.0\"?><ClinicalDocument/>")
  test_suite:add_test(
      unittest.equal(#extract_payload_findings(
          parse_dataset(cda_ds, TRANSFER_SYNTAX.EXPLICIT_LE)), 0),
      "EncapsulatedDocument valid CDA clean")
  local stl_bin = string.rep("\x00", 80) .. string.pack("<I4", 1)
      .. string.rep("\x00", 50)
  local stl_ds = explicit_elem(0x0042, 0x0011, "OB", stl_bin)
  test_suite:add_test(
      unittest.equal(#extract_payload_findings(
          parse_dataset(stl_ds, TRANSFER_SYNTAX.EXPLICIT_LE)), 0),
      "EncapsulatedDocument valid binary STL clean")
  local bad_encap = explicit_elem(0x0042, 0x0011, "OB", pe_blob)
  local ef = extract_payload_findings(
      parse_dataset(bad_encap, TRANSFER_SYNTAX.EXPLICIT_LE))
  test_suite:add_test(
      unittest.equal(#ef, 1), "EncapsulatedDocument PE flagged")
  test_suite:add_test(
      unittest.equal(ef[1] and ef[1].creator, "EncapsulatedDocument"),
      "EncapsulatedDocument label")
  local junk_encap = explicit_elem(0x0042, 0x0011, "OB", "\xDE\xAD\xBE\xEF")
  local jf = extract_payload_findings(
      parse_dataset(junk_encap, TRANSFER_SYNTAX.EXPLICIT_LE))
  test_suite:add_test(
      unittest.equal(jf[1] and jf[1].sig_kind, "unexpected"),
      "EncapsulatedDocument unexpected non-PDF/CDA/STL flagged")
end

-- 7. tls_enabled() port 2762 / dicom-tls detection & reentrant with_host_lock
do
  test_suite:add_test(
      unittest.is_true(tls_enabled({ number = 2762 })),
      "tls_enabled port 2762 without -sV")
  test_suite:add_test(
      unittest.is_true(tls_enabled({ number = 9999, service = "dicom-tls" })),
      "tls_enabled dicom-tls service without -sV")
  test_suite:add_test(
      unittest.is_false(tls_enabled({
        number = 2762, version = { name = "dicom" },
      })),
      "tls_enabled respects -sV plaintext override on 2762")
  test_suite:add_test(
      unittest.is_false(tls_enabled({ number = 11112, service = "dicom" })),
      "tls_enabled plaintext default on 11112")
  test_suite:add_test(
      unittest.is_true(tls_enabled({
        number = 11112, version = { service_tunnel = "ssl" },
      })),
      "tls_enabled -sV SSL tunnel")

  local nested = with_host_lock("127.0.0.1", function()
    return with_host_lock("127.0.0.1", function() return 42 end)
  end)
  test_suite:add_test(
      unittest.equal(nested, 42), "with_host_lock is reentrant")
end

return _ENV
