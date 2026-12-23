---
-- DICOM protocol library for Nmap NSE scripts.
--
-- Implements the DICOM Upper Layer protocol (PS3.8) and core DIMSE
-- services (PS3.7), including A-ASSOCIATE negotiation, P-DATA-TF PDU
-- encoding/parsing, dataset encoding/parsing (Implicit VR LE, Explicit
-- VR LE/BE), implementation identification, and private-tag/polyglot
-- payload inspection.
--
-- Preserves the legacy API (start_connection, send, receive,
-- pdu_header_encode, associate, send_pdata) alongside the DIMSE and
-- presentation-context negotiation APIs (do_associate,
-- associate_extended, with_host_lock, resolve_vendor_info).
--
-- @args dicom.called_aet  Called Application Entity Title. Default: ANY-SCP
-- @args dicom.calling_aet Calling Application Entity Title. Default: ECHOSCU
-- @args dicom.tls         Force transport: "true" for DICOM-over-TLS,
--                         "false" for plain TCP. When unset, follows Nmap
--                         -sV tunnel detection if a port table is given.
--
-- @author Paulino Calderon <paulino@calderonpale.com>
-- @author Tyler M <tmart234()gmail.com>
-- @author Nichelle Gilbert <nich.gilbert()gmail.com>
-- @copyright Same as Nmap--See https://nmap.org/book/man-legal.html
---

local nmap   = require "nmap"
local stdnse = require "stdnse"
local string = require "string"
local table  = require "table"
local math   = require "math"
local io     = require "io"
local os     = require "os"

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

---
-- A-ASSOCIATE-RJ Result field values (PS3.8 Table 9-21).
-- @class table
-- @name ASSOC_RJ_RESULT
ASSOC_RJ_RESULT = {
  [1] = "rejected-permanent",
  [2] = "rejected-transient",
}

---
-- A-ASSOCIATE-RJ Source field values (PS3.8 Table 9-21).
-- @class table
-- @name ASSOC_RJ_SOURCE
ASSOC_RJ_SOURCE = {
  [1] = "DICOM-UL-service-user",
  [2] = "DICOM-UL-service-provider-ACSE",
  [3] = "DICOM-UL-service-provider-Presentation",
}

---
-- A-ASSOCIATE-RJ Reason/Diag field values, keyed by Source and then by
-- Reason (PS3.8 Table 9-21).
-- @class table
-- @name ASSOC_RJ_REASON
ASSOC_RJ_REASON = {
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

  local reserved_32 = string.rep("\x00", 32)
  local body = string.pack(">I2 I2", 0x0001, 0x0000)
             .. called_ae .. calling_ae .. reserved_32
  body = body .. mk_item(0x10, APP_CTX_UID)

  for i, sop in ipairs(sop_classes) do
    local pctx_id = (2 * i - 1)
    if pctx_id > 255 then
      stdnse.debug1(
          "DICOM: build_assoc_rq capped at 128 presentation contexts")
      break
    end
    if type(sop) == "table" then
      body = body .. mk_pres_ctx(pctx_id, sop.abstract_syntax,
          sop.transfer_syntaxes)
    else
      body = body .. mk_pres_ctx(pctx_id, sop, transfer_uids)
    end
  end
  body = body .. mk_user_info(max_pdu, roles)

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
  local cmd_bytes     = ""
  local dataset_bytes = ""
  local cmd_complete  = false
  local ds_complete   = false
  local pctx_id       = nil
  if not data or #data < 6 then
    return cmd_bytes, dataset_bytes, cmd_complete, ds_complete, pctx_id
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

      -- PS3.8 section 9.3.5.1:
      --   Bit 0 = 1 -> command, Bit 0 = 0 -> dataset
      --   Bit 1 = 1 -> last fragment
      if pdv_mch and (pdv_mch & 0x01) == 0x01 then
        cmd_bytes = cmd_bytes .. pdv_frag
        cmd_complete = (pdv_mch & 0x02) == 0x02
        pctx_id = pdv_pcid            -- command PDV context wins
      else
        dataset_bytes = dataset_bytes .. pdv_frag
        ds_complete = (pdv_mch & 0x02) == 0x02
        if pctx_id == nil then pctx_id = pdv_pcid end
      end
    end
  end
  return cmd_bytes, dataset_bytes, cmd_complete, ds_complete, pctx_id
end

-----------------------------------------------------------------------
-- 6. DATA ELEMENT ENCODING
-----------------------------------------------------------------------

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

--- Encode a single DICOM element in Implicit VR Little Endian (PS3.5 7.1.2).
-- @param group  Group number (0x0000, 0x0008, 0x0010, or odd private group)
-- @param elem   Element number
-- @param vr     VR string ("US", "UL", "UI", "CS", "LO", "UN", etc.)
-- @param val    Value (number for US/UL, string otherwise)
-- @return Encoded element bytes
function implicit_elem(group, elem, vr, val)
  vr = default_vr(group, elem, vr)
  local tag_bytes = pack_le(group, 2) .. pack_le(elem, 2)
  local val_bytes
  if val == nil or val == "" then
    val_bytes = ""
  elseif vr == "US" and type(val) == "number" then
    val_bytes = pack_le(val, 2)
  elseif vr == "UL" and type(val) == "number" then
    val_bytes = pack_le(val, 4)
  elseif vr == "UI" or vr == "OB" or vr == "UN" then
    val_bytes = tostring(val)
    if #val_bytes % 2 ~= 0 then val_bytes = val_bytes .. "\x00" end
  else
    -- CS, LO, SH, DA, TM, PN, IS, etc.
    val_bytes = tostring(val)
    if #val_bytes % 2 ~= 0 then val_bytes = val_bytes .. " " end
  end
  return tag_bytes .. pack_le(#val_bytes, 4) .. val_bytes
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
  local tag_bytes = string.pack(endian .. "I2I2", group, elem)
  local val_bytes
  if val == nil or val == "" then
    val_bytes = ""
  elseif vr == "US" and type(val) == "number" then
    val_bytes = string.pack(endian .. "I2", val)
  elseif vr == "UL" and type(val) == "number" then
    val_bytes = string.pack(endian .. "I4", val)
  elseif vr == "SS" and type(val) == "number" then
    val_bytes = string.pack(endian .. "i2", val)
  elseif vr == "SL" and type(val) == "number" then
    val_bytes = string.pack(endian .. "i4", val)
  elseif vr == "UI" or vr == "OB" or vr == "UN" then
    val_bytes = tostring(val)
    if #val_bytes % 2 ~= 0 then val_bytes = val_bytes .. "\x00" end
  else
    val_bytes = tostring(val)
    if #val_bytes % 2 ~= 0 then val_bytes = val_bytes .. " " end
  end

  if LONG_VRS[vr] then
    -- Long format: tag(4) + VR(2) + reserved(2) + length(4) + value
    return tag_bytes .. vr .. string.pack(endian .. "I2I4", 0, #val_bytes)
        .. val_bytes
  else
    -- Short format: tag(4) + VR(2) + length(2) + value
    return tag_bytes .. vr .. string.pack(endian .. "I2", #val_bytes)
        .. val_bytes
  end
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
  else
    return explicit_elem(group, elem, vr, val, "<")
  end
end

--- Encode a dataset (list of tag definitions) using the specified TS.
-- Each tag is {group=N, elem=N, vr="XX", value=...}.
-- Tags are sorted by (group, elem) automatically.
-- @param tags            List of tag tables
-- @param transfer_syntax Transfer syntax UID (default: Explicit VR LE)
-- @return Encoded dataset bytes
function encode_dataset(tags, transfer_syntax)
  transfer_syntax = transfer_syntax or TRANSFER_SYNTAX.EXPLICIT_LE

  -- Sort by (group, elem) -- DICOM requires ascending order
  table.sort(tags, function(a, b)
    if a.group == b.group then return a.elem < b.elem end
    return a.group < b.group
  end)

  local ds = ""
  for _, t in ipairs(tags) do
    ds = ds .. encode_element(t.group, t.elem, t.vr, t.value, transfer_syntax)
  end
  return ds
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

-- Binary VRs whose private payloads should be rendered as hex rather than
-- stripped of NUL bytes and treated as ASCII text.
local BINARY_VRS = {
  OB = true, OW = true, OF = true, OD = true, OL = true, OV = true,
}

-- Threshold in bytes for flagging oversized binary private elements.
local DEFAULT_MAX_PRIVATE_BLOB = 4096

-- Weak-keyed cache mapping parsed dataset tables to private-element metadata
-- ({ raw_len, vr, signature, sig_kind }) captured prior to hex truncation.
local PRIVATE_META_CACHE = setmetatable({}, { __mode = "k" })

local MACHO_MAGICS = {
  ["\xFE\xED\xFA\xCE"] = true,
  ["\xCE\xFA\xED\xFE"] = true,
  ["\xFE\xED\xFA\xCF"] = true,
  ["\xCF\xFA\xED\xFE"] = true,
}

local function hex_preview(raw, max_bytes)
  local hex = {}
  local n = math.min(#raw, max_bytes or 32)
  for i = 1, n do hex[#hex + 1] = string.format("%02X", raw:byte(i)) end
  return "0x" .. table.concat(hex) .. (#raw > n and "..." or "")
end

--- Inspect raw bytes for embedded executable, archive, script, or oversized
-- binary private-element payloads before hex truncation.
-- Flags MZ/PE executables (CVE-2019-11687), ELF, Mach-O, ZIP/JAR, PDF,
-- shebang scripts (#!), and oversized binary private elements (OB/OW/UN).
-- @param data           Raw element or preamble bytes
-- @param vr             Optional DICOM VR string ("OB", "OW", "UN", etc.)
-- @param max_blob_bytes Optional byte threshold for oversized binary elements
--                       (default: 4096; pass 0 to disable size check)
-- @return signature (string or nil), kind ("magic" or "oversized" or nil)
function detect_payload_signature(data, vr, max_blob_bytes)
  if type(data) ~= "string" or #data < 2 then return nil end

  -- PE / DOS executable (CVE-2019-11687)
  if data:sub(1, 2) == "MZ" and #data >= 64 then
    local e_lfanew = string.unpack("<I4", data, 61)
    if e_lfanew >= 0x40 and e_lfanew + 4 <= #data
        and data:sub(e_lfanew + 1, e_lfanew + 4) == "PE\0\0" then
      return "PE executable (MZ/PE, CVE-2019-11687)", "magic"
    elseif data:find("PE\0\0", 1, true)
        or data:find("This program ", 1, true)
        or (e_lfanew >= 0x40 and e_lfanew <= 0x100000
            and (e_lfanew % 4) == 0) then
      return "DOS/PE header (MZ, CVE-2019-11687)", "magic"
    end
  end

  if #data >= 4 then
    local m4 = data:sub(1, 4)
    if m4 == "\x7fELF" then
      return "ELF executable", "magic"
    elseif MACHO_MAGICS[m4] then
      return "Mach-O executable", "magic"
    elseif m4 == "\xCA\xFE\xBA\xBE" and #data >= 8 then
      local nfat = string.unpack(">I4", data, 5)
      if nfat >= 1 and nfat <= 20 then
        return "Mach-O universal binary", "magic"
      end
    elseif m4 == "PK\x03\x04" then
      return "ZIP/JAR archive", "magic"
    elseif #data >= 5 and data:sub(1, 5) == "%PDF-" then
      return "PDF document", "magic"
    end
  end

  if data:sub(1, 2) == "#!" and data:match("^#!%s*/[%w%._%-/]+") then
    return "script (shebang)", "magic"
  end

  local limit = max_blob_bytes
  if limit == nil then limit = DEFAULT_MAX_PRIVATE_BLOB end
  if limit > 0 and #data >= limit then
    local bin_vr = (vr == "OB" or vr == "OW" or vr == "UN")
    if bin_vr or (vr == nil and data:find("[^\32-\126\r\n\t]")) then
      return string.format("oversized binary element (%d bytes)", #data),
          "oversized"
    end
  end

  return nil
end

--- Inspect a DICOM Part 10 128-byte preamble for polyglot executable or
-- embedded archive/script headers (such as CVE-2019-11687 PE/DICOM files).
-- @param data Raw Part 10 DICOM file bytes (at least 132 bytes with "DICM")
-- @return signature (string or nil), kind ("magic" or nil)
function inspect_part10_preamble(data)
  if type(data) ~= "string" or #data < 132
      or data:sub(129, 132) ~= "DICM" then
    return nil
  end
  local pre = data:sub(1, 128)
  if not pre:find("[^%z]") then
    return nil
  end
  if pre:sub(1, 2) == "MZ" then
    local e_lfanew = string.unpack("<I4", pre, 61)
    if e_lfanew >= 0x40 and e_lfanew + 4 <= #data
        and data:sub(e_lfanew + 1, e_lfanew + 4) == "PE\0\0" then
      return "PE/DICOM polyglot (CVE-2019-11687)", "magic"
    end
  end
  return detect_payload_signature(pre, "OB", 0)
end

-- Format a raw element value as a clean string. Standard (even-group) tags
-- keep the exact string normalization used across all upstream scripts;
-- private (odd-group) tags decode binary numeric VRs and render binary
-- UN/OB/OW payloads as hex.
local function format_elem_value(raw, vr, group, endian)
  if not is_private_tag(group) then
    return raw:gsub("%z", ""):gsub("%s+$", "")
  end
  if #raw == 0 then return "" end
  local e = endian or "<"
  if vr == "US" and #raw == 2 then
    return tostring((string.unpack(e .. "I2", raw)))
  elseif vr == "UL" and #raw == 4 then
    return tostring((string.unpack(e .. "I4", raw)))
  elseif vr == "SS" and #raw == 2 then
    return tostring((string.unpack(e .. "i2", raw)))
  elseif vr == "SL" and #raw == 4 then
    return tostring((string.unpack(e .. "i4", raw)))
  elseif vr == "FL" and #raw == 4 then
    return tostring((string.unpack(e .. "f", raw)))
  elseif vr == "FD" and #raw == 8 then
    return tostring((string.unpack(e .. "d", raw)))
  end
  -- Per PS3.5 section 6.2, at most one trailing NUL is valid padding for
  -- UI/UN; embedded NULs, all-NUL buffers, or binary VRs are raw bytes.
  local is_binary = BINARY_VRS[vr]
    or raw:find("^%z+$") ~= nil
    or (#raw > 1 and raw:sub(1, #raw - 1):find("%z") ~= nil)
  local cleaned = raw:gsub("%z+$", ""):gsub("%s+$", "")
  if is_binary or cleaned:find("[^\32-\126\r\n\t]") then
    return hex_preview(raw, 32)
  end
  return cleaned
end

local function record_private_meta(meta, key, raw, vr)
  if #raw == 0 then return end
  local sig, sig_kind = detect_payload_signature(raw, vr)
  meta[key] = {
    raw_len   = #raw,
    vr        = vr,
    signature = sig,
    sig_kind  = sig_kind,
  }
end

--- Parse Implicit VR LE dataset bytes into tag -> string table.
-- @param ds_bytes  Raw dataset bytes
-- @return elements ({ "GGGG,EEEE" -> cleaned_string }),
--         private_meta ({ "GGGG,EEEE" -> {raw_len, vr, signature, sig_kind} })
function parse_dataset_implicit(ds_bytes)
  local elements = {}
  local private_meta = {}
  local pos = 1
  while pos <= #ds_bytes - 7 do
    local group = string.unpack("<I2", ds_bytes, pos)
    local elem  = string.unpack("<I2", ds_bytes, pos + 2)
    local vlen  = string.unpack("<I4", ds_bytes, pos + 4)

    -- Undefined-length sequences (0xFFFFFFFF): skip to delimitation (PS3.5)
    if vlen == 0xFFFFFFFF then
      pos = pos + 8
      local depth = 1
      while pos <= #ds_bytes - 7 and depth > 0 do
        local g2 = string.unpack("<I2", ds_bytes, pos)
        local e2 = string.unpack("<I2", ds_bytes, pos + 2)
        local l2 = string.unpack("<I4", ds_bytes, pos + 4)
        if g2 == 0xFFFE and (e2 == 0xE0DD or e2 == 0xE00D) then
          depth = depth - 1
          pos = pos + 8
        elseif l2 == 0xFFFFFFFF then
          depth = depth + 1
          pos = pos + 8
        else
          if pos + 7 + l2 > #ds_bytes + 1 then
            pos = #ds_bytes + 1
            break
          end
          pos = pos + 8 + l2
        end
      end
    else
      if pos + 7 + vlen > #ds_bytes + 1 then break end
      local raw = ds_bytes:sub(pos + 8, pos + 7 + vlen)
      pos = pos + 8 + vlen
      local key = string.format("%04X,%04X", group, elem)
      if is_private_tag(group) then
        record_private_meta(private_meta, key, raw, nil)
      end
      elements[key] = format_elem_value(raw, nil, group, "<")
    end
  end
  PRIVATE_META_CACHE[elements] = private_meta
  return elements, private_meta
end

--- Parse Explicit VR dataset bytes into tag -> string table.
-- Handles both short-format and long-format VRs per PS3.5 section 7.1.1,
-- and supports both Little Endian (default) and Big Endian (endian=">").
-- @param ds_bytes  Raw dataset bytes
-- @param endian    Optional byte order: "<" (default, LE) or ">" (BE)
-- @return elements ({ "GGGG,EEEE" -> cleaned_string }),
--         private_meta ({ "GGGG,EEEE" -> {raw_len, vr, signature, sig_kind} })
function parse_dataset_explicit(ds_bytes, endian)
  local e = (endian == ">") and ">" or "<"
  local i2_fmt = e .. "I2"
  local i4_fmt = e .. "I4"
  local elements = {}
  local private_meta = {}
  local pos = 1
  while pos + 3 <= #ds_bytes do
    local group = string.unpack(i2_fmt, ds_bytes, pos)
    local elem  = string.unpack(i2_fmt, ds_bytes, pos + 2)

    -- Sequence/item delimiters (group FFFE)
    if group == 0xFFFE then
      if pos + 7 > #ds_bytes then break end
      if elem == 0xE0DD then pos = pos + 8                 -- Seq delimitation
      elseif elem == 0xE00D then pos = pos + 8             -- Item delimitation
      elseif elem == 0xE000 then                           -- Item
        local l = string.unpack(i4_fmt, ds_bytes, pos + 4)
        if l == 0xFFFFFFFF then pos = pos + 8 else pos = pos + 8 + l end
      else pos = pos + 8 end
      goto continue
    end

    -- Need VR bytes
    if pos + 5 > #ds_bytes then break end
    local vr = ds_bytes:sub(pos + 4, pos + 5)
    if not KNOWN_VRS[vr] then break end

    local vlen, data_start
    if LONG_VRS[vr] then
      -- Long: tag(4) + VR(2) + reserved(2) + length(4) = 12
      if pos + 11 > #ds_bytes then break end
      vlen = string.unpack(i4_fmt, ds_bytes, pos + 8)
      data_start = pos + 12
    else
      -- Short: tag(4) + VR(2) + length(2) = 8
      if pos + 7 > #ds_bytes then break end
      vlen = string.unpack(i2_fmt, ds_bytes, pos + 6)
      data_start = pos + 8
    end

    -- Undefined-length sequences/fragments (PS3.5 sections 6.2.2 and 7.5).
    -- Per PS3.5 section 6.2.2, an undefined-length UN element is a Sequence of
    -- Items encoded in Implicit VR Little Endian regardless of the surrounding
    -- Explicit VR transfer syntax.
    if vlen == 0xFFFFFFFF then
      pos = data_start
      local depth = 1
      if vr == "UN" then
        while pos + 7 <= #ds_bytes and depth > 0 do
          local g2 = string.unpack("<I2", ds_bytes, pos)
          local e2 = string.unpack("<I2", ds_bytes, pos + 2)
          local l2 = string.unpack("<I4", ds_bytes, pos + 4)
          if g2 == 0xFFFE and (e2 == 0xE0DD or e2 == 0xE00D) then
            depth = depth - 1
            pos = pos + 8
          elseif l2 == 0xFFFFFFFF then
            depth = depth + 1
            pos = pos + 8
          else
            if pos + 7 + l2 > #ds_bytes + 1 then
              pos = #ds_bytes + 1
              break
            end
            pos = pos + 8 + l2
          end
        end
      else
        while pos + 7 <= #ds_bytes and depth > 0 do
          local g2 = string.unpack(i2_fmt, ds_bytes, pos)
          local e2 = string.unpack(i2_fmt, ds_bytes, pos + 2)
          if g2 == 0xFFFE then
            local l2 = string.unpack(i4_fmt, ds_bytes, pos + 4)
            if e2 == 0xE0DD or e2 == 0xE00D then
              depth = depth - 1
              pos = pos + 8
            elseif e2 == 0xE000 then
              if l2 == 0xFFFFFFFF then
                depth = depth + 1
                pos = pos + 8
              else
                if pos + 7 + l2 > #ds_bytes + 1 then
                  pos = #ds_bytes + 1
                  break
                end
                pos = pos + 8 + l2
              end
            else
              pos = pos + 8
            end
          else
            local vr2 = ds_bytes:sub(pos + 4, pos + 5)
            local l2, dstart
            if not KNOWN_VRS[vr2] then
              -- Hybrid Implicit-VR element inside SQ item (legacy SCP quirk)
              l2 = string.unpack(i4_fmt, ds_bytes, pos + 4)
              dstart = pos + 8
            elseif LONG_VRS[vr2] then
              if pos + 11 > #ds_bytes then pos = #ds_bytes + 1; break end
              l2 = string.unpack(i4_fmt, ds_bytes, pos + 8)
              dstart = pos + 12
            else
              l2 = string.unpack(i2_fmt, ds_bytes, pos + 6)
              dstart = pos + 8
            end
            if l2 == 0xFFFFFFFF then
              depth = depth + 1
              pos = dstart
            else
              if dstart + l2 - 1 > #ds_bytes then
                pos = #ds_bytes + 1
                break
              end
              pos = dstart + l2
            end
          end
        end
      end
    else
      if data_start + vlen - 1 > #ds_bytes then break end
      local raw = ds_bytes:sub(data_start, data_start + vlen - 1)
      pos = data_start + vlen
      local key = string.format("%04X,%04X", group, elem)
      if is_private_tag(group) then
        record_private_meta(private_meta, key, raw, vr)
      end
      elements[key] = format_elem_value(raw, vr, group, e)
    end

    ::continue::
  end
  PRIVATE_META_CACHE[elements] = private_meta
  return elements, private_meta
end

--- Parse a user-supplied tag list into {group, elem, vr, value} entries.
-- Accepts semicolon- or pipe-separated specs of the form:
--   "GGGGEEEE" | "GGGG.EEEE" | "GGGG-EEEE" | "GGGG,EEEE"
-- optionally followed by ":VR", "=VAL", or ":VR=VAL". Using "GGGGEEEE" or
-- "GGGG.EEEE" avoids nested quoting inside Nmap's comma-separated
-- --script-args. Private Creator tags (gggg,0010-00FF) default to VR="LO";
-- other private tags default to VR="UN" when no VR is specified.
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

--- Extract Private Tags (odd groups, PS3.5 section 7.8) from a parsed dataset.
-- Resolves each private element (gggg,xxee) against its Private Creator
-- (gggg,00xx) and preserves raw byte length and payload signature matches
-- captured during dataset parsing before hex truncation.
-- @param ds_elems     Table { "GGGG,EEEE" -> value_string } from parse_dataset
-- @param private_meta Optional metadata table returned by parse_dataset
-- @return Sorted list of { tag, creator, is_creator, value, raw_len, vr,
--         signature, sig_kind }
function extract_private_tags(ds_elems, private_meta)
  local list = {}
  if type(ds_elems) ~= "table" then return list end
  local meta_map = private_meta or PRIVATE_META_CACHE[ds_elems]
  for key, val in pairs(ds_elems) do
    local g_hex, e_hex = key:match("^([%x][%x][%x][%x]),([%x][%x][%x][%x])$")
    if g_hex and e_hex then
      local grp  = tonumber(g_hex, 16)
      local elem = tonumber(e_hex, 16)
      if is_private_tag(grp) and val ~= "" then
        local is_creator = (elem >= 0x0010 and elem <= 0x00FF)
        local creator = nil
        if not is_creator and elem >= 0x1000 then
          local block = math.floor(elem / 0x100)
          local ckey = string.format("%04X,00%02X", grp, block)
          creator = ds_elems[ckey]
          if creator == "" then creator = nil end
        end
        local m = meta_map and meta_map[key]
        list[#list + 1] = {
          tag        = key,
          creator    = creator,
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

--- Inspect raw DICOM dataset or Part 10 bytes for suspicious polyglot
-- preambles and private-tag payloads without copying large pixel buffers.
-- @param data            Raw dataset bytes (or Part 10 file bytes)
-- @param transfer_syntax Transfer syntax UID (optional when Part 10 meta set)
-- @return List of { tag, creator, vr, raw_len, signature, sig_kind, preview }
function inspect_dataset_payloads(data, transfer_syntax)
  local findings = {}
  if type(data) ~= "string" or #data == 0 then return findings end

  local ds_bytes = data
  local ts = transfer_syntax

  -- If a Part 10 preamble is present, inspect it and advance past File Meta.
  if #data >= 132 and data:sub(129, 132) == "DICM" then
    local psig, pkind = inspect_part10_preamble(data)
    if psig then
      findings[#findings + 1] = {
        tag       = "PREAMBLE",
        vr        = "OB",
        raw_len   = 128,
        signature = psig,
        sig_kind  = pkind,
        preview   = hex_preview(data:sub(1, 128), 32),
      }
    end
    local pos = 133
    while pos <= #data - 8 do
      local grp = string.unpack("<I2", data, pos)
      if grp ~= 0x0002 then break end
      local elem = string.unpack("<I2", data, pos + 2)
      local vr   = data:sub(pos + 4, pos + 5)
      if not KNOWN_VRS[vr] then break end
      local vlen, next_pos
      if LONG_VRS[vr] then
        if pos + 11 > #data then break end
        vlen = string.unpack("<I4", data, pos + 8)
        next_pos = pos + 12 + vlen
      else
        vlen = string.unpack("<I2", data, pos + 6)
        next_pos = pos + 8 + vlen
      end
      if next_pos <= pos or next_pos > #data + 1 then break end
      if elem == 0x0010 and not ts then
        ts = data:sub(next_pos - vlen, next_pos - 1)
            :gsub("%z", ""):gsub("%s+$", "")
      end
      pos = next_pos
    end
    ds_bytes = data:sub(pos)
  end

  if #ds_bytes < 6 then return findings end

  local implicit = (ts == TRANSFER_SYNTAX.IMPLICIT_LE)
  local e = (ts == TRANSFER_SYNTAX.EXPLICIT_BE) and ">" or "<"
  if not implicit and not KNOWN_VRS[ds_bytes:sub(5, 6)] then
    implicit = true
    e = "<"
  end

  local i2_fmt = e .. "I2"
  local i4_fmt = e .. "I4"
  local creators = {}
  local pending = {}
  local pos = 1

  while pos + 7 <= #ds_bytes do
    local group = string.unpack(i2_fmt, ds_bytes, pos)
    local elem  = string.unpack(i2_fmt, ds_bytes, pos + 2)
    local vr, vlen, data_start

    if group == 0xFFFE then
      local l = string.unpack(i4_fmt, ds_bytes, pos + 4)
      if elem == 0xE000 and l ~= 0xFFFFFFFF then
        pos = pos + 8 + l
      else
        pos = pos + 8
      end
      goto next_elem
    end

    if implicit then
      vlen = string.unpack("<I4", ds_bytes, pos + 4)
      data_start = pos + 8
    else
      vr = ds_bytes:sub(pos + 4, pos + 5)
      if not KNOWN_VRS[vr] then break end
      if LONG_VRS[vr] then
        if pos + 11 > #ds_bytes then break end
        vlen = string.unpack(i4_fmt, ds_bytes, pos + 8)
        data_start = pos + 12
      else
        vlen = string.unpack(i2_fmt, ds_bytes, pos + 6)
        data_start = pos + 8
      end
    end

    if vlen == 0xFFFFFFFF then
      pos = data_start
      local depth = 1
      local seq_implicit = implicit or (vr == "UN")
      while pos + 7 <= #ds_bytes and depth > 0 do
        local s2 = seq_implicit and "<I2" or i2_fmt
        local s4 = seq_implicit and "<I4" or i4_fmt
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
              if pos + 7 + l2 > #ds_bytes + 1 then
                pos = #ds_bytes + 1
                break
              end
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
            if pos + 7 + l2 > #ds_bytes + 1 then
              pos = #ds_bytes + 1
              break
            end
            pos = pos + 8 + l2
          end
        else
          local vr2 = ds_bytes:sub(pos + 4, pos + 5)
          local l2, dstart
          if not KNOWN_VRS[vr2] then
            l2 = string.unpack(i4_fmt, ds_bytes, pos + 4)
            dstart = pos + 8
          elseif LONG_VRS[vr2] then
            if pos + 11 > #ds_bytes then pos = #ds_bytes + 1; break end
            l2 = string.unpack(i4_fmt, ds_bytes, pos + 8)
            dstart = pos + 12
          else
            l2 = string.unpack(i2_fmt, ds_bytes, pos + 6)
            dstart = pos + 8
          end
          if l2 == 0xFFFFFFFF then
            depth = depth + 1
            pos = dstart
          else
            if dstart + l2 - 1 > #ds_bytes then pos = #ds_bytes + 1; break end
            pos = dstart + l2
          end
        end
      end
      goto next_elem
    end

    if data_start + vlen - 1 > #ds_bytes then break end
    if is_private_tag(group) and vlen > 0 then
      local raw = ds_bytes:sub(data_start, data_start + vlen - 1)
      local key = string.format("%04X,%04X", group, elem)
      if elem >= 0x0010 and elem <= 0x00FF then
        creators[key] = raw:gsub("%z", ""):gsub("%s+$", "")
      end
      local sig, skind = detect_payload_signature(raw, vr)
      if sig then
        pending[#pending + 1] = {
          group     = group,
          elem      = elem,
          tag       = key,
          vr        = vr,
          raw_len   = #raw,
          signature = sig,
          sig_kind  = skind,
          preview   = format_elem_value(raw, vr, group, e),
        }
      end
    end
    -- Skip non-private elements (including PixelData 7FE0,0010) in O(1).
    pos = data_start + vlen
    ::next_elem::
  end

  table.sort(pending, function(a, b) return a.tag < b.tag end)
  for _, item in ipairs(pending) do
    local creator = nil
    if item.elem >= 0x1000 then
      local ckey = string.format("%04X,00%02X", item.group,
          math.floor(item.elem / 0x100))
      if creators[ckey] and creators[ckey] ~= "" then
        creator = creators[ckey]
      end
    end
    findings[#findings + 1] = {
      tag       = item.tag,
      creator   = creator,
      vr        = item.vr,
      raw_len   = item.raw_len,
      signature = item.signature,
      sig_kind  = item.sig_kind,
      preview   = item.preview,
    }
  end
  return findings
end

--- Parse a dataset using the appropriate decoder for the transfer syntax.
-- Handles Implicit VR LE, Explicit VR LE, and Explicit VR BE. Includes a
-- heuristic fallback: if Explicit VR is expected but the first element's VR
-- bytes are not a valid DICOM VR (PS3.5 Table 6.2-1), falls back to Implicit.
-- @param ds_bytes        Raw dataset bytes
-- @param transfer_syntax Transfer syntax UID
-- @return elements ({ "GGGG,EEEE" -> cleaned_string }),
--         private_meta ({ "GGGG,EEEE" -> {raw_len, vr, signature, sig_kind} })
function parse_dataset(ds_bytes, transfer_syntax)
  if not ds_bytes or #ds_bytes == 0 then return {}, {} end
  if transfer_syntax == TRANSFER_SYNTAX.IMPLICIT_LE then
    return parse_dataset_implicit(ds_bytes)
  end
  local endian = (transfer_syntax == TRANSFER_SYNTAX.EXPLICIT_BE) and ">" or "<"
  -- Heuristic: check if bytes 5-6 are a valid 2-char DICOM VR
  if #ds_bytes >= 6 then
    local vr = ds_bytes:sub(5, 6)
    if KNOWN_VRS[vr] then
      return parse_dataset_explicit(ds_bytes, endian)
    else
      local b5, b6 = string.byte(ds_bytes, 5, 6)
      stdnse.debug1("DICOM: Expected Explicit VR but VR bytes 0x%02X%02X" ..
                    " invalid; falling back to Implicit", b5, b6)
      return parse_dataset_implicit(ds_bytes)
    end
  end
  return parse_dataset_explicit(ds_bytes, endian)
end

-----------------------------------------------------------------------
-- 8. DIMSE COMMAND SET BUILDERS
-----------------------------------------------------------------------
-- Command sets are ALWAYS encoded in Implicit VR LE (PS3.7 section 6.3.1).

--- Build a C-ECHO-RQ command set.
-- @param msg_id  Message ID
-- @return Command set bytes (Implicit VR LE)
function build_cecho_rq(msg_id)
  msg_id = msg_id or 1
  local cmd = ""
  cmd = cmd .. implicit_elem(0x0000, 0x0002, "UI", SOP_CLASS.VERIFICATION)
  cmd = cmd .. implicit_elem(0x0000, 0x0100, "US", COMMAND_FIELD.C_ECHO_RQ)
  cmd = cmd .. implicit_elem(0x0000, 0x0110, "US", msg_id)
  cmd = cmd .. implicit_elem(0x0000, 0x0800, "US", DATASET_NOT_PRESENT)
  return implicit_elem(0x0000, 0x0000, "UL", #cmd) .. cmd
end

--- Build a C-STORE-RQ command set.
-- @param msg_id           Message ID
-- @param sop_class_uid    Affected SOP Class UID
-- @param sop_instance_uid Affected SOP Instance UID
-- @param priority         Priority (default: LOW = 0x0002)
-- @return Command set bytes (Implicit VR LE)
function build_cstore_rq(msg_id, sop_class_uid, sop_instance_uid, priority)
  priority = priority or 0x0002
  local cmd = ""
  cmd = cmd .. implicit_elem(0x0000, 0x0002, "UI", sop_class_uid)
  cmd = cmd .. implicit_elem(0x0000, 0x0100, "US", COMMAND_FIELD.C_STORE_RQ)
  cmd = cmd .. implicit_elem(0x0000, 0x0110, "US", msg_id)
  cmd = cmd .. implicit_elem(0x0000, 0x0700, "US", priority)
  cmd = cmd .. implicit_elem(0x0000, 0x0800, "US", DATASET_PRESENT)
  cmd = cmd .. implicit_elem(0x0000, 0x1000, "UI", sop_instance_uid)
  return implicit_elem(0x0000, 0x0000, "UL", #cmd) .. cmd
end

--- Build a C-FIND-RQ command set.
-- @param msg_id         Message ID
-- @param sop_class_uid  Abstract Syntax UID for the Q/R information model
-- @param priority       Priority (default: LOW = 0x0002)
-- @return Command set bytes (Implicit VR LE)
function build_cfind_rq(msg_id, sop_class_uid, priority)
  priority = priority or 0x0002
  local cmd = ""
  cmd = cmd .. implicit_elem(0x0000, 0x0002, "UI", sop_class_uid)
  cmd = cmd .. implicit_elem(0x0000, 0x0100, "US", COMMAND_FIELD.C_FIND_RQ)
  cmd = cmd .. implicit_elem(0x0000, 0x0110, "US", msg_id)
  cmd = cmd .. implicit_elem(0x0000, 0x0700, "US", priority)
  cmd = cmd .. implicit_elem(0x0000, 0x0800, "US", DATASET_PRESENT)
  return implicit_elem(0x0000, 0x0000, "UL", #cmd) .. cmd
end

--- Build a C-GET-RQ command set.
-- @param msg_id         Message ID
-- @param sop_class_uid  Abstract Syntax UID for the Q/R information model
-- @param priority       Priority (default: LOW = 0x0002)
-- @return Command set bytes (Implicit VR LE)
function build_cget_rq(msg_id, sop_class_uid, priority)
  priority = priority or 0x0002
  local cmd = ""
  cmd = cmd .. implicit_elem(0x0000, 0x0002, "UI", sop_class_uid)
  cmd = cmd .. implicit_elem(0x0000, 0x0100, "US", COMMAND_FIELD.C_GET_RQ)
  cmd = cmd .. implicit_elem(0x0000, 0x0110, "US", msg_id)
  cmd = cmd .. implicit_elem(0x0000, 0x0700, "US", priority)
  cmd = cmd .. implicit_elem(0x0000, 0x0800, "US", DATASET_PRESENT)
  return implicit_elem(0x0000, 0x0000, "UL", #cmd) .. cmd
end

--- Build a C-MOVE-RQ command set.
-- @param msg_id          Message ID
-- @param sop_class_uid   Abstract Syntax UID for the Q/R information model
-- @param move_dest       Move Destination AE Title (max 16 chars,
-- space-padded)
-- @param priority        Priority (default: LOW = 0x0002)
-- @return Command set bytes (Implicit VR LE)
function build_cmove_rq(msg_id, sop_class_uid, move_dest, priority)
  priority = priority or 0x0002
  -- MoveDestination (0000,0600) is AE type: max 16 chars, space-padded, even
  -- length
  local dest = move_dest or "MOVESCP"
  if #dest > 16 then dest = dest:sub(1, 16) end
  -- Pad to even length with spaces (AE VR convention)
  if #dest % 2 ~= 0 then dest = dest .. " " end
  local cmd = ""
  cmd = cmd .. implicit_elem(0x0000, 0x0002, "UI", sop_class_uid)
  cmd = cmd .. implicit_elem(0x0000, 0x0100, "US", COMMAND_FIELD.C_MOVE_RQ)
  cmd = cmd .. implicit_elem(0x0000, 0x0110, "US", msg_id)
  cmd = cmd .. implicit_elem(0x0000, 0x0600, "AE", dest)
  cmd = cmd .. implicit_elem(0x0000, 0x0700, "US", priority)
  cmd = cmd .. implicit_elem(0x0000, 0x0800, "US", DATASET_PRESENT)
  return implicit_elem(0x0000, 0x0000, "UL", #cmd) .. cmd
end

--- Build a C-STORE-RSP command set.
-- @param msg_id_rsp     Message ID Being Responded To
-- @param sop_class_uid  Affected SOP Class UID
-- @param sop_inst_uid   Affected SOP Instance UID
-- @param status_code    Status code (default: SUCCESS = 0x0000)
-- @return Command set bytes (Implicit VR LE)
function build_cstore_rsp(msg_id_rsp, sop_class_uid, sop_inst_uid, status_code)
  status_code = status_code or STATUS.SUCCESS
  local cmd = ""
  cmd = cmd .. implicit_elem(0x0000, 0x0002, "UI", sop_class_uid)
  cmd = cmd .. implicit_elem(0x0000, 0x0100, "US", COMMAND_FIELD.C_STORE_RSP)
  cmd = cmd .. implicit_elem(0x0000, 0x0120, "US", msg_id_rsp)
  cmd = cmd .. implicit_elem(0x0000, 0x0800, "US", DATASET_NOT_PRESENT)
  cmd = cmd .. implicit_elem(0x0000, 0x0900, "US", status_code)
  cmd = cmd .. implicit_elem(0x0000, 0x1000, "UI", sop_inst_uid)
  return implicit_elem(0x0000, 0x0000, "UL", #cmd) .. cmd
end

--- Build a C-CANCEL-RQ command set (PS3.7 Table 9.3-5) to terminate an
-- in-flight C-FIND, C-GET, or C-MOVE cleanly before releasing the association.
-- @param msg_id_rsp  Message ID Being Responded To (default: 1)
-- @return Command set bytes (Implicit VR LE)
function build_ccancel_rq(msg_id_rsp)
  msg_id_rsp = msg_id_rsp or 1
  local cmd = ""
  cmd = cmd .. implicit_elem(0x0000, 0x0100, "US", COMMAND_FIELD.C_CANCEL_RQ)
  cmd = cmd .. implicit_elem(0x0000, 0x0120, "US", msg_id_rsp)
  cmd = cmd .. implicit_elem(0x0000, 0x0800, "US", DATASET_NOT_PRESENT)
  return implicit_elem(0x0000, 0x0000, "UL", #cmd) .. cmd
end

--- Build a C-FIND query dataset for a given Q/R level.
-- @param level      QR_LEVEL value ("STUDY", "SERIES", "IMAGE")
-- @param query_tags List of {group, elem, vr, value} tag tables
-- @param transfer_syntax  Transfer syntax for encoding (default: Explicit VR
-- LE)
-- @return Dataset bytes
function build_cfind_dataset(level, query_tags, transfer_syntax)
  -- Prepend QueryRetrieveLevel
  local all_tags = {{group=0x0008, elem=0x0052, vr="CS", value=level}}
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

--- Whether DICOM-over-TLS is requested via the global "dicom.tls" script-arg.
-- When the script-arg is unset and a port is given, Nmap's own service
-- detection decides instead: an SSL tunnel or a dicom-tls service name from
-- -sV means TLS.
-- @param port (optional) Port table
-- @return true if dicom.tls is truthy on the command line, or if it is unset
--         and the port was detected as TLS
function tls_enabled(port)
  local arg = stdnse.get_script_args("dicom.tls")
  if arg ~= nil then
    return parse_bool_arg(arg, false)
  end
  if type(port) ~= "table" or not port.version then
    return false
  end
  local v = port.version
  return v.service_tunnel == "ssl"
      or (type(v.name) == "string" and v.name:match("tls") ~= nil)
end

--- Connect a socket over TCP or TLS.
-- @param sock Nmap socket
-- @param host Host object
-- @param port Port object (or number)
-- @param tls  true = TLS, false = plain TCP, nil = honor dicom.tls / -sV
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
-- Accepts an optional carry buffer containing leftover bytes from a
-- previous call (when multiple PDUs arrive in a single TCP segment).
-- Returns the extracted PDU and any remaining bytes so the caller
-- can feed them back into the next call.
--
-- @param sock      Nmap socket
-- @param timeout_s Optional timeout in seconds (bounds overall PDU assembly)
-- @param carry     (optional) leftover bytes from a previous recv_pdu call
-- @return ok (bool), data_or_err (string), remaining (string - leftover bytes,
-- empty on error)
function recv_pdu(sock, timeout_s, carry)
  local buf = carry or ""
  local state, pdu_or_err, rem = try_extract_pdu(buf)
  if state == "ok" then
    return true, pdu_or_err, rem
  elseif state == "err" then
    return false, pdu_or_err, ""
  end

  local deadline_ms = nil
  if type(timeout_s) == "number" and timeout_s > 0 then
    deadline_ms = nmap.clock_ms() + math.max(timeout_s * 1000 * 3, 15000)
  end

  local ok, chunk
  for _ = 1, 4096 do
    if deadline_ms and nmap.clock_ms() > deadline_ms then
      return false, "TIMEOUT", ""
    end
    ok, chunk = sock:receive()
    if not ok then
      if chunk and chunk:find("TIMEOUT") then
        return false, "TIMEOUT", ""
      end
      return false, "CONNECTION_RESET", ""
    end
    buf = buf .. chunk
    state, pdu_or_err, rem = try_extract_pdu(buf)
    if state == "ok" then
      return true, pdu_or_err, rem
    elseif state == "err" then
      return false, pdu_or_err, ""
    end
  end
  if #buf > 0 then return false, "TRUNCATED_PDU", "" end
  return false, "NO_DATA", ""
end

-----------------------------------------------------------------------
-- 11. DIMSE MESSAGE I/O
-----------------------------------------------------------------------

--- Send a DIMSE message (command set + optional dataset) as P-DATA-TF PDU(s).
--
-- Sends the command set in its own P-DATA-TF PDU followed by the dataset
-- fragmented across P-DATA-TF PDUs sized to max_pdu (PS3.8 section 9.3.5).
--
-- Command sets are always Implicit VR LE. The dataset must already be
-- encoded in the negotiated transfer syntax before calling this function.
--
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

  -- Build command PDV: MCH 0x03 = command + last fragment
  -- PS3.8 section 9.3.5.1: Bit 0 = 1 -> command, Bit 1 = 1 -> last fragment
  local cmd_pdv = string.pack(">I4 B B", 2 + #cmd_bytes, pctx_id, 0x03)
      .. cmd_bytes

  -- Always send command in its own P-DATA-TF PDU.
  -- Some DICOM implementations (including certain Orthanc/DCMTK builds)
  -- do not correctly handle multi-PDV P-DATA-TF PDUs where both the
  -- command and dataset PDV items are combined into one PDU. Sending
  -- them in separate PDUs is the most compatible approach and is
  -- explicitly allowed by PS3.8 section 9.3.5.
  local pdu1 = string.pack(">B B I4", PDU_CODES.DATA, 0x00, #cmd_pdv)
      .. cmd_pdv
  local ok, err = tcp_send(sock, pdu1)
  if not ok then return false, err end

  if not ds_bytes or #ds_bytes == 0 then
    return true  -- Command-only (e.g., C-ECHO-RQ)
  end

  -- Fragment dataset across P-DATA-TF PDU(s)
  local offset = 1
  while offset <= #ds_bytes do
    local chunk_end = math.min(offset + max_frag - 1, #ds_bytes)
    local chunk   = ds_bytes:sub(offset, chunk_end)
    local is_last = (chunk_end >= #ds_bytes)
    local mch = is_last and 0x02
        or 0x00 -- PS3.8: bit 0=0 -> dataset, bit 1=1 -> last
    local ds_pdv  = string.pack(">I4 B B", 2 + #chunk, pctx_id, mch) .. chunk
    local pdu = string.pack(">B B I4", PDU_CODES.DATA, 0x00, #ds_pdv) .. ds_pdv
    ok, err = tcp_send(sock, pdu)
    if not ok then return false, err end
    offset = chunk_end + 1
  end
  return true
end

--- Receive a single DIMSE response (command + optional dataset).
--
-- The server may send the command and dataset in a single P-DATA-TF PDU
-- (with two PDV items) or in separate P-DATA-TF PDUs, and either part may
-- be fragmented across multiple PDUs. This function reassembles both
-- fragments and checks CommandDataSetType (0000,0800) to read any dataset.
--
-- Accepts and returns a carry buffer so the caller can chain calls
-- without losing bytes when multiple PDUs arrive in one TCP segment.
--
-- @param sock      Nmap socket
-- @param timeout_s Timeout in seconds
-- @param carry     (optional) leftover bytes from previous recv_pdu
-- @return pdu_type (int or nil), cmd_elems (table), ds_bytes (string),
--         raw_pdu (string), remaining (string - leftover bytes for next call),
--         pctx_id (int or nil - presentation context the message arrived on;
--         needed to reply on the correct context during C-GET sub-operations)
function recv_dimse(sock, timeout_s, carry)
  local remaining = carry or ""

  -- Read first PDU (should contain at least the start of the command set)
  local ok, data
  ok, data, remaining = recv_pdu(sock, timeout_s, remaining)
  if not ok then return nil, nil, "", data, remaining, nil end

  local pdu_type = string.byte(data, 1)
  if pdu_type ~= PDU_CODES.DATA then
    return pdu_type, nil, "", data, remaining, nil
  end

  local cmd_bytes, ds_bytes, cmd_complete, ds_complete,
      pctx_id = parse_pdata(data)

  -- Reassemble fragmented command sets if the peer split command across PDUs.
  local cmd_reads = 0
  while #cmd_bytes > 0 and not cmd_complete and cmd_reads < 64 do
    cmd_reads = cmd_reads + 1
    local okc, datac
    okc, datac, remaining = recv_pdu(sock, timeout_s, remaining)
    if not okc then
      stdnse.debug2("recv_dimse: command reassembly read error: %s",
          tostring(datac))
      break
    end
    local pdu_type_c = string.byte(datac, 1)
    if pdu_type_c ~= PDU_CODES.DATA then
      remaining = datac .. remaining
      break
    end
    local extra_cmd, extra_ds, extra_cmd_complete, extra_ds_complete,
        extra_pcid = parse_pdata(datac)
    if #extra_cmd > 0 then
      cmd_bytes = cmd_bytes .. extra_cmd
      cmd_complete = extra_cmd_complete
    end
    if #extra_ds > 0 then
      ds_bytes = ds_bytes .. extra_ds
      ds_complete = extra_ds_complete
    end
    if pctx_id == nil then pctx_id = extra_pcid end
  end

  local cmd_elems = {}
  if #cmd_bytes > 0 then
    cmd_elems = parse_command_set(cmd_bytes)
  end

  -- Check if command indicates a dataset is present
  -- CommandDataSetType (0000,0800): 0x0101 = no dataset, anything else =
  -- dataset present
  local has_dataset = false
  if cmd_elems["0000,0800"] then
    has_dataset = (cmd_elems["0000,0800"].value ~= DATASET_NOT_PRESENT)
  end

  if has_dataset then
    -- Read additional PDUs until we have the complete dataset.
    -- The dataset may span many P-DATA-TF PDUs (common for images).
    -- We stop when the last dataset PDV has MCH bit 1 set (last fragment).
    local max_reads = 16384  -- safety limit for very large datasets
    local reads = 0
    while not ds_complete and reads < max_reads do
      reads = reads + 1
      local ok2, data2
      ok2, data2, remaining = recv_pdu(sock, timeout_s, remaining)
      if not ok2 then
        stdnse.debug2("recv_dimse: dataset reassembly read error: %s",
            tostring(data2))
        break
      end
      local pdu_type2 = string.byte(data2, 1)
      if pdu_type2 ~= PDU_CODES.DATA then
        -- Non-DATA PDU arrived mid-dataset (e.g. A-ABORT).
        -- Return what we have; caller gets the unexpected PDU next time via
        -- carry.
        -- Push data2 back into remaining so the next recv_pdu finds it.
        remaining = data2 .. remaining
        break
      end
      local extra_cmd, extra_ds, _, extra_ds_complete = parse_pdata(data2)
      if #extra_cmd > 0 then
        cmd_bytes = cmd_bytes .. extra_cmd
      end
      ds_bytes = ds_bytes .. extra_ds
      ds_complete = extra_ds_complete
    end
  end

  return pdu_type, cmd_elems, ds_bytes, data, remaining, pctx_id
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
  local status, err
  dcm['socket'] = nmap.new_socket()
  local proto = tls_enabled(port) and "ssl" or "tcp"
  status, err = dcm['socket']:connect(host, port, proto)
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

  local application_context_name = "1.2.840.10008.3.1.1.1"
  local application_context = string.pack(">B B s2", 0x10, 0x0,
      application_context_name)

  local abstract_syntax_name = "1.2.840.10008.1.1"
  local transfer_syntax_name = "1.2.840.10008.1.2"
  local presentation_context = string.pack(">B B I2 B B B B B B s2 B B s2",
    0x20, 0x0, 0x2e,
    0x1, 0x0, 0x0, 0x0,
    0x30, 0x0, abstract_syntax_name,
    0x40, 0x0, transfer_syntax_name)

  local implementation_id = IMPL_CLASS_UID
  local implementation_version = IMPL_VERSION
  local userinfo_context = string.pack(">B B I2 B B I2 I4 B B s2 B B s2",
    0x50, 0x0, 0x3a,
    0x51, 0x0, 0x04, 0x4000,
    0x52, 0x0, implementation_id,
    0x55, 0x0, implementation_version)

  local called_ae_title = called_aet
      or stdnse.get_script_args("dicom.called_aet") or "ANY-SCP"
  local calling_ae_title = calling_aet
      or stdnse.get_script_args("dicom.calling_aet") or "ECHOSCU"
  if #called_ae_title > 16 or #calling_ae_title > 16 then
    pcall(dcm['socket'].close, dcm['socket'])
    return false,
        "Calling/Called Application Entity Title must be less than 16 bytes"
  end
  called_ae_title  = ("%-16s"):format(called_ae_title)
  calling_ae_title = ("%-16s"):format(calling_ae_title)

  local assoc_request = string.pack(">I2 I2 c16 c16 c32",
    0x1, 0x0, called_ae_title, calling_ae_title, "")
    .. application_context
    .. presentation_context
    .. userinfo_context

  local header
  status, header = pdu_header_encode(PDU_CODES["ASSOCIATE_REQUEST"],
      #assoc_request)
  if not status then
    pcall(dcm['socket'].close, dcm['socket'])
    return false, header
  end

  assoc_request = header .. assoc_request

  if #assoc_request < MIN_SIZE_ASSOC_REQ then
    pcall(dcm['socket'].close, dcm['socket'])
    return false, string.format(
      "ASSOCIATE request PDU must be at least %d bytes and we tried to send" ..
      " %d.",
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
  else
    pcall(dcm['socket'].close, dcm['socket'])
    return false, "Received unknown response"
  end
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

-- --- New API --------------------------------------------------------

--- Perform A-ASSOCIATE-RQ and parse A-ASSOCIATE-AC.
-- @param host           Nmap host object
-- @param port           Nmap port object
-- @param called_ae      Called AE Title
-- @param calling_ae     Calling AE Title
-- @param sop_classes    List of SOP Class UIDs to propose
-- @param max_pdu        Max PDU length
-- @param timeout_s      Socket timeout in seconds
-- @param transfer_uids  Optional list of TS UIDs for presentation contexts
-- @param roles          Optional list of {uid=,scu=,scp=} SCP/SCU role
--                       selection requests (request scp=true on storage SOP
--                       classes for C-GET). Accepted roles are returned in
--                       the ac_info table (6th return value) as .roles.
-- @param tls            If true, wrap the association in TLS (DICOM-over-TLS);
--                       the peer certificate is returned in ac_info.cert.
-- @return ok, sock_or_err, pctx_map, server_max_pdu, elapsed_ms, ac_info
function do_associate(host, port, called_ae, calling_ae, sop_classes, max_pdu,
    timeout_s, transfer_uids, roles, tls)
  if tls == nil then tls = tls_enabled(port) end
  local sock = new_sock(timeout_s)
  local t0 = nmap.clock_ms()
  local ok, err = tcp_connect(sock, host, port, tls)
  if not ok then
    stdnse.debug2("DICOM: do_associate connect failed: %s", tostring(err))
    sock:close()
    return false, "CONN_REFUSED", nil, nil, nmap.clock_ms() - t0
  end

  local assoc_rq = build_assoc_rq(called_ae, calling_ae, sop_classes, max_pdu,
      transfer_uids, roles)
  ok, err = tcp_send(sock, assoc_rq)
  if not ok then
    stdnse.debug2("DICOM: do_associate send failed: %s", tostring(err))
    sock:close()
    return false, "SEND_FAILED", nil, nil, nmap.clock_ms() - t0
  end

  local resp
  ok, resp = recv_pdu(sock, timeout_s)
  local elapsed = nmap.clock_ms() - t0
  if not ok then
    do_abort(sock)
    return false, resp, nil, nil, elapsed
  end

  local pdu_type = string.byte(resp, 1)
  if pdu_type == PDU_CODES.ASSOCIATE_ACCEPT then
    local ac_info = parse_assoc_ac(resp)
    if tls then ac_info.cert = get_cert(sock) end
    return true, sock, ac_info.pctxs, ac_info.max_pdu, elapsed, ac_info
  elseif pdu_type == PDU_CODES.ASSOCIATE_REJECT then
    sock:close()
    local result_v, source, reason = 0, 0, 0
    if #resp >= 10 then
      result_v = string.byte(resp, 8)
      source   = string.byte(resp, 9)
      reason   = string.byte(resp, 10)
    end
    return false,
      string.format("REJECT(result=%d,source=%d,reason=%d)", result_v, source,
          reason),
      nil, nil, elapsed
  elseif pdu_type == PDU_CODES.ABORT then
    sock:close()
    return false, "A-ABORT", nil, nil, elapsed
  else
    do_abort(sock, 2, 2)
    return false,
      string.format("UNEXPECTED_PDU(0x%02X)", pdu_type),
      nil, nil, elapsed
  end
end

--- Send A-ABORT (PS3.8 section 9.3.8) and close the socket (best-effort).
-- Frees the association slot immediately on error/timeout paths instead of
-- leaving the SCP waiting for its ARTIM/idle timer.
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
-- Falls back to A-ABORT if the release response never arrives so the SCP
-- frees the association slot promptly.
-- @param sock      Nmap socket
-- @param timeout_s Optional timeout in seconds (default: 3)
function do_release(sock, timeout_s)
  if not sock then return end
  local rel_rq = string.pack(">B B I4 I4",
    PDU_CODES.RELEASE_REQUEST, 0x00, 0x04, 0x00000000)
  sock:set_timeout((timeout_s or 3) * 1000)
  local ok = tcp_send(sock, rel_rq)
  local rok, resp = false, nil
  if ok then
    rok, resp = recv_pdu(sock, timeout_s or 3)
  end
  local ptype = rok and string.byte(resp, 1) or nil
  if ptype == PDU_CODES.RELEASE_RESPONSE or ptype == PDU_CODES.ABORT then
    pcall(sock.close, sock)
  else
    do_abort(sock)
  end
end

--- Execute fn(...) while holding the per-host DICOM association mutex.
-- Shared by associate_extended() and safe DIMSE scripts (such as
-- dicom-cfind-ls) so concurrent scripts or ports on the same PACS never
-- open parallel associations and exhaust clinical association pools.
-- @param host  Host table or IP string
-- @param fn    Function to run under the lock
-- @return      Whatever fn(...) returns
function with_host_lock(host, fn, ...)
  local key = type(host) == "table" and host.ip or tostring(host)
  local mutex = nmap.mutex("dicom-association-" .. key)
  mutex "lock"
  local r = table.pack(pcall(fn, ...))
  mutex "done"
  if not r[1] then error(r[2], 0) end
  return table.unpack(r, 2, r.n)
end

--- Find the first accepted presentation context ID from a pctx map.
-- @param pctxs  Table from parse_assoc_ac {pctx_id -> {accepted,
-- transfer_syntax}}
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
-- @param pctxs    Table from parse_assoc_ac
-- @param pctx_id  Presentation context ID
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

--- Extract the DICOM dataset from a raw .dcm file.
-- Strips 128-byte preamble + "DICM" prefix and File Meta Information.
-- @param filepath Path to .dcm file
-- @return dataset_bytes, sop_class_uid, sop_instance_uid, transfer_syntax_uid,
-- err
function read_dcm_dataset(filepath)
  local data, err = read_file(filepath)
  if not data then
    return nil, nil, nil, nil, err
  end

  if #data >= 132 and data:sub(129, 132) == "DICM" then
    local pos = 133
    local sop_class    = ""
    local sop_instance = ""
    local ts_uid       = TRANSFER_SYNTAX.EXPLICIT_LE

    -- Parse File Meta Information (always Explicit VR LE, group 0002).
    -- A 5th return value carries a diagnostic string when the meta cannot be
    -- walked cleanly (e.g. a corrupt VR); callers treat empty SOP UIDs as
    -- "meta unparseable" rather than as a deliberate empty-UID test.
    while pos <= #data - 8 do
      local grp  = string.unpack("<I2", data, pos)
      if grp ~= 0x0002 then
        -- Clean end of File Meta: the main dataset starts here.
        return data:sub(pos), sop_class, sop_instance, ts_uid
      end
      local elem = string.unpack("<I2", data, pos + 2)
      local vr   = data:sub(pos + 4, pos + 5)

      -- A File Meta element whose VR is not a real DICOM VR means the
      -- Explicit-VR framing is corrupt. Continuing would misread the length
      -- field, misalign, and silently drop the SOP Class/Instance UIDs (and
      -- split the dataset at the wrong offset). Stop and report instead.
      if not KNOWN_VRS[vr] then
        local b1, b2 = vr:byte(1, 2)
        local detail = string.format(
          "File Meta (%04X,%04X) has invalid VR 0x%02X%02X at offset %d"
          .. " -- meta parsing stopped", grp, elem, b1 or 0, b2 or 0, pos)
        stdnse.debug1("read_dcm_dataset: %s", detail)
        return data:sub(pos), sop_class, sop_instance, ts_uid, detail
      end

      local vlen, next_pos
      if LONG_VRS[vr] then
        vlen     = string.unpack("<I4", data, pos + 8)
        next_pos = pos + 12 + vlen
      else
        vlen     = string.unpack("<I2", data, pos + 6)
        next_pos = pos + 8 + vlen
      end

      -- A length that does not advance, or that overruns the buffer, is also
      -- a corrupt-framing signal; stop rather than loop or read out of bounds.
      if next_pos <= pos or next_pos > #data + 1 then
        local detail = string.format(
          "File Meta (%04X,%04X) length %d overruns buffer at offset %d"
          .. " -- meta parsing stopped", grp, elem, vlen, pos)
        stdnse.debug1("read_dcm_dataset: %s", detail)
        return data:sub(pos), sop_class, sop_instance, ts_uid, detail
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
    return data:sub(pos), sop_class, sop_instance, ts_uid
  else
    stdnse.debug2("No DICM magic in %s -- sending raw file as dataset",
        filepath)
    return data, SOP_CLASS.CT_IMAGE_STORAGE, generate_fake_uid(),
        TRANSFER_SYNTAX.EXPLICIT_LE
  end
end

--- Read a .dcm file and return its bytes VERBATIM for faithful fuzzing.
--
-- Unlike read_dcm_dataset (which strips the Part-10 preamble + File Meta and
-- returns only the main dataset), this returns the file exactly as stored, so
-- structure-, meta- and dataset-level mutations all reach the target on the
-- wire. It still parses the File Meta best-effort to recover a SOP Class,
-- SOP Instance and transfer syntax for the C-STORE command set and the
-- A-ASSOCIATE negotiation; those come back empty / default when the meta is
-- corrupt (the caller substitutes safe values).
--
-- @param filepath       path to the .dcm file.
-- @param after_preamble if true, drop the 128-byte preamble and the "DICM"
--                       magic, returning File Meta + dataset; otherwise the
--                       whole file (default).
-- @return raw_bytes (string or nil), sop_class, sop_instance, ts_uid,
--         meta_note (diagnostic string when the File Meta was unparseable,
--         else nil) or, on read failure, nil + error in the 5th slot.
function read_dcm_raw(filepath, after_preamble)
  local data, err = read_file(filepath)
  if not data then
    return nil, nil, nil, nil, err
  end
  -- Best-effort UID/TS discovery (reuses the hardened meta walk).
  local _, sop_class, sop_instance, ts_uid, meta_note =
    read_dcm_dataset(filepath)
  local payload = data
  if after_preamble and #data >= 132 and data:sub(129, 132) == "DICM" then
    payload = data:sub(133)
  end
  return payload, sop_class, sop_instance, ts_uid, meta_note
end

-----------------------------------------------------------------------
-- 14. PRESENTATION CONTEXT NEGOTIATION
-----------------------------------------------------------------------

local DEFAULT_TIMEOUT_MS   = 3000
-- Presentation context IDs are odd integers 1-255 (PS3.8 section 9.3.2.2),
-- so one A-ASSOCIATE-RQ can carry at most 128. Some real SCPs (older DCMTK
-- builds, GE, embedded modality stacks) refuse far smaller RQ PDUs, so
-- proposals are split well below that ceiling by default.
local MAX_PCS_PER_RQ       = 128
local DEFAULT_MAX_PCS      = 64
local DEFAULT_MAX_RQ_BYTES = 16384
local DEFAULT_RETRIES      = 2
local DEFAULT_BACKOFF_MS   = 2000
-- Pause before each follow-up association of a split proposal. SCPs can
-- free a pool slot a moment after sending A-RELEASE-RP (pynetdicom with a
-- one-slot pool rejected 4 of 10 immediate re-associations), so starting
-- the next one at once can draw a local-limit-exceeded reject.
local BATCH_GAP_MS         = 250

-- A-ABORT source and reason/diag values (PS3.8 section 9.3.8). The reason
-- is only significant when the source is the UL service-provider.
local ABORT_SOURCE_USER           = 0
local ABORT_SOURCE_PROVIDER       = 2
local ABORT_REASON_NOT_SPECIFIED  = 0
local ABORT_REASON_UNEXPECTED_PDU = 2

local function nonempty(s)
  if s == "" then return nil end
  return s
end

-- Open transport for one association, honoring opts.tls, dicom.tls, and -sV.
local function connect(host, port, opts)
  local tls
  if opts and opts.tls ~= nil then
    tls = opts.tls
  else
    tls = tls_enabled(port)
  end
  local timeout = math.max(100, math.floor(
      tonumber(opts and opts.timeout_ms) or DEFAULT_TIMEOUT_MS))
  local sock = nmap.new_socket()
  sock:set_timeout(timeout)
  local ok, err = tcp_connect(sock, host, port, tls)
  if not ok then
    sock:close()
    return false, "DICOM: Failed to connect to host: " .. tostring(err)
  end
  if tls then stdnse.debug1("DICOM: Using DICOM-over-TLS") end
  return true, {
    sock = sock, tls = tls, carry = "", timeout_s = timeout / 1000,
  }
end

local function recv(conn)
  local ok, data, remaining = recv_pdu(conn.sock, conn.timeout_s, conn.carry)
  conn.carry = remaining or ""
  return ok, data
end

-- Close the transport once; repeat calls are no-ops so error paths can tear
-- down unconditionally.
local function close(conn)
  if not conn.closed then
    conn.closed = true
    conn.sock:close()
  end
end

-- Send A-ABORT and close. Used on every error path once the A-ASSOCIATE-RQ
-- is out, so the SCP frees the association slot immediately instead of
-- holding it until its own ARTIM or idle timer fires. Best-effort: send
-- errors are ignored.
local function abort(conn, source, reason)
  if conn.closed then return end
  source = source or ABORT_SOURCE_USER
  reason = reason or ABORT_REASON_NOT_SPECIFIED
  stdnse.debug1("DICOM: Sending A-ABORT (source=%d, reason=%d)", source, reason)
  tcp_send(conn.sock, string.pack(">B B I4 B B B B",
      PDU_CODES.ABORT, 0, 4, 0, 0, source, reason))
  close(conn)
end

-- Close an accepted association with A-RELEASE-RQ and wait for A-RELEASE-RP
-- (PS3.8 sections 9.1, 9.3.6). Skipping the release makes SCPs log an
-- abort, which fires abort-rate alerts in clinical environments. If the RP
-- never arrives (timeout, stray PDU), fall back to A-ABORT rather than
-- leaving the association half-released on the SCP.
local function release(conn)
  local ok, resp = tcp_send(conn.sock, string.pack(">B B I4 I4",
      PDU_CODES.RELEASE_REQUEST, 0, 4, 0))
  if ok then
    ok, resp = recv(conn)
  end
  local resp_type = ok and string.byte(resp, 1) or nil
  if resp_type == PDU_CODES.RELEASE_RESPONSE
      or resp_type == PDU_CODES.ABORT then
    close(conn)
  else
    stdnse.debug1("DICOM: No A-RELEASE-RP (%s); aborting",
        ok and ("got PDU type " .. tostring(resp_type)) or tostring(resp))
    abort(conn)
  end
end

-- Decode an A-ASSOCIATE-RJ PDU (PS3.8 Table 9-21). The body bytes after the
-- 6-byte PDU header are: reserved, result, source, reason/diag.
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

-- Run one association over a connected transport: send the A-ASSOCIATE-RQ,
-- read the reply, then release. Every exit either ends cleanly (release
-- completed, or the SCP already ended it with A-ASSOCIATE-RJ / A-ABORT) or
-- sends A-ABORT. On accept returns true, nil, results, info where
-- results[k] is the outcome of pcs[k].
local function negotiate(conn, calling_aet, called_aet, pcs, max_pdu,
    no_release)
  local ok, err = tcp_send(conn.sock,
      build_assoc_rq(called_aet, calling_aet, pcs, max_pdu or MAX_PDU_DEFAULT))
  if not ok then
    abort(conn)
    return false, "Couldn't send ASSOCIATE request: " .. tostring(err)
  end

  local resp
  ok, resp = recv(conn)
  if not ok then
    -- Timeout or short read: the SCP may still hold a half-open association.
    abort(conn)
    return false, "Couldn't read ASSOCIATE response: " .. tostring(resp)
  end

  local resp_type = string.byte(resp, 1)
  if resp_type == PDU_CODES.ASSOCIATE_REJECT then
    -- The SCP closes the transport after A-ASSOCIATE-RJ; nothing to abort.
    close(conn)
    return false, decode_reject(resp)
  elseif resp_type == PDU_CODES.ABORT then
    close(conn)
    return false, string.format("Received A-ABORT (source=%s, reason=%s)",
        tostring(string.byte(resp, 9)), tostring(string.byte(resp, 10)))
  elseif resp_type ~= PDU_CODES.ASSOCIATE_ACCEPT then
    abort(conn, ABORT_SOURCE_PROVIDER, ABORT_REASON_UNEXPECTED_PDU)
    return false, "Received unexpected response PDU type: "
        .. tostring(resp_type)
  end

  local ac = parse_assoc_ac(resp)
  -- Grab the peer certificate before the socket closes.
  local cert = conn.tls and get_cert(conn.sock) or nil

  if no_release then
    abort(conn)
  else
    release(conn)
  end

  local results = {}
  for k in ipairs(pcs) do
    local pc_id = 2 * k - 1
    local pc = ac.pctxs[pc_id] or {}
    results[k] = {
      pc_id       = pc_id,
      result      = pc.result,
      accepted_ts = pc.accepted and nonempty(pc.transfer_syntax) or nil,
    }
  end
  return true, nil, results, {
    max_pdu      = ac.max_pdu,
    impl_uid     = nonempty(ac.impl_class_uid),
    impl_version = nonempty(ac.impl_version),
    tls          = conn.tls,
    cert         = cert,
  }
end

-- One association attempt. A Lua error mid-negotiation (say, a parser bug
-- tripped by a malformed A-ASSOCIATE-AC) still sends A-ABORT before it
-- propagates.
local function associate_once(host, port, calling_aet, called_aet, pcs, opts)
  local status, conn = connect(host, port, opts)
  if not status then
    return false, conn
  end
  local r = table.pack(pcall(negotiate, conn, calling_aet, called_aet, pcs,
      opts and opts.max_pdu, opts and opts.no_release))
  if not r[1] then
    abort(conn)
    error(r[2], 0)
  end
  return table.unpack(r, 2, r.n)
end

-- A-ASSOCIATE-RJ from the UL service-provider (presentation related) with
-- temporary-congestion or local-limit-exceeded: the SCP's association pool
-- is full, so a later attempt may succeed (PS3.8 section 9.3.4).
local function is_busy_reject(err)
  return type(err) == "table" and err.source == 3
      and (err.reason == 1 or err.reason == 2)
end

local function associate_with_retry(host, port, calling_aet, called_aet, pcs,
    opts)
  local retries = math.max(0, math.floor(
      tonumber(opts and opts.retries) or DEFAULT_RETRIES))
  local backoff = math.max(0,
      tonumber(opts and opts.backoff_ms) or DEFAULT_BACKOFF_MS)
  local r
  for attempt = 0, retries do
    if attempt > 0 then
      local delay = math.floor(backoff * 2 ^ (attempt - 1))
      stdnse.debug1("DICOM: SCP busy (%s); retry %d/%d in %d ms",
          r[2].reason_text or "?", attempt, retries, delay)
      stdnse.sleep(delay / 1000)
    end
    r = table.pack(
        associate_once(host, port, calling_aet, called_aet, pcs, opts))
    if r[1] or not is_busy_reject(r[2]) then break end
  end
  return table.unpack(r, 1, r.n)
end

-- Serialize associations to one host across every script in the run. SCPs
-- cap concurrent associations (often 10-50, shared with modalities and
-- workstations), and parallel NSE threads -- several DICOM ports on one
-- PACS, or several DICOM scripts at once -- could otherwise fill the pool
-- and lock out clinical traffic. The lock is held through retry backoff so
-- the wait is genuinely quiet on the wire.
local function associate_serialized(host, port, calling_aet, called_aet, pcs,
    opts)
  return with_host_lock(host, associate_with_retry, host, port, calling_aet,
      called_aet, pcs, opts)
end

-- A-ASSOCIATE-RQ size before any presentation context items.
local RQ_BASE_LEN = #build_assoc_rq("", "", {}, MAX_PDU_DEFAULT)

-- Follow-up associations also propose Verification, which virtually every
-- SCP accepts. SCPs that reject or abort a request with no acceptable
-- context (pynetdicom aborts) would otherwise turn "nothing in this batch is
-- supported" into a failed association.
local ANCHOR_PC = {
  abstract_syntax   = SOP_CLASS.VERIFICATION,
  transfer_syntaxes = { TRANSFER_SYNTAX.IMPLICIT_LE },
}

-- Encoded length of one presentation context item. The PC ID is a fixed
-- one-byte field, so a placeholder ID gives the exact size.
local function pc_item_len(pc)
  return #mk_pres_ctx(1, pc.abstract_syntax, pc.transfer_syntaxes)
end

-- Split proposal indices into per-association batches under max_pcs and
-- max_bytes. Batches after the first start with the anchor (index 0). A
-- context too large to share an RQ still goes out, in a batch of its own.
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

---
-- Proposes presentation contexts (each with its own transfer syntaxes) and
-- reports the SCP's per-context answer, serializing associations per host.
--
-- Proposals exceeding max_pcs (default 64) or max_rq_bytes (default 16384)
-- are split across sequential associations; accepted associations close
-- cleanly with A-RELEASE-RQ unless opts.no_release is set.
--
-- @param host Host table
-- @param port Port table
-- @param calling_aet Calling AE Title (default: dicom.calling_aet, ECHOSCU)
-- @param called_aet  Called AE Title (default: dicom.called_aet, ANY-SCP)
-- @param presentation_contexts List of
--        {abstract_syntax = uid, transfer_syntaxes = {uid, ...}}
-- @param opts Optional table overriding {max_pcs, max_rq_bytes, max_pdu,
--             timeout_ms, retries, backoff_ms, no_release, tls}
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

  local max_pcs = math.floor(
      tonumber(opts and opts.max_pcs) or DEFAULT_MAX_PCS)
  max_pcs = math.max(2, math.min(MAX_PCS_PER_RQ, max_pcs))
  local max_bytes = tonumber(opts and opts.max_rq_bytes)
      or DEFAULT_MAX_RQ_BYTES

  local batches = plan_batches(presentation_contexts, max_pcs, max_bytes)
  if #batches > 1 then
    stdnse.debug1(
        "DICOM: Splitting %d presentation contexts across %d associations",
        #presentation_contexts, #batches)
  end

  local pc_results, info, errors, accepted = {}, nil, {}, 0
  for b, batch in ipairs(batches) do
    local pcs = {}
    for k, i in ipairs(batch) do
      pcs[k] = (i == 0) and ANCHOR_PC or presentation_contexts[i]
    end
    if b > 1 then
      stdnse.sleep(BATCH_GAP_MS / 1000)
    end
    local ok, err, results, batch_info =
        associate_serialized(host, port, calling_aet, called_aet, pcs, opts)
    if not ok then
      if b == 1 then return false, err end
      errors[#errors + 1] = string.format("association %d of %d failed: %s",
          b, #batches, err_text(err))
      break
    end
    accepted = accepted + 1
    info = info or batch_info
    for k, i in ipairs(batch) do
      if i > 0 then pc_results[i] = results[k] end
    end
  end

  -- Attach the proposal to each result so the caller doesn't need to
  -- cross-reference.
  for i, pc in ipairs(presentation_contexts) do
    local r = pc_results[i] or {}
    r.abstract_syntax   = pc.abstract_syntax
    r.transfer_syntaxes = pc.transfer_syntaxes
    pc_results[i] = r
  end

  info.associations = accepted
  info.associations_planned = #batches
  info.errors = (#errors > 0) and errors or nil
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

-- Pull a version number out of an Implementation Version Name (or a
-- version-bearing Implementation Class UID such as DCMTK or pynetdicom),
-- using the toolkit's own format where it is known. Returns nil when no
-- version number is found.
local function extract_clean_version(version_str, vendor, impl_uid)
  local s = version_str and trim(version_str) or ""
  local u = impl_uid and trim(impl_uid) or ""
  local v = vendor and vendor:lower()
  local low = s:lower()

  if v == "dcmtk" or low:find("dcmtk", 1, true)
      or low:find("offis", 1, true) then
    -- DCMTK-3.6.9, or OFFIS_DCMTK_369 / OFFIS_DCMTK_3610 (3.6.10)
    local sem = low:match("dcmtk%D*(%d+%.%d+%.%d+)")
    if sem then return sem end
    local a, b, c = low:match("dcmtk%D*(%d)(%d)(%d+)")
    if a then return string.format("%s.%s.%s", a, b, c) end
    -- DCMTK embeds its version in the Implementation Class UID:
    -- 1.2.276.0.7230010.3.0.<major>.<minor>.<patch>
    local uid_ver = u:match("^1%.2%.276%.0%.7230010%.3%.0%.(%d+%.%d+%.%d+)$")
    if uid_ver then return uid_ver end
  end

  if v == "pynetdicom" or low:find("pynetdicom", 1, true) then
    -- pynetdicom 3.x sends PYNETDICOM_304 in 0x55 (unambiguous only for
    -- single-digit components), but embeds the dotted version at the tail of
    -- its Implementation Class UID (1.2.826.0.1.3680043.9.3811.<ver>).
    local sem = low:match("pynetdicom[%s_/:-]+(%d+%.%d+%.?%d*)")
    if sem then return sem end
    local uid_ver = u:match(
        "^1%.2%.826%.0%.1%.3680043%.9%.3811%.(%d+%.%d+%.?%d*)$")
    if uid_ver then return uid_ver end
  end

  if s == "" then return nil end

  if (v and v:find("dcm4che", 1, true)) or low:find("dcm4che", 1, true) then
    local sem = low:match("dcm4che[%w-]*[%s/:-]+(%d+%.%d+%.%d+)")
    if sem then return sem end
  end

  if v == "orthanc" or low:find("orthanc", 1, true) then
    local sem = low:match("orthanc[%s/-]*v?(%d+%.%d+%.?%d*)")
    if sem then return sem end
  end

  if v == "osirix" or v == "horos" or low:find("osirix", 1, true)
      or low:find("horos", 1, true) then
    local sem = low:match("v(%d+%.%d+%.%d+)")
    if sem then return sem end
  end

  if v == "clearcanvas" or low:find("clearcanvas", 1, true) then
    local sem = low:match("clearcanvas[_-](%d+%.%d+%.?%d*)")
    if sem then return sem end
  end

  -- fo-dicom sends "fo-dicom <Major>.<Minor>.<Build>"
  -- (FO-DICOM.Core/DicomImplementation.cs).
  if v == "fo-dicom" or low:find("fo-dicom", 1, true) then
    local sem = low:match("fo%-dicom[%s_/:-]+(%d+%.%d+%.?%d*)")
    if sem then return sem end
  end

  -- DicomObjects.COM sends "DCMOBJw.x.y.z"; DicomObjects.NET sends
  -- "DicomObjects.NET" with no version.
  if v == "dicomobjects" or low:find("dcmobj", 1, true) then
    local sem = low:match("dcmobj[%s_/:-]*(%d+%.%d+[%.%d]*)")
    if sem then return sem end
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

---
-- Returns true if an association failure error string over TLS is consistent
-- with a mutual TLS (client-certificate) rejection (including TLS 1.3
-- post-handshake certificate_required alerts) rather than a non-DICOM protocol
-- banner.
--
-- @param err Error string returned by associate_extended / do_associate
-- @return boolean
function is_likely_mtls_error(err)
  local s = tostring(err or "")
  if s:find("unexpected response PDU", 1, true)
      or s:find("PDU_TOO_LARGE", 1, true)
      or s:find("TRUNCATED_PDU", 1, true) then
    return false
  end
  return s:find("Failed to connect", 1, true) ~= nil
    or s:find("Couldn't send ASSOCIATE request", 1, true) ~= nil
    or s:find("CONNECTION_RESET", 1, true) ~= nil
    or s:find("EOF", 1, true) ~= nil
    or s:find("TIMEOUT", 1, true) ~= nil
    or s:find("ERROR", 1, true) ~= nil
end

---
-- Returns true if a port is explicitly expected to speak DICOM-over-TLS
-- (explicit dicom.tls arg, IANA port 2762, or service identified as
-- dicom/dicom-tls), preventing false mTLS diagnostics on non-DICOM HTTPS
-- services running on overlapping default DICOM ports.
--
-- @param port Nmap port table
-- @return boolean
function is_expected_dicom_tls_port(port)
  if stdnse.get_script_args("dicom.tls") ~= nil then return true end
  local vname = port.version and port.version.name
  if vname == "dicom-tls" or vname == "dicom" then return true end
  if vname and vname ~= "" and vname ~= "unknown" then return false end
  if tonumber(port.number) == 2762 then return true end
  return port.service == "dicom-tls" or port.service == "dicom"
end

local unittest = require "unittest"
if not unittest.testing() then
  return _ENV
end

test_suite = unittest.TestSuite:new()

-- 1. PDU header encoding
do
  local ok, hdr = pdu_header_encode(PDU_CODES.ASSOCIATE_REQUEST, 0x0102)
  test_suite:add_test(unittest.is_true(ok), "pdu_header_encode valid code")
  test_suite:add_test(
      unittest.equal(hdr, "\x01\x00\x00\x00\x01\x02"),
      "pdu_header_encode wire format")
  local bad_ok = pdu_header_encode("invalid", 10)
  test_suite:add_test(
      unittest.is_false(bad_ok), "pdu_header_encode rejects non-numeric")
end

-- 2. Boolean script-arg parser
test_suite:add_test(
    unittest.is_true(parse_bool_arg("true", false)),
    "parse_bool_arg true")
test_suite:add_test(
    unittest.is_true(parse_bool_arg("1", false)),
    "parse_bool_arg 1")
test_suite:add_test(
    unittest.is_false(parse_bool_arg("false", true)),
    "parse_bool_arg false")
test_suite:add_test(
    unittest.is_false(parse_bool_arg("off", true)),
    "parse_bool_arg off")
test_suite:add_test(
    unittest.is_true(parse_bool_arg(nil, true)),
    "parse_bool_arg nil default")

-- 3. Dataset encode/decode round-trip (Implicit LE, Explicit LE, Explicit BE)
do
  local tags = {
    { group = 0x0008, elem = 0x0052, vr = "CS", value = "STUDY" },
    { group = 0x0010, elem = 0x0010, vr = "PN", value = "DOE^JANE" },
    { group = 0x0010, elem = 0x0020, vr = "LO", value = "PAT001" },
    { group = 0x0009, elem = 0x0010, vr = "LO", value = "ACME_CREATOR" },
    { group = 0x0009, elem = 0x1001, vr = "US", value = 512 },
  }
  for _, ts in ipairs({
    TRANSFER_SYNTAX.IMPLICIT_LE,
    TRANSFER_SYNTAX.EXPLICIT_LE,
    TRANSFER_SYNTAX.EXPLICIT_BE,
  }) do
    local raw = encode_dataset(tags, ts)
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
end

-- 4. PS3.5 section 6.2.2 undefined-length UN sequence (Implicit-VR items)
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

-- 5. Tag spec parser (semicolon/pipe/dot/dash separators, VR/value suffixes)
do
  local p = parse_tag_spec("0009.0010:LO=GEMS_IDEN_01;0009-1001|00111010:SH")
  test_suite:add_test(unittest.equal(#p, 3), "parse_tag_spec count")
  test_suite:add_test(unittest.equal(p[1].vr, "LO"), "parse_tag_spec VR")
  test_suite:add_test(
      unittest.equal(p[1].value, "GEMS_IDEN_01"), "parse_tag_spec value")
  test_suite:add_test(
      unittest.equal(p[2].vr, "UN"), "parse_tag_spec default UN VR")
end

-- 6. Vendor & OEM OID resolution + zero-regression check vs upstream 7.992
do
  local _, vendor, ver, dev = resolve_vendor_info(
      "OFFIS_DCMTK_367", "1.2.840.113619.2.55.3")
  test_suite:add_test(unittest.equal(vendor, "DCMTK"), "resolve DCMTK")
  test_suite:add_test(unittest.equal(ver, "3.6.7"), "resolve DCMTK version")
  test_suite:add_test(unittest.equal(dev, "GE Healthcare"), "resolve GE OEM")

  local _, _, _, canon = resolve_vendor_info(nil, "1.2.392.200036.9116.2.6.1")
  test_suite:add_test(
      unittest.equal(canon, "Canon Medical / Toshiba"), "resolve Canon OID")
  local _, _, _, fuji = resolve_vendor_info(nil, "1.2.392.200036.9123.10.1")
  test_suite:add_test(
      unittest.equal(fuji, "Fujifilm Healthcare / Hitachi"),
      "resolve Fujifilm/Hitachi OID")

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
    "1.2.392.200036.9116.7.1.1",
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

-- 7. Payload & polyglot signature detection (CVE-2019-11687 et al.)
do
  local pe_blob = "MZ" .. string.rep("\x00", 58)
      .. string.pack("<I4", 0x80) .. string.rep("\x00", 0x80 - 64)
      .. "PE\0\0" .. string.rep("\x00", 60)
  local sig, kind = detect_payload_signature(pe_blob, "OB")
  test_suite:add_test(unittest.equal(kind, "magic"), "detect PE magic kind")
  test_suite:add_test(
      unittest.is_true(sig and sig:find("CVE-2019-11687", 1, true) ~= nil),
      "detect PE CVE-2019-11687")

  local esig = detect_payload_signature("\x7fELF\x02\x01\x01\x00", "OB")
  test_suite:add_test(unittest.equal(esig, "ELF executable"), "detect ELF")

  local msig = detect_payload_signature("\xCF\xFA\xED\xFE\x07\x00", "OB")
  test_suite:add_test(
      unittest.equal(msig, "Mach-O executable"), "detect Mach-O")

  local zsig = detect_payload_signature("PK\x03\x04\x14\x00", "UN")
  test_suite:add_test(
      unittest.equal(zsig, "ZIP/JAR archive"), "detect ZIP/JAR")

  local psig = detect_payload_signature("%PDF-1.7\n", "OB")
  test_suite:add_test(unittest.equal(psig, "PDF document"), "detect PDF")

  local ssig = detect_payload_signature("#!/bin/sh\nid\n", "UN")
  test_suite:add_test(
      unittest.equal(ssig, "script (shebang)"), "detect shebang")

  local big_sig, big_kind = detect_payload_signature(
      string.rep("\xAB", 4096), "OB")
  test_suite:add_test(
      unittest.equal(big_kind, "oversized"), "detect oversized OB")
  test_suite:add_test(
      unittest.is_true(big_sig ~= nil), "oversized signature non-nil")

  -- Negative cases: benign ASCII starting with MZ, small binary, TIFF header
  local benign_mz = "MZ_SCANNER_PROTOCOL_VERSION_1_0_"
      .. string.rep("A", 48)
  test_suite:add_test(
      unittest.is_nil(detect_payload_signature(benign_mz, "LO")),
      "no false positive on MZ ASCII text")
  test_suite:add_test(
      unittest.is_nil(detect_payload_signature("II*\x00\x08\x00", "OB")),
      "no false positive on TIFF header")

  -- Part 10 polyglot preamble pointing past DICM to PE\0\0
  local clean_p10 = string.rep("\x00", 128) .. "DICM"
  test_suite:add_test(
      unittest.is_nil(inspect_part10_preamble(clean_p10)),
      "clean Part 10 preamble")
  local poly_pre = "MZ" .. string.rep("\x00", 58)
      .. string.pack("<I4", 0x90) .. string.rep("\x00", 64)
  local poly_p10 = poly_pre .. "DICM" .. string.rep("\x00", 12) .. "PE\0\0"
  local poly_sig = inspect_part10_preamble(poly_p10)
  test_suite:add_test(
      unittest.is_true(
          poly_sig and poly_sig:find("CVE-2019-11687", 1, true) ~= nil),
      "detect Part 10 PE polyglot")

  -- Dataset parsing + extract_private_tags + inspect_dataset_payloads
  local evil_ds = explicit_elem(0x0008, 0x0060, "CS", "CT")
      .. explicit_elem(0x0009, 0x0010, "LO", "EVIL_VENDOR")
      .. explicit_elem(0x0009, 0x1010, "OB", pe_blob)
      .. explicit_elem(0x7FE0, 0x0010, "OW", string.rep("\x00", 8192))
  local parsed = parse_dataset(evil_ds, TRANSFER_SYNTAX.EXPLICIT_LE)
  local priv = extract_private_tags(parsed)
  test_suite:add_test(
      unittest.equal(#priv, 2), "extract_private_tags with PE blob")
  test_suite:add_test(
      unittest.equal(priv[2] and priv[2].raw_len, #pe_blob),
      "raw_len matches full PE blob before truncation")
  test_suite:add_test(
      unittest.equal(priv[2] and priv[2].sig_kind, "magic"),
      "extract_private_tags attaches PE signature")
  local findings = inspect_dataset_payloads(
      evil_ds, TRANSFER_SYNTAX.EXPLICIT_LE)
  test_suite:add_test(
      unittest.equal(#findings, 1), "inspect_dataset_payloads count")
  test_suite:add_test(
      unittest.equal(findings[1] and findings[1].tag, "0009,1010"),
      "inspect_dataset_payloads tag")
  test_suite:add_test(
      unittest.equal(findings[1] and findings[1].creator, "EVIL_VENDOR"),
      "inspect_dataset_payloads creator")
end

return _ENV
