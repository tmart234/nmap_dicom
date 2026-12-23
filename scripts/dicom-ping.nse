description = [[
Attempts to discover DICOM servers (Service Class Providers) by sending an
A-ASSOCIATE request and checking for an accept or explicit reject response.
It also reports whether the server enforces a Called Application Entity
Title (AET) allowlist and summarizes the server's implementation identity.

When an association is rejected because of an unrecognized Called AET, the
script reports "Called AET check enabled"; valid AETs can be discovered
with <code>dicom-brute</code>. Use <code>-v</code> to display the raw
Implementation Class UID and Implementation Version Name.
]]

---
-- @usage nmap -p 4242 --script dicom-ping <target>
-- @usage nmap -sV --script dicom-ping <target>
-- @usage nmap -p 11114 --script +dicom-ping <target>
-- @usage nmap -v --script dicom-ping <target>
--
-- @args dicom.called_aet  Called Application Entity Title. Default: ANY-SCP
-- @args dicom.calling_aet Calling Application Entity Title. Default: ECHOSCU
-- @args dicom.tls         Force DICOM-over-TLS ("true"/"false"). Auto-detected
--                         from Nmap -sV when omitted.
--
-- @output
-- PORT     STATE SERVICE REASON
-- 4242/tcp open  dicom   syn-ack
-- | dicom-ping:
-- |   dicom: DICOM Service Provider discovered!
-- |_  config: Called AET check enabled
--
-- @output
-- PORT     STATE SERVICE REASON
-- 4242/tcp open  dicom   syn-ack
-- | dicom-ping:
-- |   dicom: DICOM Service Provider discovered!
-- |   config: Any AET is accepted (Insecure)
-- |_  implementation: Orthanc 1.12.4
--
-- @xmloutput
-- <elem key="dicom">DICOM Service Provider discovered!</elem>
-- <elem key="config">Any AET is accepted (Insecure)</elem>
-- <elem key="implementation">Orthanc 1.12.4</elem>
--
-- @see dicom-info.nse
-- @see dicom-brute.nse
---

author = {
  "Paulino Calderon <calderon()calderonpale.com>",
  "Tyler M <tmart234()gmail.com>",
  "Nichelle Gilbert <nich.gilbert()gmail.com>",
}
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "default", "safe", "auth"}
dependencies = {"dicom-brute"}

local dicom     = require "dicom"
local nmap      = require "nmap"
local shortport = require "shortport"
local stdnse    = require "stdnse"
local string    = require "string"

-- Parent of a UID ("1.2.3.4" -> "1.2.3"), for OID registry lookup under -v.
local function uid_root(uid)
  return uid:match("^([%d%.]+)%.[^%.]+$") or uid
end

-- One Verification context, Implicit + Explicit VR Little Endian.
local VERIFICATION_PC = {
  abstract_syntax = dicom.SOP_CLASS.VERIFICATION,
  transfer_syntaxes = {
    dicom.TRANSFER_SYNTAX.IMPLICIT_LE,
    dicom.TRANSFER_SYNTAX.EXPLICIT_LE,
  },
}

portrule = shortport.port_or_service(
  {104, 2345, 2761, 2762, 4242, 11112}, {"dicom", "dicom-tls"}, "tcp", "open")

action = function(host, port)
  stdnse.debug1("dicom-ping: ACTION for %s:%d", host.ip, port.number)
  local out = stdnse.output_table()

  local called_aet = stdnse.get_script_args("dicom.called_aet")
  local is_tls = dicom.tls_enabled(port)

  local ok, err, _, info = dicom.associate_extended(
    host, port, nil, called_aet, {VERIFICATION_PC})

  if not ok then
    stdnse.debug1("Association failed: %s",
      type(err) == "table" and err.err or tostring(err))
    local e = tostring(err or "")

    if type(err) == "table" then
      port.version.name = is_tls and "dicom-tls" or "dicom"
      nmap.set_port_version(host, port)

      local reject = err
      out.dicom = "DICOM Service Provider discovered!"
      if reject.source == 3 then
        out.config = string.format("Association rejected: SCP busy (%s)",
          reject.reason_text or "?")
      elseif not called_aet or called_aet == "ANY-SCP" then
        out.config = "Called AET check enabled"
      else
        out.config = string.format("Association Rejected (Tried AET: %s)",
          called_aet)
      end
      return out
    end

    if is_tls and dicom.is_likely_mtls_error(err)
        and dicom.is_expected_dicom_tls_port(port) then
      out.dicom = "TLS endpoint detected, but DICOM association failed."
      out.tls_hint = "Server likely requires Mutual TLS (mTLS) "
        .. "with valid client certificates."
      out.error = e

      local cur = port.version and port.version.name
      if not cur or cur == "" or cur == "unknown"
          or cur == "dicom" or cur == "dicom-tls" then
        port.version.name = "dicom-tls"
        nmap.set_port_version(host, port)
      end
      return out
    end

    if not is_tls and tonumber(port.number) == 2762 then
      out.dicom = "Possible DICOM/TLS endpoint "
        .. "(plaintext A-ASSOCIATE not accepted)"
      out.tls_hint = "Port 2762 is open; rerun with -sV or "
        .. "--script-args dicom.tls=true to confirm."
      out.error = e
      return out
    end

    return nil
  end

  -- Association accepted
  local uid, impl_version_name = info.impl_uid, info.impl_version
  local _, vendor, clean_version, device_vendor =
    dicom.resolve_vendor_info(impl_version_name, uid)

  out.dicom = "DICOM Service Provider discovered!"
  if not called_aet or called_aet == "ANY-SCP" then
    out.config = "Any AET is accepted (Insecure)"
  else
    out.config = string.format("Called AET accepted (used: %s)", called_aet)
  end

  local impl
  if vendor then
    port.version.product = vendor
    if clean_version then port.version.version = clean_version end
    impl = vendor .. (clean_version and (" " .. clean_version) or "")
    if device_vendor then
      impl = impl .. " (device: " .. device_vendor .. ")"
      port.version.extrainfo = "Device: " .. device_vendor
    end
  elseif device_vendor then
    port.version.product = device_vendor
    impl = device_vendor
      .. (clean_version and (" " .. clean_version) or "")
  elseif impl_version_name then
    impl = impl_version_name
  elseif uid then
    impl = string.format("Unknown (%s)", uid)
  end

  if impl then out.implementation = impl end

  if is_tls then
    out.tls = "DICOM over TLS"
  elseif tonumber(port.number) == 2762 then
    out.tls_hint = "Warning: Plaintext DICOM detected on IANA TLS port"
  end

  port.version.name = is_tls and "dicom-tls" or "dicom"
  nmap.set_port_version(host, port)

  if nmap.verbosity() > 1 then
    if uid then
      out.impl_class_uid = uid
      if not vendor and not device_vendor then
        local root = uid_root(uid)
        if root ~= uid then out.impl_uid_root = root end
      end
    end
    if impl_version_name and impl_version_name ~= clean_version then
      out.impl_version_name = impl_version_name
    end
  end

  return out
end
