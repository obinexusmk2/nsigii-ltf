local ffi = require("ffi")

ffi.cdef[[
const char *nsigii_wrap_file(const char *input_path, const char *output_path);
const char *nsigii_verify_file_json(const char *input_path);
void nsigii_free_string(const char *value);
]]

local lib = ffi.load("nsigii_ffi")
local artifact = lib.nsigii_wrap_file("examples/sample.txt", "examples/sample.txt.nsigii")
if artifact ~= nil then
  print(ffi.string(artifact))
  lib.nsigii_free_string(artifact)
end

local json = lib.nsigii_verify_file_json("examples/sample.txt.nsigii")
if json ~= nil then
  print(ffi.string(json))
  lib.nsigii_free_string(json)
end
