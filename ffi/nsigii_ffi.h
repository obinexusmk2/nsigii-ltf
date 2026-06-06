#ifndef NSIGII_FFI_H
#define NSIGII_FFI_H

#ifdef __cplusplus
extern "C" {
#endif

const char *nsigii_wrap_file(const char *input_path, const char *output_path);
const char *nsigii_inspect_file_json(const char *input_path);
const char *nsigii_verify_file_json(const char *input_path);
const char *nsigii_extract_file(const char *input_path, const char *output_path);
void nsigii_free_string(const char *value);

#ifdef __cplusplus
}
#endif

#endif
