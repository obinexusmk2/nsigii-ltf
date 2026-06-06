use std::ffi::CStr;
use std::os::raw::c_char;

#[link(name = "nsigii_ffi")]
unsafe extern "C" {
    fn nsigii_wrap_file(input_path: *const c_char, output_path: *const c_char) -> *const c_char;
    fn nsigii_verify_file_json(input_path: *const c_char) -> *const c_char;
    fn nsigii_free_string(value: *const c_char);
}

fn main() {
    let input = std::ffi::CString::new("examples/sample.txt").unwrap();
    let output = std::ffi::CString::new("examples/sample.txt.nsigii").unwrap();
    unsafe {
        let artifact_ptr = nsigii_wrap_file(input.as_ptr(), output.as_ptr());
        if !artifact_ptr.is_null() {
            println!("{}", CStr::from_ptr(artifact_ptr).to_string_lossy());
            nsigii_free_string(artifact_ptr);
        }

        let ptr = nsigii_verify_file_json(output.as_ptr());
        if !ptr.is_null() {
            println!("{}", CStr::from_ptr(ptr).to_string_lossy());
            nsigii_free_string(ptr);
        }
    }
}
