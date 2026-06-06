package main

/*
#cgo CFLAGS: -I../../ffi
#cgo LDFLAGS:
#include <stdlib.h>
#include "../../ffi/nsigii_ffi.h"
*/
import "C"
import "fmt"
import "unsafe"

func main() {
	input := C.CString("examples/sample.txt")
	output := C.CString("examples/sample.txt.nsigii")
	defer C.free(unsafe.Pointer(input))
	defer C.free(unsafe.Pointer(output))

	artifact := C.nsigii_wrap_file(input, output)
	if artifact != nil {
		fmt.Println(C.GoString(artifact))
		C.nsigii_free_string(artifact)
	}

	json := C.nsigii_verify_file_json(output)
	if json != nil {
		fmt.Println(C.GoString(json))
		C.nsigii_free_string(json)
	}
}
