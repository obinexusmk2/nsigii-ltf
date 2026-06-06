#include "../../ffi/nsigii_ffi.h"
#include <stdio.h>

int main(void) {
    const char *artifact = nsigii_wrap_file("examples/sample.txt", "examples/sample.txt.nsigii");
    if (artifact) {
        puts(artifact);
        nsigii_free_string(artifact);
    }

    const char *json = nsigii_inspect_file_json("examples/sample.txt.nsigii");
    if (json) {
        puts(json);
        nsigii_free_string(json);
    }
    return 0;
}
