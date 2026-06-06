#include "nsigii_ffi.h"
#include <Python.h>
#include <stdlib.h>
#include <string.h>

static char *dup_python_result(PyObject *result) {
    if (!result) {
        return NULL;
    }
    const char *text = PyUnicode_AsUTF8(result);
    if (!text) {
        return NULL;
    }
    size_t len = strlen(text);
    char *copy = (char *)malloc(len + 1);
    if (!copy) {
        return NULL;
    }
    memcpy(copy, text, len + 1);
    return copy;
}

static char *call_python(const char *module_name, const char *func_name, const char *arg1, const char *arg2) {
    if (!Py_IsInitialized()) {
        Py_Initialize();
    }

    PyObject *module = PyImport_ImportModule(module_name);
    if (!module) {
        PyErr_Clear();
        return NULL;
    }
    PyObject *func = PyObject_GetAttrString(module, func_name);
    if (!func || !PyCallable_Check(func)) {
        Py_XDECREF(func);
        Py_DECREF(module);
        return NULL;
    }

    PyObject *args = arg2 ? Py_BuildValue("(zz)", arg1, arg2) : Py_BuildValue("(z)", arg1);
    PyObject *result = PyObject_CallObject(func, args);
    char *copy = dup_python_result(result);

    Py_XDECREF(result);
    Py_DECREF(args);
    Py_DECREF(func);
    Py_DECREF(module);
    return copy;
}

const char *nsigii_wrap_file(const char *input_path, const char *output_path) {
    return call_python("nsigii_ltf.ffi_api", "nsigii_wrap_file", input_path, output_path);
}

const char *nsigii_inspect_file_json(const char *input_path) {
    return call_python("nsigii_ltf.ffi_api", "nsigii_inspect_file_json", input_path, NULL);
}

const char *nsigii_verify_file_json(const char *input_path) {
    return call_python("nsigii_ltf.ffi_api", "nsigii_verify_file_json", input_path, NULL);
}

const char *nsigii_extract_file(const char *input_path, const char *output_path) {
    return call_python("nsigii_ltf.ffi_api", "nsigii_extract_file", input_path, output_path);
}

void nsigii_free_string(const char *value) {
    free((void *)value);
}
