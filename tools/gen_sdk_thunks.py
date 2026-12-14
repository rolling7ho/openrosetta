#!/usr/bin/env python3
from __future__ import annotations

"""
// Spec: ADR-002 (Offline Python + libclang SDK ABI Table Codegen)
// Spec: ADR-006 (Automated System V x86_64 -> Darwin arm64 SDK Thunk Table)
// Spec: System V AMD64 ABI & Apple ARM64 Procedure Call Standard

Parses Apple macOS SDK headers offline via libclang.dylib (ctypes) and emits
`personality-macos/generated/sdk_thunk_table.inc` containing deterministic sorted
C / POSIX / CoreFoundation / CoreGraphics function ABI descriptors.
"""

import ctypes
import ctypes.util
import os
import subprocess
import tempfile
from pathlib import Path

LIBCLANG_CANDIDATES = [
    "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/libclang.dylib",
    "/Library/Developer/CommandLineTools/usr/lib/libclang.dylib",
    "/Applications/Xcode.app/Contents/Frameworks/libclang.dylib",
    "/opt/homebrew/Cellar/llvm/23.1.3_1/lib/libclang.dylib",
]

SDK_HEADERS = [
    "<stdio.h>",
    "<stdlib.h>",
    "<string.h>",
    "<unistd.h>",
    "<fcntl.h>",
    "<sys/stat.h>",
    "<sys/time.h>",
    "<math.h>",
    "<pthread.h>",
    "<spawn.h>",
    "<dlfcn.h>",
    "<zlib.h>",
    "<dispatch/dispatch.h>",
    "<CoreFoundation/CoreFoundation.h>",
    "<CoreGraphics/CoreGraphics.h>",
    "<Metal/Metal.h>",
    "<QuartzCore/QuartzCore.h>",
    "<IOKit/IOKitLib.h>",
    "<Security/Security.h>",
    "<CoreAudio/CoreAudio.h>",
]


class CXString(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("private_flags", ctypes.c_uint)]


class CXCursor(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_int),
        ("xdata", ctypes.c_int),
        ("data", ctypes.c_void_p * 3),
    ]


class CXType(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_int),
        ("data", ctypes.c_void_p * 2),
    ]


CXCursor_FunctionDecl = 8
CXChildVisit_Continue = 1
CXChildVisit_Recurse = 2
CXTranslationUnit_SkipFunctionBodies = 0x40
CXLinkage_External = 4

# CXTypeKind constants from clang-c/Index.h
CXType_Void = 2
CXType_Bool = 3
CXType_Char_U = 4
CXType_UChar = 5
CXType_Char16 = 6
CXType_Char32 = 7
CXType_UShort = 8
CXType_UInt = 9
CXType_ULong = 10
CXType_ULongLong = 11
CXType_Char_S = 13
CXType_SChar = 14
CXType_WChar = 15
CXType_Short = 16
CXType_Int = 17
CXType_Long = 18
CXType_LongLong = 19
CXType_Float = 21
CXType_Double = 22
CXType_LongDouble = 23
CXType_ObjCId = 26
CXType_ObjCClass = 27
CXType_ObjCSel = 28
CXType_Pointer = 101
CXType_BlockPointer = 102
CXType_Record = 105
CXType_Enum = 106
CXType_ObjCObjectPointer = 109
CXType_ConstantArray = 112
CXType_IncompleteArray = 114


def find_libclang() -> str:
    for p in LIBCLANG_CANDIDATES:
        if os.path.exists(p):
            return p
    found = ctypes.util.find_library("clang")
    if found:
        return found
    raise RuntimeError("libclang.dylib not found on host")


def setup_libclang(lib_path: str):
    lib = ctypes.CDLL(lib_path)
    lib.clang_createIndex.argtypes = [ctypes.c_int, ctypes.c_int]
    lib.clang_createIndex.restype = ctypes.c_void_p
    lib.clang_disposeIndex.argtypes = [ctypes.c_void_p]
    lib.clang_disposeIndex.restype = None

    lib.clang_parseTranslationUnit.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p),
        ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint,
    ]
    lib.clang_parseTranslationUnit.restype = ctypes.c_void_p
    lib.clang_disposeTranslationUnit.argtypes = [ctypes.c_void_p]
    lib.clang_disposeTranslationUnit.restype = None

    lib.clang_getTranslationUnitCursor.argtypes = [ctypes.c_void_p]
    lib.clang_getTranslationUnitCursor.restype = CXCursor

    visitor_cb = ctypes.CFUNCTYPE(ctypes.c_int, CXCursor, CXCursor, ctypes.c_void_p)
    lib.clang_visitChildren.argtypes = [CXCursor, visitor_cb, ctypes.c_void_p]
    lib.clang_visitChildren.restype = ctypes.c_uint

    lib.clang_getCString.argtypes = [CXString]
    lib.clang_getCString.restype = ctypes.c_char_p
    lib.clang_disposeString.argtypes = [CXString]
    lib.clang_disposeString.restype = None

    lib.clang_getCursorSpelling.argtypes = [CXCursor]
    lib.clang_getCursorSpelling.restype = CXString
    lib.clang_getCursorLinkage.argtypes = [CXCursor]
    lib.clang_getCursorLinkage.restype = ctypes.c_int
    lib.clang_getCursorResultType.argtypes = [CXCursor]
    lib.clang_getCursorResultType.restype = CXType
    lib.clang_Cursor_getNumArguments.argtypes = [CXCursor]
    lib.clang_Cursor_getNumArguments.restype = ctypes.c_int
    lib.clang_Cursor_getArgument.argtypes = [CXCursor, ctypes.c_uint]
    lib.clang_Cursor_getArgument.restype = CXCursor
    lib.clang_Cursor_isVariadic.argtypes = [CXCursor]
    lib.clang_Cursor_isVariadic.restype = ctypes.c_uint
    lib.clang_getCursorType.argtypes = [CXCursor]
    lib.clang_getCursorType.restype = CXType

    lib.clang_getCanonicalType.argtypes = [CXType]
    lib.clang_getCanonicalType.restype = CXType
    lib.clang_getTypeSpelling.argtypes = [CXType]
    lib.clang_getTypeSpelling.restype = CXString
    lib.clang_Type_getSizeOf.argtypes = [CXType]
    lib.clang_Type_getSizeOf.restype = ctypes.c_longlong
    return lib, visitor_cb


def cx_str(lib, cxs: CXString) -> str:
    raw = lib.clang_getCString(cxs)
    val = raw.decode("utf-8", errors="replace") if raw else ""
    lib.clang_disposeString(cxs)
    return val


def classify_type(lib, ty: CXType, is_ret: bool) -> str | None:
    canon = lib.clang_getCanonicalType(ty)
    k = canon.kind
    if k == CXType_Void:
        return "Void" if is_ret else None
    if k in (
        CXType_Bool, CXType_Char_U, CXType_UChar, CXType_Char16, CXType_Char32,
        CXType_UShort, CXType_UInt, CXType_ULong, CXType_ULongLong,
        CXType_Char_S, CXType_SChar, CXType_WChar, CXType_Short, CXType_Int,
        CXType_Long, CXType_LongLong, CXType_Enum,
    ):
        return "Int64"
    if k in (
        CXType_Pointer, CXType_BlockPointer, CXType_ObjCObjectPointer,
        CXType_ObjCSel, CXType_ObjCId, CXType_ObjCClass,
        CXType_ConstantArray, CXType_IncompleteArray,
    ):
        return "Ptr"
    if k == CXType_Float:
        return "Float32"
    if k == CXType_Double:
        return "Float64"
    if k == CXType_LongDouble:
        return None
    if k == CXType_Record:
        sp = cx_str(lib, lib.clang_getTypeSpelling(ty))
        sz = lib.clang_Type_getSizeOf(canon)
        if "CGRect" in sp and sz == 32:
            return "Hfa4Double"
        if ("CGSize" in sp or "CGPoint" in sp or "CGVector" in sp) and sz == 16:
            return "Hfa2Double"
        if sz == 8:
            return "Int64"
        if sz == 16:
            return "Pair64"
        return None
    return None


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    out_path = repo_root / "personality-macos" / "generated" / "sdk_thunk_table.inc"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    sdk_path = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    lib_path = find_libclang()
    lib, visitor_cb = setup_libclang(lib_path)

    with tempfile.NamedTemporaryFile("w", suffix=".m", delete=False) as tf:
        for hdr in SDK_HEADERS:
            tf.write(f"#include {hdr}\n")
        temp_m = tf.name

    try:
        idx = lib.clang_createIndex(0, 0)
        args = [
            b"-x", b"objective-c",
            b"-target", b"x86_64-apple-macosx15.0",
            b"-isysroot", sdk_path.encode("utf-8"),
            b"-F", os.path.join(sdk_path, "System/Library/Frameworks").encode("utf-8"),
        ]
        c_args = (ctypes.c_char_p * len(args))(*args)
        tu = lib.clang_parseTranslationUnit(
            idx,
            temp_m.encode("utf-8"),
            c_args,
            len(args),
            None,
            0,
            CXTranslationUnit_SkipFunctionBodies,
        )
        if not tu:
            raise RuntimeError("clang_parseTranslationUnit returned null")

        entries: dict[str, tuple[str, list[str], bool]] = {}

        def visit(cursor, parent, client_data):
            if cursor.kind == CXCursor_FunctionDecl:
                if lib.clang_getCursorLinkage(cursor) != CXLinkage_External:
                    return CXChildVisit_Continue
                name = cx_str(lib, lib.clang_getCursorSpelling(cursor))
                if not name or name.startswith("__builtin"):
                    return CXChildVisit_Continue
                ret_cls = classify_type(lib, lib.clang_getCursorResultType(cursor), True)
                if ret_cls is None:
                    return CXChildVisit_Continue
                nargs = lib.clang_Cursor_getNumArguments(cursor)
                if nargs < 0 or nargs > 12:
                    return CXChildVisit_Continue
                arg_classes: list[str] = []
                supported = True
                for i in range(nargs):
                    ac = lib.clang_Cursor_getArgument(cursor, i)
                    acls = classify_type(lib, lib.clang_getCursorType(ac), False)
                    if acls is None:
                        supported = False
                        break
                    arg_classes.append(acls)
                if not supported:
                    return CXChildVisit_Continue
                is_var = bool(lib.clang_Cursor_isVariadic(cursor))
                entries[name] = (ret_cls, arg_classes, is_var)
            return CXChildVisit_Continue

        cb = visitor_cb(visit)
        root_cursor = lib.clang_getTranslationUnitCursor(tu)
        lib.clang_visitChildren(root_cursor, cb, None)
        lib.clang_disposeTranslationUnit(tu)
        lib.clang_disposeIndex(idx)
    finally:
        os.unlink(temp_m)

    lines = [
        "// Spec: Apple macOS SDK Headers (generated offline via libclang, ADR-002 & ADR-006)",
        "// Generated by tools/gen_sdk_thunks.py; do not edit manually.",
        "",
        "constexpr SdkThunkDesc kGeneratedSdkThunks[] = {",
    ]
    for sym in sorted(entries.keys()):
        ret_cls, arg_classes, is_var = entries[sym]
        padded = arg_classes + ["None"] * (12 - len(arg_classes))
        args_init = ", ".join(f"SdkArgClass::{c}" for c in padded)
        var_str = "true" if is_var else "false"
        lines.append(
            f'    {{"_{sym}", SdkArgClass::{ret_cls}, {len(arg_classes)}u, {var_str}, {{{args_init}}}}},'
        )
    lines.append("};")
    lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"gen_sdk_thunks.py: generated {len(entries)} SDK thunks -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
