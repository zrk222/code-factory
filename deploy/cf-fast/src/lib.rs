use pyo3::exceptions::PyValueError;
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict, PyList, PyString, PyTuple, PyType};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_32(&digest)
}

fn hex_32(digest: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn write_i64(out: &mut Vec<u8>, v: i64) {
    if v == 0 {
        out.push(b'0');
        return;
    }
    let neg = v < 0;
    let mut u = if neg {
        v.wrapping_neg() as u64
    } else {
        v as u64
    };
    let mut buf = [0u8; 20];
    let mut i = 20usize;
    while u > 0 {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    if neg {
        out.push(b'-');
    }
    out.extend_from_slice(&buf[i..]);
}

fn write_usize(out: &mut Vec<u8>, mut u: usize) {
    if u == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 20usize;
    while u > 0 {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    out.extend_from_slice(&buf[i..]);
}

fn count_lines(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count();
    if bytes.ends_with(b"\n") {
        newlines
    } else {
        newlines + 1
    }
}

fn detect_line_signal(line: &str) -> Option<&'static str> {
    if line.contains("sk_live_") || line.contains("rk_live_") {
        return Some("stripe_secret_key");
    }
    if line.contains("sk-proj-") || line.contains("sk-ant-") {
        return Some("ai_provider_key");
    }
    if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
        return Some("private_key_pem");
    }
    if line.contains("ENABLE ROW LEVEL SECURITY") {
        return Some("supabase_rls_enable");
    }
    if line.contains("if true") && (line.contains("allow read") || line.contains("allow write")) {
        return Some("firebase_open_rule");
    }
    None
}

struct AstTypes<'py> {
    ast_cls: Bound<'py, PyType>,
    const_cls: Bound<'py, PyType>,
    name_cls: Bound<'py, PyType>,
    k_fields: Bound<'py, PyString>,
    k_attrs: Bound<'py, PyString>,
    k_id: Bound<'py, PyString>,
    k_ctx: Bound<'py, PyString>,
    k_value: Bound<'py, PyString>,
    k_kind: Bound<'py, PyString>,
    k_lineno: Bound<'py, PyString>,
    k_col_offset: Bound<'py, PyString>,
    k_end_lineno: Bound<'py, PyString>,
    k_end_col_offset: Bound<'py, PyString>,
}

impl<'py> AstTypes<'py> {
    fn load(py: Python<'py>) -> PyResult<Self> {
        let ast_mod = py.import("ast")?;
        Ok(Self {
            ast_cls: ast_mod.getattr("AST")?.cast_into::<PyType>()?,
            const_cls: ast_mod.getattr("Constant")?.cast_into::<PyType>()?,
            name_cls: ast_mod.getattr("Name")?.cast_into::<PyType>()?,
            k_fields: PyString::intern(py, "_fields"),
            k_attrs: PyString::intern(py, "_attributes"),
            k_id: PyString::intern(py, "id"),
            k_ctx: PyString::intern(py, "ctx"),
            k_value: PyString::intern(py, "value"),
            k_kind: PyString::intern(py, "kind"),
            k_lineno: PyString::intern(py, "lineno"),
            k_col_offset: PyString::intern(py, "col_offset"),
            k_end_lineno: PyString::intern(py, "end_lineno"),
            k_end_col_offset: PyString::intern(py, "end_col_offset"),
        })
    }
}

struct OwnedDict(*mut ffi::PyObject);

impl OwnedDict {
    #[inline(always)]
    fn as_ptr(&self) -> *mut ffi::PyObject {
        self.0
    }
}

impl Drop for OwnedDict {
    #[inline(always)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ffi::Py_DECREF(self.0);
            }
        }
    }
}

#[inline(always)]
unsafe fn get_instance_dict(obj_ptr: *mut ffi::PyObject) -> OwnedDict {
    let d = ffi::PyObject_GenericGetDict(obj_ptr, std::ptr::null_mut());
    if d.is_null() {
        ffi::PyErr_Clear();
        return OwnedDict(std::ptr::null_mut());
    }
    if ffi::PyDict_CheckExact(d) == 0 {
        ffi::Py_DECREF(d);
        return OwnedDict(std::ptr::null_mut());
    }
    OwnedDict(d)
}

#[inline(always)]
unsafe fn dict_get_borrowed(
    dict_ptr: *mut ffi::PyObject,
    key_ptr: *mut ffi::PyObject,
) -> *mut ffi::PyObject {
    ffi::PyDict_GetItem(dict_ptr, key_ptr)
}

#[inline(always)]
unsafe fn is_none_ptr(ptr: *mut ffi::PyObject) -> bool {
    ptr == ffi::Py_None()
}

#[inline(always)]
unsafe fn is_exact_str_ptr(ptr: *mut ffi::PyObject) -> bool {
    ffi::Py_TYPE(ptr) == std::ptr::addr_of_mut!(ffi::PyUnicode_Type)
}

#[inline(always)]
unsafe fn is_exact_int_ptr(ptr: *mut ffi::PyObject) -> bool {
    ffi::Py_TYPE(ptr) == std::ptr::addr_of_mut!(ffi::PyLong_Type)
}

#[inline(always)]
unsafe fn is_exact_bool_ptr(ptr: *mut ffi::PyObject) -> bool {
    ffi::Py_TYPE(ptr) == std::ptr::addr_of_mut!(ffi::PyBool_Type)
}

#[inline(always)]
unsafe fn is_exact_list_ptr(ptr: *mut ffi::PyObject) -> bool {
    ffi::Py_TYPE(ptr) == std::ptr::addr_of_mut!(ffi::PyList_Type)
}

#[inline(always)]
unsafe fn is_exact_plain_scalar_ptr(ptr: *mut ffi::PyObject) -> bool {
    if ptr == ffi::Py_None() {
        return true;
    }
    let tp = ffi::Py_TYPE(ptr);
    tp == std::ptr::addr_of_mut!(ffi::PyUnicode_Type)
        || tp == std::ptr::addr_of_mut!(ffi::PyLong_Type)
        || tp == std::ptr::addr_of_mut!(ffi::PyFloat_Type)
        || tp == std::ptr::addr_of_mut!(ffi::PyBool_Type)
        || tp == std::ptr::addr_of_mut!(ffi::PyBytes_Type)
}

#[inline(always)]
unsafe fn is_ast_ptr(ptr: *mut ffi::PyObject, ast_cls_ptr: *mut ffi::PyObject) -> bool {
    ffi::PyObject_TypeCheck(ptr, ast_cls_ptr.cast()) != 0
}

fn is_stdlib_ast_type(tp: &Bound<'_, PyType>) -> bool {
    match tp.getattr("__module__") {
        Ok(m) => match m.cast::<PyString>() {
            Ok(s) => matches!(s.to_str(), Ok("ast" | "_ast")),
            Err(_) => false,
        },
        Err(_) => false,
    }
}

struct WalkClassMeta<'py> {
    fields: Vec<Bound<'py, PyString>>,
}

fn ensure_walk_meta<'py>(
    py: Python<'py>,
    tp_ptr: *mut ffi::PyTypeObject,
    t: &AstTypes<'py>,
    cache: &mut HashMap<usize, WalkClassMeta<'py>>,
) -> bool {
    let key = tp_ptr as usize;
    if cache.contains_key(&key) {
        return true;
    }
    let tp_bound = unsafe { Bound::from_borrowed_ptr(py, tp_ptr as *mut ffi::PyObject) };
    let Ok(tp) = tp_bound.cast::<PyType>() else {
        return false;
    };
    if !is_stdlib_ast_type(tp) {
        return false;
    }
    let Ok(fields_obj) = tp.getattr(&t.k_fields) else {
        return false;
    };
    let Ok(fields_tup) = fields_obj.cast::<PyTuple>() else {
        return false;
    };
    let mut fields = Vec::with_capacity(fields_tup.len());
    for item in fields_tup.iter() {
        let Ok(ps) = item.cast_into::<PyString>() else {
            return false;
        };
        fields.push(ps);
    }
    cache.insert(key, WalkClassMeta { fields });
    true
}

// Keep strong references across signal handlers, allocations and Python callbacks.
// The cap also bounds repeated paths through malformed cyclic or shared graphs.
const MAX_NATIVE_NODES: usize = 1 << 20;

fn fast_bfs_walk<'py>(
    py: Python<'py>,
    tree: &Bound<'py, PyAny>,
    limit: Option<usize>,
    with_parents: bool,
) -> PyResult<Option<(bool, Vec<Bound<'py, PyAny>>, Option<Bound<'py, PyDict>>)>> {
    let t = AstTypes::load(py)?;
    let ast_cls_ptr = t.ast_cls.as_ptr();
    if unsafe { !is_ast_ptr(tree.as_ptr(), ast_cls_ptr) } {
        return Ok(None);
    }
    if let Some(lim) = limit {
        if lim < 1 {
            return Ok(Some((false, Vec::new(), None)));
        }
    }
    let mut nodes = Vec::with_capacity(256);
    nodes.push(tree.clone());
    let mut parent_indices = Vec::new();
    let mut meta_cache: HashMap<usize, WalkClassMeta<'py>> = HashMap::with_capacity(64);
    let mut idx = 0usize;
    let name_ptr = t.name_cls.as_ptr() as *mut ffi::PyTypeObject;
    let const_ptr = t.const_cls.as_ptr() as *mut ffi::PyTypeObject;
    let k_fields_ptr = t.k_fields.as_ptr();
    let k_id_ptr = t.k_id.as_ptr();
    let k_ctx_ptr = t.k_ctx.as_ptr();
    let k_value_ptr = t.k_value.as_ptr();
    let k_kind_ptr = t.k_kind.as_ptr();

    while idx < nodes.len() {
        if (idx & 4095) == 4095 {
            py.check_signals()?;
        }
        let parent_ptr = nodes[idx].as_ptr();
        idx += 1;
        unsafe {
            let tp_ptr = ffi::Py_TYPE(parent_ptr);
            if !ensure_walk_meta(py, tp_ptr, &t, &mut meta_cache) {
                return Ok(None);
            }
            let dguard = get_instance_dict(parent_ptr);
            let dptr = dguard.as_ptr();
            if dptr.is_null() {
                let meta = meta_cache.get(&(tp_ptr as usize)).unwrap();
                if meta.fields.is_empty() {
                    continue;
                }
                return Ok(None);
            }
            if !dict_get_borrowed(dptr, k_fields_ptr).is_null() {
                return Ok(None);
            }
            let meta = meta_cache.get(&(tp_ptr as usize)).unwrap();
            if meta.fields.is_empty() {
                continue;
            }
            if tp_ptr == name_ptr {
                let id_v = dict_get_borrowed(dptr, k_id_ptr);
                let ctx_v = dict_get_borrowed(dptr, k_ctx_ptr);
                if !id_v.is_null()
                    && !ctx_v.is_null()
                    && is_exact_str_ptr(id_v)
                    && is_ast_ptr(ctx_v, ast_cls_ptr)
                {
                    if let Some(lim) = limit {
                        if nodes.len() >= lim {
                            return Ok(Some((false, Vec::new(), None)));
                        }
                    }
                    if nodes.len() >= MAX_NATIVE_NODES {
                        return Err(PyValueError::new_err("cyclic or oversized AST walk"));
                    }
                    if with_parents {
                        parent_indices.push(idx - 1);
                    }
                    nodes.push(Bound::from_borrowed_ptr(py, ctx_v));
                    continue;
                }
            }
            if tp_ptr == const_ptr {
                let val_v = dict_get_borrowed(dptr, k_value_ptr);
                let kind_v = dict_get_borrowed(dptr, k_kind_ptr);
                if !val_v.is_null()
                    && is_exact_plain_scalar_ptr(val_v)
                    && (kind_v.is_null() || is_none_ptr(kind_v))
                {
                    continue;
                }
            }
            for f_py in &meta.fields {
                let val = dict_get_borrowed(dptr, f_py.as_ptr());
                if val.is_null() {
                    // Missing from __dict__: bail to Python if class/descriptor supplies it.
                    if ffi::PyObject_HasAttr(parent_ptr, f_py.as_ptr()) == 1 {
                        return Ok(None);
                    }
                    continue;
                }
                if is_none_ptr(val) || is_exact_str_ptr(val) {
                    continue;
                }
                if is_exact_list_ptr(val) {
                    let n = ffi::PyList_GET_SIZE(val);
                    for i in 0..n {
                        let item = ffi::PyList_GET_ITEM(val, i);
                        if item == parent_ptr && limit.is_none() {
                            return Err(PyValueError::new_err("cyclic AST structural fields"));
                        }
                        if is_ast_ptr(item, ast_cls_ptr) {
                            if let Some(lim) = limit {
                                if nodes.len() >= lim {
                                    return Ok(Some((false, Vec::new(), None)));
                                }
                            }
                            if nodes.len() >= MAX_NATIVE_NODES {
                                return Err(PyValueError::new_err("cyclic or oversized AST walk"));
                            }
                            if with_parents {
                                parent_indices.push(idx - 1);
                            }
                            nodes.push(Bound::from_borrowed_ptr(py, item));
                        }
                    }
                } else if is_ast_ptr(val, ast_cls_ptr) {
                    if let Some(lim) = limit {
                        if nodes.len() >= lim {
                            return Ok(Some((false, Vec::new(), None)));
                        }
                    }
                    if nodes.len() >= MAX_NATIVE_NODES {
                        return Err(PyValueError::new_err("cyclic or oversized AST walk"));
                    }
                    if with_parents {
                        parent_indices.push(idx - 1);
                    }
                    nodes.push(Bound::from_borrowed_ptr(py, val));
                } else if ffi::PyList_Check(val) != 0 {
                    return Ok(None);
                }
            }
        }
    }
    // No Python allocation or callback while iterating borrowed list slots.
    let parents = if with_parents {
        let map = unsafe {
            Bound::from_owned_ptr_or_err(py, ffi::PyDict_New())?.cast_into_unchecked::<PyDict>()
        };
        for (child, parent) in nodes.iter().skip(1).zip(parent_indices) {
            let key = unsafe {
                Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromSize_t(child.as_ptr() as usize))?
            };
            map.set_item(key, &nodes[parent])?;
        }
        Some(map)
    } else {
        None
    };
    Ok(Some((true, nodes, parents)))
}

#[pyfunction]
#[pyo3(signature = (tree, limit=None))]
fn fast_ast_nodes<'py>(
    py: Python<'py>,
    tree: &Bound<'py, PyAny>,
    limit: Option<isize>,
) -> PyResult<(bool, Option<Bound<'py, PyList>>)> {
    let lim = match limit {
        None => None,
        Some(v) if v < 1 => return Ok((true, None)),
        Some(v) => Some(v as usize),
    };
    match fast_bfs_walk(py, tree, lim, false)? {
        None => Ok((false, None)),
        Some((false, _, _)) => Ok((true, None)),
        Some((true, nodes, _)) => unsafe {
            let lst_ptr = ffi::PyList_New(nodes.len() as ffi::Py_ssize_t);
            if lst_ptr.is_null() {
                return Err(PyErr::fetch(py));
            }
            for (i, node) in nodes.into_iter().enumerate() {
                let p = node.into_ptr();
                ffi::PyList_SET_ITEM(lst_ptr, i as ffi::Py_ssize_t, p);
            }
            let bound = Bound::from_owned_ptr(py, lst_ptr).cast_into_unchecked::<PyList>();
            Ok((true, Some(bound)))
        },
    }
}

#[pyfunction]
fn fast_tree_index<'py>(
    py: Python<'py>,
    tree: &Bound<'py, PyAny>,
) -> PyResult<Option<(Bound<'py, PyTuple>, Bound<'py, PyDict>)>> {
    match fast_bfs_walk(py, tree, None, true)? {
        Some((true, nodes, Some(parents))) => unsafe {
            let tup_ptr = ffi::PyTuple_New(nodes.len() as ffi::Py_ssize_t);
            if tup_ptr.is_null() {
                return Err(PyErr::fetch(py));
            }
            for (i, node) in nodes.into_iter().enumerate() {
                let p = node.into_ptr();
                ffi::PyTuple_SET_ITEM(tup_ptr, i as ffi::Py_ssize_t, p);
            }
            let bound = Bound::from_owned_ptr(py, tup_ptr).cast_into_unchecked::<PyTuple>();
            Ok(Some((bound, parents)))
        },
        _ => Ok(None),
    }
}

// ============================================================================
// Zero-allocation exact structural_ast_fingerprint (v3) in Rust via PyO3
// ============================================================================

struct FpClassMeta<'py> {
    type_name: Vec<u8>,
    open_p: Vec<u8>,
    empty_r: Vec<u8>,
    fields: Vec<(Bound<'py, PyString>, Vec<u8>, bool)>,
    all_keys: Vec<(Bound<'py, PyString>, Vec<u8>)>,
    has_attrs: bool,
    is_loc_attrs: bool,
}

fn encode_scalar_str_key(s: &str) -> Vec<u8> {
    let repr_len = s.len() + 2;
    let mut out = Vec::with_capacity(12 + repr_len);
    out.extend_from_slice(b"str:");
    write_usize(&mut out, repr_len);
    out.extend_from_slice(b":'");
    out.extend_from_slice(s.as_bytes());
    out.push(b'\'');
    out
}

fn ensure_fp_meta<'py>(
    py: Python<'py>,
    tp_ptr: *mut ffi::PyTypeObject,
    t: &AstTypes<'py>,
    cache: &mut HashMap<usize, FpClassMeta<'py>>,
) -> bool {
    let key = tp_ptr as usize;
    if cache.contains_key(&key) {
        return true;
    }
    let tp_bound = unsafe { Bound::from_borrowed_ptr(py, tp_ptr as *mut ffi::PyObject) };
    let Ok(tp) = tp_bound.cast::<PyType>() else {
        return false;
    };
    if !is_stdlib_ast_type(tp) {
        return false;
    }
    let Ok(tp_name_obj) = tp.name() else {
        return false;
    };
    let type_name = tp_name_obj.to_string().into_bytes();
    let Ok(fields_obj) = tp.getattr(&t.k_fields) else {
        return false;
    };
    let Ok(fields_tup) = fields_obj.cast::<PyTuple>() else {
        return false;
    };
    let Ok(attrs_obj) = tp.getattr(&t.k_attrs) else {
        return false;
    };
    let Ok(attrs_tup) = attrs_obj.cast::<PyTuple>() else {
        return false;
    };
    let mut fields = Vec::with_capacity(fields_tup.len());
    let mut all_keys = Vec::with_capacity(fields_tup.len() + attrs_tup.len());
    for item in fields_tup.iter() {
        let Ok(ps) = item.cast_into::<PyString>() else {
            return false;
        };
        let Ok(s) = ps.to_str() else {
            return false;
        };
        if !s.is_ascii() || s.contains('\'') || s.contains('\\') {
            return false;
        }
        let def_none = match tp.getattr(&ps) {
            Ok(v) => v.is_none(),
            Err(_) => false,
        };
        let mut pref = Vec::with_capacity(s.len() + 1);
        pref.extend_from_slice(s.as_bytes());
        pref.push(b'=');
        all_keys.push((ps.clone(), encode_scalar_str_key(s)));
        fields.push((ps, pref, def_none));
    }
    let mut attr_names: Vec<String> = Vec::with_capacity(attrs_tup.len());
    for item in attrs_tup.iter() {
        let Ok(ps) = item.cast_into::<PyString>() else {
            return false;
        };
        let Ok(s) = ps.to_str() else {
            return false;
        };
        if !s.is_ascii() || s.contains('\'') || s.contains('\\') {
            return false;
        }
        attr_names.push(s.to_string());
        let enc_key = encode_scalar_str_key(s);
        all_keys.push((ps, enc_key));
    }
    let has_attrs = !attr_names.is_empty();
    let is_loc_attrs = attr_names.len() == 4
        && attr_names[0] == "lineno"
        && attr_names[1] == "col_offset"
        && attr_names[2] == "end_lineno"
        && attr_names[3] == "end_col_offset";
    let mut open_p = Vec::with_capacity(type_name.len() + 1);
    open_p.extend_from_slice(&type_name);
    open_p.push(b'(');
    let mut empty_r = Vec::with_capacity(type_name.len() + 2);
    empty_r.extend_from_slice(&type_name);
    empty_r.extend_from_slice(b"()");
    cache.insert(
        key,
        FpClassMeta {
            type_name,
            open_p,
            empty_r,
            fields,
            all_keys,
            has_attrs,
            is_loc_attrs,
        },
    );
    true
}

unsafe fn append_py_repr_ptr(py: Python<'_>, ptr: *mut ffi::PyObject, out: &mut Vec<u8>) -> bool {
    if is_none_ptr(ptr) {
        out.extend_from_slice(b"None");
        return true;
    }
    if is_exact_bool_ptr(ptr) {
        out.extend_from_slice(if ptr == ffi::Py_True() {
            b"True"
        } else {
            b"False"
        });
        return true;
    }
    if is_exact_int_ptr(ptr) {
        let mut overflow = 0i32;
        let v = ffi::PyLong_AsLongLongAndOverflow(ptr, &mut overflow);
        if overflow == 0 && ffi::PyErr_Occurred().is_null() {
            write_i64(out, v);
            return true;
        }
        ffi::PyErr_Clear();
    }
    if is_exact_str_ptr(ptr) {
        let mut size: ffi::Py_ssize_t = 0;
        let cptr = ffi::PyUnicode_AsUTF8AndSize(ptr, &mut size);
        if !cptr.is_null() {
            let bytes = std::slice::from_raw_parts(cptr as *const u8, size as usize);
            if bytes
                .iter()
                .all(|&b| (0x20..=0x7e).contains(&b) && b != b'\'' && b != b'\\')
            {
                out.push(b'\'');
                out.extend_from_slice(bytes);
                out.push(b'\'');
                return true;
            }
        } else {
            ffi::PyErr_Clear();
        }
    }
    let repr_ptr = ffi::PyObject_Repr(ptr);
    if repr_ptr.is_null() {
        ffi::PyErr_Clear();
        return false;
    }
    let mut size: ffi::Py_ssize_t = 0;
    let cptr = ffi::PyUnicode_AsUTF8AndSize(repr_ptr, &mut size);
    if !cptr.is_null() {
        let bytes = std::slice::from_raw_parts(cptr as *const u8, size as usize);
        out.extend_from_slice(bytes);
        ffi::Py_DECREF(repr_ptr);
        return true;
    }
    ffi::PyErr_Clear();
    let enc_ptr = ffi::PyUnicode_AsEncodedString(
        repr_ptr,
        CStr::from_bytes_with_nul_unchecked(b"utf-8\0").as_ptr(),
        CStr::from_bytes_with_nul_unchecked(b"surrogatepass\0").as_ptr(),
    );
    ffi::Py_DECREF(repr_ptr);
    if enc_ptr.is_null() {
        ffi::PyErr_Clear();
        return false;
    }
    let py_bytes = Bound::from_owned_ptr(py, enc_ptr);
    let ok = match py_bytes.cast::<PyBytes>() {
        Ok(b) => {
            out.extend_from_slice(b.as_bytes());
            true
        }
        Err(_) => false,
    };
    ok
}

unsafe fn append_scalar_frame_ptr(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    digest: &mut Sha256,
    scratch: &mut Vec<u8>,
) -> bool {
    let tp = Bound::from_borrowed_ptr(py, ffi::Py_TYPE(ptr) as *mut ffi::PyObject);
    let Ok(tp_type) = tp.cast::<PyType>() else {
        return false;
    };
    let Ok(tp_name_obj) = tp_type.name() else {
        return false;
    };
    let Ok(tp_name) = tp_name_obj.to_str() else {
        return false;
    };
    scratch.clear();
    if !append_py_repr_ptr(py, ptr, scratch) {
        return false;
    }
    let mut header = Vec::with_capacity(tp_name.len() + 24);
    header.extend_from_slice(tp_name.as_bytes());
    header.push(b':');
    write_usize(&mut header, scratch.len());
    header.push(b':');
    digest.update(&header);
    digest.update(scratch);
    true
}

// Keep identities alive through both passes, including objects keyed by address.
struct Pins<'py>(Vec<Bound<'py, PyAny>>);
impl<'py> Pins<'py> {
    unsafe fn keep(&mut self, py: Python<'py>, ptr: *mut ffi::PyObject) -> *mut ffi::PyObject {
        self.0.push(Bound::from_borrowed_ptr(py, ptr));
        ptr
    }
}

fn compute_subtree_sizes<'py>(
    py: Python<'py>,
    root_ptr: *mut ffi::PyObject,
    pins: &mut Pins<'py>,
    t: &AstTypes<'py>,
    meta_cache: &mut HashMap<usize, FpClassMeta<'py>>,
) -> PyResult<Option<HashMap<usize, u16>>> {
    let mut sizes: HashMap<usize, u16> = HashMap::with_capacity(256);
    struct SizeFrame {
        key: usize,
        children: Vec<*mut ffi::PyObject>,
        next_idx: usize,
        total: u16,
        depth: u16,
    }
    let mut stack: Vec<SizeFrame> = Vec::with_capacity(64);
    let ast_cls_ptr = t.ast_cls.as_ptr();
    let const_ptr = t.const_cls.as_ptr() as *mut ffi::PyTypeObject;
    let k_fields_ptr = t.k_fields.as_ptr();
    let k_attrs_ptr = t.k_attrs.as_ptr();
    let k_value_ptr = t.k_value.as_ptr();
    let k_kind_ptr = t.k_kind.as_ptr();

    let mut cyclic_list = false;
    let mut push_node = |node_ptr: *mut ffi::PyObject,
                         depth: u16,
                         sizes: &mut HashMap<usize, u16>,
                         stack: &mut Vec<SizeFrame>,
                         meta_cache: &mut HashMap<usize, FpClassMeta<'py>>|
     -> Option<Option<u16>> {
        let key = node_ptr as usize;
        if let Some(&prev) = sizes.get(&key) {
            if prev == 0 {
                return None;
            }
            return Some(Some(prev));
        }
        if depth >= 128 {
            return None;
        }
        unsafe {
            let tp_ptr = ffi::Py_TYPE(node_ptr);
            if !ensure_fp_meta(py, tp_ptr, t, meta_cache) {
                return None;
            }
            let dguard = get_instance_dict(node_ptr);
            let dptr = dguard.as_ptr();
            let meta = meta_cache.get(&(tp_ptr as usize)).unwrap();
            if dptr.is_null() {
                if meta.fields.is_empty() && !meta.has_attrs {
                    sizes.insert(key, 1);
                    return Some(Some(1));
                }
                return None;
            }
            if !dict_get_borrowed(dptr, k_fields_ptr).is_null()
                || !dict_get_borrowed(dptr, k_attrs_ptr).is_null()
            {
                return None;
            }
            if meta.fields.is_empty() {
                sizes.insert(key, 1);
                return Some(Some(1));
            }
            if tp_ptr == const_ptr {
                let val_v = dict_get_borrowed(dptr, k_value_ptr);
                let kind_v = dict_get_borrowed(dptr, k_kind_ptr);
                if !val_v.is_null()
                    && is_exact_plain_scalar_ptr(val_v)
                    && (kind_v.is_null() || is_none_ptr(kind_v))
                {
                    sizes.insert(key, 1);
                    return Some(Some(1));
                }
            }
            let mut children = Vec::new();
            for (f_py, _, _) in &meta.fields {
                let val = dict_get_borrowed(dptr, f_py.as_ptr());
                if val.is_null() {
                    if ffi::PyObject_HasAttr(node_ptr, f_py.as_ptr()) == 1 {
                        return None;
                    }
                    continue;
                }
                if is_none_ptr(val) || is_exact_str_ptr(val) {
                    continue;
                }
                if is_exact_list_ptr(val) {
                    let n = ffi::PyList_GET_SIZE(val);
                    for i in 0..n {
                        let item = ffi::PyList_GET_ITEM(val, i);
                        if ffi::PyList_Check(item) != 0 {
                            cyclic_list = item == val;
                            return None;
                        }
                        if is_ast_ptr(item, ast_cls_ptr) {
                            if pins.0.len() >= MAX_NATIVE_NODES {
                                return None;
                            }
                            children.push(pins.keep(py, item));
                        }
                    }
                } else if is_ast_ptr(val, ast_cls_ptr) {
                    children.push(pins.keep(py, val));
                } else if ffi::PyList_Check(val) != 0 {
                    return None;
                }
            }
            if children.is_empty() {
                sizes.insert(key, 1);
                return Some(Some(1));
            }
            sizes.insert(key, 0);
            stack.push(SizeFrame {
                key,
                children,
                next_idx: 0,
                total: 1,
                depth,
            });
            Some(None)
        }
    };

    let unsupported = |cycle| {
        if cycle {
            Err(PyValueError::new_err("cyclic AST structural fields"))
        } else {
            Ok(None)
        }
    };
    if push_node(root_ptr, 0, &mut sizes, &mut stack, meta_cache).is_none() {
        return unsupported(cyclic_list);
    }
    let mut steps = 0usize;
    while let Some(top) = stack.last_mut() {
        steps += 1;
        if (steps & 4095) == 0 {
            py.check_signals()?;
        }
        if top.next_idx < top.children.len() {
            let child = top.children[top.next_idx];
            let next_depth = top.depth + 1;
            top.next_idx += 1;
            match push_node(child, next_depth, &mut sizes, &mut stack, meta_cache) {
                None => return unsupported(cyclic_list),
                Some(Some(sz)) => {
                    let top_again = stack.last_mut().unwrap();
                    top_again.total = top_again.total.saturating_add(sz).min(129);
                }
                Some(None) => {}
            }
        } else {
            let finished = stack.pop().unwrap();
            let capped = finished.total.min(129);
            sizes.insert(finished.key, capped);
            if let Some(parent) = stack.last_mut() {
                parent.total = parent.total.saturating_add(capped).min(129);
            }
        }
    }
    Ok(Some(sizes))
}

unsafe fn emit_bounded_dump<'py>(
    py: Python<'py>,
    root_ptr: *mut ffi::PyObject,
    show_none: bool,
    t: &AstTypes<'py>,
    meta_cache: &mut HashMap<usize, FpClassMeta<'py>>,
    out: &mut Vec<u8>,
) -> bool {
    enum DumpOp {
        Lit(&'static [u8]),
        FieldPref(usize, usize), // (tp_key, field_idx)
        LocTail(bool, i64, i64, i64, i64),
        Val(*mut ffi::PyObject),
    }
    let mut pins = Pins(Vec::new());
    let mut ops: Vec<DumpOp> = Vec::with_capacity(64);
    ops.push(DumpOp::Val(root_ptr));
    let ast_cls_ptr = t.ast_cls.as_ptr();
    let k_fields_ptr = t.k_fields.as_ptr();
    let k_attrs_ptr = t.k_attrs.as_ptr();
    let k_ln = t.k_lineno.as_ptr();
    let k_co = t.k_col_offset.as_ptr();
    let k_eln = t.k_end_lineno.as_ptr();
    let k_eco = t.k_end_col_offset.as_ptr();

    while let Some(op) = ops.pop() {
        if pins.0.len() > MAX_NATIVE_NODES {
            return false;
        }
        match op {
            DumpOp::Lit(b) => out.extend_from_slice(b),
            DumpOp::FieldPref(tp_k, f_idx) => {
                let meta = meta_cache.get(&tp_k).unwrap();
                out.extend_from_slice(&meta.fields[f_idx].1);
            }
            DumpOp::LocTail(leading_comma, ln, co, eln, eco) => {
                if leading_comma {
                    out.extend_from_slice(b", lineno=");
                } else {
                    out.extend_from_slice(b"lineno=");
                }
                write_i64(out, ln);
                out.extend_from_slice(b", col_offset=");
                write_i64(out, co);
                out.extend_from_slice(b", end_lineno=");
                write_i64(out, eln);
                out.extend_from_slice(b", end_col_offset=");
                write_i64(out, eco);
                out.push(b')');
            }
            DumpOp::Val(val) => {
                if is_none_ptr(val)
                    || is_exact_bool_ptr(val)
                    || is_exact_int_ptr(val)
                    || is_exact_str_ptr(val)
                {
                    if !append_py_repr_ptr(py, val, out) {
                        return false;
                    }
                    continue;
                }
                if is_exact_list_ptr(val) {
                    out.push(b'[');
                    ops.push(DumpOp::Lit(b"]"));
                    let n = ffi::PyList_GET_SIZE(val);
                    if n as usize > MAX_NATIVE_NODES.saturating_sub(pins.0.len()) {
                        return false;
                    }
                    for i in (0..n).rev() {
                        let child = ffi::PyList_GET_ITEM(val, i);
                        if ffi::PyList_Check(child) != 0 {
                            return false;
                        }
                        ops.push(DumpOp::Val(pins.keep(py, child)));
                        if i > 0 {
                            ops.push(DumpOp::Lit(b", "));
                        }
                    }
                    continue;
                }
                if !is_ast_ptr(val, ast_cls_ptr) {
                    if ffi::PyList_Check(val) != 0 {
                        return false;
                    }
                    if !append_py_repr_ptr(py, val, out) {
                        return false;
                    }
                    continue;
                }
                let tp_ptr = ffi::Py_TYPE(val);
                let tp_key = tp_ptr as usize;
                if !ensure_fp_meta(py, tp_ptr, t, meta_cache) {
                    return false;
                }
                let dguard = get_instance_dict(val);
                let dptr = dguard.as_ptr();
                let meta = meta_cache.get(&tp_key).unwrap();
                if dptr.is_null() {
                    if meta.fields.is_empty() && !meta.has_attrs {
                        out.extend_from_slice(&meta.empty_r);
                        continue;
                    }
                    return false;
                }
                if !dict_get_borrowed(dptr, k_fields_ptr).is_null()
                    || !dict_get_borrowed(dptr, k_attrs_ptr).is_null()
                {
                    return false;
                }
                if meta.fields.is_empty() && !meta.has_attrs {
                    out.extend_from_slice(&meta.empty_r);
                    continue;
                }
                let mut loc_vals: Option<(i64, i64, i64, i64)> = None;
                if meta.has_attrs {
                    if !meta.is_loc_attrs {
                        return false;
                    }
                    let ln = dict_get_borrowed(dptr, k_ln);
                    let co = dict_get_borrowed(dptr, k_co);
                    let eln = dict_get_borrowed(dptr, k_eln);
                    let eco = dict_get_borrowed(dptr, k_eco);
                    if ln.is_null()
                        || co.is_null()
                        || eln.is_null()
                        || eco.is_null()
                        || !is_exact_int_ptr(ln)
                        || !is_exact_int_ptr(co)
                        || !is_exact_int_ptr(eln)
                        || !is_exact_int_ptr(eco)
                    {
                        return false;
                    }
                    let (mut o1, mut o2, mut o3, mut o4) = (0i32, 0i32, 0i32, 0i32);
                    let ln_i = ffi::PyLong_AsLongLongAndOverflow(ln, &mut o1);
                    let co_i = ffi::PyLong_AsLongLongAndOverflow(co, &mut o2);
                    let eln_i = ffi::PyLong_AsLongLongAndOverflow(eln, &mut o3);
                    let eco_i = ffi::PyLong_AsLongLongAndOverflow(eco, &mut o4);
                    if (o1 | o2 | o3 | o4) != 0 || !ffi::PyErr_Occurred().is_null() {
                        ffi::PyErr_Clear();
                        return false;
                    }
                    loc_vals = Some((ln_i, co_i, eln_i, eco_i));
                }
                out.extend_from_slice(&meta.open_p);
                let mut emitted: Vec<(usize, *mut ffi::PyObject)> =
                    Vec::with_capacity(meta.fields.len());
                for (f_idx, (f_py, _, is_def)) in meta.fields.iter().enumerate() {
                    let fv = dict_get_borrowed(dptr, f_py.as_ptr());
                    if fv.is_null() {
                        // Missing field -> bail out cleanly to Python getattr/ast.dump.
                        return false;
                    }
                    if is_none_ptr(fv) && !show_none && *is_def {
                        continue;
                    }
                    emitted.push((f_idx, pins.keep(py, fv)));
                }
                match loc_vals {
                    Some((ln_i, co_i, eln_i, eco_i)) => {
                        ops.push(DumpOp::LocTail(
                            !emitted.is_empty(),
                            ln_i,
                            co_i,
                            eln_i,
                            eco_i,
                        ));
                    }
                    None => ops.push(DumpOp::Lit(b")")),
                }
                let n_f = emitted.len();
                for i in (0..n_f).rev() {
                    let (f_idx, fv) = emitted[i];
                    ops.push(DumpOp::Val(fv));
                    ops.push(DumpOp::FieldPref(tp_key, f_idx));
                    if i > 0 {
                        ops.push(DumpOp::Lit(b", "));
                    }
                }
            }
        }
    }
    true
}

#[pyfunction]
fn structural_ast_fingerprint<'py>(
    py: Python<'py>,
    tree: &Bound<'py, PyAny>,
    show_none: bool,
) -> PyResult<Option<String>> {
    let t = AstTypes::load(py)?;
    let ast_cls_ptr = t.ast_cls.as_ptr();
    let tree_ptr = tree.as_ptr();
    if unsafe { !is_ast_ptr(tree_ptr, ast_cls_ptr) } {
        return Ok(None);
    }
    let mut meta_cache: HashMap<usize, FpClassMeta<'py>> = HashMap::with_capacity(64);
    let mut pins = Pins(Vec::new());
    let Some(sizes) = compute_subtree_sizes(py, tree_ptr, &mut pins, &t, &mut meta_cache)? else {
        return Ok(None);
    };

    enum FrameItem {
        KeyRef(usize, usize), // (tp_key, all_keys_idx)
        Val(*mut ffi::PyObject),
    }
    struct HashFrame {
        items: Vec<FrameItem>,
        next_idx: usize,
        digest: Sha256,
        identity: Option<usize>,
    }

    let mut memo: HashMap<usize, [u8; 32]> = HashMap::with_capacity(512);
    let mut active: HashSet<usize> = HashSet::with_capacity(64);
    let mut root_digest = Sha256::new();
    root_digest.update(b"factory.structural-ast-digest.v3\0");
    let mut frames = vec![HashFrame {
        items: vec![FrameItem::Val(tree_ptr)],
        next_idx: 0,
        digest: root_digest,
        identity: None,
    }];
    let mut dump_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut scalar_buf: Vec<u8> = Vec::with_capacity(128);
    let mut final_hash: [u8; 32] = [0u8; 32];
    let k_fields_ptr = t.k_fields.as_ptr();
    let k_attrs_ptr = t.k_attrs.as_ptr();

    let mut fp_steps = 0usize;
    while let Some(top) = frames.last_mut() {
        fp_steps += 1;
        if (fp_steps & 4095) == 0 {
            py.check_signals()?;
        }
        if top.next_idx >= top.items.len() {
            let finished = frames.pop().unwrap();
            let res: [u8; 32] = finished.digest.finalize().into();
            if let Some(id_key) = finished.identity {
                active.remove(&id_key);
                if memo.len() > 512 {
                    memo.clear();
                }
                memo.insert(id_key, res);
            }
            if let Some(parent) = frames.last_mut() {
                parent.digest.update(res);
            } else {
                final_hash = res;
            }
            continue;
        }
        let item = match top.items[top.next_idx] {
            FrameItem::KeyRef(tp_k, k_idx) => {
                top.next_idx += 1;
                let enc = &meta_cache.get(&tp_k).unwrap().all_keys[k_idx].1;
                top.digest.update(enc);
                continue;
            }
            FrameItem::Val(v) => {
                top.next_idx += 1;
                v
            }
        };
        unsafe {
            let is_list = is_exact_list_ptr(item);
            let is_ast = !is_list && is_ast_ptr(item, ast_cls_ptr);
            if !is_list && !is_ast && ffi::PyList_Check(item) != 0 {
                return Ok(None);
            }
            if is_ast || is_list {
                let id_key = item as usize;
                if let Some(&cached) = memo.get(&id_key) {
                    top.digest.update(cached);
                    continue;
                }
                if active.contains(&id_key) {
                    return Ok(None);
                }
                if is_ast && sizes.get(&id_key).copied().unwrap_or(129) <= 128 {
                    dump_buf.clear();
                    dump_buf.extend_from_slice(b"BOUNDED_DUMP\0");
                    if !emit_bounded_dump(py, item, show_none, &t, &mut meta_cache, &mut dump_buf) {
                        return Ok(None);
                    }
                    let leaf: [u8; 32] = Sha256::digest(&dump_buf).into();
                    if memo.len() > 512 {
                        memo.clear();
                    }
                    memo.insert(id_key, leaf);
                    top.digest.update(leaf);
                    continue;
                }
                active.insert(id_key);
                if is_ast {
                    let tp_ptr = ffi::Py_TYPE(item);
                    let tp_key = tp_ptr as usize;
                    if !ensure_fp_meta(py, tp_ptr, &t, &mut meta_cache) {
                        return Ok(None);
                    }
                    let dguard = get_instance_dict(item);
                    let dptr = dguard.as_ptr();
                    if dptr.is_null() {
                        return Ok(None);
                    }
                    if !dict_get_borrowed(dptr, k_fields_ptr).is_null()
                        || !dict_get_borrowed(dptr, k_attrs_ptr).is_null()
                    {
                        return Ok(None);
                    }
                    let meta = meta_cache.get(&tp_key).unwrap();
                    let mut child_digest = Sha256::new();
                    child_digest.update(&meta.type_name);
                    child_digest.update(b"\0");
                    let mut child_items = Vec::with_capacity(meta.all_keys.len() * 2);
                    for (k_idx, (k_py, _)) in meta.all_keys.iter().enumerate() {
                        let fv = dict_get_borrowed(dptr, k_py.as_ptr());
                        if !fv.is_null() {
                            child_items.push(FrameItem::KeyRef(tp_key, k_idx));
                            child_items.push(FrameItem::Val(pins.keep(py, fv)));
                        } else if ffi::PyObject_HasAttr(item, k_py.as_ptr()) == 1 {
                            return Ok(None);
                        }
                    }
                    frames.push(HashFrame {
                        items: child_items,
                        next_idx: 0,
                        digest: child_digest,
                        identity: Some(id_key),
                    });
                } else {
                    let n = ffi::PyList_GET_SIZE(item);
                    if n as usize > MAX_NATIVE_NODES {
                        return Ok(None);
                    }
                    let mut child_digest = Sha256::new();
                    child_digest.update(b"list\0");
                    let mut child_items = Vec::with_capacity(n as usize);
                    for i in 0..n {
                        child_items
                            .push(FrameItem::Val(pins.keep(py, ffi::PyList_GET_ITEM(item, i))));
                    }
                    frames.push(HashFrame {
                        items: child_items,
                        next_idx: 0,
                        digest: child_digest,
                        identity: Some(id_key),
                    });
                }
            } else if !append_scalar_frame_ptr(py, item, &mut top.digest, &mut scalar_buf) {
                return Ok(None);
            }
        }
    }
    Ok(Some(hex_32(&final_hash)))
}

#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pyfunction]
fn sha256_files_parallel(py: Python<'_>, paths: Vec<String>) -> Vec<(String, Option<String>)> {
    py.detach(|| {
        paths
            .into_par_iter()
            .map(|p| {
                let res = catch_unwind(AssertUnwindSafe(|| {
                    fs::read(&p).ok().map(|b| hex_sha256(&b))
                }))
                .unwrap_or(None);
                (p, res)
            })
            .collect()
    })
}

#[pyfunction]
fn python_file_stats_parallel(
    py: Python<'_>,
    paths: Vec<String>,
) -> Vec<(String, Option<(usize, String)>)> {
    py.detach(|| {
        paths
            .into_par_iter()
            .map(|p| {
                let res = catch_unwind(AssertUnwindSafe(|| {
                    fs::read(&p).ok().map(|b| (count_lines(&b), hex_sha256(&b)))
                }))
                .unwrap_or(None);
                (p, res)
            })
            .collect()
    })
}

#[pyfunction]
fn scan_text_signals_parallel(py: Python<'_>, paths: Vec<String>) -> Vec<(String, usize, String)> {
    py.detach(|| {
        paths
            .into_par_iter()
            .flat_map_iter(|p| {
                let mut hits = Vec::new();
                if let Ok(raw) = fs::read(&p) {
                    if raw.len() <= 262_144 {
                        let text = String::from_utf8_lossy(&raw);
                        for (idx, line) in text.lines().enumerate() {
                            if let Some(tag) = detect_line_signal(line) {
                                hits.push((p.clone(), idx + 1, tag.to_string()));
                            }
                        }
                    }
                }
                hits
            })
            .collect()
    })
}

const MAX_SIDECAR_LAYOUT: usize = 256;

// Called only with exact Unicode keys. Non-ASCII keys use the full UTF-8 check.
unsafe fn may_be_sidecar(key: *mut ffi::PyObject) -> bool {
    ffi::PyUnicode_IS_ASCII(key) == 0
        || (ffi::PyUnicode_GET_LENGTH(key) > 0 && *ffi::PyUnicode_DATA(key).cast::<u8>() == b'_')
}

fn collect_sidecars<'py>(
    py: Python<'py>,
    attrs: &OwnedDict,
    remove: &mut Vec<Bound<'py, PyAny>>,
) -> PyResult<()> {
    // A callback may have grown the dictionary since preflight.
    if unsafe { ffi::PyDict_Size(attrs.as_ptr()) } as usize > remove.capacity() {
        return Err(PyValueError::new_err("AST layout grew during cleanup"));
    }
    unsafe {
        let mut pos = 0;
        let mut key = std::ptr::null_mut();
        while ffi::PyDict_Next(attrs.as_ptr(), &mut pos, &mut key, std::ptr::null_mut()) != 0 {
            if !is_exact_str_ptr(key) {
                return Err(PyValueError::new_err(
                    "AST dictionary changed during cleanup",
                ));
            }
            if !may_be_sidecar(key) {
                continue;
            }
            let mut size = 0;
            let ptr = ffi::PyUnicode_AsUTF8AndSize(key, &mut size);
            if ptr.is_null() {
                return Err(PyErr::fetch(py));
            }
            let name = std::slice::from_raw_parts(ptr.cast::<u8>(), size as usize);
            if (name.starts_with(b"_oracle_")
                || name.starts_with(b"_scan_")
                || name.starts_with(b"_security_")
                || name.starts_with(b"_implementation_")
                || name.starts_with(b"_db_"))
                && name != b"_oracle_source_lines"
                && name != b"_oracle_source_sha256"
            {
                remove.push(Bound::from_borrowed_ptr(py, key));
            }
        }
    }
    Ok(())
}

#[pyfunction]
fn clear_ast_sidecars(py: Python<'_>, tree: &Bound<'_, PyAny>, enroll: bool) -> PyResult<bool> {
    let Some((true, nodes, _)) = fast_bfs_walk(py, tree, None, false)? else {
        return Ok(false);
    };
    let ast = py.import("ast")?;
    let stmt = ast.getattr("stmt")?;
    let bound_names = PyString::intern(py, "_scan_bound_names");
    let mut types = HashSet::new();
    let mut largest = 0;
    let mut needs_cleanup = enroll;
    let mut may_release_objects = false;
    // Reject unsupported layouts before any mutation. Keep the whole walk alive
    // while deletions can release objects and invoke Python finalizers.
    for node in &nodes {
        let ty = node.get_type();
        if types.insert(ty.as_ptr()) && !ast.getattr(ty.name()?).is_ok_and(|cls| cls.is(&ty)) {
            return Ok(false);
        }
        let attrs = unsafe { get_instance_dict(node.as_ptr()) };
        if attrs.as_ptr().is_null() {
            return Ok(false);
        }
        largest = largest.max(unsafe { ffi::PyDict_Size(attrs.as_ptr()) } as usize);
        if largest > MAX_SIDECAR_LAYOUT {
            return Ok(false);
        }
        // No Python callbacks while iterating borrowed keys.
        unsafe {
            let mut pos = 0;
            let mut key = std::ptr::null_mut();
            let mut value = std::ptr::null_mut();
            while ffi::PyDict_Next(attrs.as_ptr(), &mut pos, &mut key, &mut value) != 0 {
                if !is_exact_str_ptr(key) {
                    return Ok(false);
                }
                if !may_be_sidecar(key) {
                    continue;
                }
                needs_cleanup = true;
                if !ffi::PyType_GetSlot(ffi::Py_TYPE(value), ffi::Py_tp_finalize).is_null() {
                    return Ok(false);
                }
                // Exact built-in scalars cannot own nested Python finalizers.
                may_release_objects |= !is_exact_plain_scalar_ptr(value);
                if ffi::PyUnicode_AsUTF8AndSize(key, std::ptr::null_mut()).is_null() {
                    let error = PyErr::fetch(py);
                    if error.is_instance_of::<pyo3::exceptions::PyUnicodeEncodeError>(py) {
                        return Ok(false);
                    }
                    return Err(error);
                }
            }
        }
    }
    // Only early-out when the entire tree had no candidate keys and no
    // enrollment was requested. A mutating pass always gets post-checked.
    if !needs_cleanup {
        return Ok(true);
    }
    let mut remove = Vec::new();
    if remove.try_reserve_exact(largest + 1).is_err() {
        return Ok(false);
    }
    for node in &nodes {
        let attrs = unsafe { get_instance_dict(node.as_ptr()) };
        if attrs.as_ptr().is_null() {
            return Err(PyValueError::new_err(
                "AST dictionary changed during cleanup",
            ));
        }
        collect_sidecars(py, &attrs, &mut remove)?;
        let enroll_node = enroll && node.is_instance(&stmt)?;
        if remove.is_empty() && !enroll_node {
            continue;
        }
        let dict = unsafe { Bound::from_borrowed_ptr(py, attrs.as_ptr()) }.cast_into::<PyDict>()?;
        for key in remove.drain(..) {
            dict.del_item(&key)?;
        }
        if unsafe { get_instance_dict(node.as_ptr()) }.as_ptr() != attrs.as_ptr() {
            return Err(PyValueError::new_err(
                "AST dictionary replaced during cleanup",
            ));
        }
        if enroll_node {
            dict.set_item(&bound_names, py.None())?;
        }
    }
    // Dropping a container can invoke a nested finalizer that replaces a
    // statement or grows the tree. Bound the second walk to the original
    // count and compare identities while the original nodes are still held.
    if may_release_objects {
        let Some((true, current, _)) = fast_bfs_walk(py, tree, Some(nodes.len()), false)? else {
            return Err(PyValueError::new_err("AST tree changed during cleanup"));
        };
        if current.len() != nodes.len() || current.iter().zip(&nodes).any(|(a, b)| !a.is(b)) {
            return Err(PyValueError::new_err("AST tree changed during cleanup"));
        }
    }
    // Also reject reinjected sidecars on nodes already processed.
    for node in &nodes {
        let attrs = unsafe { get_instance_dict(node.as_ptr()) };
        if attrs.as_ptr().is_null() {
            return Err(PyValueError::new_err(
                "AST dictionary changed during cleanup",
            ));
        }
        collect_sidecars(py, &attrs, &mut remove)?;
        if enroll && node.is_instance(&stmt)? {
            let value = unsafe { dict_get_borrowed(attrs.as_ptr(), bound_names.as_ptr()) };
            if value != unsafe { ffi::Py_None() } || remove.len() != 1 {
                return Err(PyValueError::new_err(
                    "AST enrollment changed during cleanup",
                ));
            }
        } else if !remove.is_empty() {
            return Err(PyValueError::new_err("AST sidecars changed during cleanup"));
        }
        remove.clear();
    }
    Ok(true)
}

#[pymodule(gil_used = true)]
fn _cf_fast(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_files_parallel, m)?)?;
    m.add_function(wrap_pyfunction!(python_file_stats_parallel, m)?)?;
    m.add_function(wrap_pyfunction!(scan_text_signals_parallel, m)?)?;
    m.add_function(wrap_pyfunction!(fast_ast_nodes, m)?)?;
    m.add_function(wrap_pyfunction!(clear_ast_sidecars, m)?)?;
    m.add_function(wrap_pyfunction!(fast_tree_index, m)?)?;
    m.add_function(wrap_pyfunction!(structural_ast_fingerprint, m)?)?;
    Ok(())
}
