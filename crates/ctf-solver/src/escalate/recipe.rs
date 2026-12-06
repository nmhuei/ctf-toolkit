use std::collections::{BTreeMap, HashSet};

use ctf_core::error::{CtfError, CtfResult};
use serde_json::Value;

use super::{EscalateTask, EscalateVerdict, PolicyMode, fail_verdict, ok_verdict};

const DEFAULT_RECIPE_ALLOWED_IMPORTS: &[&str] = &[
    "math",
    "hashlib",
    "hmac",
    "itertools",
    "functools",
    "collections",
    "fractions",
    "decimal",
    "struct",
    "binascii",
    "zlib",
    "re",
    "bisect",
    "heapq",
    "array",
    "typing",
    "base64",
    "json",
    "html",
    "codecs",
    "string",
    "numbers",
    "cmath",
    "statistics",
    "dataclasses",
    "enum",
    "copy",
    "random",
    "operator",
];

const ALWAYS_BANNED_RECIPE_IMPORTS: &[&str] = &[
    "os",
    "sys",
    "socket",
    "socketserver",
    "http",
    "urllib",
    "urllib3",
    "aiohttp",
    "xmlrpc",
    "imaplib",
    "poplib",
    "ctypes",
    "importlib",
    "subprocess",
    "shutil",
    "pathlib",
    "io",
    "_io",
    "posix",
    "nt",
    "_posixsubprocess",
    "builtins",
    "pickle",
    "marshal",
    "tempfile",
    "glob",
    "pty",
    "fcntl",
    "signal",
    "inspect",
    "gc",
    "code",
    "runpy",
    "pdb",
    "pydoc",
    "sqlite3",
    "webbrowser",
    "ftplib",
    "smtplib",
    "ssl",
    "asyncio",
    "multiprocessing",
    "threading",
    "concurrent",
    "cffi",
    "requests",
    "httpx",
    "pwn",
    "pwnlib",
    "zipfile",
    "tarfile",
    "gzip",
    "bz2",
    "lzma",
    "mmap",
    "zipimport",
    "pkgutil",
    "linecache",
    "shelve",
    "dbm",
    "venv",
    "ensurepip",
    "py_compile",
    "compileall",
    "timeit",
    "doctest",
    "resource",
    "termios",
];

const BANNED_RECIPE_NAMES: &[&str] = &[
    "eval",
    "exec",
    "compile",
    "open",
    "__import__",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "dir",
    "breakpoint",
    "input",
    "memoryview",
    "type",
    "object",
    "super",
    "classmethod",
    "staticmethod",
    "property",
    "attrgetter",
    "methodcaller",
    "Formatter",
    "Template",
];

const SAFE_RECIPE_DECORATORS: &[&str] = &["staticmethod", "classmethod", "property"];

const SAFE_RECIPE_METHOD_DUNDERS: &[&str] = &[
    "__init__",
    "__add__",
    "__radd__",
    "__sub__",
    "__rsub__",
    "__mul__",
    "__rmul__",
    "__floordiv__",
    "__mod__",
    "__pow__",
    "__neg__",
    "__pos__",
    "__abs__",
    "__eq__",
    "__ne__",
    "__lt__",
    "__le__",
    "__gt__",
    "__ge__",
    "__and__",
    "__or__",
    "__xor__",
    "__lshift__",
    "__rshift__",
    "__len__",
    "__getitem__",
    "__iter__",
    "__hash__",
    "__repr__",
    "__str__",
];

const FORBIDDEN_RECIPE_ATTR_PREFIXES: &[&str] = &["gi_", "cr_", "ag_", "tb_", "func_"];

const FORBIDDEN_RECIPE_ATTR_EXACT: &[&str] = &[
    "format",
    "format_map",
    "attrgetter",
    "methodcaller",
    "Formatter",
    "Template",
    "im_func",
    "im_self",
    "im_class",
    "cell_contents",
    "mro",
    "subclasses",
    "f_back",
    "f_builtins",
    "f_code",
    "f_globals",
    "f_lasti",
    "f_lineno",
    "f_locals",
    "f_trace",
    "f_trace_lines",
    "f_trace_opcodes",
    "co_code",
    "co_consts",
    "co_names",
    "co_varnames",
    "co_freevars",
    "co_cellvars",
    "co_filename",
    "co_firstlineno",
    "co_flags",
    "co_argcount",
    "co_lnotab",
    "co_positions",
    "open",
    "EncodedFile",
    "StreamReader",
    "StreamWriter",
    "StreamRecoder",
    "getreader",
    "getwriter",
];

fn is_dunder_ident(ident: &str) -> bool {
    ident.starts_with("__") || (ident.len() >= 4 && ident.starts_with("__") && ident.ends_with("__"))
}

fn is_forbidden_recipe_attr(attr: &str) -> bool {
    is_dunder_ident(attr)
        || FORBIDDEN_RECIPE_ATTR_EXACT.contains(&attr)
        || FORBIDDEN_RECIPE_ATTR_PREFIXES
            .iter()
            .any(|prefix| attr.starts_with(prefix))
}

macro_rules! push_recipe_type_params {
    ($tp_opt:expr, $expr_stack:expr) => {
        if let Some(tp) = $tp_opt {
            for param in &tp.type_params {
                if let Some(tv) = param.as_type_var() {
                    if let Some(bound) = &tv.bound {
                        $expr_stack.push(bound.as_ref());
                    }
                    if let Some(def) = &tv.default {
                        $expr_stack.push(def.as_ref());
                    }
                } else if let Some(tvt) = param.as_type_var_tuple() {
                    if let Some(def) = &tvt.default {
                        $expr_stack.push(def.as_ref());
                    }
                } else if let Some(ps) = param.as_param_spec() {
                    if let Some(def) = &ps.default {
                        $expr_stack.push(def.as_ref());
                    }
                }
            }
        }
    };
}

macro_rules! push_recipe_pattern {
    ($root_pat:expr, $expr_stack:expr, $violations:expr) => {
        let mut pat_stack = vec![$root_pat];
        while let Some(pat) = pat_stack.pop() {
            if let Some(mv) = pat.as_match_value() {
                $expr_stack.push(mv.value.as_ref());
            } else if let Some(ms) = pat.as_match_sequence() {
                for p in ms.patterns.iter().rev() {
                    pat_stack.push(p);
                }
            } else if let Some(mm) = pat.as_match_mapping() {
                for k in &mm.keys {
                    $expr_stack.push(k);
                }
                for p in mm.patterns.iter().rev() {
                    pat_stack.push(p);
                }
                if let Some(rest) = &mm.rest {
                    let ident = rest.as_str();
                    if is_dunder_ident(ident) || BANNED_RECIPE_NAMES.contains(&ident) {
                        $violations.push(format!("forbidden match mapping binding `{ident}`"));
                    }
                }
            } else if let Some(mc) = pat.as_match_class() {
                $expr_stack.push(mc.cls.as_ref());
                for p in mc.arguments.patterns.iter().rev() {
                    pat_stack.push(p);
                }
                for kw in mc.arguments.keywords.iter().rev() {
                    let attr = kw.attr.as_str();
                    if is_forbidden_recipe_attr(attr) {
                        $violations.push(format!(
                            "forbidden match class attribute `{attr}`"
                        ));
                    }
                    pat_stack.push(&kw.pattern);
                }
            } else if let Some(ms) = pat.as_match_star() {
                if let Some(name) = &ms.name {
                    let ident = name.as_str();
                    if is_dunder_ident(ident) || BANNED_RECIPE_NAMES.contains(&ident) {
                        $violations.push(format!("forbidden match star binding `{ident}`"));
                    }
                }
            } else if let Some(ma) = pat.as_match_as() {
                if let Some(name) = &ma.name {
                    let ident = name.as_str();
                    if is_dunder_ident(ident) || BANNED_RECIPE_NAMES.contains(&ident) {
                        $violations.push(format!("forbidden match binding `{ident}`"));
                    }
                }
                if let Some(inner) = &ma.pattern {
                    pat_stack.push(inner.as_ref());
                }
            } else if let Some(mo) = pat.as_match_or() {
                for p in mo.patterns.iter().rev() {
                    pat_stack.push(p);
                }
            }
        }
    };
}

macro_rules! push_recipe_format_spec {
    ($spec:expr, $expr_stack:expr) => {
        let mut spec_stack = vec![$spec];
        while let Some(cur_spec) = spec_stack.pop() {
            for elem in &cur_spec.elements {
                if let Some(inner_interp) = elem.as_interpolation() {
                    $expr_stack.push(inner_interp.expression.as_ref());
                    if let Some(nested) = &inner_interp.format_spec {
                        spec_stack.push(nested.as_ref());
                    }
                }
            }
        }
    };
}

pub fn audit_python_recipe_ast(
    source: &str,
    extra_allowed_imports: &[String],
) -> CtfResult<Vec<String>> {
    let parsed = ruff_python_parser::parse_module(source)
        .map_err(|e| CtfError::validation("candidate.code", format!("python syntax error: {e}")))?;

    let mut allowed: HashSet<&str> = DEFAULT_RECIPE_ALLOWED_IMPORTS.iter().copied().collect();
    for item in extra_allowed_imports {
        let root = item.split('.').next().unwrap_or(item.as_str());
        if !ALWAYS_BANNED_RECIPE_IMPORTS.contains(&root) {
            allowed.insert(root);
        }
    }

    let mut violations: Vec<String> = Vec::new();
    let mut stmt_stack: Vec<_> = parsed.suite().iter().rev().collect();
    let mut expr_stack = Vec::new();

    while let Some(stmt) = stmt_stack.pop() {
        if let Some(imp) = stmt.as_import_stmt() {
            for alias in &imp.names {
                let root = alias
                    .name
                    .as_str()
                    .split('.')
                    .next()
                    .unwrap_or(alias.name.as_str());
                if ALWAYS_BANNED_RECIPE_IMPORTS.contains(&root) || !allowed.contains(root) {
                    violations.push(format!("disallowed import `{}`", alias.name.as_str()));
                }
            }
        } else if let Some(imp_from) = stmt.as_import_from_stmt() {
            if imp_from.level > 0 {
                violations.push(String::from("relative imports are forbidden"));
            }
            match &imp_from.module {
                Some(module) => {
                    let root = module
                        .as_str()
                        .split('.')
                        .next()
                        .unwrap_or(module.as_str());
                    if ALWAYS_BANNED_RECIPE_IMPORTS.contains(&root) || !allowed.contains(root) {
                        violations.push(format!("disallowed import from `{}`", module.as_str()));
                    }
                }
                None => violations.push(String::from("relative import without module is forbidden")),
            }
            for alias in &imp_from.names {
                let imported = alias.name.as_str();
                if imported == "*" {
                    violations.push(String::from("wildcard imports are forbidden"));
                }
                if is_forbidden_recipe_attr(imported) || BANNED_RECIPE_NAMES.contains(&imported) {
                    violations.push(format!("disallowed imported symbol `{imported}`"));
                }
            }
        } else if stmt.as_ipy_escape_command_stmt().is_some() {
            violations.push(String::from("ipython shell escape commands are forbidden"));
        } else if let Some(f) = stmt.as_function_def_stmt() {
            let fn_name = f.name.as_str();
            if is_dunder_ident(fn_name) && !SAFE_RECIPE_METHOD_DUNDERS.contains(&fn_name) {
                violations.push(format!("dunder function `{fn_name}` is forbidden"));
            }
            for d in &f.decorator_list {
                if let Some(name) = d.expression.as_name_expr()
                    && SAFE_RECIPE_DECORATORS.contains(&name.id.as_str())
                {
                    continue;
                }
                expr_stack.push(&d.expression);
            }
            push_recipe_type_params!(&f.type_params, expr_stack);
            for param in f.parameters.iter() {
                if is_dunder_ident(param.name().as_str()) {
                    violations.push(format!(
                        "dunder parameter `{}` is forbidden",
                        param.name().as_str()
                    ));
                }
                if let Some(ann) = param.annotation() {
                    expr_stack.push(ann);
                }
                if let Some(def) = param.default() {
                    expr_stack.push(def);
                }
            }
            if let Some(ret) = &f.returns {
                expr_stack.push(ret.as_ref());
            }
            for s in f.body.iter().rev() {
                stmt_stack.push(s);
            }
        } else if let Some(c) = stmt.as_class_def_stmt() {
            if is_dunder_ident(c.name.as_str()) {
                violations.push(format!("dunder class `{}` is forbidden", c.name.as_str()));
            }
            for d in &c.decorator_list {
                expr_stack.push(&d.expression);
            }
            push_recipe_type_params!(&c.type_params, expr_stack);
            if let Some(args) = &c.arguments {
                for a in &args.args {
                    expr_stack.push(a);
                }
                for kw in &args.keywords {
                    expr_stack.push(&kw.value);
                }
            }
            for s in c.body.iter().rev() {
                stmt_stack.push(s);
            }
        } else if let Some(ta) = stmt.as_type_alias_stmt() {
            push_recipe_type_params!(&ta.type_params, expr_stack);
            expr_stack.push(ta.name.as_ref());
            expr_stack.push(ta.value.as_ref());
        } else if let Some(r) = stmt.as_return_stmt() {
            if let Some(v) = &r.value {
                expr_stack.push(v.as_ref());
            }
        } else if let Some(d) = stmt.as_delete_stmt() {
            for t in &d.targets {
                expr_stack.push(t);
            }
        } else if let Some(a) = stmt.as_assign_stmt() {
            for t in &a.targets {
                expr_stack.push(t);
            }
            expr_stack.push(a.value.as_ref());
        } else if let Some(aa) = stmt.as_aug_assign_stmt() {
            expr_stack.push(aa.target.as_ref());
            expr_stack.push(aa.value.as_ref());
        } else if let Some(ann) = stmt.as_ann_assign_stmt() {
            expr_stack.push(ann.target.as_ref());
            expr_stack.push(ann.annotation.as_ref());
            if let Some(v) = &ann.value {
                expr_stack.push(v.as_ref());
            }
        } else if let Some(for_s) = stmt.as_for_stmt() {
            expr_stack.push(for_s.target.as_ref());
            expr_stack.push(for_s.iter.as_ref());
            for s in for_s.orelse.iter().rev() {
                stmt_stack.push(s);
            }
            for s in for_s.body.iter().rev() {
                stmt_stack.push(s);
            }
        } else if let Some(wh) = stmt.as_while_stmt() {
            expr_stack.push(wh.test.as_ref());
            for s in wh.orelse.iter().rev() {
                stmt_stack.push(s);
            }
            for s in wh.body.iter().rev() {
                stmt_stack.push(s);
            }
        } else if let Some(if_s) = stmt.as_if_stmt() {
            expr_stack.push(if_s.test.as_ref());
            for clause in if_s.elif_else_clauses.iter().rev() {
                if let Some(t) = &clause.test {
                    expr_stack.push(t);
                }
                for s in clause.body.iter().rev() {
                    stmt_stack.push(s);
                }
            }
            for s in if_s.body.iter().rev() {
                stmt_stack.push(s);
            }
        } else if let Some(with_s) = stmt.as_with_stmt() {
            for item in &with_s.items {
                expr_stack.push(&item.context_expr);
                if let Some(v) = &item.optional_vars {
                    expr_stack.push(v.as_ref());
                }
            }
            for s in with_s.body.iter().rev() {
                stmt_stack.push(s);
            }
        } else if let Some(match_s) = stmt.as_match_stmt() {
            expr_stack.push(match_s.subject.as_ref());
            for case in match_s.cases.iter().rev() {
                push_recipe_pattern!(&case.pattern, expr_stack, violations);
                if let Some(g) = &case.guard {
                    expr_stack.push(g.as_ref());
                }
                for s in case.body.iter().rev() {
                    stmt_stack.push(s);
                }
            }
        } else if let Some(raise_s) = stmt.as_raise_stmt() {
            if let Some(exc) = &raise_s.exc {
                expr_stack.push(exc.as_ref());
            }
            if let Some(cause) = &raise_s.cause {
                expr_stack.push(cause.as_ref());
            }
        } else if let Some(try_s) = stmt.as_try_stmt() {
            for s in try_s.finalbody.iter().rev() {
                stmt_stack.push(s);
            }
            for s in try_s.orelse.iter().rev() {
                stmt_stack.push(s);
            }
            for handler in try_s.handlers.iter().rev() {
                if let Some(h) = handler.as_except_handler() {
                    if let Some(name) = &h.name
                        && is_dunder_ident(name.as_str())
                    {
                        violations.push(format!(
                            "dunder except target `{}` is forbidden",
                            name.as_str()
                        ));
                    }
                    if let Some(ty) = &h.type_ {
                        expr_stack.push(ty.as_ref());
                    }
                    for s in h.body.iter().rev() {
                        stmt_stack.push(s);
                    }
                }
            }
            for s in try_s.body.iter().rev() {
                stmt_stack.push(s);
            }
        } else if let Some(assert_s) = stmt.as_assert_stmt() {
            expr_stack.push(assert_s.test.as_ref());
            if let Some(msg) = &assert_s.msg {
                expr_stack.push(msg.as_ref());
            }
        } else if let Some(expr_s) = stmt.as_expr_stmt() {
            expr_stack.push(expr_s.value.as_ref());
        }
    }

    while let Some(expr) = expr_stack.pop() {
        if let Some(name) = expr.as_name_expr() {
            let ident = name.id.as_str();
            if is_dunder_ident(ident) {
                violations.push(format!("dunder name `{ident}` is forbidden"));
            } else if BANNED_RECIPE_NAMES.contains(&ident) {
                violations.push(format!("banned builtin or symbol `{ident}`"));
            }
        } else if let Some(attr) = expr.as_attribute_expr() {
            let attr_name = attr.attr.as_str();
            if is_forbidden_recipe_attr(attr_name) {
                violations.push(format!(
                    "forbidden attribute traversal `.{attr_name}`"
                ));
            }
            expr_stack.push(attr.value.as_ref());
        } else if expr.as_ipy_escape_command_expr().is_some() {
            violations.push(String::from("ipython escape expression is forbidden"));
        } else if let Some(call) = expr.as_call_expr() {
            expr_stack.push(call.func.as_ref());
            for a in &call.arguments.args {
                expr_stack.push(a);
            }
            for kw in &call.arguments.keywords {
                expr_stack.push(&kw.value);
            }
        } else if let Some(bo) = expr.as_bool_op_expr() {
            for v in &bo.values {
                expr_stack.push(v);
            }
        } else if let Some(ne) = expr.as_named_expr() {
            expr_stack.push(ne.target.as_ref());
            expr_stack.push(ne.value.as_ref());
        } else if let Some(bin) = expr.as_bin_op_expr() {
            expr_stack.push(bin.left.as_ref());
            expr_stack.push(bin.right.as_ref());
        } else if let Some(un) = expr.as_unary_op_expr() {
            expr_stack.push(un.operand.as_ref());
        } else if let Some(lam) = expr.as_lambda_expr() {
            if let Some(params) = &lam.parameters {
                for p in params.iter() {
                    if is_dunder_ident(p.name().as_str()) {
                        violations.push(format!(
                            "dunder lambda parameter `{}` is forbidden",
                            p.name().as_str()
                        ));
                    }
                    if let Some(def) = p.default() {
                        expr_stack.push(def);
                    }
                }
            }
            expr_stack.push(lam.body.as_ref());
        } else if let Some(ife) = expr.as_if_expr() {
            expr_stack.push(ife.test.as_ref());
            expr_stack.push(ife.body.as_ref());
            expr_stack.push(ife.orelse.as_ref());
        } else if let Some(d) = expr.as_dict_expr() {
            for item in &d.items {
                if let Some(k) = &item.key {
                    expr_stack.push(k);
                }
                expr_stack.push(&item.value);
            }
        } else if let Some(s) = expr.as_set_expr() {
            for e in &s.elts {
                expr_stack.push(e);
            }
        } else if let Some(lc) = expr.as_list_comp_expr() {
            expr_stack.push(lc.elt.as_ref());
            for g in &lc.generators {
                expr_stack.push(&g.target);
                expr_stack.push(&g.iter);
                for cond in &g.ifs {
                    expr_stack.push(cond);
                }
            }
        } else if let Some(sc) = expr.as_set_comp_expr() {
            expr_stack.push(sc.elt.as_ref());
            for g in &sc.generators {
                expr_stack.push(&g.target);
                expr_stack.push(&g.iter);
                for cond in &g.ifs {
                    expr_stack.push(cond);
                }
            }
        } else if let Some(dc) = expr.as_dict_comp_expr() {
            if let Some(k) = &dc.key {
                expr_stack.push(k.as_ref());
            }
            expr_stack.push(dc.value.as_ref());
            for g in &dc.generators {
                expr_stack.push(&g.target);
                expr_stack.push(&g.iter);
                for cond in &g.ifs {
                    expr_stack.push(cond);
                }
            }
        } else if let Some(ge) = expr.as_generator_expr() {
            expr_stack.push(ge.elt.as_ref());
            for g in &ge.generators {
                expr_stack.push(&g.target);
                expr_stack.push(&g.iter);
                for cond in &g.ifs {
                    expr_stack.push(cond);
                }
            }
        } else if let Some(fs) = expr.as_f_string_expr() {
            for elem in fs.value.elements() {
                if let Some(interp) = elem.as_interpolation() {
                    expr_stack.push(interp.expression.as_ref());
                    if let Some(spec) = &interp.format_spec {
                        push_recipe_format_spec!(spec.as_ref(), expr_stack);
                    }
                }
            }
        } else if let Some(ts) = expr.as_t_string_expr() {
            for elem in ts.value.elements() {
                if let Some(interp) = elem.as_interpolation() {
                    expr_stack.push(interp.expression.as_ref());
                    if let Some(spec) = &interp.format_spec {
                        push_recipe_format_spec!(spec.as_ref(), expr_stack);
                    }
                }
            }
        } else if let Some(aw) = expr.as_await_expr() {
            expr_stack.push(aw.value.as_ref());
        } else if let Some(y) = expr.as_yield_expr() {
            if let Some(v) = &y.value {
                expr_stack.push(v.as_ref());
            }
        } else if let Some(yf) = expr.as_yield_from_expr() {
            expr_stack.push(yf.value.as_ref());
        } else if let Some(cmp) = expr.as_compare_expr() {
            expr_stack.push(cmp.left.as_ref());
            for c in &cmp.comparators {
                expr_stack.push(c);
            }
        } else if let Some(sub) = expr.as_subscript_expr() {
            expr_stack.push(sub.value.as_ref());
            expr_stack.push(sub.slice.as_ref());
        } else if let Some(star) = expr.as_starred_expr() {
            expr_stack.push(star.value.as_ref());
        } else if let Some(list) = expr.as_list_expr() {
            for e in &list.elts {
                expr_stack.push(e);
            }
        } else if let Some(tup) = expr.as_tuple_expr() {
            for e in &tup.elts {
                expr_stack.push(e);
            }
        } else if let Some(slc) = expr.as_slice_expr() {
            if let Some(lo) = &slc.lower {
                expr_stack.push(lo.as_ref());
            }
            if let Some(hi) = &slc.upper {
                expr_stack.push(hi.as_ref());
            }
            if let Some(st) = &slc.step {
                expr_stack.push(st.as_ref());
            }
        }
    }

    Ok(violations)
}

pub(super) fn verify_python_recipe_ast_only(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    if matches!(task.policy, PolicyMode::StrictMathOnly) {
        return Ok(fail_verdict(
            task,
            "PythonRecipe is disallowed under StrictMathOnly policy",
            0,
            BTreeMap::new(),
        ));
    }

    let code = candidate
        .get("code")
        .and_then(Value::as_str)
        .or_else(|| candidate.as_str())
        .ok_or_else(|| CtfError::validation("candidate.code", "missing python recipe code"))?;

    let extra_allowed: Vec<String> = task
        .spec
        .get("allowed_imports")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let violations = audit_python_recipe_ast(code, &extra_allowed)?;
    if !violations.is_empty() {
        let mut metrics = BTreeMap::new();
        metrics.insert(String::from("violation_count"), violations.len().to_string());
        return Ok(fail_verdict(task, violations.join("; "), 1, metrics));
    }

    Ok(ok_verdict(
        task,
        "python recipe passed strict AST allowlist",
        1,
        BTreeMap::new(),
    ))
}

pub(super) fn verify_python_recipe(
    task: &EscalateTask,
    candidate: &Value,
) -> CtfResult<EscalateVerdict> {
    let verdict = verify_python_recipe_ast_only(task, candidate)?;
    if !verdict.verified {
        return Ok(verdict);
    }

    if task.spec.get("test_vectors").is_some_and(|v| !v.is_null()) {
        let has_entrypoint = task
            .spec
            .get("entrypoint")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !has_entrypoint {
            return Err(CtfError::validation(
                "spec.entrypoint",
                "spec.entrypoint is required when spec.test_vectors is provided",
            ));
        }
        return Ok(fail_verdict(
            task,
            "unverified execution: python_recipe with test_vectors requires live sandboxed execution via verify_task_in_workspace",
            1,
            BTreeMap::new(),
        ));
    }

    Ok(verdict)
}
