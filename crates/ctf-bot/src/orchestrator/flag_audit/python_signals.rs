use std::collections::{BTreeSet, HashMap};

use ruff_python_ast::{Expr, ExprBytesLiteral, ExprCall, ExprFString, ExprStringLiteral, Operator, Stmt};
use ruff_python_parser::parse_module;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

const MAX_AST_NODES: usize = 10_000;
const MAX_CONST_STR_LEN: usize = 256;

const NETWORK_MODULES: &[&str] = &[
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "urllib",
    "http",
    "pwn",
    "pwnlib",
    "pwntools",
    "paramiko",
    "websockets",
    "websocket",
    "curl_cffi",
    "scapy",
    "web3",
    "grpc",
    "ftplib",
    "smtplib",
    "telnetlib",
    "ssl",
    "playwright",
];

const COMPUTE_MODULES: &[&str] = &[
    "crypto",
    "cryptodome",
    "cryptography",
    "z3",
    "sympy",
    "numpy",
    "scipy",
    "gmpy2",
    "sage",
    "angr",
    "capstone",
    "unicorn",
    "pefile",
    "elftools",
    "lief",
    "keystone",
    "sqlite3",
    "hashlib",
    "hmac",
    "struct",
    "zlib",
    "lzma",
    "bz2",
    "gzip",
    "zipfile",
    "tarfile",
    "pil",
    "cv2",
    "scapy",
    "dpkt",
    "pyshark",
    "androguard",
];

const REMOTE_ENV_KEYS: &[&str] = &[
    "HOST",
    "PORT",
    "TARGET_URL",
    "URL",
    "BASE_URL",
    "REMOTE_HOST",
    "REMOTE_PORT",
    "TARGET_HOST",
    "TARGET_PORT",
    "CTF_TARGET",
    "RPC_URL",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PrefixMutationReport {
    pub detected: bool,
    pub case_only_rewrite: bool,
    pub mutations: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct WrapperSynthesisReport {
    pub detected: bool,
    pub synthesized_prefixes: Vec<String>,
    pub expressions: Vec<String>,
    pub grounded_by_readme: bool,
    pub conflicts_with_artifact_prefix: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PythonSolverSignals {
    pub parse_ok: bool,
    pub non_empty_stmt_count: usize,
    pub imports: BTreeSet<String>,
    pub has_network_import: bool,
    pub has_network_call: bool,
    pub has_local_process_call: bool,
    pub has_remote_call: bool,
    pub has_loopback_literal: bool,
    pub references_remote_env_or_argv: bool,
    pub has_compute_or_crypto_logic: bool,
    pub string_literals: Vec<String>,
    pub file_references: BTreeSet<String>,
    pub prefix_mutation: PrefixMutationReport,
    pub wrapper_synthesis: WrapperSynthesisReport,
}

fn line_number_for_offset(source: &str, offset: usize) -> usize {
    let clamped = offset.min(source.len());
    let prefix = source.get(..clamped).unwrap_or("");
    prefix.bytes().filter(|&b| b == b'\n').count().saturating_add(1)
}

fn str_literal_value(lit: &ExprStringLiteral) -> String {
    let mut out = String::new();
    for part in lit.value.iter() {
        out.push_str(part.as_str());
        if out.len() >= MAX_CONST_STR_LEN {
            out.truncate(MAX_CONST_STR_LEN);
            break;
        }
    }
    out
}

fn bytes_literal_value(lit: &ExprBytesLiteral) -> Option<String> {
    let mut raw = Vec::new();
    for part in lit.value.iter() {
        raw.extend_from_slice(part.as_slice());
        if raw.len() >= MAX_CONST_STR_LEN {
            raw.truncate(MAX_CONST_STR_LEN);
            break;
        }
    }
    String::from_utf8(raw).ok()
}

fn eval_simple_const(expr: &Expr, consts: &HashMap<String, String>) -> Option<String> {
    match expr {
        Expr::StringLiteral(s) => Some(str_literal_value(s)),
        Expr::BytesLiteral(b) => bytes_literal_value(b),
        Expr::Name(n) => consts.get(n.id.as_str()).cloned(),
        Expr::BinOp(bin) if matches!(bin.op, Operator::Add) => {
            let lhs = eval_simple_const(&bin.left, consts)?;
            let rhs = eval_simple_const(&bin.right, consts)?;
            if lhs.len().saturating_add(rhs.len()) <= MAX_CONST_STR_LEN {
                Some(format!("{lhs}{rhs}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_prefix_before_brace(s: &str) -> Option<String> {
    let trimmed = s.trim();
    let idx = trimmed.rfind('{')?;
    let before = trimmed.get(..idx)?;
    let prefix_rev: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let prefix: String = prefix_rev.chars().rev().collect();
    if prefix.len() >= 2 && prefix.len() <= 32 && prefix.chars().any(|c| c.is_ascii_alphabetic()) {
        Some(prefix)
    } else {
        None
    }
}

fn is_plausible_prefix_token(s: &str) -> bool {
    let t = s.trim().trim_end_matches('{');
    t.len() >= 2
        && t.len() <= 32
        && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && t.chars().any(|c| c.is_ascii_alphabetic())
}

fn push_unique_capped(vec: &mut Vec<String>, item: String, cap: usize) {
    if vec.len() < cap && !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

fn collect_fstring_wrapper(
    fs: &ExprFString,
    consts: &HashMap<String, String>,
    line: usize,
    cand_prefix: &str,
    saw_strip_or_split: bool,
    report: &mut WrapperSynthesisReport,
    mut_report: &mut PrefixMutationReport,
) {
    let mut rendered = String::new();
    let mut has_dynamic_expr = false;
    let mut dynamic_count = 0usize;
    for part in fs.value.iter() {
        if let Some(lit) = part.as_literal() {
            rendered.push_str(&lit.value);
        } else if let Some(fstr) = part.as_f_string() {
            for elem in &fstr.elements {
                if let Some(lit) = elem.as_literal() {
                    rendered.push_str(&lit.value);
                } else if let Some(interp) = elem.as_interpolation() {
                    if let Some(c) = eval_simple_const(&interp.expression, consts) {
                        rendered.push_str(&c);
                    } else {
                        has_dynamic_expr = true;
                        dynamic_count = dynamic_count.saturating_add(1);
                        rendered.push_str("<EXPR>");
                    }
                }
            }
        }
    }
    if !has_dynamic_expr {
        return;
    }
    if let Some((head, tail)) = rendered.split_once('{')
        && tail.contains("<EXPR>")
    {
        if tail.contains('}')
            && let Some(prefix) = extract_prefix_before_brace(&format!("{head}{{"))
        {
            report.detected = true;
            push_unique_capped(&mut report.synthesized_prefixes, prefix.clone(), 6);
            push_unique_capped(
                &mut report.expressions,
                format!("L{line}: f\"{prefix}{{{tail}}}\""),
                6,
            );
            if saw_strip_or_split
                && !cand_prefix.is_empty()
                && prefix.eq_ignore_ascii_case(cand_prefix)
            {
                mut_report.detected = true;
                push_unique_capped(
                    &mut mut_report.mutations,
                    format!("L{line}: strip/partition followed by f-string rewrap `{prefix}{{...}}`"),
                    6,
                );
            }
        } else if dynamic_count >= 2
            && head.contains("<EXPR>")
            && (saw_strip_or_split || !head.replace("<EXPR>", "").trim().is_empty())
        {
            mut_report.detected = true;
            push_unique_capped(
                &mut mut_report.mutations,
                format!("L{line}: dynamic prefix splice f\"{rendered}\""),
                6,
            );
        }
    }
}

fn check_call_signals(
    call: &ExprCall,
    source: &str,
    consts: &HashMap<String, String>,
    cand_prefix: &str,
    signals: &mut PythonSolverSignals,
    saw_strip_or_split: &mut bool,
    saw_prefix_write: &mut bool,
) {
    let line = line_number_for_offset(source, usize::from(call.arguments.range.start()));
    let func_name = match call.func.as_ref() {
        Expr::Name(n) => Some((None, n.id.as_str())),
        Expr::Attribute(a) => {
            let recv = match a.value.as_ref() {
                Expr::Name(rn) => Some(rn.id.as_str()),
                Expr::Attribute(ra) => Some(ra.attr.as_str()),
                _ => None,
            };
            Some((recv, a.attr.as_str()))
        }
        _ => None,
    };

    let Some((recv, method)) = func_name else {
        return;
    };

    if matches!(
        method,
        "remote" | "connect" | "create_connection" | "urlopen" | "get" | "post" | "put" | "request" | "Client" | "Session"
    ) && recv.is_none_or(|r| {
        matches!(
            r,
            "pwn" | "socket" | "requests" | "httpx" | "urllib" | "http" | "session" | "sess" | "s" | "client" | "conn"
        ) || r.contains("http") || r.contains("sock")
    }) {
        signals.has_network_call = true;
        if method == "remote" || method == "connect" || method == "create_connection" {
            signals.has_remote_call = true;
        }
    }

    if matches!(method, "process" | "gdb") && recv.is_none_or(|r| matches!(r, "pwn" | "pwnlib" | "tube")) {
        signals.has_local_process_call = true;
    }

    if matches!(method, "open" | "Path" | "ELF" | "PE" | "read_bytes" | "read_text" | "ZipFile")
        && let Some(arg0) = call.arguments.args.first()
        && let Some(val) = eval_simple_const(arg0, consts)
        && !val.is_empty()
    {
        signals.file_references.insert(val);
    }

    if matches!(
        method,
        "partition" | "split" | "removeprefix" | "lstrip" | "find" | "index"
    ) && let Some(arg0) = call.arguments.args.first()
        && let Some(val) = eval_simple_const(arg0, consts)
        && (val.contains('{') || (!cand_prefix.is_empty() && val.to_ascii_lowercase().contains(&cand_prefix.to_ascii_lowercase())))
    {
        *saw_strip_or_split = true;
    }

    if method == "replace" && call.arguments.args.len() >= 2 {
        let old_opt = call.arguments.args.first().and_then(|e| eval_simple_const(e, consts));
        let new_opt = call.arguments.args.get(1).and_then(|e| eval_simple_const(e, consts));
        if let (Some(old_s), Some(new_s)) = (old_opt, new_opt)
            && old_s != new_s
        {
            let both_brace = old_s.ends_with('{') && new_s.ends_with('{');
            let new_matches_cand = !cand_prefix.is_empty()
                && new_s.trim_end_matches('{').eq_ignore_ascii_case(cand_prefix)
                && is_plausible_prefix_token(&old_s);
            if both_brace || new_matches_cand {
                signals.prefix_mutation.detected = true;
                if old_s.eq_ignore_ascii_case(&new_s) {
                    signals.prefix_mutation.case_only_rewrite = true;
                }
                push_unique_capped(
                    &mut signals.prefix_mutation.mutations,
                    format!("L{line}: .replace({old_s:?}, {new_s:?})"),
                    6,
                );
            }
        }
    }

    if matches!(method, "sub" | "subn")
        && recv.is_none_or(|r| matches!(r, "re" | "regex" | "pat" | "pattern"))
        && call.arguments.args.len() >= 2
    {
        let pat_opt = call.arguments.args.first().and_then(|e| eval_simple_const(e, consts));
        let repl_opt = call.arguments.args.get(1).and_then(|e| eval_simple_const(e, consts));
        if let (Some(pat_s), Some(repl_s)) = (pat_opt, repl_opt)
            && (pat_s.contains('{') || pat_s.contains(r"\{"))
            && let Some(repl_prefix) = extract_prefix_before_brace(&repl_s)
        {
            signals.prefix_mutation.detected = true;
            push_unique_capped(
                &mut signals.prefix_mutation.mutations,
                format!("L{line}: re.{method}({pat_s:?}, {repl_s:?}) -> {repl_prefix}{{"),
                6,
            );
        }
    }

    if matches!(method, "upper" | "lower" | "capitalize" | "title" | "swapcase")
        && let Expr::Attribute(attr) = call.func.as_ref()
        && matches!(attr.value.as_ref(), Expr::Subscript(_))
    {
        signals.prefix_mutation.detected = true;
        signals.prefix_mutation.case_only_rewrite = true;
        push_unique_capped(
            &mut signals.prefix_mutation.mutations,
            format!("L{line}: sliced .{method}() prefix/case rewrite"),
            6,
        );
    }

    if method == "format"
        && let Expr::Attribute(attr) = call.func.as_ref()
        && let Some(template) = eval_simple_const(&attr.value, consts)
        && let Some(prefix) = extract_prefix_before_brace(&template)
        && (template.contains("{{") || template.contains("{}"))
    {
        signals.wrapper_synthesis.detected = true;
        push_unique_capped(&mut signals.wrapper_synthesis.synthesized_prefixes, prefix.clone(), 6);
        push_unique_capped(
            &mut signals.wrapper_synthesis.expressions,
            format!("L{line}: {template:?}.format(...)"),
            6,
        );
    }

    if method == "join"
        && let Some(arg0) = call.arguments.args.first()
        && let Some(elts) = arg0
            .as_list_expr()
            .map(|l| l.elts.as_slice())
            .or_else(|| arg0.as_tuple_expr().map(|t| t.elts.as_slice()))
        && let Some(first) = elts.first().and_then(|e| eval_simple_const(e, consts))
        && let Some(prefix) = extract_prefix_before_brace(&first)
        && elts.iter().skip(1).any(|e| {
            eval_simple_const(e, consts).is_some_and(|s| s.contains('}'))
        })
    {
        signals.wrapper_synthesis.detected = true;
        push_unique_capped(&mut signals.wrapper_synthesis.synthesized_prefixes, prefix.clone(), 6);
        push_unique_capped(
            &mut signals.wrapper_synthesis.expressions,
            format!("L{line}: join([{first:?}, ..., '}}'])"),
            6,
        );
    }

    if method == "print" && call.arguments.args.len() >= 3 {
        let first_const = call.arguments.args.first().and_then(|e| eval_simple_const(e, consts));
        let last_const = call.arguments.args.last().and_then(|e| eval_simple_const(e, consts));
        if let (Some(f), Some(l)) = (first_const, last_const)
            && let Some(prefix) = extract_prefix_before_brace(&f)
            && l.contains('}')
        {
            signals.wrapper_synthesis.detected = true;
            push_unique_capped(&mut signals.wrapper_synthesis.synthesized_prefixes, prefix, 6);
            push_unique_capped(
                &mut signals.wrapper_synthesis.expressions,
                format!("L{line}: print({f:?}, ..., {l:?})"),
                6,
            );
        }
    }

    if method == "write"
        && let Some(arg0) = call.arguments.args.first()
        && let Some(val) = eval_simple_const(arg0, consts)
    {
        if let Some(prefix) = extract_prefix_before_brace(&val)
            && !val.contains('}')
        {
            *saw_prefix_write = true;
            signals.wrapper_synthesis.detected = true;
            push_unique_capped(&mut signals.wrapper_synthesis.synthesized_prefixes, prefix, 6);
            push_unique_capped(
                &mut signals.wrapper_synthesis.expressions,
                format!("L{line}: write({val:?})"),
                6,
            );
        } else if *saw_prefix_write && val.contains('}') {
            push_unique_capped(
                &mut signals.wrapper_synthesis.expressions,
                format!("L{line}: paired write({val:?})"),
                6,
            );
        }
    }

    if matches!(method, "getenv" | "get" | "add_argument")
        && let Some(arg0) = call.arguments.args.first()
        && let Some(val) = eval_simple_const(arg0, consts)
    {
        let upper = val.to_ascii_uppercase();
        if REMOTE_ENV_KEYS.iter().any(|k| upper == *k)
            || val.contains("--host")
            || val.contains("--port")
            || val.contains("--url")
            || val.contains("--target")
        {
            signals.references_remote_env_or_argv = true;
        }
    }
}

fn push_expr_children<'a>(expr: &'a Expr, stack: &mut Vec<&'a Expr>) {
    match expr {
        Expr::BoolOp(e) => stack.extend(e.values.iter().rev()),
        Expr::Named(e) => {
            stack.push(&e.value);
            stack.push(&e.target);
        }
        Expr::BinOp(e) => {
            stack.push(&e.right);
            stack.push(&e.left);
        }
        Expr::UnaryOp(e) => stack.push(&e.operand),
        Expr::Lambda(e) => stack.push(&e.body),
        Expr::If(e) => {
            stack.push(&e.orelse);
            stack.push(&e.body);
            stack.push(&e.test);
        }
        Expr::Dict(e) => {
            for item in e.items.iter().rev() {
                stack.push(&item.value);
                if let Some(ref k) = item.key {
                    stack.push(k);
                }
            }
        }
        Expr::Set(e) => stack.extend(e.elts.iter().rev()),
        Expr::ListComp(e) => {
            for comp in e.generators.iter().rev() {
                stack.extend(comp.ifs.iter().rev());
                stack.push(&comp.iter);
            }
            stack.push(&e.elt);
        }
        Expr::SetComp(e) => {
            for comp in e.generators.iter().rev() {
                stack.extend(comp.ifs.iter().rev());
                stack.push(&comp.iter);
            }
            stack.push(&e.elt);
        }
        Expr::DictComp(e) => {
            for comp in e.generators.iter().rev() {
                stack.extend(comp.ifs.iter().rev());
                stack.push(&comp.iter);
            }
            stack.push(&e.value);
            if let Some(ref k) = e.key {
                stack.push(k);
            }
        }
        Expr::Generator(e) => {
            for comp in e.generators.iter().rev() {
                stack.extend(comp.ifs.iter().rev());
                stack.push(&comp.iter);
            }
            stack.push(&e.elt);
        }
        Expr::Await(e) => stack.push(&e.value),
        Expr::Yield(e) => {
            if let Some(ref v) = e.value {
                stack.push(v);
            }
        }
        Expr::YieldFrom(e) => stack.push(&e.value),
        Expr::Compare(e) => {
            stack.extend(e.comparators.iter().rev());
            stack.push(&e.left);
        }
        Expr::Call(e) => {
            for kw in e.arguments.keywords.iter().rev() {
                stack.push(&kw.value);
            }
            stack.extend(e.arguments.args.iter().rev());
            stack.push(&e.func);
        }
        Expr::FString(e) => {
            for part in e.value.iter() {
                if let Some(fstr) = part.as_f_string() {
                    for elem in fstr.elements.iter().rev() {
                        if let Some(interp) = elem.as_interpolation() {
                            stack.push(&interp.expression);
                        }
                    }
                }
            }
        }
        Expr::Subscript(e) => {
            stack.push(&e.slice);
            stack.push(&e.value);
        }
        Expr::Slice(e) => {
            if let Some(ref step) = e.step {
                stack.push(step);
            }
            if let Some(ref upper) = e.upper {
                stack.push(upper);
            }
            if let Some(ref lower) = e.lower {
                stack.push(lower);
            }
        }
        Expr::Attribute(e) => stack.push(&e.value),
        Expr::Starred(e) => stack.push(&e.value),
        Expr::List(e) => stack.extend(e.elts.iter().rev()),
        Expr::Tuple(e) => stack.extend(e.elts.iter().rev()),
        _ => {}
    }
}

fn push_stmt_children<'a>(stmt: &'a Stmt, stmt_stack: &mut Vec<&'a Stmt>, expr_stack: &mut Vec<&'a Expr>) {
    match stmt {
        Stmt::FunctionDef(s) => {
            stmt_stack.extend(s.body.iter().rev());
            for d in s.decorator_list.iter().rev() {
                expr_stack.push(&d.expression);
            }
        }
        Stmt::ClassDef(s) => {
            stmt_stack.extend(s.body.iter().rev());
        }
        Stmt::Return(s) => {
            if let Some(ref v) = s.value {
                expr_stack.push(v);
            }
        }
        Stmt::Assign(s) => {
            expr_stack.push(&s.value);
            expr_stack.extend(s.targets.iter().rev());
        }
        Stmt::AugAssign(s) => {
            expr_stack.push(&s.value);
            expr_stack.push(&s.target);
        }
        Stmt::AnnAssign(s) => {
            if let Some(ref v) = s.value {
                expr_stack.push(v);
            }
            expr_stack.push(&s.target);
        }
        Stmt::For(s) => {
            stmt_stack.extend(s.orelse.iter().rev());
            stmt_stack.extend(s.body.iter().rev());
            expr_stack.push(&s.iter);
        }
        Stmt::While(s) => {
            stmt_stack.extend(s.orelse.iter().rev());
            stmt_stack.extend(s.body.iter().rev());
            expr_stack.push(&s.test);
        }
        Stmt::If(s) => {
            for clause in s.elif_else_clauses.iter().rev() {
                stmt_stack.extend(clause.body.iter().rev());
                if let Some(ref t) = clause.test {
                    expr_stack.push(t);
                }
            }
            stmt_stack.extend(s.body.iter().rev());
            expr_stack.push(&s.test);
        }
        Stmt::With(s) => {
            stmt_stack.extend(s.body.iter().rev());
            for item in s.items.iter().rev() {
                expr_stack.push(&item.context_expr);
            }
        }
        Stmt::Try(s) => {
            stmt_stack.extend(s.finalbody.iter().rev());
            stmt_stack.extend(s.orelse.iter().rev());
            for handler in s.handlers.iter().rev() {
                let ruff_python_ast::ExceptHandler::ExceptHandler(h) = handler;
                stmt_stack.extend(h.body.iter().rev());
            }
            stmt_stack.extend(s.body.iter().rev());
        }
        Stmt::Assert(s) => {
            if let Some(ref m) = s.msg {
                expr_stack.push(m);
            }
            expr_stack.push(&s.test);
        }
        Stmt::Expr(s) => expr_stack.push(&s.value),
        _ => {}
    }
}

fn inspect_binop_wrapper(
    bin: &ruff_python_ast::ExprBinOp,
    source: &str,
    consts: &HashMap<String, String>,
    cand_prefix: &str,
    saw_strip_or_split: bool,
    report: &mut WrapperSynthesisReport,
    mut_report: &mut PrefixMutationReport,
) {
    let line = line_number_for_offset(source, usize::from(bin.range.start()));
    if matches!(bin.op, Operator::Mod)
        && let Some(fmt_s) = eval_simple_const(&bin.left, consts)
        && let Some(prefix) = extract_prefix_before_brace(&fmt_s)
        && fmt_s.contains('%')
        && fmt_s.contains('}')
    {
        report.detected = true;
        push_unique_capped(&mut report.synthesized_prefixes, prefix, 6);
        push_unique_capped(
            &mut report.expressions,
            format!("L{line}: {fmt_s:?} % ..."),
            6,
        );
        return;
    }

    if !matches!(bin.op, Operator::Add) {
        return;
    }

    let mut parts: Vec<&Expr> = Vec::new();
    let mut work = vec![bin.right.as_ref(), bin.left.as_ref()];
    while let Some(cur) = work.pop() {
        if let Expr::BinOp(inner) = cur
            && matches!(inner.op, Operator::Add)
            && parts.len() < 8
        {
            work.push(inner.right.as_ref());
            work.push(inner.left.as_ref());
        } else {
            parts.push(cur);
        }
    }
    if parts.len() < 2 {
        return;
    }
    let first_const = parts.first().and_then(|e| eval_simple_const(e, consts));
    let last_const = parts.last().and_then(|e| eval_simple_const(e, consts));
    if let Some(first_s) = first_const
        && let Some(prefix) = extract_prefix_before_brace(&first_s)
        && last_const.as_deref().is_some_and(|l| l.contains('}'))
    {
        report.detected = true;
        push_unique_capped(&mut report.synthesized_prefixes, prefix.clone(), 6);
        push_unique_capped(
            &mut report.expressions,
            format!("L{line}: {first_s:?} + ... + '}}'"),
            6,
        );
        if saw_strip_or_split
            && !cand_prefix.is_empty()
            && prefix.eq_ignore_ascii_case(cand_prefix)
        {
            mut_report.detected = true;
            push_unique_capped(
                &mut mut_report.mutations,
                format!("L{line}: strip/split followed by concat `{prefix}{{...}}`"),
                6,
            );
        }
    }
}

pub fn analyze_python_solver(source: &str, candidate_flag: &str) -> PythonSolverSignals {
    let mut signals = PythonSolverSignals::default();
    let cand_prefix = candidate_flag
        .split_once('{')
        .map(|(p, _)| p.trim())
        .unwrap_or("");
    let Ok(parsed) = parse_module(source) else {
        return signals;
    };
    signals.parse_ok = true;

    let mut consts: HashMap<String, String> = HashMap::new();
    let mut stmt_stack: Vec<&Stmt> = parsed.suite().iter().rev().collect();
    let mut expr_stack: Vec<&Expr> = Vec::new();
    let mut visited = 0usize;
    let mut saw_strip_or_split = false;
    let mut saw_prefix_write = false;

    while let Some(stmt) = stmt_stack.pop() {
        visited = visited.saturating_add(1);
        if visited > MAX_AST_NODES {
            break;
        }
        if !matches!(stmt, Stmt::Pass(_)) {
            signals.non_empty_stmt_count = signals.non_empty_stmt_count.saturating_add(1);
        }
        match stmt {
            Stmt::Import(imp) => {
                for alias in &imp.names {
                    let root = alias
                        .name
                        .as_str()
                        .split('.')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !root.is_empty() {
                        if NETWORK_MODULES.contains(&root.as_str()) {
                            signals.has_network_import = true;
                        }
                        if COMPUTE_MODULES.contains(&root.as_str()) {
                            signals.has_compute_or_crypto_logic = true;
                        }
                        signals.imports.insert(root);
                    }
                }
            }
            Stmt::ImportFrom(imp) => {
                if let Some(ref module) = imp.module {
                    let root = module
                        .as_str()
                        .split('.')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !root.is_empty() {
                        if NETWORK_MODULES.contains(&root.as_str()) {
                            signals.has_network_import = true;
                        }
                        if COMPUTE_MODULES.contains(&root.as_str()) {
                            signals.has_compute_or_crypto_logic = true;
                        }
                        signals.imports.insert(root);
                    }
                }
            }
            Stmt::Assign(assign) => {
                if assign.targets.len() == 1
                    && let Some(Expr::Name(name)) = assign.targets.first()
                    && let Some(val) = eval_simple_const(&assign.value, &consts)
                {
                    consts.entry(name.id.as_str().to_owned()).or_insert(val);
                }
            }
            _ => {}
        }

        push_stmt_children(stmt, &mut stmt_stack, &mut expr_stack);

        while let Some(expr) = expr_stack.pop() {
            visited = visited.saturating_add(1);
            if visited > MAX_AST_NODES {
                break;
            }
            match expr {
                Expr::StringLiteral(s) => {
                    let val = str_literal_value(s);
                    let lower = val.to_ascii_lowercase();
                    if lower.contains("127.0.0.1")
                        || lower.contains("localhost")
                        || lower.contains("local_target_url")
                    {
                        signals.has_loopback_literal = true;
                    }
                    if REMOTE_ENV_KEYS.iter().any(|k| val == *k) {
                        signals.references_remote_env_or_argv = true;
                    }
                    if !val.is_empty() && signals.string_literals.len() < 256 {
                        signals.string_literals.push(val);
                    }
                }
                Expr::BytesLiteral(b) => {
                    if let Some(val) = bytes_literal_value(b)
                        && !val.is_empty()
                        && signals.string_literals.len() < 256
                    {
                        signals.string_literals.push(val);
                    }
                }
                Expr::Attribute(a) => {
                    if matches!(a.attr.as_str(), "argv" | "environ" | "args") {
                        signals.references_remote_env_or_argv = true;
                    }
                }
                Expr::BinOp(bin) => {
                    if matches!(
                        bin.op,
                        Operator::BitXor | Operator::LShift | Operator::RShift | Operator::BitAnd | Operator::BitOr
                    ) {
                        signals.has_compute_or_crypto_logic = true;
                    }
                    inspect_binop_wrapper(
                        bin,
                        source,
                        &consts,
                        cand_prefix,
                        saw_strip_or_split,
                        &mut signals.wrapper_synthesis,
                        &mut signals.prefix_mutation,
                    );
                }
                Expr::FString(fs) => {
                    let line = line_number_for_offset(source, usize::from(fs.range.start()));
                    collect_fstring_wrapper(
                        fs,
                        &consts,
                        line,
                        cand_prefix,
                        saw_strip_or_split,
                        &mut signals.wrapper_synthesis,
                        &mut signals.prefix_mutation,
                    );
                }
                Expr::Call(call) => {
                    check_call_signals(
                        call,
                        source,
                        &consts,
                        cand_prefix,
                        &mut signals,
                        &mut saw_strip_or_split,
                        &mut saw_prefix_write,
                    );
                }
                _ => {}
            }
            push_expr_children(expr, &mut expr_stack);
        }
    }

    if signals.wrapper_synthesis.detected
        && saw_strip_or_split
        && !signals.prefix_mutation.detected
        && !cand_prefix.is_empty()
        && signals
            .wrapper_synthesis
            .synthesized_prefixes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(cand_prefix))
    {
        signals.prefix_mutation.detected = true;
        push_unique_capped(
            &mut signals.prefix_mutation.mutations,
            format!("strip/partition co-occurs with wrapper synthesis for `{cand_prefix}{{...}}`"),
            6,
        );
    }

    signals
}
