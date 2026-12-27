//! seltran-js —— 无 GC JavaScript 引擎（Rust 2024）。
//!
//! * 替代 Android 侧 Rhino（JVM 堆对象 + ART GC）与工作流 WebView（V8 GC）：
//!   所有 JS 值放在 `Interp.heap: Vec<Heap>` 的 arena 中，脚本结束整个 drop。
//! * 对外两套接口：
//!   - 纯 Rust：[`run`]（prelude + 入口脚本，宿主通过 [`Host`] 提供 `__native.call`）；
//!   - Android JNI（`target_os = "android"`）：`com.seltran.seltranbox.JsEngine.nativeRun/nativeCancel`。

pub mod ast;
pub mod builtins;
pub mod json;
pub mod lexer;
pub mod parser;
pub mod runtime;

use std::sync::{Mutex, OnceLock};

use crate::runtime::{Heap, Host, Interp, JsErr, Value};

pub struct RunOutcome {
    pub ok: bool,
    pub phase: &'static str,
    pub has_value: bool,
    pub result_json: Option<String>,
    pub error_type: String,
    pub error_message: String,
}

/// 执行 `prelude`（可选）再执行入口脚本 `code`，返回最后一条语句的值（JSON）。
pub fn run(
    prelude: Option<&str>,
    code: &str,
    filename: &str,
    host: &mut dyn Host,
    cancelled: &dyn Fn() -> bool,
) -> RunOutcome {
    let mut it = Interp::new(host, cancelled);
    if let Some(pre) = prelude {
        let prog = match parser::parse_program(pre) {
            Ok(p) => p,
            Err(e) => {
                return RunOutcome {
                    ok: false,
                    phase: "prelude",
                    has_value: false,
                    result_json: None,
                    error_type: "SyntaxError".into(),
                    error_message: e,
                }
            }
        };
        if let Err(e) = it.eval_program(&prog) {
            return outcome_err(&mut it, e, "prelude");
        }
    }
    let prog = match parser::parse_program(code) {
        Ok(p) => p,
        Err(e) => {
            return RunOutcome {
                ok: false,
                phase: "script",
                has_value: false,
                result_json: None,
                error_type: "SyntaxError".into(),
                error_message: format!("{}（{}）", e, filename),
            }
        }
    };
    match it.eval_program(&prog) {
        Ok(v) => {
            // 与旧版 captureResult 对齐：undefined / null 不算有返回值
            if matches!(v, Value::Undefined | Value::Null) {
                return RunOutcome {
                    ok: true,
                    phase: "script",
                    has_value: false,
                    result_json: None,
                    error_type: String::new(),
                    error_message: String::new(),
                };
            }
            let js = it.json_stringify(&v, None).ok().flatten();
            RunOutcome {
                ok: true,
                phase: "script",
                has_value: js.is_some(),
                result_json: js,
                error_type: String::new(),
                error_message: String::new(),
            }
        }
        Err(e) => outcome_err(&mut it, e, "script"),
    }
}

fn outcome_err(it: &mut Interp, e: JsErr, phase: &'static str) -> RunOutcome {
    let (etype, msg) = match e {
        JsErr::Timeout => ("Timeout".to_string(), "脚本被中断（超时或取消）".to_string()),
        JsErr::Internal(s) => ("InternalError".to_string(), s),
        JsErr::Throw(v) => {
            let mut name = "Error".to_string();
            let mut message = String::new();
            if let Value::Obj(i) = &v {
                let props = match &it.heap[*i] {
                    Heap::Object { props, .. } => Some(props.clone()),
                    _ => None,
                };
                if let Some(props) = props {
                    for (k, val) in &props {
                        if k == "name" {
                            name = it.value_to_string(val);
                        } else if k == "message" {
                            message = it.value_to_string(val);
                        }
                    }
                    if !props.iter().any(|(k, _)| k == "message") {
                        message = it.value_to_string(&v);
                    }
                } else {
                    message = it.value_to_string(&v);
                }
            } else {
                message = it.value_to_string(&v);
            }
            if message.is_empty() {
                message = name.clone();
            }
            (name, message)
        }
    };
    RunOutcome {
        ok: false,
        phase,
        has_value: false,
        result_json: None,
        error_type: etype,
        error_message: msg,
    }
}

/// 信封 JSON：`{ok, hasValue, resultJson, error:{type,message,phase}}`
pub fn outcome_to_envelope(o: &RunOutcome) -> String {
    let mut s = String::from("{\"ok\":");
    s.push_str(if o.ok { "true" } else { "false" });
    s.push_str(",\"hasValue\":");
    s.push_str(if o.has_value { "true" } else { "false" });
    s.push_str(",\"resultJson\":");
    match &o.result_json {
        Some(j) => s.push_str(&json::json_quote(j)),
        None => s.push_str("null"),
    }
    s.push_str(",\"phase\":");
    s.push_str(&json::json_quote(o.phase));
    if !o.ok {
        s.push_str(",\"error\":{\"type\":");
        s.push_str(&json::json_quote(&o.error_type));
        s.push_str(",\"message\":");
        s.push_str(&json::json_quote(&o.error_message));
        s.push_str(",\"phase\":");
        s.push_str(&json::json_quote(o.phase));
        s.push('}');
    }
    s.push('}');
    s
}

static CANCELLED: OnceLock<Mutex<std::collections::HashSet<i64>>> = OnceLock::new();

fn cancelled_set() -> &'static Mutex<std::collections::HashSet<i64>> {
    CANCELLED.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

#[cfg(target_os = "android")]
mod android_jni {
    use super::*;
    use jni::EnvUnowned;
    use jni::errors::{LogErrorAndDefault, Result as JniResult};
    use jni::jni_str;
    use jni::objects::{Global, JClass, JObject, JString, JValue, Reference};
    use jni::sys::{jlong, jobject};

    struct JniHost<'a, 'local> {
        env: &'a mut jni::Env<'local>,
        host: Global<JObject<'static>>,
    }

    impl JniHost<'_, '_> {
        fn invoke(&mut self, name: &str, args: &str) -> JniResult<String> {
            let n = self.env.new_string(name)?;
            let a = self.env.new_string(args)?;
            let n_obj: &JObject = n.as_ref();
            let a_obj: &JObject = a.as_ref();
            let res = self.env.call_method(
                &*self.host,
                jni_str!("call"),
                jni::jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"),
                &[JValue::Object(n_obj), JValue::Object(a_obj)],
            )?;
            let obj: JObject = res.l()?;
            if obj.is_null() {
                return Ok(String::new());
            }
            let jstr = unsafe { JString::from_raw(self.env, obj.as_raw()) };
            jstr.try_to_string(self.env)
        }
    }

    impl Host for JniHost<'_, '_> {
        fn call(&mut self, name: &str, args: &str) -> String {
            match self.invoke(name, args) {
                Ok(s) => s,
                Err(e) => {
                    let _ = self.env.exception_clear();
                    format!(
                        "{{\"ok\":false,\"error\":{{\"code\":\"E_JNI\",\"message\":{}}}}}",
                        crate::json::json_quote(&format!("host call '{}' failed: {:?}", name, e))
                    )
                }
            }
        }
    }

    /// `JsEngine.nativeRun(host, prelude, code, filename, token): String`
    ///
    /// 返回信封 JSON；`host` 是实现了 `JsEngine.Host`（`call(String,String):String`）的 Kotlin 对象。
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_seltran_seltranbox_JsEngine_nativeRun<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _cls: JClass<'local>,
        host_obj: JObject<'local>,
        prelude: JString<'local>,
        code: JString<'local>,
        filename: JString<'local>,
        token: jlong,
    ) -> jobject {
        unowned_env
            .with_env(|env| -> JniResult<jobject> {
                let pre = prelude.try_to_string(env)?;
                let src = code.try_to_string(env)?;
                let fname = filename.try_to_string(env).unwrap_or_else(|_| "script.js".into());
                let host_global: Global<JObject<'static>> = env.new_global_ref(&host_obj)?;
                let envelope = {
                    let mut jh = JniHost { env: &mut *env, host: host_global };
                    let cancel = move || {
                        cancelled_set()
                            .lock()
                            .map(|s| s.contains(&token))
                            .unwrap_or(false)
                    };
                    let outcome = crate::run(Some(&pre), &src, &fname, &mut jh, &cancel);
                    outcome_to_envelope(&outcome)
                };
                cancelled_set().lock().map(|mut s| {
                    s.remove(&token);
                }).ok();
                let js = env.new_string(envelope)?;
                Ok(js.as_raw())
            })
            .resolve::<LogErrorAndDefault>()
    }

    /// `JsEngine.nativeCancel(token)`：把 token 标记为已取消（另一个线程调用，纯静态集合操作）。
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_seltran_seltranbox_JsEngine_nativeCancel<'local>(
        _unowned_env: EnvUnowned<'local>,
        _cls: JClass<'local>,
        token: jlong,
    ) {
        if let Ok(mut s) = cancelled_set().lock() {
            s.insert(token);
        }
    }

    /// `JsEngine.nativeInfo(): String` —— 版本探针（纯 JSON 字符串）。
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_seltran_seltranbox_JsEngine_nativeInfo<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _cls: JClass<'local>,
    ) -> jobject {
        unowned_env
            .with_env(|env| -> JniResult<jobject> {
                let js = env.new_string("{\"engine\":\"rust-seltran-js\",\"version\":\"1.0.0\",\"gc\":false}")?;
                Ok(js.as_raw())
            })
            .resolve::<LogErrorAndDefault>()
    }
}
