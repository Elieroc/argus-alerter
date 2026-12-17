//! JNI entry points for the Kotlin side (`fr.neopipe.argus.AlertService`, `MainActivity`) and the notification sink.

use crate::notifier::{self, Alert, Files, Sink, Status};
use jni::objects::{GlobalRef, JClass, JString, JValue};
use jni::{JNIEnv, JavaVM};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

static RUNNING: AtomicBool = AtomicBool::new(false);
static SINK: OnceLock<Arc<Notifications>> = OnceLock::new();
/// `MainActivity` class, for the calls from the app's commands.
static ACTIVITY: OnceLock<(JavaVM, GlobalRef)> = OnceLock::new();

/// Posts notifications through the static methods of `AlertService`.
struct Notifications {
    vm: JavaVM,
    /// `AlertService` class: looked up on a Java thread, native threads only see the system class loader.
    class: GlobalRef,
}

impl Notifications {
    fn call(&self, name: &str, sig: &str, args: &[&str], flag: Option<bool>) {
        let Ok(mut env) = self.vm.attach_current_thread() else { return };
        let strings: Vec<_> = args.iter().filter_map(|a| env.new_string(a).ok()).collect();
        if strings.len() != args.len() {
            return;
        }
        let mut values: Vec<JValue> = strings.iter().map(|s| JValue::Object(s.as_ref())).collect();
        if let Some(f) = flag {
            values.push(JValue::Bool(u8::from(f)));
        }
        let class: &JClass = self.class.as_obj().into();
        if let Err(e) = env.call_static_method(class, name, sig, &values) {
            log::warn!("AlertService.{name}: {e}");
            let _ = env.exception_describe();
            let _ = env.exception_clear();
        }
    }
}

impl Sink for Notifications {
    fn alert(&self, a: &Alert) {
        self.call(
            "postAlert",
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)V",
            &[&a.id, &a.title, &a.rule, &a.text, &a.url],
            Some(a.failed),
        );
    }

    fn status(&self, s: &Status) {
        self.call("onStatus", "(Ljava/lang/String;Ljava/lang/String;)V", &[&s.state, &s.detail], None);
    }
}

/// The notifier's [`notifier::Vault`]: `Secrets.kt`, the Android Keystore.
struct Keystore {
    vm: JavaVM,
    class: GlobalRef,
}

impl Keystore {
    fn call(&self, name: &str, arg: &str) -> Option<String> {
        let mut env = self.vm.attach_current_thread().ok()?;
        let arg = env.new_string(arg).ok()?;
        let class: &JClass = self.class.as_obj().into();
        let r = env.call_static_method(class, name, "(Ljava/lang/String;)Ljava/lang/String;", &[JValue::Object(arg.as_ref())]);
        let obj = match r.and_then(|v| v.l()) {
            Ok(o) => o,
            Err(_) => {
                let _ = env.exception_describe();
                let _ = env.exception_clear();
                return None;
            }
        };
        if obj.is_null() {
            return None;
        }
        let js = JString::from(obj);
        env.get_string(&js).ok().map(String::from)
    }
}

impl notifier::Vault for Keystore {
    fn seal(&self, secret: &str) -> Option<String> {
        self.call("seal", secret)
    }
    fn open(&self, sealed: &str) -> Option<String> {
        self.call("open", sealed)
    }
}

/// Sets the vault, from a Java thread (native threads do not see the app's classes).
fn install_vault(env: &mut JNIEnv) {
    let Ok(vm) = env.get_java_vm() else { return };
    let Ok(class) = env.find_class("fr/neopipe/argus/Secrets") else {
        let _ = env.exception_clear();
        return;
    };
    if let Ok(class) = env.new_global_ref(class) {
        notifier::set_vault(Box::new(Keystore { vm, class }));
    }
}

fn string(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(String::from).unwrap_or_default()
}

/// `MainActivity.nativeInit(filesDir)`, before the web view starts.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_argus_MainActivity_nativeInit(mut env: JNIEnv, class: JClass, dir: JString) {
    crate::set_data_dir(string(&mut env, &dir).into());
    install_vault(&mut env);
    if let (Ok(vm), Ok(class)) = (env.get_java_vm(), env.new_global_ref(class)) {
        let _ = ACTIVITY.set((vm, class));
    }
}

/// Sets a cookie in the web view's cookie store (`MainActivity.setCookie`).
pub fn set_cookie(url: &str, cookie: &str) -> Result<(), String> {
    let (vm, class) = ACTIVITY.get().ok_or("activity not ready")?;
    let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
    let url = env.new_string(url).map_err(|e| e.to_string())?;
    let cookie = env.new_string(cookie).map_err(|e| e.to_string())?;
    let class: &JClass = class.as_obj().into();
    let r = env.call_static_method(
        class,
        "setCookie",
        "(Ljava/lang/String;Ljava/lang/String;)V",
        &[JValue::Object(url.as_ref()), JValue::Object(cookie.as_ref())],
    );
    if r.is_err() {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
        return Err("cannot set the session cookie".into());
    }
    Ok(())
}

/// `MainActivity.nativeBaseUrl()`: the web UI's address of the account, empty without one.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_argus_MainActivity_nativeBaseUrl<'a>(env: JNIEnv<'a>, _class: JClass<'a>) -> JString<'a> {
    let s = Files::new(crate::data_dir()).settings();
    let base = if s.is_complete() { s.base() } else { String::new() };
    env.new_string(base).unwrap_or_default()
}

/// `MainActivity.nativeSetPending(url)`: a tapped notification's page, opened by the home screen.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_argus_MainActivity_nativeSetPending(mut env: JNIEnv, _class: JClass, url: JString) {
    let url = string(&mut env, &url);
    crate::set_pending(Some(url).filter(|u| !u.is_empty()));
}

/// `AlertService.nativeRun(filesDir, language)`: runs the notifier on the calling (dedicated) thread, forever.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_argus_AlertService_nativeRun(mut env: JNIEnv, class: JClass, dir: JString, lang: JString) {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = android_logger::init_once(
        android_logger::Config::default().with_max_level(log::LevelFilter::Info).with_tag("argus"),
    );
    let dir = string(&mut env, &dir);
    notifier::set_language(&string(&mut env, &lang));
    install_vault(&mut env);
    crate::set_data_dir(dir.clone().into());
    let (Ok(vm), Ok(class)) = (env.get_java_vm(), env.new_global_ref(class)) else {
        RUNNING.store(false, Ordering::SeqCst);
        return;
    };
    let sink = SINK.get_or_init(|| Arc::new(Notifications { vm, class })).clone();
    let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            log::error!("notifier runtime: {e}");
            RUNNING.store(false, Ordering::SeqCst);
            return;
        }
    };
    log::info!("notifier started in {dir}");
    rt.block_on(notifier::Notifier::new(Files::new(dir), sink).run());
}

/// `AlertService.nativeNetworkChanged()`: the network came back or changed.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_argus_AlertService_nativeNetworkChanged(_env: JNIEnv, _class: JClass) {
    notifier::network_changed();
}

/// `AlertService.nativeTriage(id, status)`: a notification action. Empty when done, else the error.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_argus_AlertService_nativeTriage<'a>(
    mut env: JNIEnv<'a>,
    _class: JClass<'a>,
    dir: JString<'a>,
    id: JString<'a>,
    status: JString<'a>,
) -> JString<'a> {
    // The process may have been started for this tap alone: the files and the Keystore are set up here too.
    crate::set_data_dir(string(&mut env, &dir).into());
    install_vault(&mut env);
    let (id, status) = (string(&mut env, &id), string(&mut env, &status));
    let r = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt.block_on(notifier::triage(&Files::new(crate::data_dir()), &id, &status)),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = &r {
        log::warn!("triage {id}: {e}");
    }
    env.new_string(r.err().unwrap_or_default()).unwrap_or_default()
}

pub fn test_notification() -> Result<(), String> {
    let sink = SINK.get().ok_or("the notification service is not running")?;
    let base = Files::new(crate::data_dir()).settings().base();
    let title = if notifier::french() { "Notification de test" } else { "Test notification" };
    sink.alert(&Alert {
        id: format!("test-{}", notifier::now()),
        rule: "Argus Alerter".into(),
        title: title.into(),
        text: if notifier::french() { "Argus Alerter peut te notifier." } else { "Argus Alerter can notify you." }.into(),
        url: format!("{base}/alerts"),
        failed: false,
    });
    Ok(())
}
