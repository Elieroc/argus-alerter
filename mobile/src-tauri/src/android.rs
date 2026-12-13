//! JNI entry points for the Kotlin side (`fr.neopipe.ea3.AlertService`, `MainActivity`) and the notification sink.

use crate::notifier::{self, Alert, Files, Sink, Status};
use jni::objects::{GlobalRef, JClass, JString, JValue};
use jni::{JNIEnv, JavaVM};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

static RUNNING: AtomicBool = AtomicBool::new(false);
static SINK: OnceLock<Arc<Notifications>> = OnceLock::new();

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
        if env.call_static_method(class, name, sig, &values).is_err() {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
        }
    }
}

impl Sink for Notifications {
    fn alert(&self, a: &Alert) {
        self.call(
            "postAlert",
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)V",
            &[&a.id, &a.rule, &a.text, &a.url],
            Some(a.failed),
        );
    }

    fn status(&self, s: &Status) {
        self.call("onStatus", "(Ljava/lang/String;Ljava/lang/String;)V", &[&s.state, &s.detail], None);
    }
}

fn string(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(String::from).unwrap_or_default()
}

/// `MainActivity.nativeInit(filesDir)`, before the web view starts.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_ea3_MainActivity_nativeInit(mut env: JNIEnv, _class: JClass, dir: JString) {
    crate::set_data_dir(string(&mut env, &dir).into());
}

/// `MainActivity.nativeSetPending(url)`: a tapped notification's page, opened by the home screen.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_ea3_MainActivity_nativeSetPending(mut env: JNIEnv, _class: JClass, url: JString) {
    let url = string(&mut env, &url);
    crate::set_pending(Some(url).filter(|u| !u.is_empty()));
}

/// `AlertService.nativeRun(filesDir)`: runs the notifier on the calling (dedicated) thread, forever.
#[unsafe(no_mangle)]
pub extern "system" fn Java_fr_neopipe_ea3_AlertService_nativeRun(mut env: JNIEnv, class: JClass, dir: JString) {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = android_logger::init_once(
        android_logger::Config::default().with_max_level(log::LevelFilter::Info).with_tag("ea3"),
    );
    let dir = string(&mut env, &dir);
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

pub fn test_notification() -> Result<(), String> {
    let sink = SINK.get().ok_or("the notification service is not running")?;
    let base = Files::new(crate::data_dir()).settings().base();
    sink.alert(&Alert {
        id: format!("test-{}", notifier::now()),
        rule: "Test notification".into(),
        text: "elastalert3 can notify you.".into(),
        url: format!("{base}/alerts"),
        failed: false,
    });
    Ok(())
}
