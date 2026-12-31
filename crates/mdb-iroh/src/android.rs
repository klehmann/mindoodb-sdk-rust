//! The one thing that needs Android's Java side. An app's Kotlin, Dart or TypeScript has nothing
//! to do for it, only the permission `CHANGE_WIFI_MULTICAST_STATE` must be in its manifest.
use anyhow::{anyhow, Result};
use jni::objects::{GlobalRef, JObject, JValue};
use jni::{JNIEnv, JavaVM};
use mindoodb_core::log;
use std::ffi::{c_void, CStr};

/// Iroh asks Android for the name servers and networks. An app may have prepared it already.
pub(crate) fn prepare() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let prepared = java().and_then(|vm| {
            let app = with(&vm, |env| application(env).and_then(|app| env.new_global_ref(app)))?;
            // It panics if somebody did it before, which is as good.
            // SAFETY: the machine lives as long as the process, and so does the reference, which is never given back.
            _ = std::panic::catch_unwind(|| unsafe {
                iroh::dns::install_android_jni_context(vm.get_java_vm_pointer().cast(), app.as_obj().as_raw().cast())
            });
            // Until the process ends.
            std::mem::forget(app);
            Ok(())
        });
        if let Err(e) = prepared {
            log!(Warn, "Android's name servers are not used: {e:#}");
        }
    });
}
fn application<'e>(env: &mut JNIEnv<'e>) -> jni::errors::Result<JObject<'e>> {
    env.call_static_method("android/app/ActivityThread", "currentApplication", "()Landroid/app/Application;", &[])?.l()
}

/// While it is there, Wi-Fi lets through what is sent to everybody in the network.
pub(crate) struct MulticastLock(JavaVM, GlobalRef);
impl MulticastLock {
    pub fn acquire() -> Result<Self> {
        let vm = java()?;
        let lock = with(&vm, |env| {
            let app = application(env)?;
            let name: JObject = env.new_string("wifi")?.into();
            let wifi =
                env.call_method(&app, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;", &[JValue::Object(&name)])?.l()?;
            let name: JObject = env.new_string("mindoodb")?.into();
            let kind = "(Ljava/lang/String;)Landroid/net/wifi/WifiManager$MulticastLock;";
            let lock = env.call_method(&wifi, "createMulticastLock", kind, &[JValue::Object(&name)])?.l()?;
            env.call_method(&lock, "acquire", "()V", &[])?;
            env.new_global_ref(lock)
        })?;
        Ok(Self(vm, lock))
    }
}
impl Drop for MulticastLock {
    fn drop(&mut self) {
        let lock = self.1.clone();
        _ = with(&self.0, |env| env.call_method(&lock, "release", "()V", &[]).map(|_| ()));
    }
}
fn with<T>(vm: &JavaVM, f: impl FnOnce(&mut JNIEnv) -> jni::errors::Result<T>) -> Result<T> {
    let mut env = vm.attach_current_thread()?;
    let r = f(&mut env);
    // Java must not run into it later.
    if env.exception_check()? {
        env.exception_clear()?;
    }
    r.map_err(|e| anyhow!("{e}"))
}
/// The virtual machine of this process. Nobody hands it to a library that is not loaded by Java.
fn java() -> Result<JavaVM> {
    type Created = unsafe extern "C" fn(*mut *mut jni::sys::JavaVM, i32, *mut i32) -> i32;
    // Public since Android 12. Before, some devices have it in the second one.
    for library in [c"libnativehelper.so", c"libart.so"] {
        // SAFETY: both names end with a zero. The library is never closed, so what is found in it stays.
        let found = unsafe {
            let library = libc::dlopen((library as &CStr).as_ptr(), libc::RTLD_NOW);
            if library.is_null() {
                std::ptr::null_mut()
            } else {
                libc::dlsym(library, c"JNI_GetCreatedJavaVMs".as_ptr())
            }
        };
        if found.is_null() {
            continue;
        }
        // SAFETY: not null, and `jni.h` declares the function of this name with this type.
        let f = unsafe { std::mem::transmute::<*mut c_void, Created>(found) };
        let (mut vm, mut n) = (std::ptr::null_mut(), 0);
        // SAFETY: there is room for one machine, as the second argument says.
        if unsafe { f(&mut vm, 1, &mut n) } == 0 && n > 0 {
            // SAFETY: it was just written there, for `n` says so. Android has only one, until the process ends.
            return Ok(unsafe { JavaVM::from_raw(vm) }?);
        }
    }
    Err(anyhow!("this Android does not say where its virtual machine is"))
}
