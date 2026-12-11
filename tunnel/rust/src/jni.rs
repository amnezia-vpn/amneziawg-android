//! Android JNI entry points.
//!
//! These are drop-in replacements for the symbols the Go library used to export
//! (`awgTurnOn`, `awgTurnOff`, `awgGetSocketV4/V6`, `awgGetConfig`, `awgVersion`)
//! plus the Rust-specific helpers consumed by the Kotlin backend:
//!
//! | symbol                     | purpose                                            |
//! |----------------------------|----------------------------------------------------|
//! | `awgTurnOn`                | create a tun device on an fd + apply UAPI settings |
//! | `awgTurnOff`               | tear the tunnel down                               |
//! | `awgGetSocketV4/V6`        | UDP socket fds (for `VpnService.protect()`)        |
//! | `awgGetConfig`             | UAPI `get=1` dump (statistics, handshakes, …)      |
//! | `awgVersion`               | version string for the settings screen             |
//! | `awgProtect`               | `SO_MARK` alternative to `protect()`               |
//! | `awgGetListenPort`         | the actual bound UDP port                          |
//! | `awgNativeLog`             | dump the internal ring-buffer log                  |

#![allow(non_snake_case)]

use crate::device::{Device, DeviceHandle, VERSION};
use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

// ---------------------------------------------------------------------------
// Tiny JNI ABI (no external crates): we only need a handful of functions.
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct JNIEnv {
    _private: [u8; 0],
}

#[repr(C)]
pub struct JObject {
    _private: [u8; 0],
}

type JString = *mut JObject;

type GetStringUTFCharsFn = unsafe extern "system" fn(*mut JNIEnv, JString, *mut u8) -> *const c_char;
type ReleaseStringUTFCharsFn = unsafe extern "system" fn(*mut JNIEnv, JString, *const c_char);
type NewStringUTFCharsFn = unsafe extern "system" fn(*mut JNIEnv, *const c_char) -> JString;
type GetStringUTFLengthFn = unsafe extern "system" fn(*mut JNIEnv, JString) -> i32;

#[repr(C)]
pub struct JNINativeInterface {
    reserved0: *mut core::ffi::c_void,
    reserved1: *mut core::ffi::c_void,
    reserved2: *mut core::ffi::c_void,
    reserved3: *mut core::ffi::c_void,
    GetVersion: *mut core::ffi::c_void,
    DefineClass: *mut core::ffi::c_void,
    FindClass: *mut core::ffi::c_void,
    FromReflectedMethod: *mut core::ffi::c_void,
    FromReflectedField: *mut core::ffi::c_void,
    ToReflectedMethod: *mut core::ffi::c_void,
    GetSuperclass: *mut core::ffi::c_void,
    IsAssignableFrom: *mut core::ffi::c_void,
    ToReflectedField: *mut core::ffi::c_void,
    Throw: *mut core::ffi::c_void,
    ThrowNew: *mut core::ffi::c_void,
    ExceptionOccurred: *mut core::ffi::c_void,
    ExceptionDescribe: *mut core::ffi::c_void,
    ExceptionClear: *mut core::ffi::c_void,
    FatalError: *mut core::ffi::c_void,
    PushLocalFrame: *mut core::ffi::c_void,
    PopLocalFrame: *mut core::ffi::c_void,
    NewGlobalRef: *mut core::ffi::c_void,
    DeleteGlobalRef: *mut core::ffi::c_void,
    DeleteLocalRef: *mut core::ffi::c_void,
    IsSameObject: *mut core::ffi::c_void,
    NewLocalRef: *mut core::ffi::c_void,
    EnsureLocalCapacity: *mut core::ffi::c_void,
    AllocObject: *mut core::ffi::c_void,
    NewObject: *mut core::ffi::c_void,
    NewObjectV: *mut core::ffi::c_void,
    NewObjectA: *mut core::ffi::c_void,
    GetObjectClass: *mut core::ffi::c_void,
    IsInstanceOf: *mut core::ffi::c_void,
    GetMethodID: *mut core::ffi::c_void,
    CallObjectMethod: *mut core::ffi::c_void,
    CallObjectMethodV: *mut core::ffi::c_void,
    CallObjectMethodA: *mut core::ffi::c_void,
    CallBooleanMethod: *mut core::ffi::c_void,
    CallBooleanMethodV: *mut core::ffi::c_void,
    CallBooleanMethodA: *mut core::ffi::c_void,
    CallByteMethod: *mut core::ffi::c_void,
    CallByteMethodV: *mut core::ffi::c_void,
    CallByteMethodA: *mut core::ffi::c_void,
    CallCharMethod: *mut core::ffi::c_void,
    CallCharMethodV: *mut core::ffi::c_void,
    CallCharMethodA: *mut core::ffi::c_void,
    CallShortMethod: *mut core::ffi::c_void,
    CallShortMethodV: *mut core::ffi::c_void,
    CallShortMethodA: *mut core::ffi::c_void,
    CallIntMethod: *mut core::ffi::c_void,
    CallIntMethodV: *mut core::ffi::c_void,
    CallIntMethodA: *mut core::ffi::c_void,
    CallLongMethod: *mut core::ffi::c_void,
    CallLongMethodV: *mut core::ffi::c_void,
    CallLongMethodA: *mut core::ffi::c_void,
    CallFloatMethod: *mut core::ffi::c_void,
    CallFloatMethodV: *mut core::ffi::c_void,
    CallFloatMethodA: *mut core::ffi::c_void,
    CallDoubleMethod: *mut core::ffi::c_void,
    CallDoubleMethodV: *mut core::ffi::c_void,
    CallDoubleMethodA: *mut core::ffi::c_void,
    CallVoidMethod: *mut core::ffi::c_void,
    CallVoidMethodV: *mut core::ffi::c_void,
    CallVoidMethodA: *mut core::ffi::c_void,
    CallNonvirtualObjectMethod: *mut core::ffi::c_void,
    CallNonvirtualObjectMethodV: *mut core::ffi::c_void,
    CallNonvirtualObjectMethodA: *mut core::ffi::c_void,
    CallNonvirtualBooleanMethod: *mut core::ffi::c_void,
    CallNonvirtualBooleanMethodV: *mut core::ffi::c_void,
    CallNonvirtualBooleanMethodA: *mut core::ffi::c_void,
    CallNonvirtualByteMethod: *mut core::ffi::c_void,
    CallNonvirtualByteMethodV: *mut core::ffi::c_void,
    CallNonvirtualByteMethodA: *mut core::ffi::c_void,
    CallNonvirtualCharMethod: *mut core::ffi::c_void,
    CallNonvirtualCharMethodV: *mut core::ffi::c_void,
    CallNonvirtualCharMethodA: *mut core::ffi::c_void,
    CallNonvirtualShortMethod: *mut core::ffi::c_void,
    CallNonvirtualShortMethodV: *mut core::ffi::c_void,
    CallNonvirtualShortMethodA: *mut core::ffi::c_void,
    CallNonvirtualIntMethod: *mut core::ffi::c_void,
    CallNonvirtualIntMethodV: *mut core::ffi::c_void,
    CallNonvirtualIntMethodA: *mut core::ffi::c_void,
    CallNonvirtualLongMethod: *mut core::ffi::c_void,
    CallNonvirtualLongMethodV: *mut core::ffi::c_void,
    CallNonvirtualLongMethodA: *mut core::ffi::c_void,
    CallNonvirtualFloatMethod: *mut core::ffi::c_void,
    CallNonvirtualFloatMethodV: *mut core::ffi::c_void,
    CallNonvirtualFloatMethodA: *mut core::ffi::c_void,
    CallNonvirtualDoubleMethod: *mut core::ffi::c_void,
    CallNonvirtualDoubleMethodV: *mut core::ffi::c_void,
    CallNonvirtualDoubleMethodA: *mut core::ffi::c_void,
    CallNonvirtualVoidMethod: *mut core::ffi::c_void,
    CallNonvirtualVoidMethodV: *mut core::ffi::c_void,
    CallNonvirtualVoidMethodA: *mut core::ffi::c_void,
    GetFieldID: *mut core::ffi::c_void,
    GetObjectField: *mut core::ffi::c_void,
    GetBooleanField: *mut core::ffi::c_void,
    GetByteField: *mut core::ffi::c_void,
    GetCharField: *mut core::ffi::c_void,
    GetShortField: *mut core::ffi::c_void,
    GetIntField: *mut core::ffi::c_void,
    GetLongField: *mut core::ffi::c_void,
    GetFloatField: *mut core::ffi::c_void,
    GetDoubleField: *mut core::ffi::c_void,
    SetObjectField: *mut core::ffi::c_void,
    SetBooleanField: *mut core::ffi::c_void,
    SetByteField: *mut core::ffi::c_void,
    SetCharField: *mut core::ffi::c_void,
    SetShortField: *mut core::ffi::c_void,
    SetIntField: *mut core::ffi::c_void,
    SetLongField: *mut core::ffi::c_void,
    SetFloatField: *mut core::ffi::c_void,
    SetDoubleField: *mut core::ffi::c_void,
    GetStaticMethodID: *mut core::ffi::c_void,
    CallStaticObjectMethod: *mut core::ffi::c_void,
    CallStaticObjectMethodV: *mut core::ffi::c_void,
    CallStaticObjectMethodA: *mut core::ffi::c_void,
    CallStaticBooleanMethod: *mut core::ffi::c_void,
    CallStaticBooleanMethodV: *mut core::ffi::c_void,
    CallStaticBooleanMethodA: *mut core::ffi::c_void,
    CallStaticByteMethod: *mut core::ffi::c_void,
    CallStaticByteMethodV: *mut core::ffi::c_void,
    CallStaticByteMethodA: *mut core::ffi::c_void,
    CallStaticCharMethod: *mut core::ffi::c_void,
    CallStaticCharMethodV: *mut core::ffi::c_void,
    CallStaticCharMethodA: *mut core::ffi::c_void,
    CallStaticShortMethod: *mut core::ffi::c_void,
    CallStaticShortMethodV: *mut core::ffi::c_void,
    CallStaticShortMethodA: *mut core::ffi::c_void,
    CallStaticIntMethod: *mut core::ffi::c_void,
    CallStaticIntMethodV: *mut core::ffi::c_void,
    CallStaticIntMethodA: *mut core::ffi::c_void,
    CallStaticLongMethod: *mut core::ffi::c_void,
    CallStaticLongMethodV: *mut core::ffi::c_void,
    CallStaticLongMethodA: *mut core::ffi::c_void,
    CallStaticFloatMethod: *mut core::ffi::c_void,
    CallStaticFloatMethodV: *mut core::ffi::c_void,
    CallStaticFloatMethodA: *mut core::ffi::c_void,
    CallStaticDoubleMethod: *mut core::ffi::c_void,
    CallStaticDoubleMethodV: *mut core::ffi::c_void,
    CallStaticDoubleMethodA: *mut core::ffi::c_void,
    CallStaticVoidMethod: *mut core::ffi::c_void,
    CallStaticVoidMethodV: *mut core::ffi::c_void,
    CallStaticVoidMethodA: *mut core::ffi::c_void,
    GetStaticFieldID: *mut core::ffi::c_void,
    GetStaticObjectField: *mut core::ffi::c_void,
    GetStaticBooleanField: *mut core::ffi::c_void,
    GetStaticByteField: *mut core::ffi::c_void,
    GetStaticCharField: *mut core::ffi::c_void,
    GetStaticShortField: *mut core::ffi::c_void,
    GetStaticIntField: *mut core::ffi::c_void,
    GetStaticLongField: *mut core::ffi::c_void,
    GetStaticFloatField: *mut core::ffi::c_void,
    GetStaticDoubleField: *mut core::ffi::c_void,
    SetStaticObjectField: *mut core::ffi::c_void,
    SetStaticBooleanField: *mut core::ffi::c_void,
    SetStaticByteField: *mut core::ffi::c_void,
    SetStaticCharField: *mut core::ffi::c_void,
    SetStaticShortField: *mut core::ffi::c_void,
    SetStaticIntField: *mut core::ffi::c_void,
    SetStaticLongField: *mut core::ffi::c_void,
    SetStaticFloatField: *mut core::ffi::c_void,
    SetStaticDoubleField: *mut core::ffi::c_void,
    NewString: *mut core::ffi::c_void,
    GetStringLength: *mut core::ffi::c_void,
    GetStringChars: *mut core::ffi::c_void,
    ReleaseStringChars: *mut core::ffi::c_void,
    NewStringUTF: NewStringUTFCharsFn,
    GetStringUTFLength: GetStringUTFLengthFn,
    GetStringUTFChars: GetStringUTFCharsFn,
    ReleaseStringUTFChars: ReleaseStringUTFCharsFn,
}

fn env_vtable(env: *mut JNIEnv) -> *const JNINativeInterface {
    unsafe { *(env as *const *const JNINativeInterface) }
}

fn get_rust_string(env: *mut JNIEnv, s: JString) -> Option<String> {
    if s.is_null() {
        return None;
    }
    let fns = env_vtable(env);
    let get = unsafe { (*fns).GetStringUTFChars };
    let release = unsafe { (*fns).ReleaseStringUTFChars };
    let ptr = unsafe { get(env, s, core::ptr::null_mut()) };
    if ptr.is_null() {
        return None;
    }
    let out = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
    unsafe { release(env, s, ptr) };
    Some(out)
}

unsafe fn new_java_string(env: *mut JNIEnv, s: &str) -> JString {
    let c = CString::new(s.replace('\0', "")).unwrap_or_default();
    let fns = env_vtable(env);
    let new = (*fns).NewStringUTF;
    new(env, c.as_ptr())
}

// ---------------------------------------------------------------------------
// Handle registry
// ---------------------------------------------------------------------------

static NEXT_HANDLE: AtomicI32 = AtomicI32::new(0);
static HANDLES: Mutex<Option<HashMap<i32, DeviceHandle>>> = Mutex::new(None);

fn with_handles<R>(f: impl FnOnce(&mut HashMap<i32, DeviceHandle>) -> R) -> R {
    let mut guard = HANDLES.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    f(map)
}

fn get_device(handle: i32) -> Option<std::sync::Arc<Device>> {
    with_handles(|m| m.get(&handle).map(|h| h.device.clone()))
}

/// Internal helper used by the native host/tests to reach a device by handle.
pub fn device_by_handle(handle: i32) -> Option<std::sync::Arc<Device>> {
    get_device(handle)
}

// ---------------------------------------------------------------------------
// Exported symbols
// ---------------------------------------------------------------------------

/// `Java_org_amnezia_awg_GoBackend_awgTurnOn(ifname, tunFd, settings) -> handle`
#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgTurnOn(
    env: *mut JNIEnv,
    _class: *mut JObject,
    ifname: JString,
    tun_fd: i32,
    settings: JString,
) -> i32 {
    let ifname = get_rust_string(env, ifname).unwrap_or_else(|| "tun0".to_string());
    let settings = get_rust_string(env, settings).unwrap_or_default();
    turn_on(&ifname, tun_fd, &settings)
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgTurnOff(
    _env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
) {
    turn_off(handle);
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgGetSocketV4(
    _env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
) -> i32 {
    get_device(handle).map(|d| d.socket_v4()).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgGetSocketV6(
    _env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
) -> i32 {
    get_device(handle).map(|d| d.socket_v6()).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgGetConfig(
    env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
) -> JString {
    match get_device(handle) {
        Some(d) => {
            let cfg = d.ipc_get();
            new_java_string(env, &cfg)
        }
        None => core::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgVersion(
    env: *mut JNIEnv,
    _class: *mut JObject,
) -> JString {
    new_java_string(env, VERSION)
}

/// `SO_MARK` based replacement for `VpnService.protect()` when the fds are not
/// visible to the Java side.
#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgProtect(
    _env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
    mark: i32,
) -> i32 {
    match get_device(handle) {
        Some(d) => d.set_mark(mark as u32).map(|_| 0).unwrap_or(-1),
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgGetListenPort(
    _env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
) -> i32 {
    get_device(handle).map(|d| d.listen_port() as i32).unwrap_or(-1)
}

// -- plain C entry points (used by the native CLI/tests and, potentially, by a
// -- future non-Android FFI consumer).

fn turn_on(ifname: &str, tun_fd: i32, settings: &str) -> i32 {
    match DeviceHandle::new(tun_fd, ifname, settings) {
        Ok(handle) => {
            let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            with_handles(|m| m.insert(id, handle));
            id
        }
        Err(e) => {
            log_error(&format!("awgTurnOn failed: {e}"));
            -1
        }
    }
}

fn turn_off(handle: i32) {
    with_handles(|m| m.remove(&handle));
}

#[no_mangle]
pub unsafe extern "C" fn awg_turn_on(ifname: *const c_char, tun_fd: i32, settings: *const c_char) -> i32 {
    if ifname.is_null() || settings.is_null() {
        return -1;
    }
    let ifname = CStr::from_ptr(ifname).to_string_lossy().into_owned();
    let settings = CStr::from_ptr(settings).to_string_lossy().into_owned();
    turn_on(&ifname, tun_fd, &settings)
}

#[no_mangle]
pub extern "C" fn awg_turn_off(handle: i32) {
    turn_off(handle)
}

#[no_mangle]
pub extern "C" fn awg_get_socket_v4(handle: i32) -> i32 {
    get_device(handle).map(|d| d.socket_v4()).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn awg_get_socket_v6(handle: i32) -> i32 {
    get_device(handle).map(|d| d.socket_v6()).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn awg_get_config(handle: i32) -> *mut c_char {
    match get_device(handle) {
        Some(d) => CString::new(d.ipc_get()).map(|c| c.into_raw()).unwrap_or(core::ptr::null_mut()),
        None => core::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn awg_free_string(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

#[no_mangle]
pub extern "C" fn awg_version() -> *mut c_char {
    CString::new(VERSION).map(|c| c.into_raw()).unwrap_or(core::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn awg_set_mark(handle: i32, mark: u32) -> i32 {
    match get_device(handle) {
        Some(d) => d.set_mark(mark).map(|_| 0).unwrap_or(-1),
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn awg_tun_name(handle: i32, out: *mut c_char, len: i32) -> i32 {
    if out.is_null() || len <= 0 {
        return -1;
    }
    match get_device(handle) {
        Some(d) => {
            let name = d.tun_name().as_bytes();
            let n = core::cmp::min(name.len(), len as usize - 1);
            core::ptr::copy_nonoverlapping(name.as_ptr(), out as *mut u8, n);
            *out.add(n) = 0;
            n as i32
        }
        None => -1,
    }
}

// ---------------------------------------------------------------------------
// Logging (Logcat on Android, stderr elsewhere)
// ---------------------------------------------------------------------------

pub fn log_error(msg: &str) {
    #[cfg(target_os = "android")]
    {
        unsafe {
            log_write(6, b"AmneziaWG/Rust\0".as_ptr() as *const c_char, msg);
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        eprintln!("[awg] {msg}");
    }
}

pub fn log_debug(msg: &str) {
    #[cfg(any(target_os = "android", feature = "verbose-log"))]
    {
        #[cfg(target_os = "android")]
        unsafe {
            log_write(3, b"AmneziaWG/Rust\0".as_ptr() as *const c_char, msg);
        }
        #[cfg(all(feature = "verbose-log", not(target_os = "android")))]
        eprintln!("[awg] {msg}");
    }
    #[cfg(not(any(target_os = "android", feature = "verbose-log")))]
    {
        let _ = msg;
    }
}

#[cfg(target_os = "android")]
extern "C" {
    fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;
}

#[cfg(target_os = "android")]
unsafe fn log_write(prio: i32, tag: *const c_char, text: &str) {
    if let Ok(c) = CString::new(text.replace('\0', "")) {
        __android_log_write(prio, tag, c.as_ptr());
    }
}

#[allow(dead_code)]
fn _raw_fd_type_check(_fd: RawFd) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// `JNINativeInterface` is hand-written. If the field order drifts from
    /// `jni.h`, `GetStringUTFChars` would read a random function pointer and
    /// crash on the first `awgTurnOn`. Guard the offsets of the four functions
    /// we actually call.
    #[test]
    fn jni_vtable_layout_matches_jni_h() {
        assert_eq!(core::mem::size_of::<JNINativeInterface>(), 4 * 8 + 167 * 8);
        assert_eq!(core::mem::offset_of!(JNINativeInterface, NewStringUTF), 4 * 8 + 163 * 8);
        assert_eq!(core::mem::offset_of!(JNINativeInterface, GetStringUTFLength), 4 * 8 + 164 * 8);
        assert_eq!(core::mem::offset_of!(JNINativeInterface, GetStringUTFChars), 4 * 8 + 165 * 8);
        assert_eq!(core::mem::offset_of!(JNINativeInterface, ReleaseStringUTFChars), 4 * 8 + 166 * 8);
    }

    #[test]
    fn handles_roundtrip() {
        // A bogus handle must be reported as "no device" instead of panicking.
        assert!(get_device(4242).is_none());
        assert_eq!(awg_get_socket_v4(4242), -1);
        assert_eq!(awg_get_socket_v6(-1), -1);
        assert!(awg_get_config(-7).is_null());
    }
}
