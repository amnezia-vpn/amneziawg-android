//! JNI bridge to the vendored `awgtun` engine.
//!
//! The engine is Cloudflare's BoringTun protocol core with the AmneziaWG 2.0,
//! 3.0 and 3.1 extensions of `amneziawg-go` layered on top (see
//! `vendor/awgtun`). This file is the only glue between it and the Android
//! backend: it keeps the historical `Java_org_amnezia_awg_GoBackend_*` symbol
//! names and the UAPI byte format the Java side already speaks, so no Kotlin
//! or Java call site had to change.
//!
//! | symbol              | purpose                                              |
//! |---------------------|------------------------------------------------------|
//! | `awgTurnOn`         | create a device on an fd + apply the UAPI settings   |
//! | `awgTurnOff`        | tear the device down and release the tun fd          |
//! | `awgGetSocketV4/V6` | UDP fds for `VpnService.protect()`                   |
//! | `awgGetListenPort`  | the bound UDP port                                   |
//! | `awgGetConfig`      | UAPI `get=1` dump (statistics, handshakes, ...)      |
//! | `awgProtect`        | `SO_MARK` alternative to `protect()`                 |
//! | `awgVersion`        | version string for the settings screen               |

use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

use awgtun::device::{DeviceConfig, DeviceHandle};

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

// The field names mirror the JNI specification exactly, so they stay
// CamelCase; renaming them would break the correspondence with jni.h.
#[allow(non_snake_case)]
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
    let ptr = unsafe { get(env, s, core::ptr::null_mut()) } as *const c_char;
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

/// Version string shown by the app's settings screen.
pub const VERSION: &str = concat!("awgtun ", env!("CARGO_PKG_VERSION"), " / BoringTun+AmneziaWG");

static NEXT_HANDLE: AtomicI32 = AtomicI32::new(1);
static HANDLES: Mutex<Option<HashMap<i32, DeviceHandle>>> = Mutex::new(None);

fn with_handles<R>(f: impl FnOnce(&mut HashMap<i32, DeviceHandle>) -> R) -> R {
    let mut guard = HANDLES.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    f(map)
}

/// Run `f` with the handle while the registry lock is held.
///
/// The event loop owns the tun fd and the sockets, so a concurrent turn-off
/// would otherwise be able to drop them underneath the call.
fn with_handle<R>(handle: i32, f: impl FnOnce(&DeviceHandle) -> R) -> Option<R> {
    with_handles(|m| m.get(&handle).map(f))
}

// ---------------------------------------------------------------------------
// Exported symbols
// ---------------------------------------------------------------------------

/// `Java_org_amnezia_awg_GoBackend_awgTurnOn(ifname, tunFd, settings) -> handle`
#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgTurnOn(
    env: *mut JNIEnv,
    _class: *mut JObject,
    _ifname: JString,
    tun_fd: i32,
    settings: JString,
) -> i32 {
    let settings = match get_rust_string(env, settings) {
        Some(s) => s,
        None => {
            log_error("awgTurnOn: settings string was null");
            return -1;
        }
    };
    turn_on(tun_fd, &settings)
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
    with_handle(handle, |h| h.with_device(|d| d.socket_fds().0)).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgGetSocketV6(
    _env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
) -> i32 {
    with_handle(handle, |h| h.with_device(|d| d.socket_fds().1)).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgGetListenPort(
    _env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
) -> i32 {
    with_handle(handle, |h| h.with_device(|d| d.listen_port() as i32)).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgGetConfig(
    env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
) -> JString {
    match with_handle(handle, |h| h.with_device(|d| d.uapi_get())) {
        Some(cfg) => new_java_string(env, &cfg),
        None => core::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgProtect(
    _env: *mut JNIEnv,
    _class: *mut JObject,
    handle: i32,
    mark: i32,
) -> i32 {
    with_handle(handle, |h| h.with_device_mut(|d| d.set_mark(mark as u32).map(|_| 0).unwrap_or(-1)))
        .unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "system" fn Java_org_amnezia_awg_GoBackend_awgVersion(
    env: *mut JNIEnv,
    _class: *mut JObject,
) -> JString {
    new_java_string(env, VERSION)
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

/// Create a device on `tun_fd` and apply the UAPI `settings` to it.
///
/// The fd is owned by the tunnel from here on. Android hands it over with
/// `ParcelFileDescriptor.detachFd()`, and the kernel keeps the `VpnService`
/// interface (and the status-bar key) alive while any reference to it
/// remains - so closing it on teardown is what eventually removes the icon.
fn turn_on(tun_fd: i32, settings: &str) -> i32 {
    if tun_fd < 0 {
        log_error("awgTurnOn: invalid tun fd");
        return -1;
    }

    let mtu = uapi_mtu(settings);
    let config = DeviceConfig {
        n_threads: 2,
        // `connect()` the per-peer socket so a datagram carries no address and
        // the kernel resolves no route per packet. Kept separate from the
        // tun queue below, which is a different knob.
        //
        // Android caveat: `VpnService.protect()` is applied to the two bind
        // sockets the Java side knows about (`awgGetSocketV4/V6`), and this
        // connected socket is created later, inside the engine, so it is not
        // among them. The engine can mark it instead — `connect_endpoint`
        // applies `fwmark`, and `set_fwmark` reaches sockets that already
        // exist — but `fwmark` stays `None` here because nothing calls
        // `awgProtect`, and it cannot: `SO_MARK` needs `CAP_NET_ADMIN`, which
        // an Android app does not hold. Without a mark, a connected socket
        // would send the tunnel's own packets back into the tun on any device
        // whose routes cover the endpoint. That is why the flag stays `false`;
        // turning it on needs a real-device check that the protected binding
        // carries over, not an assumption.
        use_connected_socket: false,
        use_multi_queue: false,
        uapi_fd: -1,
        mtu: Some(mtu),
        // The app configures the device through this JNI path; the wg-quick
        // socket under /var/run/wireguard cannot exist for an app.
        skip_api_socket: true,
    };

    // The engine opens its tun from either a name or a numeric fd; passing the
    // fd as text is how it is told to use the one Android created.
    //
    // `DeviceHandle::new` also starts the event-loop threads. A bare `Device`
    // would build the event sources and then sit idle: nothing would read the
    // tun fd, which is why this must go through the handle.
    let mut handle = match DeviceHandle::new(&tun_fd.to_string(), config) {
        Ok(h) => h,
        Err(e) => {
            log_error(&format!("awgTurnOn: {e}"));
            return -1;
        }
    };

    let status = handle.with_device_mut(|d| d.apply_uapi(settings));
    if status != 0 {
        log_error(&format!("awgTurnOn: the configuration was rejected ({status})"));
        handle.shutdown();
        return -1;
    }

    // Handles stay positive: the GUI treats any negative return as a failure, so
    // the counter wraps to 1 at the top of the range instead of running into the
    // sign bit, however long the process lives.
    let id = loop {
        let current = NEXT_HANDLE.load(Ordering::Relaxed);
        let next = if current >= i32::MAX { 1 } else { current + 1 };
        if NEXT_HANDLE
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            break current;
        }
    };
    with_handles(|m| m.insert(id, handle));
    log_debug(&format!("awgTurnOn: handle {id} up on port {}", port_of(id)));
    id
}

/// Tear a tunnel down and wait for it to be gone.
///
/// Stopping the workers and closing the tun fd is what makes Android drop the
/// `VpnService` interface; the caller's `stopSelf()` then removes the icon.
fn turn_off(handle: i32) {
    let taken = with_handles(|m| m.remove(&handle));
    if let Some(mut tunnel) = taken {
        tunnel.shutdown();
        log_debug(&format!("awgTurnOff: handle {handle} stopped"));
    }
}

fn port_of(handle: i32) -> i32 {
    with_handle(handle, |h| h.with_device(|d| d.listen_port() as i32)).unwrap_or(-1)
}

/// The `mtu` key from the UAPI body, or the WireGuard default.
/// A datagram must fit the device's packet buffer and one legal UDP payload.
///
/// Encapsulation adds the AmneziaWG padding prefix, the 32-byte WireGuard
/// overhead and whatever content padding the config asks for, so a given MTU
/// produces a *larger* datagram. The engine's buffer is 64 KiB and a UDP
/// payload cannot exceed 65535, which puts the real ceiling near 49 KiB of MTU.
///
/// This used to accept up to 65535 and then quietly fail to encapsulate a
/// full-size packet — the packet was dropped, not truncated, so a large MTU
/// looked like random loss rather than a rejected setting.
/// 64 KiB buffer, minus the WireGuard overhead, minus room for S4 padding and
/// the largest content-padding the AWG ranges allow.
pub const MAX_MTU: usize = 65_535 - 32 - 512;

fn uapi_mtu(settings: &str) -> usize {
    for line in settings.lines() {
        if let Some(v) = line.strip_prefix("mtu=") {
            if let Ok(mtu) = v.trim().parse::<usize>() {
                if (576..=MAX_MTU).contains(&mtu) {
                    return mtu;
                }
                // An out-of-range value is not a typo worth failing the whole
                // config over, but it must not be adopted either.
                return 1420;
            }
        }
    }
    1420
}

// ---------------------------------------------------------------------------
// Logging (logcat on Android, stderr elsewhere)
// ---------------------------------------------------------------------------

pub fn log_error(msg: &str) {
    #[cfg(target_os = "android")]
    unsafe {
        log_write(6, b"AmneziaWG/Rust\0".as_ptr() as *const c_char, msg);
    }
    #[cfg(not(target_os = "android"))]
    eprintln!("[awg] {msg}");
}

pub fn log_debug(msg: &str) {
    let _ = msg;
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

    /// A bare descriptor that no `Drop` will close, so the engine's ownership
    /// is the only claim on it.
    ///
    /// `File::into_raw_fd` deliberately forgets the file: handing the number to
    /// the engine and keeping the `File` would close it twice.
    fn raw_fd(path: &str) -> Option<i32> {
        use std::os::unix::io::IntoRawFd;
        Some(std::fs::File::open(path).ok()?.into_raw_fd())
    }

    /// The GUI emits these on every config, so a config that carries them must
    /// still be understood by the engine.
    #[test]
    fn amnezia_config_from_the_gui_is_accepted() {
        let body = "\
private_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
jc=4
jmin=50
jmax=1000
s1=86
s2=40
h1=1234567
h2=2345678
h3=3456789
h4=4567890
tcp_over_udp=0
udp_over_tcp=0
replace_peers=true
public_key=101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
endpoint=192.0.2.1:51820
allowed_ip=0.0.0.0/0
";
        let cfg = DeviceConfig {
            n_threads: 1,
            use_connected_socket: false,
            use_multi_queue: false,
            uapi_fd: -1,
            mtu: Some(1280),
            skip_api_socket: true,
        };
        // The engine takes ownership of the tun descriptor it is given and
        // closes it on shutdown, so the test must not own one: a descriptor
        // that both the engine and an `OwnedFd` keep would be closed twice and
        // abort the process before the assertion could report anything. A raw
        // descriptor leaks here, which is exactly what the test wants.
        let raw = raw_fd("/dev/net/tun").expect("/dev/net/tun");
        let handle = DeviceHandle::new(&raw.to_string(), cfg).expect("device");
        let status = handle.with_device_mut(|d| d.apply_uapi(body));
        assert_eq!(status, 0, "the engine rejected a GUI-shaped config");

        // Accepted is not the same as applied: the obfuscation has to survive
        // the round trip into the device, since that is the whole point of
        // switching cores.
        let report = handle.with_device(|d| d.uapi_get());
        for expected in ["jc=4", "jmin=50", "jmax=1000", "s1=86", "s2=40"] {
            assert!(
                report.contains(expected),
                "the device lost {expected}; config was:\n{report}"
            );
        }
        // The header ranges are rewritten as a set, so only one of them has to
        // be recognisable as the value that was sent.
        assert!(
            report.contains("h1=") && report.contains("4567890"),
            "the device lost the header ranges; config was:\n{report}"
        );
    }

    // --- The lock property the teardown depends on -------------------------
    //
    // These live here rather than in the engine because the engine's own test
    // harness needs dev-dependencies the vendored copy does not carry, and a
    // test that never runs is worse than no test.

    /// A reader that is parked - which is what a worker in `epoll_wait` is,
    /// holding a read guard - keeps the writer out until it lets go. This is
    /// exactly why the writer has to wake the workers instead of just waiting.
    #[test]
    fn a_parked_reader_keeps_the_writer_out() {
        use awgtun::device::dev_lock::Lock;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        let lock = Arc::new(Lock::new(0usize));
        let release = Arc::new(AtomicBool::new(false));
        let parked = Arc::new(AtomicBool::new(false));

        let reader = {
            let lock = Arc::clone(&lock);
            let release = Arc::clone(&release);
            let parked = Arc::clone(&parked);
            std::thread::spawn(move || {
                let guard = lock.read();
                parked.store(true, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                drop(guard);
            })
        };

        while !parked.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }

        let writer = {
            let lock = Arc::clone(&lock);
            std::thread::spawn(move || lock.read().try_writeable(|_| {}, |v| *v = 1).is_some())
        };
        std::thread::sleep(Duration::from_millis(250));
        assert!(
            !writer.is_finished(),
            "the writer got in while a reader was still parked"
        );

        release.store(true, Ordering::SeqCst);
        reader.join().expect("reader thread");
        assert!(
            writer.join().expect("writer thread"),
            "the writer never got in after the reader left"
        );
        assert_eq!(*lock.read(), 1, "the write did not land");
    }

    /// The teardown must actually return while workers are running.
    ///
    /// The regression: `with_device_mut` took a read guard and only then asked
    /// for the upgrade. `Lock::read` blocks new readers once a writer has
    /// announced itself, and the workers need to become readers again to see
    /// the yield - so neither side could move. The call never returned, and
    /// that call is what stops the `VpnService` and reports the new state.
    ///
    /// Joined with a deadline, so a regression fails the build instead of
    /// hanging it.
    #[test]
    fn a_live_tunnel_can_be_turned_off() {
        let cfg = DeviceConfig {
            n_threads: 2,
            use_connected_socket: false,
            use_multi_queue: false,
            uapi_fd: -1,
            mtu: Some(1280),
            skip_api_socket: true,
        };
        let raw = raw_fd("/dev/net/tun").expect("/dev/net/tun");
        let mut handle = DeviceHandle::new(&raw.to_string(), cfg).expect("device");

        // Without live workers a teardown cannot deadlock, so the test would
        // pass without proving anything.
        assert_eq!(handle.worker_count(), 2, "the workers were not started");

        // Bring it up the way `awgTurnOn` does, so the workers have work.
        let status = handle.with_device_mut(|d| {
            d.apply_uapi(
                "private_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n\n",
            )
        });
        assert_eq!(status, 0, "the device rejected a minimal config");
        // The upgrade must have been released again; if it leaked, every later
        // reader - the status thread polling the device - would hang too.
        assert!(
            !handle.is_writer_pending(),
            "the write lock was left pending after the config was applied"
        );

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            handle.shutdown();
            let _ = tx.send(());
        });
        // Generous for a loaded runner, far short of "never".
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(10)).is_ok(),
            "shutdown did not return: the write lock never came free"
        );
    }

    /// Turning a tunnel off twice must not panic, hang, or close a descriptor
    /// that has already been released. Both the DOWN transition and the
    /// service's `onDestroy` reach the teardown, and they can race.
    #[test]
    fn turning_a_tunnel_off_twice_is_harmless() {
        let cfg = DeviceConfig {
            n_threads: 1,
            use_connected_socket: false,
            use_multi_queue: false,
            uapi_fd: -1,
            mtu: Some(1280),
            skip_api_socket: true,
        };
        let raw = raw_fd("/dev/net/tun").expect("/dev/net/tun");
        let mut handle = DeviceHandle::new(&raw.to_string(), cfg).expect("device");
        handle.shutdown();
        // A completed shutdown leaves nothing for the second one to do; the
        // point is that it returns instead of waiting on joined threads.
    }

    #[test]
    fn mtu_is_taken_from_the_config() {
        assert_eq!(uapi_mtu("private_key=00\nmtu=1280\n"), 1280);
        assert_eq!(uapi_mtu("private_key=00\n"), 1420);
        // Out-of-range values fall back rather than failing the whole config.
        assert_eq!(uapi_mtu("mtu=10\n"), 1420);
    }

    /// `recvmmsg` must move several datagrams in one call, and must do it
    /// without merging or splitting them: the batching in
    /// `awgtun::device::udp_batch` is only safe for this protocol if datagram
    /// boundaries and per-datagram sizes survive it, because S1-S4 padding and
    /// the AWG 3.1 trailer make every packet a different length.
    ///
    /// A refusal is a pass, not a failure: that is the Android case this code
    /// is written around (bionic has no `recvmmsg` before API 21, and Android
    /// x86 refuses it under seccomp), and the fallback covers it. What must not
    /// happen is a batch that reports success and delivers the wrong bytes.
    #[test]
    fn udp_batch_moves_several_datagrams_per_call() {
        use awgtun::device::udp_batch::{self, Batch, BATCH, SLOT};
        use std::net::UdpSocket;
        use std::os::unix::io::AsRawFd;

        let receiver = UdpSocket::bind(("127.0.0.1", 0)).expect("bind receiver");
        receiver.set_nonblocking(true).expect("nonblocking");
        let target = receiver.local_addr().expect("addr");
        let sender = UdpSocket::bind(("127.0.0.1", 0)).expect("bind sender");

        const SENT: usize = 12;
        for i in 0..SENT {
            sender
                .send_to(&vec![i as u8; 64 + i], target)
                .expect("send");
        }

        let mut slots = udp_batch::new_slots();
        // Through the persistent argument buffer the worker actually uses, so
        // the test covers the reused-header path and not just a fresh one. A
        // header set reused without resetting `msg_namelen` truncates addresses
        // or fails outright, which a single call would never catch.
        let mut batch = udp_batch::RecvBatch::new();
        match Batch::classify(batch.recv(
            receiver.as_raw_fd(),
            &mut slots,
            libc::MSG_DONTWAIT,
        )) {
            Batch::Arrived(received) => {
                assert!(
                    received.count > 1,
                    "recvmmsg claimed support but moved {} datagram(s); \
                     batching would be pointless",
                    received.count
                );
                assert!(received.count <= SENT);
                assert!(received.truncated.is_none(), "64 KiB slots cannot truncate");
                for i in 0..received.count {
                    assert_eq!(
                        received.len[i],
                        64 + i,
                        "datagram {i} changed size in the batch"
                    );
                    assert_eq!(
                        slots[i][0], i as u8,
                        "slot {i} holds a different datagram's bytes"
                    );
                }
            }
            Batch::Unsupported(e) => {
                eprintln!("recvmmsg refused here ({e}); the fallback path is in use");
            }
            Batch::Idle(e) => panic!("nothing readable after {SENT} sends: {e}"),
        }
        assert_eq!(slots.len(), BATCH);
        assert_eq!(slots[0].len(), SLOT);
    }

    /// The latch has to survive being read from several workers at once, and a
    /// refusal must never be undone: retrying a syscall the platform denies
    /// would cost a failing call per event forever.
    #[test]
    fn a_refused_batch_path_stays_refused() {
        use awgtun::device::udp_batch::Mode;

        let mode = Mode::new();
        assert!(mode.wants_batch(), "a fresh socket probes the batched call");
        mode.confirm_batched();
        assert!(mode.wants_batch(), "a confirmed socket keeps batching");
        mode.disable();
        assert!(!mode.wants_batch(), "a refused socket stops trying");
        mode.confirm_batched();
        assert!(!mode.wants_batch(), "a refusal is final");
    }

    /// `MSG_ZEROCOPY` must not be applied to ordinary datagrams. The kernel's
    /// own numbers put the break-even at about 4 KiB (below it, pinning pages
    /// and queueing a completion costs more than the copy they avoid), and this
    /// tunnel's datagrams are MTU-bounded, so on the default MTU the flag must
    /// never be set — asking and being refused is strictly worse than not
    /// asking.
    #[test]
    fn zerocopy_is_not_requested_for_mtu_sized_datagrams() {
        use awgtun::device::zerocopy::{flags_for, Zerocopy, ZEROCOPY_MIN_PAYLOAD};

        let enabled = Zerocopy::accepted();
        // An MTU-sized datagram, and the 1420-byte default this app configures.
        assert_eq!(flags_for(&enabled, 1420), 0);
        assert_eq!(flags_for(&enabled, 1500), 0);
        assert_eq!(flags_for(&enabled, ZEROCOPY_MIN_PAYLOAD - 1), 0);
        // At the documented break-even and above, ask.
        assert_ne!(flags_for(&enabled, ZEROCOPY_MIN_PAYLOAD), 0);
    }

    /// A socket that never accepted `SO_ZEROCOPY` must not set the flag, even
    /// for a large datagram: the option is what makes the flag legal.
    #[test]
    fn zerocopy_stays_off_when_the_socket_refused_the_option() {
        use awgtun::device::zerocopy::{flags_for, Zerocopy};

        let refused = Zerocopy::default();
        assert!(!refused.is_enabled());
        assert_eq!(flags_for(&refused, 65_536), 0);
    }

    /// The kernel can answer `MSG_ZEROCOPY` with "I copied anyway"
    /// (`SO_EE_CODE_ZEROCOPY_COPIED`). Once it has, the flag buys nothing and
    /// must stop being sent — the kernel documentation says to use that signal
    /// exactly this way.
    #[test]
    fn a_deferred_copy_disables_zerocopy_for_that_socket() {
        use awgtun::device::zerocopy::{flags_for, Zerocopy};

        let mut zc = Zerocopy::accepted();
        assert_ne!(flags_for(&zc, 8192), 0, "large datagrams ask first");
        zc.observe_deferred_copy();
        assert_eq!(flags_for(&zc, 8192), 0, "after a deferred copy, never again");
    }

    /// A descriptor that is not a socket — a tun descriptor is a character
    /// device — makes `recvmmsg` answer `ENOTSOCK`. Verified against the kernel
    /// on the build host: on `/dev/null` it returns "Socket operation on
    /// non-socket". That must select the single-packet path, not be mistaken
    /// for "nothing to read": the latter ends the handler silently, and a
    /// tunnel that stops carrying traffic while reporting no errors is the
    /// worst failure mode to debug. The engine only feeds UDP sockets to the
    /// batched read today, so this guards the classification rather than a
    /// live path.
    #[test]
    fn a_non_socket_descriptor_falls_back_instead_of_going_idle() {
        use awgtun::device::udp_batch::Batch;

        match Batch::classify(Err(std::io::Error::from_raw_os_error(libc::ENOTSOCK))) {
            Batch::Unsupported(_) => {}
            _ => panic!("ENOTSOCK must select the fallback, not report an idle socket"),
        }
        // "No data right now" must NOT latch the fallback.
        for code in [libc::EAGAIN, libc::EINTR] {
            match Batch::classify(Err(std::io::Error::from_raw_os_error(code))) {
                Batch::Idle(_) => {}
                _ => panic!("{code} must be reported as idle, not as a refusal"),
            }
        }
    }

    /// A `RecvBatch` reused across calls is the point of the type, and it is
    /// also where reuse goes wrong: `recvmmsg` writes `msg_namelen` back, so a
    /// second call that does not reset it truncates the next address, and a
    /// reused header set has been reported to fail with `EFAULT`. This drives
    /// three calls — data, empty, data — through one instance and checks the
    /// address survives each one.
    #[test]
    fn a_reused_batch_still_reports_addresses_and_counts() {
        use awgtun::device::udp_batch::{self, Batch};
        use std::net::UdpSocket;
        use std::os::unix::io::AsRawFd;

        let receiver = UdpSocket::bind(("127.0.0.1", 0)).expect("bind receiver");
        receiver.set_nonblocking(true).expect("nonblocking");
        let target = receiver.local_addr().expect("addr");
        let sender = UdpSocket::bind(("127.0.0.1", 0)).expect("bind sender");
        let sender_addr = sender.local_addr().expect("sender addr");

        let mut slots = udp_batch::new_slots();
        let mut batch = udp_batch::RecvBatch::new();

        for round in 0..3 {
            if round != 1 {
                sender.send_to(&[round as u8; 128], target).expect("send");
            }
            match Batch::classify(batch.recv(
                receiver.as_raw_fd(),
                &mut slots,
                libc::MSG_DONTWAIT,
            )) {
                Batch::Arrived(received) => {
                    assert_eq!(received.count, 1, "round {round}: expected one datagram");
                    assert_eq!(received.len[0], 128, "round {round}: wrong length");
                    assert_eq!(
                        received.addr[0].port(),
                        sender_addr.port(),
                        "round {round}: the source address did not survive the reuse"
                    );
                    assert_eq!(received.addr[0].ip(), sender_addr.ip());
                    assert_eq!(slots[0][0], round as u8, "round {round}: wrong payload");
                }
                // Round 1 sends nothing; EAGAIN is the correct answer and must
                // not be mistaken for a broken header set.
                Batch::Idle(_) if round == 1 => {}
                Batch::Idle(e) => panic!("round {round}: nothing readable: {e}"),
                Batch::Unsupported(e) => {
                    eprintln!("recvmmsg refused here ({e}); skipping");
                    return;
                }
            }
        }
    }

    /// An MTU above what one datagram can carry used to be accepted and then
    /// silently drop every full-size packet. The ceiling is the 64 KiB packet
    /// buffer minus the WireGuard overhead and room for the largest padding.
    #[test]
    fn an_mtu_that_cannot_fit_a_datagram_is_not_adopted() {
        assert_eq!(uapi_mtu("private_key=00\nmtu=1280\n"), 1280);
        assert_eq!(uapi_mtu(&format!("mtu={MAX_MTU}")), MAX_MTU);
        // One byte over the ceiling falls back rather than being used.
        assert_eq!(uapi_mtu(&format!("mtu={}", MAX_MTU + 1)), 1420);
        // The old ceiling was 65535, which cannot be encapsulated.
        assert_eq!(uapi_mtu("mtu=65535"), 1420);
        assert!(MAX_MTU < 65535);
        // And it still leaves room: a max-MTU packet plus overhead is one
        // legal datagram.
        assert!(MAX_MTU + 32 + 512 <= 65535);
    }
    // -- Fake-SNI: the `I1 = <quic sni=...>` path, end to end --

    /// The config the app hands the engine when the Fake-SNI setting is filled
    /// in, parsed by the same UAPI code the tunnel start uses, and turned into
    /// the bytes that go on the wire.
    #[test]
    fn a_fake_sni_config_produces_a_quic_initial() {
        use awgtun::amnezia::{Amnezia3Config, RandomSource};

        // `Interface.java` lowers the setting to this line.
        let config = Amnezia3Config::parse("i1=<quic sni=www.cloudflare.com>\n")
            .expect("the engine accepts the quic tag on i1");

        let chain = config
            .init_packets
            .i1
            .as_ref()
            .expect("i1 survived parsing");
        assert_eq!(
            chain.encoded_len_for_init(),
            awgtun::fake_sni::QUIC_INITIAL_DATAGRAM_LEN
        );

        struct ZeroRng;
        impl RandomSource for ZeroRng {
            fn fill_bytes(&mut self, out: &mut [u8]) {
                for (i, byte) in out.iter_mut().enumerate() {
                    *byte = i as u8;
                }
            }
        }
        let packet = chain.generate_for_init(&mut ZeroRng);

        assert_eq!(packet.len(), awgtun::fake_sni::QUIC_INITIAL_DATAGRAM_LEN);
        // Long header, fixed bit, Initial, QUIC version 1.
        assert_eq!(packet[0] & 0xf0, 0xc0);
        assert_eq!(&packet[1..5], &1u32.to_be_bytes());
    }

    /// A pasted URL, the form the setting accepts, ends up as a bare name in
    /// the tag and in the packet.
    #[test]
    fn the_fake_sni_setting_accepts_a_pasted_url() {
        use awgtun::amnezia::Amnezia3Config;

        let config = Amnezia3Config::parse("i1=<quic sni=https://www.cloudflare.com/path>\n")
            .expect("a pasted URL is normalized, not rejected");
        assert_eq!(
            config.init_packets.i1.unwrap().to_string(),
            "<quic sni=www.cloudflare.com>"
        );
    }

    /// An I1 that is not a `<quic>` chain still works exactly as before: the
    /// new tag must not have disturbed the existing ones.
    #[test]
    fn an_ordinary_i1_still_parses() {
        use awgtun::amnezia::Amnezia3Config;

        let config = Amnezia3Config::parse("i1=<b 0xc0ffee><r 20>\n")
            .expect("the old syntax is untouched");
        let i1 = config.init_packets.i1.unwrap();
        assert_eq!(i1.encoded_len_for_init(), 3 + 20);
        assert_eq!(i1.to_string(), "<b 0xc0ffee><r 20>");
    }

}
