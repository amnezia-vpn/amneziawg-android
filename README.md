# Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg)

**[Download from the Play Store](https://play.google.com/store/apps/details?id=org.amnezia.awg)**

This is an Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg).

## Building

```
$ git clone --recurse-submodules https://github.com/amnezia-vpn/amneziawg-android
$ cd amneziawg-android
$ ./gradlew assembleRelease
```

macOS users may need [flock(1)](https://github.com/discoteq/flock).

### Native tunnel implementation

The userspace AmneziaWG implementation lives in [`tunnel/rust`](tunnel/rust). It
is Cloudflare's [BoringTun](https://github.com/cloudflare/boringtun) as vendored
by [`awgtun`](https://github.com/AYastrebov/awgtun) - a WireGuard core with the
AmneziaWG 2.0/3.0/3.1 obfuscation on top (Jc/Jmin/Jmax, S1-S4, H1-H4, I1-I5,
header protection, content padding, random trailers, timing ranges) - behind a
JNI layer that keeps the file descriptor, configuration and lifecycle contract
the Android app already used with amneziawg-go. It replaces the previous Go
build (`tunnel/tools/libwg-go`) and is packaged into the APK as
`libawg_tunnel.so`.

The build needs a Rust toolchain with the Android targets installed –
see [`tunnel/rust/README.md`](tunnel/rust/README.md):

```
$ rustup target add aarch64-linux-android armv7-linux-androideabi \
                    i686-linux-android x86_64-linux-android
```
