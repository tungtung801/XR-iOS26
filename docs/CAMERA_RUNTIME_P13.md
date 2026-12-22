# P13: Camera compatibility runtime safeguards (build-only candidate)

P12 verified all six camera resource comparisons. The log archive reported
ISP CPU readiness, rear/front/infrared stream objects, channel-start events
and channel-stop commands. It did not show a delivered image or invocation
of either camera compatibility fallback. The existing private ABI/offsets
are not proven compatible merely by these observations.

The existing silent-audio fallback could claim success when the generator
queue was absent, required selectors were missing, or replacement timer
creation failed. P13 declines those cases and preserves the original error.
It also checks the cached ivar identities, sizes and instance bounds before
known-size raw writes, checks direct queue reentry, validates the sample-rate
range, and distinguishes an AppleDepth provider being returned from one being
unavailable. It preserves the normal audio success path. These guards do not
prove private struct layout, method ABI, or all queue relationships match.
The fallback may now decline on an unrecognized layout. No changes to
activation, services, entitlements, device tree, firmware or kernel are
included.

Build-only validation on the macOS host (no change to the existing
XR26-Workspace or device):

```sh
cd ~/Desktop/XR-iOS26
mkdir -p "$HOME/Desktop/XR26-Tools/diagnostics/p13-build"
xcrun --sdk iphoneos clang \
  -target arm64e-apple-ios18.0 -dynamiclib -fobjc-arc -Os \
  -framework Foundation -framework CoreMedia -framework AudioToolbox \
  -install_name /usr/lib/xrcam.dylib \
  runtime/xra1n_camera.m \
  -o "$HOME/Desktop/XR26-Tools/diagnostics/p13-build/xrcam.dylib"
file "$HOME/Desktop/XR26-Tools/diagnostics/p13-build/xrcam.dylib"
```

Do not install the candidate or rebuild existing boot artifacts just to
test compilation. The Objective-C implementation requires an iOS SDK.
Host Python tests do not exercise the private runtime.
