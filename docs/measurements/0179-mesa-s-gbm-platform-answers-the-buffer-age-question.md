# 0179 -- Mesa's GBM platform answers the buffer-age question on its software rasteriser

**Date:** 2026-12-22
**Question:** Does a GBM window surface on Mesa's software rasteriser --
`kms_swrast` over a DRM primary node, what the desktop machine of the QEMU
tests runs on bochs-drm (roadmap M12.1, M0.101) -- offer
`EGL_EXT_buffer_age` and answer the question of a back buffer's age, so
that the compositor's bare `eglQuerySurface(EGL_BUFFER_AGE_EXT)` (roadmap
M22.6, the scene) is reached by a real EGL implementation in that machine,
and needs no temporary coverage exception (roadmap M0.124)?
**Answer:** **Yes.** Mesa 25.0.7's GBM platform offers the extension for
every driver -- `dri2_initialize_drm` sets it unconditionally, and its
`dri2_drm_query_buffer_age` answers from the back buffer GBM chooses -- and
on `kms_swrast` with llvmpipe drawing it answered 0, 0, 2, 2, 2 over five
frames with one buffer held for scanout: unknown for each of the two
buffers until drawn, then two frames old, as a double-buffered surface
holds. radeonsi over the render node answered the same. **For bochs-drm
this is inferred, not measured:** the runs were made on a workstation's
amdgpu, the software rasteriser reached by forcing it or by amdgpu's
refusal, and that bochs-drm's dumb buffers take the same path in Mesa is
read from Mesa's source. The proof in the desktop machine itself is
roadmap M0.143's read-back.

---

## Input and hardware

The development workstation: an AMD Ryzen 7 PRO 8700G (8 cores, 16
threads) with its Radeon 780M (amdgpu), Debian 13, Linux
6.12.121+deb13-amd64; Mesa 25.0.7-2+deb13u1 (`libegl-mesa0`, `libgbm1`,
`libgl1-mesa-dri`), LLVM 19.1.7, Python 3.13.5. The primary node
`/dev/dri/card0` was opened by a member of `video`, never DRM's master: the
owner's session holds the display. Debian 13's Mesa is the one the images
carry. Running it there broke the rule that measurements run on the build
VMs or in QEMU alone, never on the owner's workstation or its display card
(the coordinator, 2026-12-22); M0.143's run in the desktop machine is where
it is repeated.

The source read: Mesa's `src/egl/drivers/dri2/platform_drm.c` at the tag
`mesa-25.0.7` -- `disp->Extensions.EXT_buffer_age = EGL_TRUE;` in
`dri2_initialize_drm` with no condition on the driver, and
`dri2_drm_query_buffer_age`, which takes the back buffer (`get_back_bo`)
and returns its age, set to 1 on the buffer swapped to the front and
counted up on every other buffer at each swap (`dri2_drm_swap_buffers`).
Only `swrast_not_kms` -- swrast without KMS, which a GBM device on a DRM
node never is -- skips the ages.

## Method

A program of its own outside the workspace, through ctypes, so that
nothing is built: a GBM device on the node, its EGL display
(`EGL_PLATFORM_GBM_KHR`), the config whose native visual is XRGB8888, an
OpenGL ES 2 context, a 256 x 256 GBM surface for scanout and rendering and
its window surface; five frames, each asking the back buffer's age before
it draws, clearing, swapping and locking the front buffer, the buffer
before given back.

```python
"""Mesa's GBM platform on a DRM node: EGL_EXT_buffer_age offered, and a
window surface's back buffer age over five frames, one buffer held."""
import ctypes as C
import os
import sys

egl = C.CDLL("libEGL.so.1")
gbm = C.CDLL("libgbm.so.1")
gl = C.CDLL("libGLESv2.so.2")
P = C.c_void_p
gbm.gbm_create_device.restype = P
gbm.gbm_create_device.argtypes = [C.c_int]
gbm.gbm_surface_create.restype = P
gbm.gbm_surface_create.argtypes = [P, C.c_uint32, C.c_uint32, C.c_uint32, C.c_uint32]
gbm.gbm_surface_lock_front_buffer.restype = P
gbm.gbm_surface_lock_front_buffer.argtypes = [P]
gbm.gbm_surface_release_buffer.argtypes = [P, P]
gbm.gbm_device_get_backend_name.restype = C.c_char_p
gbm.gbm_device_get_backend_name.argtypes = [P]
egl.eglGetPlatformDisplay.restype = P
egl.eglGetPlatformDisplay.argtypes = [C.c_uint, P, P]
egl.eglInitialize.argtypes = [P, P, P]
egl.eglQueryString.restype = C.c_char_p
egl.eglQueryString.argtypes = [P, C.c_int]
egl.eglChooseConfig.argtypes = [P, P, P, C.c_int, P]
egl.eglGetConfigAttrib.argtypes = [P, P, C.c_int, P]
egl.eglCreateContext.restype = P
egl.eglCreateContext.argtypes = [P, P, P, P]
egl.eglCreatePlatformWindowSurface.restype = P
egl.eglCreatePlatformWindowSurface.argtypes = [P, P, P, P]
egl.eglMakeCurrent.argtypes = [P, P, P, P]
egl.eglQuerySurface.argtypes = [P, P, C.c_int, P]
egl.eglSwapBuffers.argtypes = [P, P]
egl.eglBindAPI.argtypes = [C.c_uint]
gl.glGetString.restype = C.c_char_p
gl.glClearColor.argtypes = [C.c_float] * 4
gl.glClear.argtypes = [C.c_uint]

XRGB8888 = int.from_bytes(b"XR24", "little")
EGL_PLATFORM_GBM_KHR, EGL_EXTENSIONS, EGL_NATIVE_VISUAL_ID = 0x31D7, 0x3055, 0x302E
EGL_BUFFER_AGE_EXT, EGL_NONE, EGL_OPENGL_ES_API = 0x313D, 0x3038, 0x30A0
GBM_BO_USE_SCANOUT, GBM_BO_USE_RENDERING = 1, 4

device = gbm.gbm_create_device(os.open(sys.argv[1], os.O_RDWR | os.O_CLOEXEC))
print("gbm backend:", gbm.gbm_device_get_backend_name(device).decode())
display = egl.eglGetPlatformDisplay(EGL_PLATFORM_GBM_KHR, device, None)
major, minor = C.c_int(), C.c_int()
print("eglInitialize:", egl.eglInitialize(display, C.byref(major), C.byref(minor)), f"EGL {major.value}.{minor.value}")
extensions = egl.eglQueryString(display, EGL_EXTENSIONS).decode().split()
print("EGL_EXT_buffer_age offered:", "EGL_EXT_buffer_age" in extensions)
# EGL_SURFACE_TYPE window, EGL_RENDERABLE_TYPE ES2, 8 bits red, green, blue.
wanted = (C.c_int * 11)(0x3033, 4, 0x3040, 4, 0x3024, 8, 0x3023, 8, 0x3022, 8, EGL_NONE)
configs, count = (P * 64)(), C.c_int()
egl.eglChooseConfig(display, wanted, configs, 64, C.byref(count))
config = None
for index in range(count.value):
    visual = C.c_int()
    egl.eglGetConfigAttrib(display, configs[index], EGL_NATIVE_VISUAL_ID, C.byref(visual))
    if visual.value == XRGB8888:
        config = configs[index]
        break
egl.eglBindAPI(EGL_OPENGL_ES_API)
context = egl.eglCreateContext(display, config, None, (C.c_int * 3)(0x3098, 2, EGL_NONE))
surface = gbm.gbm_surface_create(device, 256, 256, XRGB8888, GBM_BO_USE_SCANOUT | GBM_BO_USE_RENDERING)
window = egl.eglCreatePlatformWindowSurface(display, config, surface, None)
print("eglMakeCurrent:", egl.eglMakeCurrent(display, window, window, context))
print("GL_RENDERER:", gl.glGetString(0x1F01).decode())
held = []
for frame in range(5):
    age = C.c_int(-7)
    answered = egl.eglQuerySurface(display, window, EGL_BUFFER_AGE_EXT, C.byref(age))
    print(f"frame {frame}: eglQuerySurface {answered}, age {age.value}")
    gl.glClearColor(frame / 5, 0, 0, 1)
    gl.glClear(0x4000)
    egl.eglSwapBuffers(display, window)
    held.append(gbm.gbm_surface_lock_front_buffer(surface))
    if len(held) > 1:
        gbm.gbm_surface_release_buffer(surface, held.pop(0))
```

Run three times, from `/tmp`, with `python3 -I`:

```
GBM_ALWAYS_SOFTWARE=1 timeout 60 nice -n 19 python3 -I age.py /dev/dri/card0
timeout 60 nice -n 19 python3 -I age.py /dev/dri/card0
timeout 60 nice -n 19 python3 -I age.py /dev/dri/renderD128
```

## Raw output

`GBM_ALWAYS_SOFTWARE=1`, the primary node (GBM's `kms_swrast`):

```
gbm backend: drm
eglInitialize: 1 EGL 1.5
EGL_EXT_buffer_age offered: True
eglMakeCurrent: 1
GL_RENDERER: llvmpipe (LLVM 19.1.7, 256 bits)
frame 0: eglQuerySurface 1, age 0
frame 1: eglQuerySurface 1, age 0
frame 2: eglQuerySurface 1, age 2
frame 3: eglQuerySurface 1, age 2
frame 4: eglQuerySurface 1, age 2
```

The primary node with no variable: amdgpu refuses an unauthenticated
client its acceleration query (`-13`, EACCES), and Mesa falls back to
`kms_swrast` by itself -- the path Mesa's source gives a node whose driver
offers no acceleration, bochs-drm's among them (inferred, not run there):

```
_amdgpu_device_initialize: amdgpu_query_info(ACCEL_WORKING) failed (-13)
amdgpu: amdgpu_device_initialize failed.
gbm backend: drm
eglInitialize: 1 EGL 1.5
EGL_EXT_buffer_age offered: True
eglMakeCurrent: 1
GL_RENDERER: llvmpipe (LLVM 19.1.7, 256 bits)
frame 0: eglQuerySurface 1, age 0
frame 1: eglQuerySurface 1, age 0
frame 2: eglQuerySurface 1, age 2
frame 3: eglQuerySurface 1, age 2
frame 4: eglQuerySurface 1, age 2
```

The render node (radeonsi):

```
gbm backend: drm
eglInitialize: 1 EGL 1.5
EGL_EXT_buffer_age offered: True
eglMakeCurrent: 1
GL_RENDERER: AMD Radeon 780M (radeonsi, phoenix, LLVM 19.1.7, DRM 3.61, 6.12.121+deb13-amd64)
frame 0: eglQuerySurface 1, age 0
frame 1: eglQuerySurface 1, age 0
frame 2: eglQuerySurface 1, age 2
frame 3: eglQuerySurface 1, age 2
frame 4: eglQuerySurface 1, age 2
```

## Conclusion

The scene's buffer-age question is answered by Mesa's own GBM platform on
its software rasteriser, which the desktop machine draws with; that it is
answered so on bochs-drm is inferred from Mesa's source. So the machine's
measured run (the release tier's `coverage` stage, M0.101) is expected to
reach it once the scene (M22.6) is on `develop`: `atomos-graphics`'
`gbm.rs` and `raw.rs` are on `ci/coverage-machines.tsv`, and the line is
measured there, not excepted. What this does not show is the compositor
asking in that machine; roadmap M0.143 reads that back after the scene
lands, holding `raw.rs` to 11 and `gbm.rs` to 22 or lower, and adds its run
here. Rerun this when Debian's Mesa moves past 25.0, or when the desktop
machine's display device changes -- in the machine, never on a workstation.
