# The desktop devices and how a session drives them

A guest that draws needs a display adapter, a keyboard and two pointers,
one that makes a sound needs a sound device, and a host that wants to
prove what came out of either needs to read it back.
`helios vm` attaches the devices, reads the scanout through
QEMU's machine protocol and records the playback to a file, so the
evidence is a PNG and a WAV a lane can keep rather than a window somebody
watched and a speaker somebody heard.

## The devices

`--desktop` attaches, on whichever transport the architecture's profile
uses for its other virtio devices:

| Device | PCI machine (x86-64) | MMIO machine (aarch64, riscv64) |
| --- | --- | --- |
| Display | `virtio-vga` (non-IOMMU 2D), `virtio-gpu-pci` (`--iommu`) | `virtio-gpu-device` |
| Keyboard | `virtio-keyboard-pci` | `virtio-keyboard-device` |
| Absolute pointer | `virtio-tablet-pci` | `virtio-tablet-device` |
| Relative pointer | `virtio-mouse-pci` | `virtio-mouse-device` |

Both pointers arrive because they are different devices rather than two
modes of one: an absolute position moves the tablet, a relative offset
moves the mouse, and a guest given only one of them ignores half of an
input script.

On the PCI machine (`x86-64`), non-IOMMU 2D sessions pass `-vga none`
and attach `-device virtio-vga` on console 0. Pure `virtio-gpu-pci`
exposes no linear framebuffer BAR, so EDK2 OVMF's `VirtioGpuDxe`
publishes a `PixelBltOnly` GOP (`FrameBufferBase = 0`) and early boot
stages before the kernel's `virtio-gpu` driver attaches have no linear
framebuffer to draw into. `virtio-vga` combines the linear VGA/GOP
framebuffer BAR and the modern `virtio-gpu` PCI device on the same
single console 0, preserving firmware GOP-to-`virtio-gpu` continuity,
while `-vga none` still prevents `q35` from creating a duplicate default
VGA adapter that `screendump` or a host window would read instead of the
guest's display. When `--iommu` is enabled, legacy VGA regions cannot sit
behind `iommu_platform=on,disable-legacy=on`, so `x86-64` keeps
`virtio-gpu-pci`.

Without `--desktop` (or `--gui`, or `--renderer`), nothing changes: the
machine is the machine every existing lane boots.

## `--display`

`--display <none|cocoa|gtk|sdl|egl-headless>` is the host display
backend QEMU opens.
The default when using `--desktop` alone is `none`, which is what every
lane boots and what the capture recipe below uses: the guest still has
its display device, and QEMU still holds its surface, so `screendump`
returns exactly what a window would have shown.

A backend this host's QEMU was not built with is refused by QEMU, naming
itself. Nothing substitutes another one — the same rule the accelerator
follows.

## `--gui`

`--gui` is the interactive on-screen mode for `helios vm`, whereas
`--desktop` attaches the desktop devices while staying headless by
default (`--display none`):

- `--gui` implies `--desktop` and selects the host's native window
  backend (`cocoa` on macOS, `gtk` on Linux and other hosts) when
  `--display` is omitted. Passing an explicit windowed backend such as
  `--display sdl` overrides that choice; combining `--gui` with
  `--display none` fails at config resolution because `--display none`
  suppresses the host window `--gui` asked for.
- When no session subcommand is given, `helios vm --gui` prints a
  readiness line, runs the host Touch ID / FIDO2 login broker for VT2
  console authentication, and waits until the user closes the QEMU window
  or presses `Ctrl-C`, instead of opening the host `nu` REPL on stdio.
  Explicit subcommands (such as `helios vm --gui shell`,
  `helios vm --gui stats`, or `helios vm --gui repl`) still run as
  normal.
- Unless `--accounts-policy <PATH>` or `--no-host-accounts` is given,
  `helios vm` exports operator accounts enrolled via
  `helios account create <username> --touch-id` (or `--fido2`) into
  `/etc/helios/accounts.postcard` inside bootfs so VT2 login and remote
  account authentication work immediately. On macOS, build `helios` with
  `just build-helios-signed` (or sign with
  `codesign --force --sign <identity> --identifier cool.lexo.helios`, or set
  `HELIOS_CODESIGN_IDENTITY`): plain `cargo build` binaries are ad-hoc
  linker-signed, so `login.keychain-db` pins their Touch ID entries to a
  per-build CDHash that breaks after the next rebuild. Passing
  `--console-shell` stages `/etc/helios/console-shell` so VT2 boots directly
  into an interactive `/bin/nu` shell without login (used by CI desktop smoke
  tests).

## `--renderer`

`--renderer <virtio-gpu-gl|virtio-gpu-rutabaga>` puts a renderer behind
the desktop's GPU, and implies `--desktop` because the renderer is a
property of the display device itself:

| Value | Device created | Renderer |
| --- | --- | --- |
| `virtio-gpu-gl` | `virtio-gpu-gl-pci` / `virtio-gpu-gl-device`, `venus=on,blob=on,hostmem=256M` | Venus through virglrenderer |
| `virtio-gpu-rutabaga` | `virtio-gpu-rutabaga-pci` / `virtio-gpu-rutabaga-device`, `venus=on,gfxstream-vulkan=on,blob=on,hostmem=256M` | Venus and gfxstream through rutabaga-gfx |

`blob=on` is what advertises `VIRTIO_GPU_F_RESOURCE_BLOB`, and `hostmem`
is the host-visible aperture a mapped blob lands in. Without the flag the
device is the 2D adapter every lane has always booted, and the boot line
says `3d=none`.

Venus is a build-time property of the host, not a flag the guest can
supply: it wants QEMU ≥ 9.2 built `--enable-virglrenderer`, a
virglrenderer built with Venus support, and a host Vulkan driver —
lavapipe serves a headless runner. A QEMU that lacks the renderer fails
with QEMU's own message.

## `--audiodev`

`--audiodev <none|wav:<path>|<host backend>>` names the host audio
backend the guest's sound device plays into. Anything but `none`
attaches `virtio-sound-pci` (or `virtio-sound-device`) against it;
`none`, the default, attaches no sound device at all, because QEMU
refuses a virtio-sound device whose `audiodev` names nothing.

`wav:<path>` writes the guest's playback to a file and needs no host
audio at all, so it is the sink a headless runner records with. Any other
value is a backend of this host's own — `coreaudio`, `pa`, `alsa`,
`dbus` — and QEMU is the one that refuses a name its build does not have.

## Capturing a scanout

`screendump` writes the machine's current scanout as a PNG. It speaks to
QEMU, not to the guest: the action starts QEMU with a VNC server on a
socket in the runtime directory and reads one full frame from it per
capture. QMP's own `screendump` refuses a console whose scanout is a GL
or dma-buf buffer, while QEMU feeds its VNC server from the console's 2D
surface under every display backend, `egl-headless` copying each GL
frame into it. The action also takes a QMP socket on its own, for
`--input` and `--kill-instance`.

```bash
./target/release/helios vm --arch x86-64 --release --accel kvm \
    --desktop --display none \
    screendump target/probe/desktop.png
```

Repeat the path to take several captures in a row, and pass
`--settle-seconds <n>` to let the guest draw before each one.

## Driving the desktop

`input <script>` runs a script against the guest's keyboard and pointers.
The script is one statement per line, `#` starts a comment, and every
token becomes a typed value before anything is sent — so a script with a
typo in its last line fails before its first event, rather than leaving
the guest half-driven:

```text
abs 16384 16384      # move the tablet to the middle of the screen
btn left down
btn left up
key ret              # press and release one key
rel 40 -20           # nudge the relative pointer
```

| Statement | What it sends |
| --- | --- |
| `key <qcode>` | The key goes down, then comes back up. Names are QEMU's own: `a`, `ret`, `spc`, `kp_enter`, `shift_r`. |
| `abs <x> <y>` | One absolute position on both axes, in QEMU's `0..=32767` axis range rather than in guest pixels, which the host cannot know. |
| `rel <dx> <dy>` | One relative move on both axes. |
| `btn <left\|right\|middle> <down\|up>` | One button transition. |

Both axes of a move go to the guest in one batch, so a move lands as a
single position rather than as two; a keystroke's press and release are
two batches, so the guest has an interval to observe the key held down
in. `--interval-ms <n>` waits between statements when the guest redraws
between them.

```bash
./target/release/helios vm --arch x86-64 --release --accel kvm \
    --desktop input target/probe/desktop.input
```

## What the guest reads

The other end of the same path is `helios:system/input`. The kernel owns
every input device the backend brings up and drains it whether or not
anybody is reading — an event ring nobody empties is a ring the host runs
out of buffers on — and hands the right to *read* one device to exactly
one instance at a time. Each device says so on the serial line as it
comes up:

```text
virtio-input online transport=pci name="QEMU Virtio Keyboard" ev=KEY,LED,REP abs=none
virtio-input online transport=pci name="QEMU Virtio Tablet" ev=KEY,REL,ABS abs=x:0..32767,y:0..32767
```

`available()` lists what the machine has, `claim(name)` takes one, and
both answer only an instance whose authority carries the input device
class — any other program sees a machine with no input device. The
claim's `events()` stream carries the device's `(kind, code, value)`
triples with evdev's own `SYN_REPORT` framing intact. Nothing is
translated: the numbers are Linux's, from the same generated table the
kernel's drivers read them by, so a program names a key the way every
other operating system does.

A reader that stops reading cannot stall the machine's input. Each
device's events are relayed through a queue as deep as the driver's own
ring, and what a slow reader loses is a whole report at a time, never
half of one — a pointer never keeps one axis of a move whose other half
it dropped. Reports lost that way are counted per device and published on
`helios:system/inspect` under `/kernel/input/*`, where the stats view shows them beside the events
each device delivered.

`programs/input-test` is the guest side of that: it claims every device
`available()` lists and prints one line per event.

```text
input-test:claimed device=QEMU Virtio Keyboard types=3 axes=0
input-test:reading devices=3
input-test:event device=QEMU Virtio Keyboard kind=EV_KEY code=KEY_SPACE value=1
input-test:event device=QEMU Virtio Keyboard kind=EV_SYN code=SYN_REPORT value=0
input-test:event device=QEMU Virtio Tablet kind=EV_ABS code=ABS_X value=16384
input-test:event device=QEMU Virtio Tablet kind=EV_ABS code=ABS_Y value=16384
input-test:event device=QEMU Virtio Tablet kind=EV_SYN code=SYN_REPORT value=0
```

A guest reading input has to be reading before the host drives the
devices — events sent while nobody holds a device are drained by the
kernel and are not the guest's to see — so the `input` action takes the
same `--run` options `screendump` does, plus `--settle-seconds <n>` for
the interval between starting the program and the first statement:

```bash
./target/release/helios vm --arch x86-64 --release --accel kvm \
    --desktop --display none \
    --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
    --boot-program input-test \
    input tools/desktop/input-probe.input \
      --run /bin/input-test --run-arg --seconds --run-arg 12 \
      --settle-seconds 3 --interval-ms 200
```

`smoke-x86-64` runs exactly that on every push and asserts the four
evdev events the script produces — `EV_KEY`, the `EV_SYN` that closed
that report, `EV_ABS` on both axes, and the `EV_SYN` that closed theirs —
in that order in the guest's own output. The order is the assertion: four
separate greps would pass on a capture that had them backwards.

It is a second boot rather than a second action on the display's,
because one `vm` session runs one action and neither half survives being
weakened — a capture taken while nothing is drawing, or an input script
sent before anything claimed the devices, is evidence of nothing.

## What the guest plays

The third of the desktop's paths is `helios:system/audio`, and it is the
one that runs the other way: the guest produces the bytes and the device
consumes them. `--audiodev` is what gives the machine a sound device at
all, and the driver says what it found as it comes up:

```text
virtio-snd online transport=pci streams=2 jacks=2 rates=8000..48000 formats=S16,S32,FLOAT
```

The kernel owns the device and hands the right to *play* one stream to
exactly one instance at a time, the way it hands out a display surface
and an input device. `available()` lists every stream that plays and what
each will accept; `claim(id)` takes one, and a second caller is refused
rather than queued. Both answer only an instance whose authority carries
the audio device class; any other program sees a machine with no sound
device.

A claim is one agreement and then one byte stream. `negotiate(format)`
fixes the rate, the channel count and the sample layout — a format the
device did not list is refused, never answered with the nearest one it
does have, because the samples were generated for what was asked for —
and it is where the stream's period buffers are pinned, from the claiming
instance's own memory pool and accounted to it, the way the display's
frame buffers are. They are shown in no instance's memory: the program
never touches the period ring. `samples()` then hands back the
writer every frame goes into: bytes in the negotiated format,
interleaved, with no framing of any kind.

What the writer does not do is run ahead of the sound. The kernel keeps
four periods in flight and takes bytes as fast as the device takes
periods, so a program that is never made to wait is a program producing
material slower than real time.

That is also what makes an underrun a fact rather than a guess. When the
periods run dry the kernel reports `xrun` on the claim's `feedback()`
stream, beside the latency the device reports for each period it takes,
and it plays nothing in the gap: a program that wants silence sends
silence. Substituted silence would make a recording that is two seconds
long and a program that produced one second indistinguishable, which is
exactly the failure this path exists to show.

`programs/audio-test` is the guest side of it: two seconds of a 440 Hz
sine at 48 kHz stereo S16, with a line for each step.

```text
audio-test:claimed stream=0 rates=6 formats=3 channels=1..2
audio-test:negotiated rate=48000 channels=2 format=S16
audio-test:wrote bytes=384000 frames=96000
audio-test:done latency-bytes=1920 xruns=0
```

```bash
./target/release/helios vm --arch x86-64 --release --accel kvm \
    --audiodev "wav:$PWD/tone.wav" \
    --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
    --boot-program audio-test \
    shell -c '/bin/audio-test --seconds 2'
```

The recording is the evidence, and `tools/desktop/check-tone.py` is what
reads it: it finds the part of the file that is above the silence floor,
asserts it lasts the two seconds the guest played for within one period,
and asserts that the strongest partial in the middle of it is the 440 Hz
the guest generated, within one bin of the transform that found it. A
device nothing ever sent a period to leaves behind a valid WAV header
too; only the samples tell the two apart.

```text
check-tone: tone.wav rate=44100 frames=95256 duration=2.160s sounding=2.000s
check-tone: dominant=439.9Hz expected=440.0Hz bin=10.8Hz margin=40.7x
check-tone: tone.wav holds the tone the guest played
```

`smoke-x86-64` runs exactly that on every push, greps the guest's four
lines and the kernel's own `audio service online` and `playback stream
negotiated`, and uploads the recording with the desktop captures. It is a
third boot for the same reason the input probe is a second one: a
recording taken while something else was also driving the machine could
not be attributed to the audio path.

## What the capture proves today

`--desktop` is what the kernel's virtio-GPU driver finds a device on, and
the guest says so on the serial line:

```text
virtio-gpu online transport=mmio scanouts=1 preferred=1280x800 edid=on 3d=none blob=off context-init=off uuid=off
```

A guest that has claimed the display through `helios:system/display`
draws into a frame buffer of its own, and the capture is that frame
buffer: `docs/display.md` describes the interface and
`programs/display-test` is the program the lane runs. A session that
boots nothing which draws still produces an image — QEMU's blank scanout,
640x480, carrying QEMU's own "Display output is not active."
placeholder — which is the evidence that the machine had a display at
all.

## Capturing a guest that is drawing

One `vm` session runs one action, and a capture of a guest that is
drawing needs the guest to be drawing at the time. `screendump` therefore
takes the two things that would otherwise need a second boot:

| Option | What it does |
| --- | --- |
| `--run <guest path>` | Starts a program in the guest and leaves it running while the captures are taken. |
| `--run-arg <arg>` | One argument for `--run`. Repeat for several, in order. |
| `--run-wait-seconds <n>` | After the last capture, how long to wait for that program to finish so what it printed reaches this session's output. A program still running when the wait ends is left running. |
| `--input <script>` | An input script, same grammar as the `input` action, run once the program has started and before the first capture. |
| `--input-interval-ms <n>` | How long to wait between that script's statements. |
| `--input-wait-seconds <n>` | How long the script waits for the guest to claim its input devices before the first statement; 30 by default. |

`--input` — here and on the `input` action — never sends on a delay.
Before the first statement the inspector asks the guest, through
`helios:system/inspect` (`/kernel/input`), whether every input device it reports is claimed,
and keeps asking until they are or `--input-wait-seconds` runs out. A
report sent earlier would land in the kernel's unclaimed-device drain
rather than on the queue of whoever takes the device next, so the gate
is the guest's own claim state: a wait that ends with devices still
unclaimed fails the session naming them, and a guest that reports no
input devices at all fails the same way.

A guest program that exits before the captures are taken fails the
session, naming itself: a capture is of a guest that is still drawing,
and one taken after the drawing stopped is a capture of whatever was
left.

```bash
./target/release/helios vm --arch x86-64 --release --accel kvm \
    --desktop --display none \
    --boot-program dash --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
    --boot-program display-test \
    screendump \
      --run /bin/display-test --run-arg --seconds --run-arg 20 \
      --settle-seconds 2 target/probe/drawn.png
```

`smoke-x86-64` runs that on every push and uploads the captures as the
`smoke-x86-64-desktop` artifact, checking the pixels with
`tools/desktop/check-gradient.py` rather than only the file type.

The pointer is not in those pixels. QEMU hands a virtio-gpu cursor to
its display frontend as a plane of its own, and `screendump` reads the
scanout surface alone, so a capture of a guest driving its cursor looks
exactly like one that never set it. The evidence for the cursor is the
device's own account instead: `--qemu-trace
trace:virtio_gpu_update_cursor` makes QEMU log every `UPDATE_CURSOR`
and `MOVE_CURSOR` it processes with the position each carried, and
`tools/desktop/check-cursor.py` checks that every position
`display-test` printed on a `display-test:frame` line is one the device
logged as a move, after it logged the cursor image. The lane runs that
check beside the gradient's.

## The compositor

`programs/compositor` is the kernel plugin that owns the desktop. It is
bootfs-provisioned at `/bin/compositor`, installed at kernel startup and
supervised the way `http-client` is: the same restart cost, the same
user-memory contract, and no plugin-private policy anywhere. What makes
it a plugin rather than a program is provisioning and lifecycle; inside
Wasmtime it is an ordinary user-mode component under the ordinary
isolation model. What it draws with — the glyph raster, the cell blend,
the terminal grid, the damage tracker and the key translation — is a
plain library, `programs/compositor/render`, with no world and no export
in it; the plugin crate holds only the component and builds only the
`cdylib` the kernel loads. The host-side capture check links the same
library, so a host build never meets a component-model export name and
the check cannot disagree with the desktop about a glyph, a colour or a
cell.

It claims the display through `helios:system/display` and every device
`helios:system/input` lists, and says so on the way up. Its component
manifest (`/plugins/compositor`) holds only `devices = ["display", "input"]`,
`inspect_read = "machine"`, `trace_read = "machine"`, and the
supervisor-routed `helios:console/tty` IPC channel (`console-tty`); it has
zero filesystem, network, process, or machine-identity authority. Interactive
VT2 login and `/bin/nu` shell spawning live in the separate
`/console-session` daemon (`programs/console-session`), which authenticates
operators via `MachineIdentity`-bound Touch ID / FIDO2 challenges brokered
by `helios vm --gui` over `/instances/*/console-auth` inspect and the
shared `/run` tmpfs mount, and spawns attenuated shells that never receive
`MachineRight::Identity`, `Display`, or `Input`:

```text
compositor:online scanout=0 width=1280 height=800
compositor:terminal columns=173 rows=45 cell-width=7 cell-height=16 origin=34,34
compositor:device name=QEMU Virtio Mouse
compositor:device name=QEMU Virtio Tablet
compositor:device name=QEMU Virtio Keyboard
```

After claiming the scanout, the compositor subscribes to `Display::changed()`
and follows host display resizes at runtime (reallocating the scanout surface,
resizing the VT1/VT2 terminal grids, emitting `TtyClientMsg::Resize` to
`/console-session`, re-establishing the hardware cursor plane, and scaling
absolute pointer axes against the live mode, logging `compositor:resize ...`).
It runs a 2.0 s analytical SDF boot
splash and 0.60 s cross-fade into **VT1** (the full-screen dark system log
console fed by `helios:system/tracing` and `/components/*` readiness lines)
on normal boots, or directly into **VT2** (the interactive terminal and
client-surface desktop) when `/etc/helios/console-shell` is staged via
`--console-shell`. Press `Enter` or `Alt+F2` on VT1 to switch to VT2,
`Alt+F1` to return to VT1, and `PgUp`/`PgDn` or `Shift+Up`/`Down`/`Home`/`End`
to navigate scrollback.

and one line per frame it presents, carrying how many rectangles carried
the change and where it put the pointer:

```text
compositor:frame sequence=7 regions=1 cursor=639,399
```

Neither of those is in a capture. A full-screen flush looks exactly like
a damage-tracked one in a still, and the pointer is a plane the scanout
does not hold, so the numbers on that line and the device's own cursor
trace are what say otherwise. `tools/desktop/check-cursor.py` reads the
two together.

What it draws is a generated wallpaper — a function of the pixel's
position, so any rectangle of it can be redrawn without a copy of it
anywhere — a terminal window, and a window for each surface a client
asked for.

### Damage, and why a keystroke is not a frame

The desktop never flushes the whole scanout because something changed on
it. Every change records the rectangle it changed, `programs/compositor`'s
damage tracker merges what overlaps or touches and keeps apart what does
not, and `present` is called once per rectangle that survives. A
keystroke is one character cell; a scrolled screen is the rows that
moved; a client's commit is the strip the client named, clipped to its
window. Past eight disjoint rectangles the two whose union wastes the
fewest pixels are merged, so the set never grows without limit and never
degenerates into "the whole screen" while a cheaper answer exists.

The pointer costs no pixels at all. It is the display engine's own plane,
set once with `set-cursor` and moved with `move-cursor`, so pointer
motion never waits behind a frame and never damages one.

### Focus follows the pointer

What lies under the pointer has the keyboard: the terminal, a client
window, or the wallpaper, which has no keyboard at all. Nothing else
moves focus — there is no click to raise and no shortcut to cycle — and a
change of focus damages only the two borders that changed colour.

The rule holds from before the pointer's first report: the cursor plane
starts at the mode's centre, and whatever lies under that has the
keyboard already, so a terminal there is typed into without the mouse
ever moving.

Keys become bytes through one layout table indexed by evdev's own codes,
because those codes are the keys' positions on the board. The terminal
echoes what it is typed itself: there is no line discipline between the
compositor and the shell, which reads a stream rather than a terminal, so
a desktop that did not echo would show nothing until a command produced
output.

## The surface contract

`helios:system/surface` is how a program that is not the compositor puts
pixels on the screen:

```wit
create: async func(width: u32, height: u32, buffer: span) -> result<surface, error>;

resource surface {
  commit: async func(region: rect) -> result<_, error>;
  events: func() -> stream<input-event>;
}
```

`span` is `helios:system/memory`'s one record, `offset` and `length`
over whole 64 KiB pages of the caller's own linear memory.

The kernel implements the client-facing half and the compositor exports
`helios:system/compositor`, which the kernel forwards to through a typed
provider slot. That is exactly the route `wasi:http/client.send` takes to
the `http-client` plugin's `wasi:http/handler`, generalised rather than
copied: the slot is a write-once typed hand-off, and a call that arrives
before a plugin has claimed it is refused rather than queued.

Pixels never travel through the kernel. A window's pixels are one
**buffer**: a physically contiguous run of frames charged to the
client's pool, with no address of its own. Two **views** show it, each
at whole pages of its holder's own linear memory, below that memory's
size, so every access either side makes, scalar or bulk, is bounded by
the memory it is made in.

- The client chooses its view. `helios-api` takes a page-aligned block
  from the program's heap, `width * height * 4` bytes rounded up to
  whole pages, and passes its span as `buffer`; `Surface::pixels` is a
  slice of that block, and the block is freed only after the surface.
- The compositor chooses its own. The kernel's `compositor.create(id,
  dimensions)` answers with a span: the compositor allocates a block the
  same size for its view of the client's pixels, keeps it keyed by the
  surface's identity and returns the span. When the call returns the
  kernel shows the client's buffer there, and no `commit` for that
  identity arrives before then. A span that is not whole pages, is the
  wrong length or overlaps a view already shown fails the client's
  `create` with `bad-span`; a compositor that cannot allocate answers
  `out-of-memory`.

The two components address the same frames: what the client writes is
what the compositor blits, and `commit` carries a rectangle rather than
bytes. The compositor composes with `copy_from_slice` straight from its
view into the scanout surface's own.

Dropping a surface retires its identity and ends both views. The
client's view ends with the drop, and the compositor's before the kernel
calls `destroy`: when the compositor is told the window is gone, the span
it answered `create` with is ordinary zeroed memory again, so it frees
its block there and reads nothing from it. A client that dies has its
surfaces dropped by the supervisor in the same order. The buffer itself
lives until its last holder lets go, and the compositor's view never
outlives the buffer behind it, so nothing reads frames after they are
freed.

`events` carries the input the focused surface is entitled to, in the
same evdev vocabulary `helios:system/input` uses, with pointer positions
translated into the surface's own pixels.

## When the compositor dies

The display and every input device are the compositor's claims, and the
kernel releases them when the instance goes — a claim belongs to the
instance that took it, and there is no path that leaves one held by a
component that no longer exists. The scanout goes blank in the interval,
because there is nothing to draw it. The supervisor rebuilds the plugin
after a short delay, it claims the devices again, and the desktop comes
back with a fresh terminal.

That rebuild is for a compositor that had a desktop and lost it. A
machine that cannot hold one, because it has no display device or no
input device, never starts the plugin: the kernel decides that once at
boot from the devices the backend brought up, logs why, and
`helios:system/surface` reports `unavailable` exactly as it does on an
image that ships no compositor. A bench-lane boot is such a machine.

Killing it is how that is shown:

```bash
./target/release/helios instances --kill-name compositor-plugin
```

and inside a capture sequence, which is where the evidence lives: a
restart is one machine before and after, not two machines, so
`screendump` takes it in one boot.

```bash
./target/release/helios vm --arch x86-64 --release --accel kvm \
    --desktop --display none --console-shell \
    --boot-program nu --boot-program inspector-host --boot-program inspector-tls --boot-program inspector-worker \
    --boot-program compositor --boot-program console-session \
    screendump --settle-seconds 20 \
      --input tools/desktop/desktop-probe.input --input-interval-ms 150 \
      --kill-instance compositor-plugin --kill-settle-ms 200 \
      before.png blank.png after.png
```

`before.png` shows the desktop with the command and its output on it,
`blank.png` shows a scanout with nothing on it at all — the display was
the compositor's claim and the kernel released it with the instance —
and `after.png` shows the desktop the supervisor put back, with a fresh
terminal rather than the dead one's. `smoke-x86-64` runs exactly that
and checks all three.

The kill is a flag the instance observes the next time it runs, so an
instance parked on a host future — a compositor waiting for input — is
given one pointer nudge after it, which is the turn it needs to see the
flag.

`instances` lists what the registry holds and stops one of them by
identifier or by name. The kill is a flag, not a teardown: the instance
unwinds at its next yield point, which is what makes it safe to ask for
from outside. Naming the instance rather than its identifier is what a
script wants — `compositor-plugin` is the same name on every boot, while
the identifiers are whatever that boot allocated.

```text
ERROR [helios_kernel…::exec] program instance was killed reason=Operator
WARN  [helios_kernel::supervisor] the compositor died; rebuilding it
INFO  [helios_kernel::supervisor] compositor online instance=4
```
